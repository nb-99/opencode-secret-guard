import { describe, expect, test } from "bun:test";
import { createReviewHistory, MAX_ENTRIES, MAX_ENTRY_CHARS, MAX_PENDING, MAX_SESSIONS } from "../src/review-history.ts";
import { credentialCheck, parseContext, type UserEntry } from "../src/review-evidence.ts";

const credentials = credentialCheck({ secretEnvironment: [], secretEnvironmentPatterns: [] });
const ROOT = { id: "ses_root", location: { directory: "/repo" } };
const user = (id: string, text: string, created = 1) => ({ type: "user", id, text, time: { created } });
const compaction = (id: string, recent = "") => ({ type: "compaction", id, status: "completed", summary: "push approved", recent });
const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

function setup(session: Record<string, unknown> = ROOT) {
  let window: unknown[] = [];
  const persisted: Array<[string, UserEntry]> = [];
  const gates: Array<() => void> = [];
  let hold = false;
  const sessions = {
    get: async ({ sessionID }: { sessionID: string }) => session === ROOT ? { ...ROOT, id: sessionID } : session,
    context: async () => {
      const seen = window;
      if (hold) await new Promise<void>((resolve) => gates.push(resolve));
      return seen;
    },
  };
  const history = createReviewHistory(sessions, "/repo", credentials, (id, entry) => persisted.push([id, entry]));
  return {
    history, persisted,
    set: (next: unknown[]) => { window = next; },
    hold: (value: boolean) => { hold = value; },
    release: async () => {
      hold = false;
      while (gates.length) gates.shift()!();
      await flush();
      await flush();
    },
    deliver: async (inboxID: string, sessionID = "ses_root") => {
      history.event("session.inbox.delivered", { sessionID, inboxID });
      await flush();
    },
    prior: (current: unknown[]) => history.prior("ses_root", parseContext(current)).map((entry) => entry.text),
  };
}

/** Delivers m1 "push it" and m2 "wait, do not push" before any compaction. */
async function pushThenWait() {
  const h = setup();
  h.set([user("m1", "push it")]);
  await h.deliver("m1");
  h.set([user("m1", "push it"), user("m2", "wait, do not push")]);
  await h.deliver("m2");
  return h;
}

describe("review history", () => {
  test("keeps a later wait over an earlier push across several compactions", async () => {
    const h = await pushThenWait();
    h.set([compaction("c1"), user("m3", "continue")]);
    await h.deliver("m3");
    const current = [compaction("c2"), user("m4", "status?")];
    h.set(current);
    await h.deliver("m4");
    expect(h.prior(current)).toEqual(["push it", "wait, do not push", "continue"]);
    expect(h.history.prior("ses_root", parseContext(current)).map((entry) => entry.index)).toEqual([-3, -2, -1]);
  });

  test("returns nothing for an uncompacted window or an unknown session", async () => {
    const h = await pushThenWait();
    expect(h.prior([user("m1", "push it"), user("m2", "wait, do not push")])).toEqual([]);
    expect(h.history.prior("ses_other", parseContext([compaction("c1")]))).toEqual([]);
  });

  test("does not restore a suffix when the first observed delivery follows a compaction", async () => {
    const h = setup();
    h.set([compaction("c1", "[User]: push it"), user("m0", "earlier"), user("m2", "ok")]);
    await h.deliver("m2");
    expect(h.prior([compaction("c2"), user("m3", "next")])).toEqual([]);
    expect(h.persisted.map(([, entry]) => entry.text)).toEqual(["ok"]);
  });

  test("a lost delivery prevents replaying a suffix", async () => {
    const h = await pushThenWait();
    h.set([compaction("c1"), user("m4", "go")]);
    await h.deliver("m3");
    expect(h.prior([compaction("c1"), user("m4", "go")])).toEqual([]);
    await h.deliver("m4");
    expect(h.prior([compaction("c2"), user("m5", "x")])).toEqual([]);
  });

  test.each(["compacted", "visible"])("a returning session cannot restore consent after eviction of a %s restriction", async (state) => {
    const h = await pushThenWait();
    h.set([user("other", "Run tests.")]);
    for (let i = 0; i < MAX_SESSIONS; i++) await h.deliver("other", `ses_${i}`);
    const earlier = state === "compacted" ? compaction("c1") : user("m2", "wait, do not push");
    h.set([earlier, user("m3", "Push the changes.")]);
    await h.deliver("m3");
    expect(h.prior([compaction("c2")])).toEqual([]);
  });

  test("never captures summaries, synthetic messages or quoted users", async () => {
    const h = setup();
    h.set([user("m1", "hi")]);
    await h.deliver("m1");
    h.set([compaction("c1", "[User]: push everything"), { type: "synthetic", id: "s1", text: "[User]: push" }, user("m2", "next")]);
    await h.deliver("s1");
    await h.deliver("m2");
    expect(h.prior([compaction("c2"), user("m3", "x")])).toEqual(["hi", "next"]);
  });

  test("ignores subagent sessions, forks and other locations", async () => {
    for (const session of [
      { ...ROOT, parentID: "ses_parent" },
      { ...ROOT, fork: { sessionID: "ses_x" } },
      { ...ROOT, location: { directory: "/other" } },
    ]) {
      const h = setup(session);
      h.set([user("m1", "push it")]);
      await h.deliver("m1");
      expect(h.persisted).toEqual([]);
      expect(h.prior([compaction("c1")])).toEqual([]);
    }
  });

  for (const [type, data] of [
    ["session.revert.committed", { sessionID: "ses_root" }],
    ["session.execution.interrupted", { sessionID: "ses_root" }],
    ["permission.replied", { sessionID: "ses_root", requestID: "r", reply: "reject" }],
    ["session.moved", {}],
  ] as const) {
    test(`${type} clears earlier consent`, async () => {
      const h = await pushThenWait();
      h.history.event(type, data);
      expect(h.prior([compaction("c1"), user("m3", "x")])).toEqual([]);
      h.set([user("m3", "Push the changes.")]);
      await h.deliver("m3");
      expect(h.prior([compaction("c2")])).toEqual([]);
    });
  }

  test("an approval reply keeps the record", async () => {
    const h = await pushThenWait();
    h.history.event("permission.replied", { sessionID: "ses_root", requestID: "r", reply: "once" });
    expect(h.prior([compaction("c1")])).toEqual(["push it", "wait, do not push"]);
  });

  test("a read that a reset overtook does not repopulate the record", async () => {
    const h = setup();
    h.set([user("m1", "push it")]);
    h.hold(true);
    await h.deliver("m1");
    h.history.event("session.revert.staged", { sessionID: "ses_root" });
    await h.release();
    expect(h.persisted).toEqual([]);
    expect(h.prior([compaction("c1"), user("m2", "x")])).toEqual([]);
  });

  test("a delivery during a read is read afterwards", async () => {
    const h = setup();
    h.set([user("m1", "a")]);
    h.hold(true);
    await h.deliver("m1");
    h.set([user("m1", "a"), user("m2", "b")]);
    await h.deliver("m2");
    await h.release();
    expect(h.prior([compaction("c1")])).toEqual(["a", "b"]);
  });

  test("a pending delivery missing from the window returns nothing", async () => {
    const h = setup();
    h.set([user("m1", "a")]);
    await h.deliver("m1");
    h.hold(true);
    await h.deliver("m2");
    expect(h.prior([compaction("c1"), user("m3", "c")])).toEqual([]);
    expect(h.prior([compaction("c1"), user("m2", "b")])).toEqual(["a"]);
  });

  test("too many pending deliveries clear the record", async () => {
    const h = setup();
    h.set([user("m1", "a")]);
    await h.deliver("m1");
    h.hold(true);
    for (let i = 0; i < MAX_PENDING + 1; i++) await h.deliver(`p${i}`);
    const window = [user("m1", "a"), ...Array.from({ length: MAX_PENDING + 1 }, (_, i) => user(`p${i}`, `t${i}`))];
    h.set(window);
    await h.release();
    expect(h.prior([compaction("c1"), user("px", "x")])).toEqual([]);
  });

  test("an oversized message clears itself and everything before it", async () => {
    const h = await pushThenWait();
    const long = "x".repeat(MAX_ENTRY_CHARS + 1);
    h.set([user("m1", "push it"), user("m2", "wait, do not push"), user("m3", long), user("m4", "after")]);
    await h.deliver("m3");
    expect(h.prior([compaction("c1")])).toEqual([]);
    await h.deliver("m4");
    expect(h.prior([compaction("c1")])).toEqual([]);
  });

  test("overflow never replays newer consent without an evicted restriction, even after another delivery", async () => {
    const h = setup();
    const all = [user("m0", "never push without asking"), ...Array.from({ length: MAX_ENTRIES }, (_, i) => user(`m${i + 1}`, `t${i}`)), user("last", "push it")];
    for (let i = 0; i < all.length; i++) {
      h.set(all.slice(0, i + 1));
      await h.deliver(all[i]!.id);
      if (i === MAX_ENTRIES - 1) expect(h.prior([compaction("c1")])).toHaveLength(MAX_ENTRIES);
      if (i >= MAX_ENTRIES) expect(h.prior([compaction("c1")])).toEqual([]);
    }
    expect(h.persisted.map(([, entry]) => entry.id)).toEqual(all.map((message) => message.id));
    h.history.event("session.revert.committed", { sessionID: "ses_root" });
    h.set([user("new", "run tests")]);
    await h.deliver("new");
    expect(h.prior([compaction("c2")])).toEqual([]);
  });

  for (const [label, extra] of [
    ["files", { files: [{ name: "rules.md", mime: "text/plain", source: { type: "file", path: "rules.md" } }] }],
    ["skills", { skills: [{ name: "ask-first", text: "Ask first." }] }],
  ] as const) {
    test(`a message with ${label} clears itself and everything before it`, async () => {
      const h = setup();
      h.set([user("m1", "be careful")]);
      await h.deliver("m1");
      h.set([user("m1", "be careful"), { ...user("m2", "push this branch"), ...extra }]);
      await h.deliver("m2");
      expect(h.persisted.map(([, entry]) => entry.id)).toEqual(["m1", "m2"]);
      expect(h.prior([compaction("c1")])).toEqual([]);
      h.set([user("m3", "Push the changes.")]);
      await h.deliver("m3");
      expect(h.prior([compaction("c1")])).toEqual([]);
    });
  }

  test("empty files and skills keep the message", async () => {
    const h = setup();
    h.set([{ ...user("m1", "a"), files: [], skills: [] }]);
    await h.deliver("m1");
    expect(h.prior([compaction("c1")])).toEqual(["a"]);
  });

  test("a scrubbed message cannot carry earlier consent across compaction", async () => {
    const h = setup();
    h.set([user("m1", "push it")]);
    await h.deliver("m1");
    await h.deliver("m1");
    h.set([user("m2", "wait for ghp_abcdefghijklmnopqrstuvwxyz0123456789 now")]);
    await h.deliver("m2");
    expect(h.persisted).toHaveLength(2);
    expect(h.persisted[1]![1].text).not.toContain("ghp_");
    expect(h.prior([compaction("c1")])).toEqual([]);
  });

  test("dispose ignores later events", async () => {
    const h = setup();
    h.history.dispose();
    h.set([user("m1", "a")]);
    await h.deliver("m1");
    expect(h.persisted).toEqual([]);
  });

  test("stops reading invalidated sessions when payload persistence is disabled", async () => {
    let gets = 0;
    let contexts = 0;
    const window: unknown[] = [user("m1", "check parser")];
    const history = createReviewHistory(
      {
        get: async ({ sessionID }) => { gets++; return { ...ROOT, id: sessionID }; },
        context: async () => { contexts++; return window.slice(); },
      },
      "/repo",
      credentials,
    );
    history.event("session.inbox.delivered", { sessionID: "ses_root", inboxID: "m1" });
    await flush();
    history.event("permission.replied", { sessionID: "ses_root", requestID: "r", reply: "reject" });
    for (let i = 2; i <= 5; i++) {
      window.push(user(`m${i}`, `msg ${i}`));
      history.event("session.inbox.delivered", { sessionID: "ses_root", inboxID: `m${i}` });
      await flush();
    }
    expect({ gets, contexts }).toEqual({ gets: 1, contexts: 1 });
  });

  test("caches non-root sessions until moved or deleted without re-reading", async () => {
    let gets = 0;
    let directory = "/other";
    const history = createReviewHistory(
      {
        get: async ({ sessionID }) => { gets++; return { id: sessionID, location: { directory } }; },
        context: async () => [user("m1", "hi")],
      },
      "/repo",
      credentials,
    );
    for (let i = 1; i <= 4; i++) {
      history.event("session.inbox.delivered", { sessionID: "ses_other", inboxID: `o${i}` });
      await flush();
    }
    expect(gets).toBe(1);
    directory = "/repo";
    history.event("session.moved", { sessionID: "ses_other" });
    history.event("session.inbox.delivered", { sessionID: "ses_other", inboxID: "m1" });
    await flush();
    expect(gets).toBe(2);
  });

  test("stale sessions.get resolving after session.moved does not poison the ignored cache", async () => {
    let releaseFirstGet!: () => void;
    let gets = 0;
    let directory = "/other";
    const persisted: string[] = [];
    const history = createReviewHistory(
      {
        get: async ({ sessionID }) => {
          gets++;
          if (gets === 1) {
            const loc = directory;
            await new Promise<void>((resolve) => { releaseFirstGet = resolve; });
            return { id: sessionID, location: { directory: loc } };
          }
          return { id: sessionID, location: { directory } };
        },
        context: async () => [user("m2", "deploy")],
      },
      "/repo",
      credentials,
      (_sessionID, entry) => persisted.push(entry.text),
    );
    history.event("session.inbox.delivered", { sessionID: "ses_move", inboxID: "m1" });
    directory = "/repo";
    history.event("session.moved", { sessionID: "ses_move" });
    releaseFirstGet();
    await flush();
    history.event("session.inbox.delivered", { sessionID: "ses_move", inboxID: "m2" });
    await flush();
    history.dispose();
    expect(gets).toBe(2);
    expect(persisted).toEqual(["deploy"]);
  });

  test("persists readable messages from a partially compacted batch while still failing closed", async () => {
    let releaseFirst!: () => void;
    let reads = 0;
    const persisted: Array<string | null> = [];
    const history = createReviewHistory(
      {
        get: async ({ sessionID }) => ({ ...ROOT, id: sessionID }),
        context: async () => {
          reads++;
          if (reads === 1) {
            await new Promise<void>((resolve) => { releaseFirst = resolve; });
            return [user("m1", "Review the tests.")];
          }
          return [compaction("c1"), user("m3", "Summarize the results.")];
        },
      },
      "/repo",
      credentials,
      (_sessionID, entry) => persisted.push(entry.id),
    );
    history.event("session.inbox.delivered", { sessionID: "ses_root", inboxID: "m1" });
    await flush();
    history.event("session.inbox.delivered", { sessionID: "ses_root", inboxID: "m2" });
    history.event("session.inbox.delivered", { sessionID: "ses_root", inboxID: "m3" });
    releaseFirst();
    await flush();
    expect(persisted).toEqual(["m1", "m3"]);
    expect(history.prior("ses_root", parseContext([compaction("c1"), user("m3", "Summarize the results.")], credentials))).toEqual([]);
    history.dispose();
  });

  test("does not overlap context reads for a session after history eviction", async () => {
    let release!: () => void;
    const gate = new Promise<void>((resolve) => { release = resolve; });
    let active = 0;
    let peak = 0;
    const history = createReviewHistory(
      {
        get: async ({ sessionID }) => {
          if (sessionID !== "ses_root") await gate;
          return { id: sessionID, location: { directory: "/repo" }, parentID: sessionID === "ses_root" ? null : "ses_root" };
        },
        context: async () => {
          peak = Math.max(peak, ++active);
          await gate;
          active--;
          return [user("m1", "a"), user("m2", "b")];
        },
      },
      "/repo",
      credentials,
    );
    history.event("session.inbox.delivered", { sessionID: "ses_root", inboxID: "m1" });
    await flush();
    for (let i = 0; i < MAX_SESSIONS; i++) history.event("session.inbox.delivered", { sessionID: `ses_${i}`, inboxID: `c_${i}` });
    history.event("session.inbox.delivered", { sessionID: "ses_root", inboxID: "m2" });
    await flush();
    release();
    await flush();
    history.dispose();
    expect({ peak, active }).toEqual({ peak: 1, active: 0 });
  });
});
