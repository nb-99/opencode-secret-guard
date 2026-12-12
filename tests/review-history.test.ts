import { describe, expect, test } from "bun:test";
import { createReviewHistory, MAX_ENTRIES, MAX_ENTRY_CHARS, MAX_PENDING } from "../src/review-history.ts";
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
    get: async () => session,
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

  test("keeps only deliveries it saw, never the window it found", async () => {
    const h = setup();
    h.set([compaction("c1", "[User]: push it"), user("m0", "earlier"), user("m2", "ok")]);
    await h.deliver("m2");
    expect(h.prior([compaction("c2"), user("m3", "next")])).toEqual(["ok"]);
  });

  test("a lost delivery clears earlier consent and keeps later deliveries", async () => {
    const h = await pushThenWait();
    h.set([compaction("c1"), user("m4", "go")]);
    await h.deliver("m3");
    expect(h.prior([compaction("c1"), user("m4", "go")])).toEqual([]);
    await h.deliver("m4");
    expect(h.prior([compaction("c2"), user("m5", "x")])).toEqual(["go"]);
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
    // Only the delivery after the reset remains.
    expect(h.prior([compaction("c1"), user("px", "x")])).toEqual([`t${MAX_PENDING}`]);
  });

  test("an oversized message clears itself and everything before it", async () => {
    const h = await pushThenWait();
    const long = "x".repeat(MAX_ENTRY_CHARS + 1);
    h.set([user("m1", "push it"), user("m2", "wait, do not push"), user("m3", long), user("m4", "after")]);
    await h.deliver("m3");
    expect(h.prior([compaction("c1")])).toEqual([]);
    await h.deliver("m4");
    expect(h.prior([compaction("c1")])).toEqual(["after"]);
  });

  test("keeps the newest entries within the cap and logs each delivery once", async () => {
    const h = setup();
    const all = Array.from({ length: MAX_ENTRIES + 2 }, (_, i) => user(`m${i}`, `t${i}`));
    for (let i = 0; i < all.length; i++) {
      h.set(all.slice(0, i + 1));
      await h.deliver(`m${i}`);
    }
    const result = h.prior([compaction("c1"), user("mx", "x")]);
    expect(result).toHaveLength(MAX_ENTRIES);
    expect(result[0]).toBe("t2");
    expect(h.persisted.map(([, entry]) => entry.id)).toEqual(all.map((message) => message.id));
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
});
