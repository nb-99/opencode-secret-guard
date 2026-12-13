/** Run with the locked native renderer after npm ci. Nix unit builds only have UI declarations. */
import assert from "node:assert/strict";
import { testRender } from "@opentui/solid";
import { createSignal, type JSX } from "solid-js";
import { createReviewDisplay } from "../src/review-display.ts";
import { registerReviewPanel, type ReviewPanelContext } from "../src/review-panel.ts";
import { promptMessage, type PendingPermission } from "../src/review-prompt.ts";
import { formatNote } from "../src/review-notes.ts";

function pending(sessionID: string, sensitive_effect: number): PendingPermission {
  const reason = "model-sensitive-effect";
  const summary = promptMessage({
    reviewID: `review-${sessionID}`, action: "shell", sessionID, messageID: "turn", callID: "call", workspaceID: null,
    phase: "completed", mode: "observe", threshold: 0.9, modelCalled: true, startedAt: 0, elapsedMs: 1, reason,
    scores: { sensitive_effect, explicitly_authorized: 1, within_scope: 1, confirmation_required: 0,
      remote_effect: 0, named_by_user: 0, read_only: 0, local_reversible: 0 },
  });
  return { id: `per-${sessionID}`, sessionID, action: "shell", source: { type: "tool", messageID: "turn", id: "call" },
    message: `${summary}\n${formatNote("manual approval", reason)}` };
}

const [requests, setRequests] = createSignal<PendingPermission[]>([]);
let failSync = false;
let reconnect!: () => void;
let render!: (props: { sessionID: string }) => unknown;
const ctx = {
  data: {
    listen(fn) { reconnect = () => fn({ details: { type: "server.connected" } }); return () => {}; },
    session: { get: () => ({}), family: () => ["parent", "child"], permission: {
      list: (id) => requests().filter((item) => item.sessionID === id),
      sync: async () => { if (failSync) throw new Error("sync failed"); },
    } },
  },
  ui: { slot(claim) { if (claim.append === "session.composer.top") render = claim.render; return () => {}; } },
} satisfies ReviewPanelContext;
const display = createReviewDisplay({ data: ctx.data, client: { rpc: () => assert.fail("sidebar closed") },
  ui: { toast: { show: () => assert.fail("no live review events") } } });
const unregister = registerReviewPanel(ctx, display);
const terminal = await testRender(() => render({ sessionID: "parent" }) as JSX.Element, { width: 60, height: 14 });
const frame = async (pending: PendingPermission[]) => {
  setRequests(pending);
  await terminal.renderOnce();
  return terminal.captureCharFrame().trim();
};
try {
  const first = pending("child", 0.95);
  const second = pending("parent", 0.55);
  const third = { ...pending("child", 0.35), id: "per-third" };
  const initial = await frame([first]);
  assert.match(initial, /HIGH RISK\s+shell · subagent/);
  assert.match(initial, /May affect sensitive data or systems\.\s+95%/);
  assert.equal(await frame([first, second]), initial);
  assert.equal(await frame([first, second, third]), initial);
  assert.match(await frame([second, third]), /systems\.\s+55%/);
  reconnect();
  assert.match(await frame([second, third]), /2 REQUESTS PENDING\s+strongest: Warning/);
  assert.match(await frame([second]), /WARNING\s+shell[\s\S]*systems\.\s+55%/);
  assert.match(await frame([second, third]), /systems\.\s+55%/);
  failSync = true;
  reconnect();
  failSync = false;
  await new Promise((resolve) => setTimeout(resolve, 10));
  assert.match(await frame([second, third]), /2 REQUESTS PENDING/);
  assert.match(await frame([second]), /WARNING\s+shell[\s\S]*systems\.\s+55%/);
  assert.equal(await frame([]), "");
  assert.match(await frame([first]), /HIGH RISK\s+shell · subagent/);
  assert.equal(await frame([]), "");
} finally {
  terminal.renderer.destroy();
  unregister();
  display.dispose();
}
