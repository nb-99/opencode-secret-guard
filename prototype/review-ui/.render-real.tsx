import { testRender } from "@opentui/solid";
import { RGBA } from "@opentui/core";
import { createSignal, type JSX } from "solid-js";
const root = process.env.ROOT!;
const { createReviewDisplay } = await import(`${root}/src/review-display.ts`);
const { registerReviewPanel } = await import(`${root}/src/review-panel.ts`);
const { promptMessage } = await import(`${root}/src/review-prompt.ts`);
const { formatNote } = await import(`${root}/src/review-notes.ts`);
const { createReviewSummaryStore } = await import(`${root}/src/review-summary.ts`);

const c = (hex: string) => RGBA.fromHex(hex);
const theme = {
  text: { base: c("#cdd6f4"), muted: c("#9399b2"), faint: c("#6c7086"),
    feedback: { error: { base: c("#f38ba8") }, warning: { base: c("#f9e2af") }, success: { base: c("#a6e3a1") }, info: { base: c("#94e2d5") } } },
  background: { base: c("#1e1e2e"), raised: { base: c("#181825") } },
};
const scores = (o = {}) => ({ sensitive_effect: 0.02, explicitly_authorized: 1, within_scope: 1, confirmation_required: 0, remote_effect: 0, named_by_user: 0, read_only: 0, local_reversible: 0, ...o });
const status = (id: string, o: any = {}) => ({ reviewID: `review-${id}`, action: "shell", sessionID: "parent", messageID: "turn", callID: `call-${id}`, workspaceID: null,
  phase: "completed", mode: "auto", threshold: 0.9, modelCalled: true, startedAt: Date.now(), elapsedMs: 1, proposed: "ask", applied: "ask", reason: "model-sensitive-effect", judge: "claude-haiku-4.5", scores: scores(), ...o });
const pending = (s: any) => ({ id: `perm-${s.reviewID}`, sessionID: s.sessionID, action: s.action, source: { type: "tool", messageID: s.messageID, id: s.callID },
  message: `${promptMessage(s)}\n${formatNote("manual approval", s.reason)}` });
const high = status("1", { pushWarning: "force-default", contextWarnings: { compacted: true, outside_project: false }, retried: true, changes: ["user"],
  scores: scores({ sensitive_effect: 0.98, explicitly_authorized: 0.24, within_scope: 0.7, confirmation_required: 0.6, remote_effect: 0.95 }) });
const unavailable = status("2", { modelCalled: false, scores: undefined, reason: "auth-no-connection", judge: undefined });
const warn = status("3", { scores: scores({ sensitive_effect: 0.55 }) });

const [requests, setRequests] = createSignal<any[]>([]);
let emit!: (e: any) => void;
const summaries = createReviewSummaryStore();
let summary: any;
for (const s of [status("a", { applied: "allow", proposed: "allow", reason: "model-approved" }), status("b", { applied: "allow", proposed: "allow", reason: "model-approved" }), high, unavailable, warn]) summary = summaries.add(s);
const ctx: any = {
  theme,
  data: { listen(fn: any) { emit = fn; return () => {}; }, session: { get: () => ({}), family: () => ["parent"], permission: { list: () => requests(), sync: async () => {} } } },
  ui: { slot(claim: any) { slots[claim.append] = claim.render; return () => {}; } },
};
const slots: Record<string, any> = {};
const display = createReviewDisplay({ location: { directory: "/r" }, data: ctx.data, client: { rpc: () => ({ snapshot: async () => ({ reviews: [high], summary }) }) }, ui: { toast: { show() {} } } });
registerReviewPanel(ctx, display);
const css = (x: any) => x.a === 0 ? "transparent" : `rgb(${Math.round(x.r*255)},${Math.round(x.g*255)},${Math.round(x.b*255)})`;
const out: string[] = [];
async function shoot(name: string, slot: string, w: number, h: number, setup: () => void) {
  const t = await testRender(() => (<box backgroundColor={slot === "sidebar.content" ? "#181825" : "#1e1e2e"} width={w} height={h} paddingLeft={slot === "sidebar.content" ? 2 : 0} flexDirection="column">{slots[slot]({ sessionID: "parent" }) as JSX.Element}</box>) as JSX.Element, { width: w, height: h });
  setup();
  await new Promise((r) => setTimeout(r, 30));
  await t.renderOnce();
  const f = t.captureSpans();
  out.push(`<h3>${name}</h3><pre>${f.lines.map((l: any) => l.spans.map((s: any) => `<span style="color:${css(s.fg)};background:${css(s.bg)};${s.attributes & 1 ? "font-weight:700" : ""}">${s.text.replace(/&/g,"&amp;").replace(/</g,"&lt;")}</span>`).join("")).join("\n")}</pre>`);
  console.error(t.captureCharFrame().replace(/\s+$/gm, ""));
  t.renderer.destroy();
}
await shoot("callout high", "session.composer.top", 100, 9, () => setRequests([pending(high)]));
await shoot("callout unavailable", "session.composer.top", 100, 5, () => setRequests([pending(unavailable)]));
await shoot("callout two", "session.composer.top", 100, 4, () => setRequests([pending(high), pending(warn)]));
await shoot("sidebar", "sidebar.content", 41, 30, () => setRequests([pending(high)]));
await shoot("footer", "prompt.footer.status", 60, 1, () => {});
console.log(`<!doctype html><meta charset=utf-8><style>body{background:#11111b;color:#cdd6f4;font:14px system-ui;padding:20px}pre{font:13px/1.25 Menlo,monospace;display:inline-block;margin:0}</style>${out.join("\n")}`);
process.exit(0);
