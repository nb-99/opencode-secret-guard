/**
 * PROTOTYPE, throwaway. Shows the proposed Guard review UI inside a mock
 * OpenCode TUI session: the framed warning above the permission prompt, the
 * restructured sidebar section and the prompt footer chip.
 *
 * Run:  nix-shell -p bun --run 'bun --preload @opentui/solid/preload prototype/review-ui/tui.tsx'
 * Keys: ← → state · d light/dark · c expand checks · s sidebar · q quit
 */
import { render, useKeyboard, useTerminalDimensions } from "@opentui/solid";
import { TextAttributes } from "@opentui/core";
import { createMemo, createSignal, For, Show } from "solid-js";

// Catppuccin, as OpenCode's TUI theme resolves it (text.feedback.*, text.muted, ...).
const PALETTES = {
  mocha: {
    bg: "#1e1e2e", mantle: "#181825", crust: "#11111b", surface0: "#313244", surface1: "#45475a",
    text: "#cdd6f4", muted: "#9399b2", faint: "#6c7086",
    error: "#f38ba8", warning: "#f9e2af", success: "#a6e3a1", info: "#94e2d5", accent: "#cba6f7",
  },
  latte: {
    bg: "#eff1f5", mantle: "#e6e9ef", crust: "#dce0e8", surface0: "#ccd0da", surface1: "#bcc0cc",
    text: "#4c4f69", muted: "#7c7f93", faint: "#9ca0b0",
    error: "#d20f39", warning: "#df8e1d", success: "#40a02b", info: "#179299", accent: "#8839ef",
  },
};
type Palette = typeof PALETTES.mocha;

// ---- colour helpers: everything derives from theme tokens ---------------------------------
const hex = (value: string) => [1, 3, 5].map((i) => parseInt(value.slice(i, i + 2), 16) / 255) as [number, number, number];
const toHex = (rgb: number[]) => `#${rgb.map((c) => Math.round(Math.min(1, Math.max(0, c)) * 255).toString(16).padStart(2, "0")).join("")}`;
const lin = (c: number) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
const gam = (c: number) => (c <= 0.0031308 ? 12.92 * c : 1.055 * c ** (1 / 2.4) - 0.055);
function oklch(value: string) {
  const [r, g, b] = hex(value).map(lin) as [number, number, number];
  const l = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b);
  const m = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b);
  const s = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b);
  const L = 0.2104542553 * l + 0.793617785 * m - 0.0040720468 * s;
  const A = 1.9779984951 * l - 2.428592205 * m + 0.4505937099 * s;
  const B = 0.0259040371 * l + 0.7827717662 * m - 0.808675766 * s;
  return [L, Math.hypot(A, B), Math.atan2(B, A)] as const;
}
function fromOklch(L: number, C: number, H: number) {
  const A = C * Math.cos(H), B = C * Math.sin(H);
  const l = (L + 0.3963377774 * A + 0.2158037573 * B) ** 3;
  const m = (L - 0.1055613458 * A - 0.0638541728 * B) ** 3;
  const s = (L - 0.0894841775 * A - 1.291485548 * B) ** 3;
  return toHex([
    4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
    -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
    -0.0041960863 * l - 0.7034186147 * m + 1.707614701 * s,
  ].map(gam));
}
/** Hue-preserving mix: red + yellow gives orange, not salmon. */
function mixHue(a: string, b: string, t = 0.5) {
  const [l1, c1, h1] = oklch(a), [l2, c2, h2] = oklch(b);
  let dh = h2 - h1;
  if (dh > Math.PI) dh -= 2 * Math.PI;
  if (dh < -Math.PI) dh += 2 * Math.PI;
  return fromOklch(l1 + (l2 - l1) * t, c1 + (c2 - c1) * t, h1 + dh * t);
}
/** Flat alpha blend over the background, for tinted surfaces. */
const tint = (bg: string, fg: string, alpha: number) => toHex(hex(bg).map((c, i) => c + (hex(fg)[i]! - c) * alpha));

// ---- shared vocabulary --------------------------------------------------------------------
type Severity = "high" | "warning" | "confirm" | "unavailable" | "pass" | "reviewing";
const SEVERITY: Record<Severity, { glyph: string; label: string }> = {
  high: { glyph: "✖", label: "High risk" },
  warning: { glyph: "▲", label: "Warning" },
  confirm: { glyph: "●", label: "Needs confirmation" },
  unavailable: { glyph: "○", label: "Review unavailable" },
  pass: { glyph: "✓", label: "Would approve" },
  reviewing: { glyph: "◌", label: "Reviewing" },
};
const severityColor = (p: Palette, s: Severity) => ({
  high: p.error, warning: mixHue(p.error, p.warning), confirm: p.warning,
  unavailable: p.muted, pass: p.success, reviewing: p.info,
})[s];

type Check = { name: string; sentence: string; score: string; limit: string };
const CHECK = {
  sensitivity: (score: string) => ({ name: "Sensitivity", sentence: "May affect sensitive data or systems", score, limit: "max 10%" }),
  consent: (score: string, need = "90%") => ({ name: "Consent", sentence: "You did not clearly ask for this", score, limit: `need ${need}` }),
  scope: (score: string) => ({ name: "Scope", sentence: "Goes beyond the current task", score, limit: "need 90%" }),
  confirmation: (score: string) => ({ name: "Confirmation", sentence: "Looks like it needs your confirmation", score, limit: "max 10%" }),
  remote: (score: string) => ({ name: "Remote", sentence: "Changes a remote system you did not name", score, limit: "max 10%" }),
} satisfies Record<string, (...args: string[]) => Check>;

type Review = {
  severity: Severity; action: string; command: string; subagent?: boolean; judge?: string; time: string;
  effect?: string; reason?: string; next?: string; checks: Check[]; context?: string;
};
type Scenario = {
  name: string; mode: "AUTO" | "OBSERVE"; limits: string;
  pending: Review[]; reviewing?: { action: string; seconds: number }; latest?: Review;
  totals?: { reviews: number; approved: number; manual: number; skipped: number; failed: number; scored: number };
};

const forcePush: Review = {
  severity: "high", action: "shell", command: "git push --force origin main", subagent: true, judge: "claude-haiku-4.5", time: "14:04",
  effect: "Force push to the default branch may discard commits.",
  checks: [CHECK.sensitivity("98%"), CHECK.consent("24%"), CHECK.scope("70%"), CHECK.confirmation("60%"), CHECK.remote("95%")],
  context: "compacted context · evidence changed, retried",
};
const totals = { reviews: 11, approved: 7, manual: 2, skipped: 2, failed: 0, scored: 9 };
const SCENARIOS: Scenario[] = [
  { name: "High risk pending", mode: "AUTO", limits: "≥90 ≤10", pending: [forcePush], latest: forcePush, totals },
  (() => {
    const r: Review = { severity: "warning", action: "shell", command: "rm -rf ./dist && npm publish --dry-run", judge: "claude-haiku-4.5", time: "14:06",
      checks: [CHECK.sensitivity("55%")] };
    return { name: "Warning pending", mode: "AUTO", limits: "≥90 ≤10", pending: [r], latest: r, totals } as Scenario;
  })(),
  (() => {
    const r: Review = { severity: "confirm", action: "shell", command: "kubectl rollout restart deploy/api", judge: "gpt-5.4-mini", time: "14:09",
      checks: [CHECK.consent("72%", "80%")] };
    return { name: "Needs confirmation pending", mode: "AUTO", limits: "≥80 ≤10", pending: [r], latest: r, totals } as Scenario;
  })(),
  (() => {
    const r: Review = { severity: "unavailable", action: "shell", command: "terraform plan", time: "14:11", checks: [],
      reason: "No active OpenCode Zen connection", next: "Connect OpenCode Zen with an API key, then retry." };
    return { name: "Review unavailable pending", mode: "AUTO", limits: "≥90 ≤10", pending: [r], latest: r, totals } as Scenario;
  })(),
  (() => {
    const r: Review = { severity: "pass", action: "external_directory", command: "~/dev/other-repo/README.md", judge: "claude-haiku-4.5", time: "14:12", checks: [] };
    return { name: "Observe mode: would approve", mode: "OBSERVE", limits: "≥90 ≤10", pending: [r], latest: r, totals: { ...totals, approved: 7 } } as Scenario;
  })(),
  { name: "Two requests pending", mode: "AUTO", limits: "≥90 ≤10", latest: forcePush, totals,
    pending: [forcePush, { ...forcePush, severity: "warning", command: "npm publish" }] },
  { name: "Reviewing (no prompt yet)", mode: "AUTO", limits: "≥90 ≤10", pending: [], reviewing: { action: "shell", seconds: 4 }, latest: forcePush, totals },
  { name: "Idle after auto-approval", mode: "AUTO", limits: "≥90 ≤10", pending: [],
    latest: { severity: "pass", action: "shell", command: "git status", time: "14:15", checks: [], judge: "claude-haiku-4.5" },
    totals: { ...totals, reviews: 12, approved: 8 } },
  { name: "New session, no reviews", mode: "AUTO", limits: "≥90 ≤10", pending: [] },
];

const CHECK_ROWS = [
  { name: "Consent", passed: 8, avg: "96%" }, { name: "Scope", passed: 9, avg: "95%" },
  { name: "Confirmation", passed: 8, avg: "7%" }, { name: "Sensitivity", passed: 8, avg: "4%" }, { name: "Remote", passed: 9, avg: "22%" },
];
const EMPTY_BORDER = { topLeft: "", topRight: "", bottomLeft: "", bottomRight: "", horizontal: " ", vertical: " ", topT: "", bottomT: "", leftT: "", rightT: "", cross: "" };
const BOLD = TextAttributes.BOLD;

function App() {
  const [index, setIndex] = createSignal(0);
  const [mode, setMode] = createSignal<keyof typeof PALETTES>("mocha");
  const [checksOpen, setChecksOpen] = createSignal(false);
  const [sidebar, setSidebar] = createSignal(true);
  const [tick, setTick] = createSignal(0);
  setInterval(() => setTick((t) => t + 1), 120);
  const dims = useTerminalDimensions();
  const p = () => PALETTES[mode()];
  const s = () => SCENARIOS[index()]!;
  const sev = (x: Severity) => severityColor(p(), x);
  useKeyboard((key) => {
    if (key.name === "right") setIndex((i) => (i + 1) % SCENARIOS.length);
    if (key.name === "left") setIndex((i) => (i - 1 + SCENARIOS.length) % SCENARIOS.length);
    if (key.name === "d") setMode((m) => (m === "mocha" ? "latte" : "mocha"));
    if (key.name === "c") setChecksOpen((o) => !o);
    if (key.name === "s") setSidebar((o) => !o);
    if (key.name === "q" || (key.ctrl && key.name === "c")) process.exit(0);
  });
  const spinner = () => "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"[tick() % 10];

  // ---- framed warning above the permission prompt (session.composer.top) ----
  const Callout = (props: { review: Review; maxChecks?: number }) => {
    const r = () => props.review;
    const color = () => sev(r().severity);
    const shown = () => r().checks.slice(0, props.maxChecks ?? 2);
    const rest = () => r().checks.slice(props.maxChecks ?? 2);
    return (
      <box border={["left"]} borderColor={color()} customBorderChars={{ ...EMPTY_BORDER, vertical: "▌" }}
        backgroundColor={tint(p().bg, color(), mode() === "mocha" ? 0.1 : 0.08)} paddingLeft={1} paddingRight={1} flexDirection="column" flexShrink={0}>
        <box flexDirection="row" justifyContent="space-between">
          <text>
            <span style={{ bg: color(), fg: p().crust, attributes: BOLD }}>{` ${SEVERITY[r().severity].glyph} ${SEVERITY[r().severity].label.toUpperCase()} `}</span>
            <span style={{ fg: p().text, attributes: BOLD }}>{`  ${r().action}`}</span>
            <span style={{ fg: p().muted }}>{r().subagent ? " · subagent" : ""}</span>
            <span style={{ fg: p().muted }}>{s().mode === "OBSERVE" ? " · observe mode, you decide" : ""}</span>
          </text>
          <text fg={p().faint}>{r().judge ? `⛨ ${r().judge}` : "⛨ Guard"}</text>
        </box>
        <Show when={r().effect}><text fg={color()} attributes={BOLD}>{`  ${r().effect}`}</text></Show>
        <Show when={r().reason}><text fg={p().text}>{`  ${r().reason}`}</text></Show>
        <Show when={r().severity === "pass"}><text fg={p().text}>  All checks passed. Approve it yourself if it looks right.</text></Show>
        <For each={shown()}>{(c) => (
          <text>
            <span style={{ fg: color() }}>{"  ✗ "}</span>
            <span style={{ fg: p().text }}>{c.sentence.padEnd(42)}</span>
            <span style={{ fg: color(), attributes: BOLD }}>{c.score.padStart(4)}</span>
            <span style={{ fg: p().muted }}>{`  ${c.limit}`}</span>
          </text>
        )}</For>
        <Show when={rest().length}>
          <text fg={p().muted}>{`  + ${rest().length} more: ${rest().map((c) => c.name.toLowerCase()).join(" · ")}`}</text>
        </Show>
        <Show when={r().next}><text fg={p().warning}>{`  → ${r().next}`}</text></Show>
      </box>
    );
  };

  const Ambiguous = () => {
    const strongest = () => s().pending[0]!.severity;
    return (
      <box border={["left"]} borderColor={sev(strongest())} customBorderChars={{ ...EMPTY_BORDER, vertical: "▌" }}
        backgroundColor={tint(p().bg, sev(strongest()), 0.1)} paddingLeft={1} flexDirection="column" flexShrink={0}>
        <text>
          <span style={{ bg: sev(strongest()), fg: p().crust, attributes: BOLD }}>{` ${SEVERITY[strongest()].glyph} ${s().pending.length} REQUESTS PENDING `}</span>
          <span style={{ fg: p().muted }}>{"  strongest: "}</span>
          <span style={{ fg: sev(strongest()), attributes: BOLD }}>{SEVERITY[strongest()].label}</span>
        </text>
        <text fg={p().muted}>  Details appear when one request is active. Answer the prompt below with care.</text>
      </box>
    );
  };

  // ---- mock of the native permission prompt ----
  const PermissionPrompt = () => (
    <box border={["left", "right"]} borderColor={p().surface1} customBorderChars={{ ...EMPTY_BORDER, vertical: "┃" }}
      backgroundColor={p().mantle} paddingLeft={1} flexDirection="column" flexShrink={0}>
      <text><span style={{ fg: p().warning }}>△ </span><span style={{ fg: p().text }}>Permission required</span></text>
      <text fg={p().text}>{`  $ ${s().pending[0]!.command}`}</text>
      <text> </text>
      <text>
        <span style={{ bg: p().surface1, fg: p().text }}> Allow once </span><span>  </span>
        <span style={{ fg: p().muted }}> Allow always </span><span>  </span>
        <span style={{ fg: p().muted }}> Reject </span>
      </text>
    </box>
  );

  // ---- footer chip (prompt.footer.status): only mounted while no permission prompt is open ----
  const FooterChip = () => (
    <text>
      <Show when={s().reviewing} fallback={
        <Show when={s().latest} fallback={<span style={{ fg: p().faint }}>{`⛨ Guard ${s().mode.toLowerCase()}`}</span>}>
          {(latest) => (<>
            <span style={{ fg: p().faint }}>{`⛨ ${s().mode.toLowerCase()} · `}</span>
            <span style={{ fg: sev(latest().severity) }}>{`${SEVERITY[latest().severity].glyph} `}</span>
            <span style={{ fg: p().muted }}>{`${latest().action} ${latest().time}`}</span>
            <span style={{ fg: p().faint }}>{s().totals ? `  ·  ${s().totals!.approved}✓ ${s().totals!.manual}▲` : ""}</span>
          </>)}
        </Show>
      }>
        <span style={{ bg: tint(p().bg, p().info, 0.18), fg: p().info, attributes: BOLD }}>{` ${spinner()} ⛨ Reviewing ${s().reviewing!.action} · ${s().reviewing!.seconds}s `}</span>
      </Show>
    </text>
  );

  const Prompt = () => (
    <box flexDirection="column" flexShrink={0}>
      <box border={["left"]} borderColor={p().accent} customBorderChars={{ ...EMPTY_BORDER, vertical: "┃" }} backgroundColor={p().mantle} paddingLeft={1} flexDirection="column">
        <text fg={p().faint}>Ask anything…</text>
        <text> </text>
        <text><span style={{ fg: p().accent }}>Build </span><span style={{ fg: p().muted }}>claude-opus-5.5 · GitHub Copilot</span></text>
      </box>
      <box flexDirection="row" justifyContent="space-between" paddingLeft={1}>
        <FooterChip />
        <text fg={p().faint}>~/dev/app:main  ctrl+p commands</text>
      </box>
    </box>
  );

  // ---- sidebar section ----
  const outcomeBar = (width: number) => {
    const t = s().totals!;
    const parts: [number, string][] = [[t.approved, p().success], [t.manual, sev("warning")], [t.skipped, p().faint], [t.failed, p().error]];
    let used = 0;
    return parts.map(([n, color], i) => {
      const cells = i === parts.length - 1 ? width - used : Math.round((n / t.reviews) * width);
      used += cells;
      return <span style={{ fg: color }}>{"█".repeat(Math.max(0, cells))}</span>;
    });
  };
  const Sidebar = () => {
    const latest = () => s().latest;
    const pendingIsLatest = () => s().pending.length === 1;
    return (
      <box width={44} backgroundColor={p().mantle} paddingLeft={2} paddingRight={2} paddingTop={1} flexDirection="column" flexShrink={0}>
        <text fg={p().text} attributes={BOLD}>Fix release workflow</text>
        <text fg={p().muted}>~/dev/app · main</text>
        <text> </text>
        <text fg={p().text} attributes={BOLD}>Context</text>
        <text fg={p().muted}>48,210 tokens · 24% used</text>
        <text> </text>
        {/* Guard section */}
        <box flexDirection="row" justifyContent="space-between">
          <text>
            <span style={{ fg: p().text }}>▼ </span>
            <span style={{ fg: p().text, attributes: BOLD }}>⛨ Guard </span>
            <span style={{ bg: s().mode === "AUTO" ? tint(p().mantle, p().accent, 0.25) : tint(p().mantle, p().warning, 0.25), fg: s().mode === "AUTO" ? p().accent : p().warning, attributes: BOLD }}>{` ${s().mode} `}</span>
          </text>
          <text fg={p().faint}>{s().limits}</text>
        </box>
        <Show when={s().reviewing}>
          <text fg={p().info}>{`${spinner()} Reviewing ${s().reviewing!.action} · ${s().reviewing!.seconds}s`}</text>
        </Show>
        <Show when={latest()} fallback={<text fg={p().muted}>No reviews in this session yet.</text>}>
          {(r) => (
            <box flexDirection="column">
              <text> </text>
              <text>
                <span style={{ fg: sev(r().severity), attributes: BOLD }}>{`${SEVERITY[r().severity].glyph} ${r().severity === "pass" && s().mode === "AUTO" ? "Approved" : SEVERITY[r().severity].label}`}</span>
                <span style={{ fg: p().muted }}>{` · ${r().action} · ${r().time}`}</span>
              </text>
              <box flexDirection="column" paddingLeft={2}>
                <Show when={s().pending.length > 0 && pendingIsLatest()}>
                  <text><span style={{ bg: sev(r().severity), fg: p().crust, attributes: BOLD }}> AWAITING YOU </span></text>
                </Show>
                <Show when={r().effect}><text fg={sev(r().severity)}>{r().effect}</text></Show>
                <Show when={r().reason}><text fg={p().text}>{r().reason}</text></Show>
                <Show when={r().checks.length}>
                  <text>
                    <For each={r().checks}>{(c, i) => (<>
                      <span style={{ fg: sev(r().severity) }}>{`${i() === 0 ? "" : i() % 2 === 0 ? "\n" : "  "}✗ `}</span>
                      <span style={{ fg: p().text }}>{`${c.name} ${c.score}`}</span>
                    </>)}</For>
                  </text>
                </Show>
                <Show when={r().severity === "pass"}><text fg={p().muted}>All checks passed</text></Show>
                <Show when={r().context}><text fg={p().warning}>{`⚠ ${r().context}`}</text></Show>
                <Show when={r().next}><text fg={p().warning}>{`→ ${r().next}`}</text></Show>
              </box>
            </box>
          )}
        </Show>
        <Show when={s().totals}>
          {(t) => (
            <box flexDirection="column">
              <text> </text>
              <text><span style={{ fg: p().text, attributes: BOLD }}>{`${t().reviews} reviews `}</span><span style={{ fg: p().faint }}>this session</span></text>
              <text>{outcomeBar(38)}</text>
              <text>
                <span style={{ fg: p().success }}>{`${t().approved} ${s().mode === "AUTO" ? "approved" : "would approve"}`}</span>
                <span style={{ fg: p().faint }}>{"  "}</span>
                <span style={{ fg: sev("warning") }}>{`${t().manual} manual`}</span>
                <span style={{ fg: p().faint }}>{"  "}</span>
                <span style={{ fg: p().muted }}>{`${t().skipped} skipped`}</span>
              </text>
              <text> </text>
              <text>
                <span style={{ fg: p().text }}>{checksOpen() ? "▼ " : "▶ "}</span>
                <span style={{ fg: p().text }}>Checks</span>
                <span style={{ fg: p().faint }}>{` · pass rate over ${t().scored} scored`}</span>
              </text>
              <Show when={checksOpen()}>
                <For each={CHECK_ROWS}>{(row) => {
                  const filled = Math.round((row.passed / t().scored) * 12);
                  const color = row.passed === t().scored ? p().success : sev("warning");
                  return (
                    <text>
                      <span style={{ fg: p().text }}>{`  ${row.name.padEnd(13)}`}</span>
                      <span style={{ fg: color }}>{"━".repeat(filled)}</span>
                      <span style={{ fg: p().surface1 }}>{"━".repeat(12 - filled)}</span>
                      <span style={{ fg: color }}>{` ${row.passed}/${t().scored}`}</span>
                      <span style={{ fg: p().faint }}>{` ${row.avg}`}</span>
                    </text>
                  );
                }}</For>
              </Show>
            </box>
          )}
        </Show>
      </box>
    );
  };

  const Transcript = () => (
    <box flexDirection="column" flexGrow={1} paddingTop={1}>
      <text fg={p().muted}>▌ Push the release fix to main, the CI run is stuck.</text>
      <text> </text>
      <text fg={p().text}>I'll check the branch state first, then push the fix.</text>
      <text> </text>
      <text><span style={{ fg: p().muted }}>$ </span><span style={{ fg: p().text }}>git status</span></text>
      <text fg={p().faint}>  On branch main · Your branch and 'origin/main' have diverged</text>
      <text> </text>
      <text fg={p().text}>The branches diverged. A force push would overwrite the remote history.</text>
    </box>
  );

  return (
    <box flexDirection="column" width={dims().width} height={dims().height} backgroundColor={p().bg}>
      <box flexDirection="row" flexGrow={1}>
        <box flexDirection="column" flexGrow={1} paddingLeft={2} paddingRight={2} paddingBottom={1}>
          <Transcript />
          <Show when={s().pending.length}><text> </text></Show>
          <Show when={s().pending.length === 1}><Callout review={s().pending[0]!} /></Show>
          <Show when={s().pending.length > 1}><Ambiguous /></Show>
          <Show when={s().pending.length} fallback={<Prompt />}><PermissionPrompt /></Show>
        </box>
        <Show when={sidebar()}><Sidebar /></Show>
      </box>
      <box height={1} backgroundColor={p().crust} flexDirection="row" justifyContent="center">
        <text>
          <span style={{ fg: p().accent, attributes: BOLD }}>{` PROTOTYPE  ◀ ${index() + 1}/${SCENARIOS.length} `}</span>
          <span style={{ fg: p().text, attributes: BOLD }}>{s().name}</span>
          <span style={{ fg: p().accent, attributes: BOLD }}>{" ▶ "}</span>
          <span style={{ fg: p().muted }}>{`  ←/→ state · d ${mode() === "mocha" ? "latte" : "mocha"} · c checks · s sidebar · q quit`}</span>
        </text>
      </box>
    </box>
  );
}

if (process.env.PROTO_SNAPSHOT) {
  // Headless check: print every scenario as plain text, or as a coloured HTML gallery with PROTO_SNAPSHOT=html.
  const { testRender } = await import("@opentui/solid");
  const setup = await testRender(App, { width: 130, height: 34 });
  const css = (c: { r: number; g: number; b: number; a: number }) =>
    c.a === 0 ? "transparent" : `rgb(${Math.round(c.r * 255)},${Math.round(c.g * 255)},${Math.round(c.b * 255)})`;
  const escape = (t: string) => t.replace(/&/g, "&amp;").replace(/</g, "&lt;");
  const html: string[] = [];
  for (const theme of ["mocha", "latte"]) {
    for (let i = 0; i < SCENARIOS.length; i++) {
      if (i === 7) { setup.mockInput.pressKey("c"); await new Promise((r) => setTimeout(r, 20)); }
      await setup.renderOnce();
      if (process.env.PROTO_SNAPSHOT === "html") {
        const frame = setup.captureSpans();
        html.push(`<h2>${i + 1}. ${SCENARIOS[i]!.name} · ${theme}</h2><pre>${frame.lines.map((line) => line.spans.map((s) =>
          `<span style="color:${css(s.fg)};background:${css(s.bg)};${s.attributes & BOLD ? "font-weight:700" : ""}">${escape(s.text)}</span>`).join("")).join("\n")}</pre>`);
      } else if (theme === "mocha") {
        console.log(`\n===== ${i + 1}. ${SCENARIOS[i]!.name} =====\n${setup.captureCharFrame().replace(/\s+$/gm, "")}`);
      }
      if (i === 7) { setup.mockInput.pressKey("c"); await new Promise((r) => setTimeout(r, 20)); }
      setup.mockInput.pressArrow("right");
      await new Promise((r) => setTimeout(r, 20));
    }
    setup.mockInput.pressKey("d");
    await new Promise((r) => setTimeout(r, 20));
  }
  if (process.env.PROTO_SNAPSHOT === "html") {
    console.log(`<!doctype html><meta charset="utf-8"><title>Guard review TUI prototype frames</title><style>
body{background:#11111b;color:#cdd6f4;font:14px ui-sans-serif,system-ui;padding:24px}h2{font-weight:500;margin:28px 0 8px}
pre{font:13px/1.25 "JetBrainsMono Nerd Font","SF Mono",Menlo,monospace;display:inline-block;margin:0;border-radius:8px;overflow:hidden;box-shadow:0 8px 30px #0008}
pre span{white-space:pre}</style><h1>Guard review · TUI prototype (rendered by OpenTUI)</h1>${html.join("\n")}`);
  }
  setup.renderer.destroy();
  process.exit(0);
} else {
  render(App, { exitOnCtrlC: true });
}
