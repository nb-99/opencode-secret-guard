/** The TUI and GUI share one bounded, location-scoped read of review history. */
import { JevRpc, type ReviewSnapshot } from "./review-rpc.ts";
import { MAX_SESSION_REVIEWS, parseReviewStatus, type ReviewStatus } from "./review-status.ts";
import { parseReviewSummary } from "./review-summary.ts";

type Location = { directory: string; workspaceID?: string };
export interface ReviewClient {
  rpc(definition: typeof JevRpc): {
    snapshot(input: { sessionID: string }, options: { location: Location; signal: AbortSignal }): Promise<unknown>;
  };
}
type Result = ({ ok: true } & ReviewSnapshot) | { ok: false; code: string };
const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

export async function readReviewSnapshot(client: ReviewClient, sessionID: string, location: Location,
  controller: AbortController, timeoutMs = 4_000): Promise<Result> {
  const { signal } = controller;
  let timedOut = false;
  const timer = setTimeout(() => { timedOut = true; controller.abort(); }, timeoutMs);
  const interrupted = new Promise<never>((_, reject) => {
    signal.addEventListener("abort", () => reject(new Error("review-status-unavailable")), { once: true });
  });
  try {
    const result = await Promise.race([client.rpc(JevRpc).snapshot({ sessionID }, { location, signal }), interrupted]);
    const invalid = { ok: false, code: "invalid-response" } as const;
    const workspaceID = location.workspaceID ?? null;
    if (!record(result) || !Array.isArray(result.reviews) || result.reviews.length > MAX_SESSION_REVIEWS) return invalid;
    const reviews: ReviewStatus[] = [];
    for (const value of result.reviews) {
      if (!record(value) || typeof value.sessionID !== "string") return invalid;
      if (value.sessionID !== sessionID && value.rootSessionID !== sessionID) continue;
      const status = parseReviewStatus(value);
      if (!status || status.workspaceID !== workspaceID) return invalid;
      reviews.push(status);
    }
    if (result.summary === undefined) return { ok: true, reviews };
    const summary = parseReviewSummary(result.summary);
    if (!summary || summary.sessionID !== sessionID || summary.workspaceID !== workspaceID) return invalid;
    return { ok: true, reviews, summary };
  } catch (error) {
    // Never display host error messages.
    const code = record(error) && typeof error.type === "string" && /^rpc\.[a-z_]{1,40}$/.test(error.type) ? error.type : "error";
    return { ok: false, code: timedOut ? "timeout" : signal.aborted ? "cancelled" : code };
  } finally { clearTimeout(timer); }
}
