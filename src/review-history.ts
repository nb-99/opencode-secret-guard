/**
 * A bounded, in-memory record of the user messages delivered to root
 * sessions, so that instructions survive compaction. OpenCode 2.5.1's
 * `session.context` returns only the active window after the latest
 * compaction, so each `session.inbox.delivered` event triggers a read of that
 * window while the delivered message is still visible.
 *
 * Shapes follow OpenCode v2.5.1: `schema/session-event.ts` and
 * `core/session/inbox.ts`, where `inboxID` is the delivered message's id.
 *
 * Only observed deliveries are kept. Lost deliveries, refusals, reverts and
 * messages that cannot be retained intact invalidate the record. A suffix
 * could omit a restriction on later consent. Nothing is read from or written
 * to disk here; `persist` only feeds the diagnostic log.
 */
import { within } from "./review-backends.ts";
import type { ReviewContext } from "./permission-review.ts";
import type { CredentialCheck, ParsedContext, UserEntry } from "./review-evidence.ts";

export const MAX_ENTRIES = 50;
export const MAX_ENTRY_CHARS = 4_000;
export const MAX_PENDING = 16;
export const MAX_SESSIONS = 32;
export const MAX_IGNORED = 256;
export const READ_TIMEOUT_MS = 10_000;

/** Events after which earlier messages may no longer reflect the user's current instructions. */
const RESETS = new Set([
  "session.deleted",
  "session.moved",
  "session.forked",
  "session.revert.staged",
  "session.revert.committed",
  "session.revert.cleared",
  "session.execution.interrupted",
]);

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

interface Stored { readonly id: string; readonly text: string; readonly at?: number }

interface SessionHistory {
  /** Oldest first. Undefined after a gap: later deliveries are diagnostic only. */
  entries: Stored[] | undefined;
  /** Delivered ids not yet captured. */
  pending: Set<string>;
  /** Incremented by each reset; a read that started earlier is discarded. */
  generation: number;
  reading: boolean;
}

export interface ReviewHistory {
  event(type: string, data: Record<string, unknown>): void;
  /** Captured messages of a root session that its current window no longer shows, oldest first; `[]` when uncertain. */
  prior(sessionID: string, context: ParsedContext): UserEntry[];
  dispose(): void;
}

export function createReviewHistory(
  sessions: NonNullable<ReviewContext["session"]>,
  location: string,
  credentials: CredentialCheck,
  persist?: (sessionID: string, entry: UserEntry) => void,
): ReviewHistory {
  const histories = new Map<string, SessionHistory>();
  const ignored = new Set<string>();
  const inFlight = new Map<string, Promise<unknown>>();
  const shutdown = new AbortController();
  let disposed = false;

  const readWithin = <T>(promise: Promise<T>): Promise<T> => {
    if (shutdown.signal.aborted) return Promise.reject(new Error("disposed"));
    const controller = new AbortController();
    const stop = () => controller.abort("disposed");
    shutdown.signal.addEventListener("abort", stop, { once: true });
    const timer = setTimeout(() => controller.abort("history-timeout"), READ_TIMEOUT_MS);
    return within(promise, controller.signal).finally(() => {
      clearTimeout(timer);
      shutdown.signal.removeEventListener("abort", stop);
    });
  };

  const rememberIgnored = (sessionID: string) => {
    ignored.delete(sessionID);
    ignored.add(sessionID);
    if (ignored.size > MAX_IGNORED) ignored.delete(ignored.values().next().value!);
  };

  const track = (sessionID: string) => {
    let history = histories.get(sessionID);
    if (history) {
      // Least recently used first.
      histories.delete(sessionID);
    } else {
      history = { entries: [], pending: new Set(), generation: 0, reading: false };
    }
    histories.set(sessionID, history);
    if (histories.size > MAX_SESSIONS) histories.delete(histories.keys().next().value!);
    return history;
  };

  const reset = (history: SessionHistory) => {
    history.generation++;
    history.entries = undefined;
    history.pending.clear();
  };

  /** A root session in this plugin's location that is not a fork. */
  const isRoot = (session: unknown, sessionID: string) =>
    isRecord(session) && session.id === sessionID &&
    isRecord(session.location) && session.location.directory === location &&
    (session.subpath === undefined || session.subpath === null || session.subpath === "") &&
    (session.parentID === undefined || session.parentID === null) &&
    (session.fork === undefined || session.fork === null);

  const apply = (sessionID: string, history: SessionHistory, window: unknown[], wanted: Set<string>) => {
    const found = new Map<string, Record<string, unknown>>();
    const known = new Set(history.entries?.map((entry) => entry.id));
    // A new cache entry can be a returning session after eviction or a restart.
    let gap = false;
    for (const message of window) {
      if (!isRecord(message)) continue;
      if (typeof message.id === "string" && wanted.has(message.id)) {
        if (gap) history.entries = undefined;
        found.set(message.id, message);
      } else if ((message.type === "compaction" && message.status === "completed" && !known.size) ||
                 (message.type === "user" && (typeof message.id !== "string" || !known.has(message.id)))) gap = true;
    }
    // Delivered, then compacted or removed before this read: its place in the order is unknown.
    if (found.size !== wanted.size) {
      history.entries = undefined;
      if (!persist) return;
    }
    for (const [id, message] of found) {
      // Synthetic deliveries, such as a subagent's result, are not user messages.
      if (known.has(id) || message.type !== "user") continue;
      if (typeof message.text !== "string") {
        history.entries = undefined;
        continue;
      }
      const { text, removed } = credentials.removeLines(message.text);
      const created = isRecord(message.time) ? message.time.created : undefined;
      const entry: Stored = { id, text, ...(typeof created === "number" ? { at: created } : {}) };
      if (persist && text.length <= MAX_ENTRY_CHARS) persist(sessionID, { index: history.entries?.length ?? 0, ...entry });
      if (!history.entries) {
        if (!persist) break;
        continue;
      }
      // Text alone can omit conditions in files or prompt skills.
      const extras = [message.files, message.skills].some((value) => value !== undefined && (!Array.isArray(value) || value.length > 0));
      if (removed || extras || text.length > MAX_ENTRY_CHARS || history.entries.length === MAX_ENTRIES) {
        history.entries = undefined;
      } else history.entries.push(entry);
    }
  };

  const trackCall = <T>(sessionID: string, promise: Promise<T>): Promise<T> => {
    const call = Promise.resolve(promise);
    let settled = false;
    const done = call.then(() => { settled = true; }, () => { settled = true; }).finally(() => {
      if (inFlight.get(sessionID) !== done) return;
      inFlight.delete(sessionID);
      const current = histories.get(sessionID);
      if (!disposed && current && !current.reading && current.pending.size > 0 && (current.entries || persist)) {
        void read(sessionID, current).catch(() => reset(current));
      }
    });
    inFlight.set(sessionID, done);
    return readWithin(call).finally(() => {
      if (settled && inFlight.get(sessionID) === done) inFlight.delete(sessionID);
    });
  };

  const read = async (sessionID: string, history: SessionHistory) => {
    if (history.reading || inFlight.has(sessionID)) return;
    history.reading = true;
    try {
      while (history.pending.size > 0 && !inFlight.has(sessionID)) {
        if (!history.entries && !persist) {
          history.pending.clear();
          return;
        }
        const generation = history.generation;
        const wanted = new Set(history.pending);
        let window: unknown;
        try {
          const session = await trackCall(sessionID, sessions.get({ sessionID }));
          if (disposed || histories.get(sessionID) !== history) return;
          if (generation !== history.generation) continue;
          if (!isRoot(session, sessionID)) {
            histories.delete(sessionID);
            if (isRecord(session) && session.id === sessionID) rememberIgnored(sessionID);
            return;
          }
          window = await trackCall(sessionID, sessions.context({ sessionID }));
        } catch {
          window = undefined;
        }
        if (disposed || histories.get(sessionID) !== history) return;
        // A reset during the read: its ids were cleared, and only later deliveries remain.
        if (generation !== history.generation) continue;
        for (const id of wanted) history.pending.delete(id);
        if (Array.isArray(window)) apply(sessionID, history, window, wanted);
        else history.entries = undefined;
      }
    } finally {
      history.reading = false;
    }
  };

  const resetSession = (sessionID: string | undefined) => {
    if (sessionID === undefined) {
      for (const history of histories.values()) reset(history);
      return;
    }
    const history = histories.get(sessionID);
    if (history) reset(history);
  };

  return {
    event(type, data) {
      if (disposed) return;
      const sessionID = typeof data.sessionID === "string" ? data.sessionID : undefined;
      if (type === "session.inbox.delivered") {
        if (sessionID === undefined || typeof data.inboxID !== "string") return resetSession(sessionID);
        if (ignored.has(sessionID)) {
          rememberIgnored(sessionID);
          return;
        }
        const history = track(sessionID);
        if (!history.entries && !persist) return;
        if (history.pending.size >= MAX_PENDING) {
          reset(history);
          if (!persist) return;
        }
        history.pending.add(data.inboxID);
        if (!history.reading && !inFlight.has(sessionID)) void read(sessionID, history).catch(() => reset(history));
        return;
      }
      if (type === "session.moved" || type === "session.deleted") {
        if (sessionID === undefined) ignored.clear();
        else ignored.delete(sessionID);
      }
      if (RESETS.has(type) || (type === "permission.replied" && data.reply === "reject")) resetSession(sessionID);
    },

    prior(sessionID, context) {
      const history = histories.get(sessionID);
      // Without a compaction the window is the whole history.
      if (!history?.entries || context.compactions.length === 0) return [];
      const visible = new Set(context.users.map((user) => user.id));
      // An uncaptured delivery outside the window has an unknown place in the order.
      if ([...history.pending].some((id) => !visible.has(id))) return [];
      const firstVisible = history.entries.findIndex((entry) => visible.has(entry.id));
      const earlier = firstVisible === -1 ? history.entries : history.entries.slice(0, firstVisible);
      if (history.entries.slice(earlier.length).some((entry) => !visible.has(entry.id))) return [];
      return earlier.map((entry, position) => ({ index: position - earlier.length, ...entry }));
    },

    dispose() {
      disposed = true;
      shutdown.abort("disposed");
      histories.clear();
      ignored.clear();
      inFlight.clear();
    },
  };
}
