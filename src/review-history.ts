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
 * Only messages whose delivery this record saw are kept. Any doubt, such as a
 * lost delivery, a refusal, a revert or an oversized message, clears the
 * record; later deliveries start a new one. Nothing is read from or written
 * to disk here; `persist` only feeds the diagnostic log.
 */
import type { ReviewContext } from "./permission-review.ts";
import type { CredentialCheck, ParsedContext, UserEntry } from "./review-evidence.ts";

export const MAX_ENTRIES = 50;
export const MAX_ENTRY_CHARS = 4_000;
export const MAX_PENDING = 16;
export const MAX_SESSIONS = 32;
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
  /** Captured deliveries, oldest first, with no known gap between them. */
  entries: Stored[];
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

function timeout<T>(promise: Promise<T>): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    promise,
    new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error("history-timeout")), READ_TIMEOUT_MS); }),
  ]).finally(() => clearTimeout(timer));
}

export function createReviewHistory(
  sessions: NonNullable<ReviewContext["session"]>,
  location: string,
  credentials: CredentialCheck,
  persist: (sessionID: string, entry: UserEntry) => void,
): ReviewHistory {
  const histories = new Map<string, SessionHistory>();
  let disposed = false;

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
    history.entries = [];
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
    for (const message of window) {
      if (isRecord(message) && typeof message.id === "string" && wanted.has(message.id)) found.set(message.id, message);
    }
    // Delivered, then compacted or removed before this read: its place in the order is unknown.
    if (found.size !== wanted.size) {
      history.entries = [];
      return;
    }
    const known = new Set(history.entries.map((entry) => entry.id));
    for (const [id, message] of found) {
      // Synthetic deliveries, such as a subagent's result, are not user messages.
      if (known.has(id) || message.type !== "user" || typeof message.text !== "string") continue;
      const { text, removed } = credentials.removeLines(message.text);
      const created = isRecord(message.time) ? message.time.created : undefined;
      const entry: Stored = { id, text, ...(typeof created === "number" ? { at: created } : {}) };
      if (text.length <= MAX_ENTRY_CHARS) persist(sessionID, { index: history.entries.length, ...entry });
      // A cut message could drop a condition, so it and everything before it are no authority.
      if (removed || text.length > MAX_ENTRY_CHARS) {
        history.entries = [];
        continue;
      }
      history.entries.push(entry);
    }
    if (history.entries.length > MAX_ENTRIES) history.entries.splice(0, history.entries.length - MAX_ENTRIES);
  };

  const read = async (sessionID: string, history: SessionHistory) => {
    history.reading = true;
    try {
      while (history.pending.size > 0) {
        const generation = history.generation;
        const wanted = new Set(history.pending);
        let window: unknown;
        try {
          const session = await timeout(sessions.get({ sessionID }));
          if (!isRoot(session, sessionID)) {
            if (histories.get(sessionID) === history) histories.delete(sessionID);
            return;
          }
          window = await timeout(sessions.context({ sessionID }));
        } catch {
          window = undefined;
        }
        if (disposed || histories.get(sessionID) !== history) return;
        // A reset during the read: its ids were cleared, and only later deliveries remain.
        if (generation !== history.generation) continue;
        for (const id of wanted) history.pending.delete(id);
        if (Array.isArray(window)) apply(sessionID, history, window, wanted);
        else history.entries = [];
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
        const history = track(sessionID);
        if (history.pending.size >= MAX_PENDING) reset(history);
        history.pending.add(data.inboxID);
        if (!history.reading) void read(sessionID, history).catch(() => reset(history));
        return;
      }
      if (RESETS.has(type) || (type === "permission.replied" && data.reply === "reject")) resetSession(sessionID);
    },

    prior(sessionID, context) {
      const history = histories.get(sessionID);
      // Without a compaction the window is the whole history.
      if (!history || context.compactions.length === 0) return [];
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
      histories.clear();
    },
  };
}
