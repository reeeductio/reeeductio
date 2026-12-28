/**
 * Verified state, replayed forward from the start of the state chain.
 *
 * The client doesn't trust the server's answer to "what is the state now?".
 * Instead it fetches the state topic from its first message (prev_hash null)
 * and checks each message against the state just before it, using the same
 * rules the server applies on write (see authz.ts). A message that fails is
 * proof the server misbehaved, and replay stops with an error.
 *
 * Each message is checked once, in order, and never re-checked. Order comes
 * from the hash chain; server timestamps strictly increase along it, which the
 * replay also requires.
 *
 * Fork detection: once a replay has seen a head, new messages must extend it.
 * A server that drops or rewrites the end of the chain is caught by any client
 * that saw the old end. A brand-new client can't tell.
 *
 * Tool use limits are checked against accepted STATE writes made while a limit
 * is in force, matching the backend's limit-transition semantics. That count is
 * a lower bound on the server's all-write count (which also includes limited
 * topic, data and blob writes), not full client enforcement.
 * Tool expiry is checked only for STATE writes against server_timestamp and is
 * an honest-server defense, not a compromised-server guarantee. Off-state
 * message/data authorization does not consume or reconstruct tool usage.
 *
 * Mirrors python-sdk/reeeductio/replay.py.
 */

import { stateWriteRejection, toolStateWritePolicy, messageAllowed, dataWriteAllowed } from './authz.js';
import type { StateView } from './authz.js';
import { ChainError, UnauthorizedWriteError } from './exceptions.js';
import { verifyMessage, validateMessageFields, validateStateMessageAnchor } from './messages.js';
import type { Message } from './types.js';

/** Index of the last element <= value in a sorted array, or -1. */
function lastAtOrBefore(sorted: number[], value: number): number {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (sorted[mid] <= value) lo = mid + 1;
    else hi = mid;
  }
  return lo - 1;
}

class View implements StateView {
  constructor(private replay: StateReplay, private position: number) {}

  get(path: string): Message | null {
    const history = this.replay.history.get(path);
    if (!history) return null;
    const i = lastAtOrBefore(this.replay.historyPositions.get(path)!, this.position);
    return i < 0 ? null : history[i];
  }

  list(prefix: string): Message[] {
    const result: Message[] = [];
    for (const path of [...this.replay.history.keys()].filter((p) => p.startsWith(prefix)).sort()) {
      const msg = this.get(path);
      if (msg !== null) result.push(msg);
    }
    return result;
  }
}

/** The state chain of one space, verified message by message. */
export class StateReplay {
  readonly messages: Message[] = [];
  /** @internal path -> values in chain order (null for a delete) */
  readonly history = new Map<string, (Message | null)[]>();
  /** @internal path -> positions of those values */
  readonly historyPositions = new Map<string, number[]>();
  /**
   * @internal accepted STATE positions per tool sender while a use_limit was
   * in force. Off-state writes are not visible here.
   */
  readonly toolStateWritePositions = new Map<string, number[]>();
  private index = new Map<string, number>();

  constructor(readonly spaceId: string) {}

  /**
   * An independent replay cursor sharing only frozen, already-verified message
   * entries. Arrays and maps are copied so applying to either cursor cannot
   * mutate the other cursor's chain, history, index, or positions.
   */
  clone(): StateReplay {
    const cloned = new StateReplay(this.spaceId);
    cloned.messages.push(...this.messages);
    for (const [path, values] of this.history) cloned.history.set(path, [...values]);
    for (const [path, positions] of this.historyPositions) cloned.historyPositions.set(path, [...positions]);
    for (const [tool, positions] of this.toolStateWritePositions) cloned.toolStateWritePositions.set(tool, [...positions]);
    for (const [hash, position] of this.index) cloned.index.set(hash, position);
    return cloned;
  }

  /** Hash of the newest verified state message, or null if the chain is empty. */
  get head(): string | null {
    return this.messages.length > 0 ? this.messages[this.messages.length - 1].message_hash : null;
  }

  get headTimestamp(): number | null {
    return this.messages.length > 0 ? this.messages[this.messages.length - 1].server_timestamp : null;
  }

  /**
   * Verify the next state message and add it.
   *
   * @throws ChainError if it doesn't extend the chain (a fork or rollback), its
   *   timestamp doesn't increase, or its hash is wrong
   * @throws SignatureError if its signature is invalid
   * @throws UnauthorizedWriteError if the state before it didn't allow it
   */
  async apply(msg: Message): Promise<void> {
    // Freeze a private shallow copy before the first await. Message fields are
    // primitives, so this makes the verified entry immutable while allowing
    // clone() to share only that immutable entry, never mutable caller data.
    const candidate = Object.freeze({ ...msg });
    await verifyMessage(this.spaceId, candidate, { topicId: 'state' });
    validateStateMessageAnchor(candidate);
    if (candidate.prev_hash !== this.head) {
      throw new ChainError(
        `State message ${candidate.message_hash} links to ${candidate.prev_hash}, but the verified head is ${this.head}: ` +
          "the server's state chain has forked or been rolled back"
      );
    }
    const headTs = this.headTimestamp;
    if (headTs !== null && candidate.server_timestamp <= headTs) {
      throw new ChainError(`State message ${candidate.message_hash} has a timestamp that doesn't increase`);
    }
    const view = this.view();
    let reason = stateWriteRejection(view, this.spaceId, candidate);
    let useLimit: number | null = null;
    if (reason === null) {
      const priorWrites = this.toolStateWritePositions.get(candidate.sender)?.length ?? 0;
      const policy = toolStateWritePolicy(view, candidate, priorWrites);
      reason = policy.reason;
      useLimit = policy.useLimit;
    }
    if (reason !== null) {
      throw new UnauthorizedWriteError(`State message ${candidate.message_hash} wasn't allowed: ${reason}`);
    }

    const position = this.messages.length;
    this.messages.push(candidate);
    this.index.set(candidate.message_hash, position);
    if (!this.history.has(candidate.type)) {
      this.history.set(candidate.type, []);
      this.historyPositions.set(candidate.type, []);
    }
    // verifyMessage has checked that data is a string; empty data is a delete
    this.history.get(candidate.type)!.push(candidate.data === '' ? null : candidate);
    this.historyPositions.get(candidate.type)!.push(position);
    if (useLimit !== null) {
      const positions = this.toolStateWritePositions.get(candidate.sender) ?? [];
      positions.push(position);
      this.toolStateWritePositions.set(candidate.sender, positions);
    }
  }

  contains(messageHash: string): boolean {
    return this.index.has(messageHash);
  }

  /** Position of a verified state message in the chain, or -1 if it isn't in it. */
  positionOf(messageHash: string): number {
    return this.index.get(messageHash) ?? -1;
  }

  /** A verified state message by hash, or null if it isn't in the chain. */
  getMessage(messageHash: string): Message | null {
    const position = this.index.get(messageHash);
    return position === undefined ? null : this.messages[position];
  }

  /**
   * Verified state messages in a time range, selected the way the server's
   * list query does. Both bounds are inclusive; if from > to the range is read
   * newest first.
   */
  messagesInRange(from: number | undefined, to: number | undefined, limit: number): Message[] {
    let selected: Message[];
    if (from !== undefined && to !== undefined && from > to) {
      selected = [...this.messages].reverse().filter((m) => m.server_timestamp >= to && m.server_timestamp <= from);
    } else {
      selected = this.messages.filter(
        (m) => (from === undefined || m.server_timestamp >= from) && (to === undefined || m.server_timestamp <= to)
      );
    }
    return selected.slice(0, Math.max(limit, 0));
  }

  /** Current verified state. */
  view(): StateView {
    return new View(this, this.messages.length - 1);
  }

  /** State as of a given state message (null for the empty state), or null if it isn't in the chain. */
  viewAtHead(messageHash: string | null | undefined): StateView | null {
    if (messageHash === null || messageHash === undefined) return new View(this, -1);
    const position = this.index.get(messageHash);
    return position === undefined ? null : new View(this, position);
  }

  /** Current verified value at path, or null if there is none (never set, or deleted). */
  get(path: string): Message | null {
    return this.view().get(path);
  }
}

function sameMessage(a: Message, b: Message): boolean {
  return (
    a.message_hash === b.message_hash &&
    a.topic_id === b.topic_id &&
    a.type === b.type &&
    a.prev_hash === b.prev_hash &&
    a.state_head === b.state_head &&
    a.data === b.data &&
    a.sender === b.sender &&
    a.signature === b.signature &&
    a.server_timestamp === b.server_timestamp
  );
}

/**
 * Check a verified message against the exact verified state it signed.
 * State messages must be the same chain entries this replay verified. Regular
 * messages require a known anchor and are authorized at that historical head;
 * server_timestamp remains relevant only to the existing clock-based expiry
 * checks inside messageAllowed. This read-side check is side-effect free: it
 * neither consumes nor reconstructs the STATE-visible tool usage count.
 *
 * @throws ChainError if the state anchor or state chain entry is unknown
 * @throws UnauthorizedWriteError if the sender wasn't allowed at that head
 */
export function authorizeMessage(replay: StateReplay, msg: Message): void {
  // Server reads are verified before this point; cached reads still fail closed
  // on legacy rows or local tampering instead of treating a missing anchor as null.
  validateMessageFields(msg);
  const verified = replay.getMessage(msg.message_hash);
  if (verified !== null) {
    // Look up the verified entry before trusting the incoming topic. Every
    // field, including the unsigned transport timestamp, must match exactly.
    if (verified.server_timestamp !== msg.server_timestamp) {
      throw new ChainError(`The server changed the timestamp of state message ${msg.message_hash}`);
    }
    if (!sameMessage(verified, msg)) {
      throw new ChainError(`State message ${msg.message_hash} does not match the complete verified state chain entry`);
    }
    validateStateMessageAnchor(verified);
    return;
  }

  validateStateMessageAnchor(msg);
  if (msg.topic_id === 'state') {
    throw new ChainError(`State message ${msg.message_hash} isn't in the verified state chain`);
  }
  const view = replay.viewAtHead(msg.state_head);
  if (view === null) {
    throw new ChainError(
      `Message ${msg.message_hash} is anchored to state ${msg.state_head}, which isn't in the verified state chain`
    );
  }
  if (messageAllowed(view, replay.spaceId, msg)) return;
  throw new UnauthorizedWriteError(
    `Message ${msg.message_hash} from ${msg.sender} wasn't allowed in topic '${msg.topic_id}' at its signed state head`
  );
}

/**
 * Check a signature-verified data entry against verified state as of its state_head.
 * This is side-effect free and does not consume or reconstruct tool usage;
 * data writes are outside the STATE-visible lower-bound use-limit check.
 *
 * @throws UnauthorizedWriteError if state_head isn't in the verified chain, or
 *   the writer couldn't write path as of it
 */
export function authorizeDataEntry(
  replay: StateReplay,
  path: string,
  signedBy: string,
  signedAt: number,
  stateHead: string | null | undefined
): void {
  const view = replay.viewAtHead(stateHead);
  if (view === null) {
    throw new UnauthorizedWriteError(
      `Data at ${path} is anchored to state ${stateHead}, which isn't in the verified state chain`
    );
  }
  if (!dataWriteAllowed(view, replay.spaceId, path, signedBy, signedAt)) {
    throw new UnauthorizedWriteError(`Data at ${path} was written by ${signedBy}, who couldn't write it then`);
  }
}
