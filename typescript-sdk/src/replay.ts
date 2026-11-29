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
 * Mirrors python-sdk/reeeductio/replay.py.
 */

import { stateWriteRejection, messageAllowed, dataWriteAllowed } from './authz.js';
import type { StateView } from './authz.js';
import { ChainError, UnauthorizedWriteError } from './exceptions.js';
import { verifyMessage } from './messages.js';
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
  private index = new Map<string, number>();
  private timestamps: number[] = [];

  constructor(readonly spaceId: string) {}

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
    await verifyMessage(this.spaceId, msg, { topicId: 'state' });
    if (msg.prev_hash !== this.head) {
      throw new ChainError(
        `State message ${msg.message_hash} links to ${msg.prev_hash}, but the verified head is ${this.head}: ` +
          "the server's state chain has forked or been rolled back"
      );
    }
    const headTs = this.headTimestamp;
    if (headTs !== null && msg.server_timestamp <= headTs) {
      throw new ChainError(`State message ${msg.message_hash} has a timestamp that doesn't increase`);
    }
    const reason = stateWriteRejection(this.view(), this.spaceId, msg);
    if (reason !== null) {
      throw new UnauthorizedWriteError(`State message ${msg.message_hash} wasn't allowed: ${reason}`);
    }

    const position = this.messages.length;
    this.messages.push(msg);
    this.index.set(msg.message_hash, position);
    this.timestamps.push(msg.server_timestamp);
    if (!this.history.has(msg.type)) {
      this.history.set(msg.type, []);
      this.historyPositions.set(msg.type, []);
    }
    // verifyMessage has checked that data is a string; empty data is a delete
    this.history.get(msg.type)!.push(msg.data === '' ? null : msg);
    this.historyPositions.get(msg.type)!.push(position);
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

  /** State including every message with server_timestamp <= timestamp. */
  viewAtTime(timestamp: number): StateView {
    return new View(this, lastAtOrBefore(this.timestamps, timestamp));
  }

  /** Current verified value at path, or null if there is none (never set, or deleted). */
  get(path: string): Message | null {
    return this.view().get(path);
  }
}

/**
 * How far after a message's timestamp a state change may still count for it.
 * The server gives a message its timestamp before checking permission, so a
 * grant committed while the post is in flight can have a later timestamp yet
 * still have been in force for the check. Revocations aren't affected: a
 * message after a removal isn't allowed by the state at or after it either.
 */
export const MESSAGE_STATE_SLACK_MS = 5_000;

/**
 * Check a verified message against verified state. A state message must be
 * part of the verified chain. Any other message's sender must have been
 * allowed to post to its topic as of its timestamp.
 *
 * @throws ChainError if a state message isn't in the verified chain
 * @throws UnauthorizedWriteError if the sender wasn't allowed to post
 */
export function authorizeMessage(replay: StateReplay, msg: Message): void {
  if (msg.topic_id === 'state') {
    if (!replay.contains(msg.message_hash)) {
      throw new ChainError(`State message ${msg.message_hash} isn't in the verified state chain`);
    }
    return;
  }
  const ts = msg.server_timestamp;
  if (
    messageAllowed(replay.viewAtTime(ts), replay.spaceId, msg) ||
    messageAllowed(replay.viewAtTime(ts + MESSAGE_STATE_SLACK_MS), replay.spaceId, msg)
  ) {
    return;
  }
  throw new UnauthorizedWriteError(
    `Message ${msg.message_hash} from ${msg.sender} wasn't allowed in topic '${msg.topic_id}'`
  );
}

/**
 * Check a signature-verified data entry against verified state as of its state_head.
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
