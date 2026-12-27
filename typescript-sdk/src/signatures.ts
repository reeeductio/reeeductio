/**
 * Domain-separated Ed25519 signatures.
 *
 * One Ed25519 identity key signs several kinds of object (login challenges,
 * messages, data entries, admin-space registrations). Every signature input
 * starts with a versioned label naming its kind, so a signature made for one
 * kind can never verify as another. See docs-internal/SIGNATURES.md.
 *
 * All signature inputs in the SDK are built here, and all signing and
 * verifying goes through `sign` and `verify`.
 *
 * These labels must stay byte-identical to backend/signatures.py and
 * python-sdk/reeeductio/signatures.py.
 */

import {
  signData,
  verifySignature,
  concatBytes,
  decodeBase64,
  decodeUrlSafeBase64,
  encodeBase64,
  encodeUrlSafeBase64,
  stringToBytes,
} from './crypto.js';

/** Labels: "reeeductio <kind> v<N>|". Each ends in "|" and none is a prefix of another. */
export const AUTH_LABEL = 'reeeductio auth v1|';
export const MESSAGE_LABEL = 'reeeductio message v2|';
export const DATA_LABEL = 'reeeductio data v1|';
export const SPACE_REGISTRATION_LABEL = 'reeeductio space-registration v1|';

export const ALL_LABELS = [AUTH_LABEL, MESSAGE_LABEL, DATA_LABEL, SPACE_REGISTRATION_LABEL] as const;

/** Login challenges are standard base64 (with padding) of exactly this many random bytes. */
export const CHALLENGE_BYTES = 32;

/** Header byte of a typed message identifier (MESSAGE type, version 0). */
const MESSAGE_ID_HEADER = 0x30;

const LABEL_BYTES = ALL_LABELS.map((l) => stringToBytes(l));

/**
 * True if `challenge` is the canonical standard base64 of exactly 32 bytes.
 *
 * This is the only challenge format the server issues. Clients refuse to
 * sign anything else, as a second line of defence behind the auth label.
 */
export function isCanonicalChallenge(challenge: unknown): challenge is string {
  if (typeof challenge !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(challenge)) {
    return false;
  }
  if (challenge.length % 4 !== 0) {
    return false;
  }
  let raw: Uint8Array;
  try {
    raw = decodeBase64(challenge);
  } catch {
    return false;
  }
  return raw.length === CHALLENGE_BYTES && encodeBase64(raw) === challenge;
}

/** `"reeeductio auth v1|" + spaceId + "|" + memberId + "|" + challenge` (UTF-8). */
export function authSigningInput(spaceId: string, memberId: string, challenge: string): Uint8Array {
  return stringToBytes(`${AUTH_LABEL}${spaceId}|${memberId}|${challenge}`);
}

/** Whether a value is a canonical, unpadded URL-safe base64 typed MESSAGE ID. */
export function isCanonicalMessageId(value: unknown): value is string {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{44}$/.test(value)) return false;
  try {
    const decoded = decodeUrlSafeBase64(value);
    return (
      decoded.length === 33 &&
      decoded[0] === MESSAGE_ID_HEADER &&
      encodeUrlSafeBase64(decoded) === value
    );
  } catch {
    return false;
  }
}

/** Whether a value is an explicit null or a canonical typed MESSAGE ID. */
export function isCanonicalNullableMessageId(value: unknown): value is string | null {
  return value === null || isCanonicalMessageId(value);
}

/**
 * `"reeeductio message v2|" + typed message ID bytes` (33 bytes: 0x30 header + SHA-256).
 *
 * @param messageHash - The typed message identifier, as its 44-char URL-safe
 *   base64 string or its 33 raw bytes.
 */
export function messageSigningInput(messageHash: string | Uint8Array): Uint8Array {
  let typed: Uint8Array;
  if (typeof messageHash === 'string') {
    if (!isCanonicalMessageId(messageHash)) throw new Error('Not a canonical typed message identifier');
    typed = decodeUrlSafeBase64(messageHash);
  } else {
    if (!(messageHash instanceof Uint8Array)) throw new Error('Not a canonical typed message identifier');
    typed = messageHash;
  }
  if (typed.length !== 33 || typed[0] !== MESSAGE_ID_HEADER) {
    throw new Error('Not a canonical typed message identifier');
  }
  return concatBytes(stringToBytes(MESSAGE_LABEL), typed);
}

/**
 * `"reeeductio data v1|" + spaceId|path|dataB64|signedAt|stateHead` (UTF-8).
 *
 * `dataB64` is the standard base64 string exactly as sent and stored;
 * `stateHead` is written as `null` when the state chain was empty.
 */
export function dataSigningInput(
  spaceId: string,
  path: string,
  dataB64: string,
  signedAt: number,
  stateHead: string | null | undefined
): Uint8Array {
  return stringToBytes(`${DATA_LABEL}${spaceId}|${path}|${dataB64}|${signedAt}|${stateHead || 'null'}`);
}

/** `"reeeductio space-registration v1|" + spaceId|createdBy|createdAt` (UTF-8). */
export function spaceRegistrationSigningInput(
  spaceId: string,
  createdBy: string,
  createdAt: number
): Uint8Array {
  return stringToBytes(`${SPACE_REGISTRATION_LABEL}${spaceId}|${createdBy}|${createdAt}`);
}

/** Sign a labelled input built by one of the `*SigningInput` helpers. */
export async function sign(signingInput: Uint8Array, privateKey: Uint8Array): Promise<Uint8Array> {
  requireLabelled(signingInput);
  return signData(signingInput, privateKey);
}

/** Verify a signature over a labelled input. Returns false on any failure. */
export async function verify(
  signingInput: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array
): Promise<boolean> {
  requireLabelled(signingInput);
  return verifySignature(signingInput, signature, publicKey);
}

function requireLabelled(signingInput: Uint8Array): void {
  const ok = LABEL_BYTES.some(
    (label) => signingInput.length >= label.length && label.every((b, i) => signingInput[i] === b)
  );
  if (!ok) {
    throw new Error('Signature input must start with a reeeductio signature label');
  }
}
