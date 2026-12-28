/**
 * Client-side authorization rules, matching what the backend enforces.
 *
 * These functions answer "was this write allowed?" against a snapshot of a
 * space's state (a StateView). The state replay (replay.ts) uses them to check
 * every state change against the state just before it, and to check message
 * senders and data writers against the state at the time they wrote.
 *
 * They are ported from backend/authorization.py and backend/space.py (and
 * mirror python-sdk/reeeductio/authz.py), and must stay in step with them: an
 * honest server applies the same rules on write, so anything these reject
 * means the server misbehaved. Where the backend documents a rule it doesn't
 * actually enforce, these follow what it enforces.
 *
 * Known gaps compared to the server:
 * - The server counts limited tool writes across state, topic, data and blob
 *   writes. Replay checks only prior accepted STATE writes made while a limit
 *   is in force, so this is a STATE-visible lower-bound check, not full
 *   all-write client enforcement.
 * - Tool expires_at is checked for STATE writes against the event's
 *   server_timestamp. This remains an honest-server defense, not protection
 *   against a compromised server or its unsigned timestamps.
 * - For data, the client can't see earlier versions of an entry, so it can't
 *   tell create from modify, or check must_be_owner on modify.
 */

import { extractPublicKey, getIdentifierType, decodeBase64, bytesToString } from './crypto.js';
import { IdType } from './types.js';
import type { Message } from './types.js';

/** State as of one point in the chain. Deleted paths are absent. */
export interface StateView {
  get(path: string): Message | null;
  list(prefix: string): Message[];
}

interface Capability {
  op: string;
  path: string;
  must_be_owner?: boolean;
}

const SEGMENT = /^[a-zA-Z0-9._-]+$/;
const WILDCARDS = new Set(['{self}', '{any}', '{other}', '{...}']);
const RESOURCE_TYPES = new Set(['state', 'data', 'topics', 'blobs']);

const strip = (p: string) => p.replace(/^\/+|\/+$/g, '');

// ------------------------------------------------------------------
// Path validation (backend/path_validation.py)
// ------------------------------------------------------------------

function validSegment(segment: string, allowWildcards: boolean): boolean {
  if (!segment) return false;
  if (WILDCARDS.has(segment)) return allowWildcards;
  if (segment.includes('{') || segment.includes('}')) return false;
  return SEGMENT.test(segment);
}

export function validUserPath(path: string): boolean {
  const normalized = strip(path);
  if (!normalized) return false;
  return normalized.split('/').every((seg) => validSegment(seg, false));
}

export function validCapabilityPath(path: string): boolean {
  const normalized = strip(path);
  if (!normalized) return false;
  if (normalized === '{any}' || normalized === '{...}') return true;
  const slash = normalized.indexOf('/');
  const resourceType = slash < 0 ? normalized : normalized.slice(0, slash);
  if (!RESOURCE_TYPES.has(resourceType)) return false;
  const subpath = slash < 0 ? '' : normalized.slice(slash + 1);
  if (!subpath) return true;
  return subpath.split('/').every((seg) => seg === '' || validSegment(seg, true));
}

// ------------------------------------------------------------------
// Identities
// ------------------------------------------------------------------

function sameKey(a: string, b: string): boolean {
  try {
    const ka = extractPublicKey(a);
    const kb = extractPublicKey(b);
    return ka.length === kb.length && ka.every((v, i) => v === kb[i]);
  } catch {
    return false;
  }
}

/** The space admin's key is the space key. */
export function isAdmin(spaceId: string, memberId: string): boolean {
  return sameKey(spaceId, memberId);
}

function isTool(memberId: string): boolean {
  try {
    return getIdentifierType(memberId) === IdType.TOOL;
  } catch {
    return false;
  }
}

function isUser(memberId: string): boolean {
  try {
    return getIdentifierType(memberId) === IdType.USER;
  } catch {
    return false;
  }
}

function registrationPath(memberId: string): string {
  return isTool(memberId) ? `auth/tools/${memberId}` : `auth/users/${memberId}`;
}

/**
 * Whether a user or tool registration (auth/users/{id} or auth/tools/{id}) is
 * enabled (AUDIT_2026_11 M9).
 *
 * Only a JSON object whose "enabled" is the boolean true counts. A missing
 * registration or field, false, any non-boolean value, or data that isn't a
 * JSON object all read as disabled, so the check fails closed. Mirrors
 * registration_enabled in backend/authorization.py.
 */
export function registrationEnabled(msg: Message | null): boolean {
  if (msg === null) return false;
  let record: unknown;
  try {
    record = JSON.parse(bytesToString(decodeBase64(msg.data)));
  } catch {
    return false;
  }
  return typeof record === 'object' && record !== null && !Array.isArray(record) &&
    (record as Record<string, unknown>).enabled === true;
}

/**
 * The admin, or a member whose current registration is enabled (M9).
 *
 * The one membership check, as on the server (is_active_member): writes,
 * capability loading, tool creators and grants all go through it. Every
 * registration in the view was checked when it was written, so its signer was
 * active then. Removal doesn't cascade.
 */
export function isActiveMember(view: StateView, spaceId: string, memberId: string): boolean {
  if (isAdmin(spaceId, memberId)) return true;
  try {
    extractPublicKey(memberId);
  } catch {
    return false;
  }
  return registrationEnabled(view.get(registrationPath(memberId)));
}

// ------------------------------------------------------------------
// Capabilities
// ------------------------------------------------------------------

function decodeJson(msg: Message): unknown {
  return JSON.parse(bytesToString(decodeBase64(msg.data)));
}

const CAPABILITY_OPS = new Set(['read', 'create', 'modify', 'delete', 'write']);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export interface ToolStateWritePolicy {
  reason: string | null;
  /** The limit to count if accepted; null for rejected or unlimited writes. */
  useLimit: number | null;
}

/**
 * Evaluate a tool STATE write and whether it consumes budget. priorWrites
 * counts accepted, limited STATE messages from this sender earlier in the
 * verified chain. As on the backend, writes made while the registration has
 * no use_limit are not counted, so adding/removing/re-adding a limit cannot
 * make an honest history fail replay. Rejected writes have a null useLimit
 * and must not be recorded. The backend also counts topic, data and blob
 * writes, which a state replay cannot see. Expiry uses the event timestamp
 * and remains an honest-server defense.
 */
export function toolStateWritePolicy(view: StateView, msg: Message, priorWrites: number): ToolStateWritePolicy {
  if (!isTool(msg.sender)) return { reason: null, useLimit: null };
  const registration = view.get(registrationPath(msg.sender));
  if (registration === null) return { reason: `invalid tool definition for ${msg.sender}`, useLimit: null };
  let tool: unknown;
  try {
    tool = decodeJson(registration);
  } catch {
    return { reason: `invalid tool definition for ${msg.sender}`, useLimit: null };
  }
  if (!isRecord(tool)) return { reason: `invalid tool definition for ${msg.sender}`, useLimit: null };

  const expiresAt = tool.expires_at;
  if (expiresAt !== undefined && expiresAt !== null) {
    if (typeof expiresAt !== 'number' || !Number.isFinite(expiresAt) || Math.abs(expiresAt) > Number.MAX_SAFE_INTEGER) {
      return { reason: `invalid tool definition for ${msg.sender}: bad expires_at`, useLimit: null };
    }
    if (msg.server_timestamp > expiresAt) return { reason: `tool ${msg.sender} has expired`, useLimit: null };
  }

  const useLimit = tool.use_limit;
  if (useLimit === undefined || useLimit === null) return { reason: null, useLimit: null };
  if (typeof useLimit !== 'number' || !Number.isSafeInteger(useLimit) || useLimit < 0) {
    return { reason: `invalid tool definition for ${msg.sender}: bad use_limit`, useLimit: null };
  }
  if (priorWrites >= useLimit) {
    return { reason: `tool ${msg.sender} has exceeded use limit (${useLimit})`, useLimit: null };
  }
  return { reason: null, useLimit };
}

/**
 * Whether a decoded capability has the structure the rules expect: a JSON
 * object with `op` one of read/create/modify/delete/write, `path` a valid
 * capability path pattern, and `must_be_owner` absent, null or a boolean.
 * Checked on write and again on load, as the backend does.
 */
export function isValidCapability(cap: unknown): cap is Capability {
  if (!isRecord(cap)) return false;
  if (typeof cap.op !== 'string' || !CAPABILITY_OPS.has(cap.op)) return false;
  if (typeof cap.path !== 'string' || !validCapabilityPath(cap.path)) return false;
  const owner = cap.must_be_owner;
  return owner === undefined || owner === null || typeof owner === 'boolean';
}

/** Whether path is exactly prefix (ending in "/") plus one non-empty segment. */
function isDirectChild(prefix: string, path: string): boolean {
  if (!prefix.endsWith('/') || typeof path !== 'string' || !path.startsWith(prefix)) return false;
  const rest = path.slice(prefix.length);
  return rest !== '' && !rest.includes('/');
}

interface RoleGrant {
  user_id: string;
  role_id: string;
  expires_at?: number | null;
}

/** A role grant whose ids match its path and whose expires_at is absent, null or a finite number. */
function isValidRoleGrant(grant: unknown, userId: string, roleId: string): grant is RoleGrant {
  if (!isRecord(grant)) return false;
  if (grant.user_id !== userId || grant.role_id !== roleId) return false;
  const expiresAt = grant.expires_at;
  if (expiresAt === undefined || expiresAt === null) return true;
  return typeof expiresAt === 'number' && Number.isFinite(expiresAt);
}

/** Well-formed capabilities stored exactly one segment below prefix (".../rights/"). */
function loadCaps(view: StateView, prefix: string): Capability[] {
  const caps: Capability[] = [];
  for (const msg of view.list(prefix)) {
    if (!isDirectChild(prefix, msg.type)) continue;
    let cap: unknown;
    try {
      cap = decodeJson(msg);
    } catch {
      continue; // The server skips entries it can't decode
    }
    if (isValidCapability(cap)) caps.push(cap);
  }
  return caps;
}

function userCaps(view: StateView, spaceId: string, userId: string): Capability[] {
  if (!isActiveMember(view, spaceId, userId)) return [];
  return loadCaps(view, `auth/users/${userId}/rights/`);
}

function roleCaps(view: StateView, spaceId: string, userId: string, atTime: number): Capability[] {
  if (!isActiveMember(view, spaceId, userId)) return [];
  const caps: Capability[] = [];
  const prefix = `auth/users/${userId}/roles/`;
  for (const grantMsg of view.list(prefix)) {
    if (!isDirectChild(prefix, grantMsg.type)) continue;
    const roleId = grantMsg.type.slice(prefix.length);
    let grant: unknown;
    try {
      grant = decodeJson(grantMsg);
    } catch {
      continue;
    }
    if (!isValidRoleGrant(grant, userId, roleId)) continue;
    if (grant.expires_at && grant.expires_at < atTime) continue; // Expired as of the event
    caps.push(...loadCaps(view, `auth/roles/${roleId}/rights/`));
  }
  return caps;
}

function toolCaps(view: StateView, spaceId: string, toolId: string): Capability[] {
  if (!isActiveMember(view, spaceId, toolId)) return [];
  return loadCaps(view, `auth/tools/${toolId}/rights/`);
}

export function pathMatches(pattern: string, path: string, memberId?: string): boolean {
  pattern = strip(pattern);
  path = strip(path);
  if (pattern === '') return true;
  let patternParts = pattern.split('/');
  const pathParts = path.split('/');
  const hasRest = patternParts.length > 0 && patternParts[patternParts.length - 1] === '{...}';
  if (hasRest) patternParts = patternParts.slice(0, -1);
  if (patternParts.length > pathParts.length) return false;
  for (let i = 0; i < patternParts.length; i++) {
    const part = patternParts[i];
    if (part === '{any}') continue;
    if (part === '{self}') {
      if (memberId === undefined || pathParts[i] !== memberId) return false;
    } else if (part === '{other}') {
      if (memberId !== undefined && pathParts[i] === memberId) return false;
    } else if (part !== pathParts[i]) {
      return false;
    }
  }
  if (hasRest) return true;
  return patternParts.length === pathParts.length;
}

function requireCap(cap: Capability): Capability {
  // The server fails the check if a stored capability is missing a field
  if (typeof cap?.op !== 'string' || typeof cap?.path !== 'string') {
    throw new Error('malformed capability');
  }
  return cap;
}

export function capabilityGrants(cap: Capability, operation: string, resourcePath: string, memberId?: string): boolean {
  requireCap(cap);
  if (!pathMatches(cap.path, resourcePath, memberId)) return false;
  if (cap.op === 'write') return ['read', 'create', 'modify', 'delete', 'write'].includes(operation);
  return cap.op === operation && ['create', 'modify', 'delete', 'read'].includes(cap.op);
}

function capWithOwnership(
  view: StateView,
  cap: Capability,
  operation: string,
  resourcePath: string,
  memberId: string,
  ownerUnknownOk: boolean
): boolean {
  if (!capabilityGrants(cap, operation, resourcePath, memberId)) return false;
  if (!cap.must_be_owner || operation === 'create') return true;
  const normalized = strip(resourcePath);
  const slash = normalized.indexOf('/');
  const resourceType = slash < 0 ? normalized : normalized.slice(0, slash);
  const subpath = slash < 0 ? '' : normalized.slice(slash + 1);
  if (resourceType === 'state') {
    const entry = view.get(subpath);
    return entry !== null && entry.sender === memberId;
  }
  if (resourceType === 'data' || resourceType === 'blobs') {
    return ownerUnknownOk; // The client can't see who owned the earlier version
  }
  return false;
}

/** Whether memberId may perform operation on resourcePath, as of view and atTime. */
export function checkPermission(
  view: StateView,
  spaceId: string,
  memberId: string,
  operation: string,
  resourcePath: string,
  atTime: number,
  ownerUnknownOk = false
): boolean {
  if (isTool(memberId)) return toolPermission(view, spaceId, memberId, operation, resourcePath, atTime, ownerUnknownOk);
  if (isAdmin(spaceId, memberId)) return true;
  const caps = [...userCaps(view, spaceId, memberId), ...roleCaps(view, spaceId, memberId, atTime)];
  return caps.some((cap) => capWithOwnership(view, cap, operation, resourcePath, memberId, ownerUnknownOk));
}

// ------------------------------------------------------------------
// Tools borrow their creator's capabilities (AUDIT_2026_11 H6)
//
// The whole tool rule is these three functions (backend: the methods of the
// same names in backend/authorization.py; Python: authz.py):
// - invalidToolRegistration: on write, a tool registration must be sent by a user;
// - toolCreator: creator(T), valid only if a currently active user, else null
//   (the tool is dead);
// - toolPermission: E(T) = R(T) ∩ R(creator(T)), for every action a tool takes.
// Grants by a tool are also checked against the creator (capabilityGrantOk,
// roleGrantOk).
// ------------------------------------------------------------------

/**
 * The sender of the tool's registration in force (auth/tools/{toolId}), if
 * that sender is a user (U-prefixed) who is still active (registered and
 * enabled); else null, and the tool has no rights. Writes of such a registration are rejected
 * (invalidToolRegistration); this fails closed for any that got into the state
 * anyway. So there are no chains of tools.
 */
export function toolCreator(view: StateView, spaceId: string, toolId: string): string | null {
  const entry = view.get(`auth/tools/${toolId}`);
  if (entry === null || !entry.sender || !isUser(entry.sender)) return null;
  if (!isActiveMember(view, spaceId, entry.sender)) return null;
  return entry.sender;
}

/**
 * True for a write that registers a tool (sets auth/tools/{id} itself, create
 * or modify) when the sender isn't a user. Deletes, and other paths under
 * auth/tools/, are left to the ordinary checks.
 */
export function invalidToolRegistration(sender: string, statePath: string, data: string): boolean {
  const parts = strip(statePath).split('/');
  const isRegistration = parts.length === 3 && parts[0] === 'auth' && parts[1] === 'tools';
  return isRegistration && data !== '' && !isUser(sender);
}

/**
 * The tool's own capabilities must allow the action (wildcards resolved
 * against the tool) AND its creator must be allowed to do it themselves
 * (wildcards resolved against the creator, on whose behalf it acts).
 */
function toolPermission(
  view: StateView,
  spaceId: string,
  toolId: string,
  operation: string,
  resourcePath: string,
  atTime: number,
  ownerUnknownOk: boolean
): boolean {
  const creator = toolCreator(view, spaceId, toolId);
  if (creator === null) return false;
  const own = toolCaps(view, spaceId, toolId).some((cap) =>
    capWithOwnership(view, cap, operation, resourcePath, toolId, ownerUnknownOk)
  );
  if (!own) return false;
  return checkPermission(view, spaceId, creator, operation, resourcePath, atTime, ownerUnknownOk);
}

// ------------------------------------------------------------------
// Grants (no privilege escalation)
// ------------------------------------------------------------------

function wildcardSubsumes(granterSeg: string, requestedSeg: string): boolean {
  if (granterSeg === '{...}') return true;
  if (granterSeg === '{any}') return requestedSeg !== '{...}';
  return granterSeg === requestedSeg;
}

function pathCovers(grantPath: string, reqPath: string): boolean {
  if (grantPath === reqPath) return true;
  let grantParts = strip(grantPath).split('/');
  const reqParts = strip(reqPath).split('/');
  if (grantParts.length > 0 && grantParts[grantParts.length - 1] === '{...}') {
    grantParts = grantParts.slice(0, -1);
    if (grantParts.length > reqParts.length) return false;
    return grantParts.every((g, i) => wildcardSubsumes(g, reqParts[i]));
  }
  if (grantParts.length !== reqParts.length) return false;
  return grantParts.every((g, i) => wildcardSubsumes(g, reqParts[i]));
}

function hasSuperset(granterCaps: Capability[], requestedCaps: Capability[]): boolean {
  for (const req of requestedCaps) {
    requireCap(req);
    const reqOwner = req.must_be_owner ?? false;
    const found = granterCaps.some((grant) => {
      requireCap(grant);
      if (!pathCovers(grant.path, req.path)) return false;
      if (!(grant.op === 'write' || grant.op === req.op)) return false;
      if ((grant.must_be_owner ?? false) && !reqOwner) return false;
      return true;
    });
    if (!found) return false;
  }
  return true;
}

function isCapabilityPath(path: string): boolean {
  const parts = strip(path).split('/');
  return parts.length >= 5 && parts[0] === 'auth' && ['users', 'roles', 'tools'].includes(parts[1]) && parts[3] === 'rights';
}

function isRoleGrantPath(path: string): boolean {
  const parts = strip(path).split('/');
  return parts.length >= 5 && parts[0] === 'auth' && parts[1] === 'users' && parts[3] === 'roles';
}

function capabilityGrantOk(
  view: StateView,
  spaceId: string,
  path: string,
  cap: unknown,
  grantedBy: string,
  atTime: number
): boolean {
  if (!isValidCapability(cap)) return false;
  if (strip(path).split('/').length < 3) return false;
  if (isAdmin(spaceId, grantedBy)) return true;
  if (isTool(grantedBy)) {
    // A tool needs permission on the path from E(T) (checked separately) and
    // may only grant what its creator could grant now (H6)
    const creator = toolCreator(view, spaceId, grantedBy);
    if (creator === null) return false;
    return capabilityGrantOk(view, spaceId, path, cap, creator, atTime);
  }
  // The granter's effective rights: direct plus roles unexpired at the time of
  // the grant (AUDIT_2026_11 L15), as for role grants
  const granterCaps = [...userCaps(view, spaceId, grantedBy), ...roleCaps(view, spaceId, grantedBy, atTime)];
  if (!granterCaps.some((c) => capabilityGrants(c, 'create', 'state/auth/users/{any}/rights/', grantedBy))) return false;
  return hasSuperset(granterCaps, [cap]);
}

function roleGrantOk(
  view: StateView,
  spaceId: string,
  path: string,
  grantedBy: string,
  atTime: number
): boolean {
  const parts = strip(path).split('/');
  if (parts.length < 5) return false;
  const roleId = parts[4];
  if (isAdmin(spaceId, grantedBy)) return true;
  if (isTool(grantedBy)) {
    // Limited by permission on the role path from E(T) (checked separately)
    // and by what its creator could grant now (H6); it needn't hold the role
    const creator = toolCreator(view, spaceId, grantedBy);
    if (creator === null) return false;
    return roleGrantOk(view, spaceId, path, creator, atTime);
  }
  const rCaps = loadCaps(view, `auth/roles/${roleId}/rights/`);
  if (rCaps.length === 0) return true;
  const granterCaps = [...userCaps(view, spaceId, grantedBy), ...roleCaps(view, spaceId, grantedBy, atTime)];
  if (!granterCaps.some((c) => capabilityGrants(c, 'create', 'state/auth/users/{any}/roles/', grantedBy))) return false;
  return hasSuperset(granterCaps, rCaps);
}

// ------------------------------------------------------------------
// Whole writes
// ------------------------------------------------------------------

/**
 * Why a state message wasn't allowed against the state just before it, or
 * null if it was. Mirrors Space.post_message and Space._check_state_operation
 * on the server, for the state topic.
 */
export function stateWriteRejection(view: StateView, spaceId: string, msg: Message): string | null {
  try {
    return stateWriteRejectionInner(view, spaceId, msg);
  } catch (e) {
    return `invalid state write: ${e}`; // The server fails the write on any error too
  }
}

function stateWriteRejectionInner(view: StateView, spaceId: string, msg: Message): string | null {
  const path = msg.type;
  const sender = msg.sender;
  const data = msg.data;
  const atTime = msg.server_timestamp;
  if (!validUserPath(path)) return `invalid state path '${path}'`;

  const parts = strip(path).split('/');
  // A tool registration is valid only if a user sends it (H6)
  if (invalidToolRegistration(sender, path, data)) return `tool registration ${path} wasn't sent by a user`;
  // Member creation and every other write alike: the signer must be active
  if (!isActiveMember(view, spaceId, sender)) return `${sender} isn't an active member`;

  // A delete (empty data) revokes a grant, so it needs only delete permission
  const isDelete = data === '';
  if (!isDelete && isCapabilityPath(path)) {
    let cap: unknown;
    try {
      cap = JSON.parse(bytesToString(decodeBase64(data)));
    } catch {
      return `capability at ${path} isn't JSON`;
    }
    if (!capabilityGrantOk(view, spaceId, path, cap, sender, atTime)) return `invalid capability grant at ${path}`;
  }

  if (!isDelete && isRoleGrantPath(path)) {
    let grant: { user_id?: string; role_id?: string };
    try {
      grant = JSON.parse(bytesToString(decodeBase64(data)));
    } catch {
      return `role grant at ${path} isn't JSON`;
    }
    if (grant?.user_id !== parts[2] || grant?.role_id !== parts[4]) return `role grant at ${path} doesn't match its path`;
    if (!roleGrantOk(view, spaceId, path, sender, atTime)) return `invalid role grant at ${path}`;
  }

  const operation = isDelete ? 'delete' : view.get(path) !== null ? 'modify' : 'create';
  if (!checkPermission(view, spaceId, sender, operation, `state/${path}`, atTime)) {
    return `${sender} has no ${operation} permission on state/${path}`;
  }
  return null;
}

/** Whether msg's sender could post to its topic, as of view. */
export function messageAllowed(view: StateView, spaceId: string, msg: Message): boolean {
  try {
    return checkPermission(view, spaceId, msg.sender, 'create', `topics/${msg.topic_id}/messages/`, msg.server_timestamp);
  } catch {
    return false;
  }
}

/**
 * Whether signedBy could write a data entry at path, as of view (the entry's
 * state_head). The client can't see earlier versions, so a write is accepted
 * if it would be allowed as either a create or a modify, with must_be_owner on
 * modify taken on trust.
 */
export function dataWriteAllowed(view: StateView, spaceId: string, path: string, signedBy: string, signedAt: number): boolean {
  try {
    const resource = `data/${path}`;
    return (
      checkPermission(view, spaceId, signedBy, 'create', resource, signedAt) ||
      checkPermission(view, spaceId, signedBy, 'modify', resource, signedAt, true)
    );
  } catch {
    return false;
  }
}
