/**
 * reeeductio TypeScript SDK
 *
 * End-to-end encrypted messaging with capability-based authorization.
 *
 * @example
 * ```typescript
 * import { Space, generateKeyPair } from 'reeeductio';
 *
 * // Generate a key pair
 * const keyPair = await generateKeyPair();
 *
 * // Create a Space client
 * const space = new Space({
 *   spaceId: 'S...',
 *   keyPair,
 *   symmetricRoot: new Uint8Array(32), // Your 32-byte symmetric key
 *   baseUrl: 'https://api.example.com',
 * });
 *
 * // Authenticate
 * await space.authenticate();
 *
 * // Read and write state
 * await space.setPlaintextState('profiles/alice', '{"name": "Alice"}');
 * const state = await space.getPlaintextState('profiles/alice');
 *
 * // Post messages
 * await space.postMessage('chat', 'text', new TextEncoder().encode('Hello!'));
 * ```
 */

// Types
export type {
  CapabilityOp,
  Capability,
  Message,
  MessageCreate,
  MessageCreated,
  MessageQuery,
  MessagesResponse,
  DataEntry,
  DataSetRequest,
  DataSetResponse,
  StateSetRequest,
  StateSetResponse,
  Member,
  Role,
  RoleGrant,
  ChallengeResponse,
  TokenResponse,
  BlobCreated,
  ApiError,
  SpaceConfig,
  AdminConfig,
  KeyPair,
  WebSocketMessage,
  WebSocketCloseInfo,
  WebSocketErrorInfo,
  WebSocketOptions,
  Tool,
  ToolCreated,
  InvitationOptions,
  // OPAQUE types
  OpaqueRegisterInitRequest,
  OpaqueRegisterInitResponse,
  OpaqueRegisterFinishRequest,
  OpaqueRegisterFinishResponse,
  OpaqueLoginInitRequest,
  OpaqueLoginInitResponse,
  OpaqueLoginFinishRequest,
  OpaqueLoginFinishResponse,
  OpaqueUserRecord,
  OpaqueCredentials,
  OpaqueRegistrationResult,
  EnableOpaqueResult,
} from './types.js';

export { IdType } from './types.js';

// Exceptions
export {
  ReeeductioError,
  AuthenticationError,
  AuthorizationError,
  ValidationError,
  SignatureError,
  UnauthorizedWriteError,
  NotFoundError,
  ChainError,
  ChainConflictError,
  StateHeadConflictError,
  BlobError,
  StreamError,
  ApiRequestError,
  OpaqueError,
  OpaqueNotEnabledError,
  OpaqueRateLimitError,
  createApiError,
} from './exceptions.js';

// Domain-separated signatures (see docs-internal/SIGNATURES.md)
export {
  AUTH_LABEL,
  MESSAGE_LABEL,
  DATA_LABEL,
  SPACE_REGISTRATION_LABEL,
  CHALLENGE_BYTES,
  isCanonicalChallenge,
  isCanonicalMessageId,
  isCanonicalNullableMessageId,
  authSigningInput,
  messageSigningInput,
  dataSigningInput,
  spaceRegistrationSigningInput,
  sign,
  verify,
} from './signatures.js';
export { signChallenge } from './auth.js';

// Crypto utilities
export {
  generateKeyPair,
  computeHash,
  deriveKey,
  encryptAesGcm,
  decryptAesGcm,
  messageAad,
  dataAad,
  encodeBase64,
  decodeBase64,
  encodeUrlSafeBase64,
  decodeUrlSafeBase64,
  toUserId,
  toToolId,
  toSpaceId,
  toMessageId,
  toBlobId,
  getIdentifierType,
  extractFromTypedId,
  extractPublicKey,
  concatBytes,
  stringToBytes,
  bytesToString,
} from './crypto.js';

// Authentication
export { AuthSession, AdminAuthSession } from './auth.js';

// Message operations
export {
  computeMessageHash,
  encodeMessageFrame,
  validateTopicId,
  validateMessageType,
  validateMessageData,
  validateMessageHash,
  postMessage,
  getMessages,
  getMessage,
  validateMessageChain,
  validateMessageChainWithAnchor,
  verifyMessageHash,
  verifyMessage,
  validateMessageFields,
  validateStateMessageAnchor,
} from './messages.js';

// State operations
export { getState, setState, getStateHistory } from './state.js';

// Data operations
export { computeDataSignature, verifyDataEntry, validateDataEntryFields, validateHeadSpecification, getData, setData } from './kvdata.js';
export type { HeadProvider } from './kvdata.js';

// Blob operations
export { computeBlobId, uploadBlob, downloadBlob, deleteBlob, checkPresignedUrl, verifyBlobContent } from './blobs.js';

// Local message store
export type { MessageStore, MessageStoreQuery, ChainHead } from './local_store.js';
export { InMemoryMessageStore, advancesHead } from './local_store.js';
export { IndexedDBMessageStore } from './local_store_idb.js';

// Debug logging
export {
  LogLevel,
  Logger,
  createLogger,
  getLogLevel,
  setLogLevel,
  isDebugEnabled,
  setDebugEnabled,
  debugLog,
  infoLog,
  warnLog,
  errorLog,
  traceLog,
} from './debug.js';

// OPAQUE operations
export {
  wrapCredentials,
  unwrapCredentials,
  opaqueRegisterInit,
  opaqueRegisterFinish,
  opaqueLoginInit,
  opaqueLoginFinish,
  performOpaqueRegistration,
  performOpaqueLogin,
  loginWithOpaque,
  // OPAQUE setup constants
  OPAQUE_SERVER_SETUP_PATH,
  OPAQUE_USER_ROLE_ID,
  OPAQUE_USER_CAP_ID,
  OPAQUE_USER_MODIFY_CAP_ID,
} from './opaque.js';

// High-level clients
export { Space, AdminClient } from './client.js';
export type { MessageStream } from './client.js';
export { StateReplay, authorizeMessage, authorizeDataEntry } from './replay.js';
export type { StateView } from './authz.js';
