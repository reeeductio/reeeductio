"""
E2EE PubSub Messaging System - Main Application

A capability-based, end-to-end encrypted messaging system with:
- Space-scoped access control
- Blockchain-style message chains per topic
- Granular, signed capabilities
- Zero-knowledge server design
"""

from fastapi import FastAPI, HTTPException, Depends, Header, Query, Path as PathParam, WebSocket, WebSocketDisconnect, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import Response, RedirectResponse, JSONResponse
from pydantic import BaseModel, Field, field_validator
from typing import Optional, List, Dict, Any
import base64
import time
import secrets
import jwt

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from crypto import CryptoUtils
from config import get_config, FirestoreDatabaseConfig
from s3_blob_store import S3BlobStore
from sqlite_blob_store import SqliteBlobStore
from filesystem_blob_store import FilesystemBlobStore
from firestore_data_store import FirestoreDataStore
from firestore_message_store import FirestoreMessageStore
from space_manager import SpaceManager
from blob_store import BlobUploadError
from exceptions import SpaceNotFoundError, ChainConflictError
from logging_config import setup_logging, get_logger
from identifiers import extract_public_key, encode_user_id, decode_canonical_message_id, decode_identifier, IdType
from message_frame import (
    validate_topic_id as validate_message_topic_id,
    validate_message_type,
    validate_message_data,
    validate_message_hash as validate_canonical_message_hash,
)

# Load configuration
config = get_config()

# Setup logging
setup_logging(
    level=config.logging.level,
    log_format=config.logging.format,
    log_file=config.logging.file,
    max_bytes=config.logging.max_bytes,
    backup_count=config.logging.backup_count,
    enable_access_log=config.logging.enable_access_log
)

logger = get_logger(__name__)

# Initialize FastAPI app
app = FastAPI(
    title="E2EE PubSub Messaging API",
    description="End-to-end encrypted messaging with capability-based authorization",
    version="1.0.0"
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(SpaceNotFoundError)
async def space_not_found_handler(request: Request, exc: SpaceNotFoundError):
    raise HTTPException(status_code=404, detail=str(exc))


# JWT configuration
JWT_SECRET = config.server.jwt_secret or secrets.token_urlsafe(32)
JWT_ALGORITHM = config.server.jwt_algorithm
JWT_EXPIRY_HOURS = config.server.jwt_expiry_hours

# Initialize blob store based on configuration
logger.info(f"Initializing blob store: type={config.blob_store.type}")
if config.blob_store.type == "filesystem":
    blob_store = FilesystemBlobStore(config.blob_store.path)
elif config.blob_store.type == "s3":
    if not 0 < config.server.max_blob_size <= 5 * 1024 * 1024 * 1024:
        raise ValueError("S3 max_blob_size must be between 1 byte and 5 GiB")
    blob_store = S3BlobStore(config.blob_store)
    logger.info(f"S3 blob store configured: bucket={config.blob_store.bucket_name}")
elif config.blob_store.type == "sqlite":
    blob_store = SqliteBlobStore(config.blob_store.db_path)
else:
    raise ValueError(f"Unsupported blob store type: {config.blob_store.type}")

# Initialize store factories based on database config
data_store_factory = None
message_store_factory = None

if isinstance(config.database, FirestoreDatabaseConfig):
    # Firestore: create factories that return shared store instances
    project_id = config.database.project_id
    database_id = config.database.database_id
    logger.info(f"Using Firestore database: project={project_id}, database={database_id}")

    data_store_factory = lambda: FirestoreDataStore(project_id, database_id)
    message_store_factory = lambda: FirestoreMessageStore(project_id, database_id)
else:
    logger.info("Using SQLite database (per-space stores)")
# else: SQLite (default) - SpaceManager creates per-space stores

# Initialize components
logger.info("Initializing space manager")
space_manager = SpaceManager(
    base_storage_dir="spaces",
    max_cached_spaces=1000,
    data_store_factory=data_store_factory,
    message_store_factory=message_store_factory,
    blob_store=blob_store,
    jwt_secret=JWT_SECRET,
    jwt_algorithm=JWT_ALGORITHM,
    jwt_expiry_hours=JWT_EXPIRY_HOURS,
    admin_space_id=config.admin.space_id,
    auto_create_spaces=config.admin.auto_create_spaces
)
crypto = CryptoUtils()
security = HTTPBearer()

# Validate admin credentials if configured
if config.admin.user_id and config.admin.private_key:
    try:
        # Decode the private key from base64
        admin_private_key_bytes = base64.b64decode(config.admin.private_key)
        if len(admin_private_key_bytes) != 32:
            raise ValueError(f"Admin private key must be 32 bytes, got {len(admin_private_key_bytes)}")

        # Derive public key from private key using Ed25519
        admin_private_key = Ed25519PrivateKey.from_private_bytes(admin_private_key_bytes)
        admin_public_key = admin_private_key.public_key().public_bytes_raw()

        # Extract public key from the configured user ID
        configured_public_key = extract_public_key(config.admin.user_id)

        # Verify they match
        if admin_public_key != configured_public_key:
            # Generate the expected user ID for the error message
            expected_user_id = encode_user_id(admin_public_key)
            raise ValueError(
                f"Admin private key does not match admin user ID. "
                f"Expected user_id: {expected_user_id}, got: {config.admin.user_id}"
            )

        logger.info(f"Admin credentials validated: user_id={config.admin.user_id[:16]}...")
    except Exception as e:
        logger.error(f"Invalid admin credentials: {e}")
        raise
elif config.admin.space_id and (config.admin.user_id or config.admin.private_key):
    # Partial configuration - warn but don't fail
    if config.admin.user_id and not config.admin.private_key:
        logger.warning("Admin user_id configured but private_key is missing")
    elif config.admin.private_key and not config.admin.user_id:
        logger.warning("Admin private_key configured but user_id is missing")

CHALLENGE_EXPIRY_SECONDS = config.server.challenge_expiry_seconds

# Topic ID validation (slug format), shared with direct Space calls and hashing.
def validate_topic_id(topic_id: str) -> None:
    """Validate topic_id or translate the shared error to HTTP 400."""
    try:
        validate_message_topic_id(topic_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def validate_message_hash_param(message_hash: str) -> None:
    """Validate a path message ID or translate the shared error to HTTP 400."""
    try:
        validate_canonical_message_hash(message_hash)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


# ============================================================================
# Request/Response Models
# ============================================================================

class ChallengeRequest(BaseModel):
    public_key: str = Field(..., description="Typed user identifier (44-char base64)")


class ChallengeResponse(BaseModel):
    challenge: str = Field(..., description="Standard base64 (with padding) of 32 random bytes")
    expires_at: int = Field(..., description="Unix timestamp")
    space_id: str = Field(..., description="Space the challenge is for; part of the signed auth input")


class VerifyRequest(BaseModel):
    public_key: str
    signature: str = Field(..., description="Base64-encoded Ed25519 signature over 'reeeductio auth v1|{space_id}|{public_key}|{challenge}'")
    challenge: str


class TokenResponse(BaseModel):
    token: str
    expires_at: int


class KVData(BaseModel):
    """Data item for use with /data endpoints."""
    data: str = Field(..., description="Base64-encoded state data")
    signature: str = Field(..., description="Ed25519 signature over 'reeeductio data v1|' + (space_id|path|data|signed_at|state_head), with state_head 'null' if empty")
    signed_by: str = Field(..., description="Typed user/tool identifier of signer")
    signed_at: int = Field(..., description="Unix timestamp in milliseconds when entry was signed")
    state_head: Optional[str] = Field(
        None,
        description="Hash of the state chain head the writer saw (null if the state chain is empty). "
                    "Must be the current head on write; readers authorize the entry as of this point in state."
    )


def _validate_message_anchor(field_name: str, value: object) -> Optional[str]:
    """Required-nullable wire anchor: explicit null or canonical message ID."""
    if value is None:
        return None
    try:
        decode_canonical_message_id(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"{field_name} must be a canonical typed MESSAGE identifier or explicit null"
        ) from exc
    return value


class MessagePost(BaseModel):
    type: str = Field(default="chat.text", description="Message type (e.g., 'chat.text', 'chat.image')")
    prev_hash: Optional[str] = Field(
        ...,
        description="Required-nullable canonical typed MESSAGE identifier of the previous message"
    )
    data: str = Field(..., description="Base64-encoded message content", max_length=102_400)
    message_hash: str = Field(..., description="Typed MESSAGE identifier: header 0x30 plus the v2 SHA-256 hash")
    signature: str = Field(..., description="Base64-encoded Ed25519 signature over 'reeeductio message v2|' + the 33 typed message_hash bytes")
    state_head: Optional[str] = Field(
        ...,
        description="Required-nullable signed state anchor: canonical typed MESSAGE identifier or null. "
                    "Regular topics use the verified current state head; state messages require state_head == prev_hash."
    )

    @field_validator("type", mode="before")
    @classmethod
    def validate_type(cls, value: object) -> str:
        return validate_message_type(value)

    @field_validator("data", mode="before")
    @classmethod
    def validate_data(cls, value: object) -> str:
        return validate_message_data(value)

    @field_validator("message_hash", mode="before")
    @classmethod
    def validate_message_hash(cls, value: object) -> str:
        return validate_canonical_message_hash(value)

    @field_validator("prev_hash", mode="before")
    @classmethod
    def validate_prev_hash(cls, value: object) -> Optional[str]:
        return _validate_message_anchor("prev_hash", value)

    @field_validator("state_head", mode="before")
    @classmethod
    def validate_state_head(cls, value: object) -> Optional[str]:
        return _validate_message_anchor("state_head", value)


class Message(BaseModel):
    message_hash: str
    topic_id: str
    type: str
    prev_hash: Optional[str] = Field(
        ...,
        description="Required-nullable canonical typed MESSAGE identifier of the previous message"
    )
    data: str
    sender: str
    signature: str
    server_timestamp: int
    state_head: Optional[str] = Field(
        ...,
        description="Required-nullable signed state anchor used to recompute the v2 hash and verify the signature"
    )

    @field_validator("topic_id", mode="before")
    @classmethod
    def validate_topic(cls, value: object) -> str:
        return validate_message_topic_id(value)

    @field_validator("type", mode="before")
    @classmethod
    def validate_type(cls, value: object) -> str:
        return validate_message_type(value)

    @field_validator("data", mode="before")
    @classmethod
    def validate_data(cls, value: object) -> str:
        return validate_message_data(value)

    @field_validator("message_hash", mode="before")
    @classmethod
    def validate_message_hash(cls, value: object) -> str:
        return validate_canonical_message_hash(value)

    @field_validator("prev_hash", mode="before")
    @classmethod
    def validate_prev_hash(cls, value: object) -> Optional[str]:
        return _validate_message_anchor("prev_hash", value)

    @field_validator("state_head", mode="before")
    @classmethod
    def validate_state_head(cls, value: object) -> Optional[str]:
        return _validate_message_anchor("state_head", value)


class MessagesResponse(BaseModel):
    messages: List[Message]
    has_more: bool


class BlobUploadResponse(BaseModel):
    blob_id: str
    size: int


class BlobUploadUrlResponse(BaseModel):
    blob_id: str
    upload_url: str
    upload_id: str
    upload_fields: Dict[str, str]


class BlobDownloadUrlResponse(BaseModel):
    blob_id: str
    download_url: str


class ErrorResponse(BaseModel):
    error: str
    code: str
    details: Optional[Dict[str, Any]] = None


# OPAQUE request/response models
class OpaqueRegisterInitRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=255, pattern=r'^[a-zA-Z0-9._@+-]+$')
    registration_request: str = Field(..., description="Base64-encoded OPAQUE RegistrationRequest")


class OpaqueRegisterInitResponse(BaseModel):
    registration_response: str = Field(..., description="Base64-encoded OPAQUE RegistrationResponse")


class OpaqueRegisterFinishRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=255, pattern=r'^[a-zA-Z0-9._@+-]+$')
    registration_record: str = Field(..., description="Base64-encoded OPAQUE RegistrationUpload")


class OpaqueRegisterFinishResponse(BaseModel):
    password_file: str = Field(..., description="Base64-encoded OPAQUE PasswordFile for client to store via /data API")


class OpaqueLoginInitRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=255, pattern=r'^[a-zA-Z0-9._@+-]+$')
    credential_request: str = Field(..., description="Base64-encoded OPAQUE CredentialRequest")


class OpaqueLoginInitResponse(BaseModel):
    credential_response: str = Field(..., description="Base64-encoded OPAQUE CredentialResponse")


class OpaqueLoginFinishRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=255, pattern=r'^[a-zA-Z0-9._@+-]+$')
    credential_finalization: str = Field(..., description="Base64-encoded OPAQUE CredentialFinalization")


class OpaqueLoginFinishResponse(BaseModel):
    encrypted_credentials: str = Field(..., description="Base64-encoded AES-GCM encrypted credentials")
    public_key: str


class OpaqueSetupResponse(BaseModel):
    server_setup: str = Field(..., description="Base64-encoded OPAQUE server setup bytes")


# ============================================================================
# Authentication Endpoints
# ============================================================================

@app.post("/spaces/{space_id}/auth/challenge", response_model=ChallengeResponse)
async def auth_challenge(
    space_id: str,
    request: ChallengeRequest
):
    """Request an authentication challenge (random nonce to sign)"""
    logger.debug(f"Challenge requested: space={space_id}, user={request.public_key[:16]}...")
    space = space_manager.get_space(space_id)
    result = space.create_challenge(request.public_key, CHALLENGE_EXPIRY_SECONDS)

    return ChallengeResponse(
        challenge=result["challenge"],
        expires_at=result["expires_at"],
        space_id=space.space_id,
    )


@app.post("/spaces/{space_id}/auth/verify", response_model=TokenResponse)
async def auth_verify(
    space_id: str,
    request: VerifyRequest
):
    """Verify signed challenge and issue JWT token"""
    space = space_manager.get_space(space_id)

    try:
        space.verify_challenge(
            request.public_key,
            request.challenge,
            request.signature
        )
        logger.info(f"User authenticated: space={space_id}, user={request.public_key[:16]}...")
    except ValueError as e:
        # Map ValueError to appropriate HTTP status
        error_msg = str(e)
        logger.warning(f"Authentication failed: space={space_id}, user={request.public_key[:16]}..., error={error_msg}")
        if "not found" in error_msg or "expired" in error_msg or "mismatch" in error_msg:
            raise HTTPException(status_code=401, detail=error_msg)
        elif "Invalid" in error_msg:
            if "identifier" in error_msg:
                raise HTTPException(status_code=400, detail=error_msg)
            else:
                raise HTTPException(status_code=401, detail=error_msg)
        elif "Not a member" in error_msg:
            raise HTTPException(status_code=403, detail=error_msg)
        else:
            raise HTTPException(status_code=401, detail=error_msg)

    # Issue JWT
    return space.create_jwt(request.public_key)


@app.post("/spaces/{space_id}/auth/refresh", response_model=TokenResponse)
async def auth_refresh(
    space_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Refresh JWT token"""
    space = space_manager.get_space(space_id)

    try:
        return space.refresh_jwt(credentials.credentials)
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))


# ============================================================================
# OPAQUE Endpoints (Password-Based Key Recovery)
# ============================================================================

@app.post("/spaces/{space_id}/opaque/setup", response_model=OpaqueSetupResponse)
async def create_opaque_setup(
    space_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """
    Create OPAQUE server setup for this space.

    Generates a new OPAQUE server setup using the opaque_snake library.
    The client is responsible for signing and storing it via the /data API
    at the path 'opaque/server/setup'.

    Only space admins can call this endpoint.
    """
    logger.debug(f"OPAQUE setup: space={space_id}")
    space = space_manager.get_space(space_id)

    try:
        result = space.create_opaque_setup(credentials.credentials)
        return OpaqueSetupResponse(server_setup=result["server_setup"])
    except ValueError as e:
        error_msg = str(e)
        logger.warning(f"OPAQUE setup failed: space={space_id}, error={error_msg}")
        if "admin" in error_msg.lower():
            raise HTTPException(status_code=403, detail=error_msg)
        elif "token" in error_msg.lower() or "expired" in error_msg.lower():
            raise HTTPException(status_code=401, detail=error_msg)
        else:
            raise HTTPException(status_code=400, detail=error_msg)


@app.post("/spaces/{space_id}/opaque/register/init", response_model=OpaqueRegisterInitResponse)
async def opaque_register_init(
    space_id: str,
    request: OpaqueRegisterInitRequest,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """
    Start OPAQUE registration.

    Requires authentication - only space members can register OPAQUE usernames.
    The client sends a blinded password element (RegistrationRequest) and receives
    a server-evaluated response (RegistrationResponse).
    """
    logger.debug(f"OPAQUE register/init: space={space_id}, username={request.username}")
    space = space_manager.get_space(space_id)

    try:
        result = space.opaque_register_init(
            request.username,
            request.registration_request,
            credentials.credentials
        )
        return OpaqueRegisterInitResponse(registration_response=result["registration_response"])
    except ValueError as e:
        error_msg = str(e)
        logger.warning(f"OPAQUE register/init failed: space={space_id}, username={request.username}, error={error_msg}")
        if "not enabled" in error_msg.lower() or "not available" in error_msg.lower():
            raise HTTPException(status_code=501, detail=error_msg)
        elif "already registered" in error_msg.lower():
            raise HTTPException(status_code=409, detail=error_msg)
        elif "token" in error_msg.lower() or "expired" in error_msg.lower():
            raise HTTPException(status_code=401, detail=error_msg)
        else:
            raise HTTPException(status_code=400, detail=error_msg)


@app.post("/spaces/{space_id}/opaque/register/finish", response_model=OpaqueRegisterFinishResponse)
async def opaque_register_finish(
    space_id: str,
    request: OpaqueRegisterFinishRequest,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """
    Complete OPAQUE registration.

    Requires authentication - must be called by the same user who called register/init.
    Returns the OPAQUE password_file for the client to store via the /data API
    along with encrypted_credentials and public_key.
    """
    logger.debug(f"OPAQUE register/finish: space={space_id}, username={request.username}")
    space = space_manager.get_space(space_id)

    try:
        result = space.opaque_register_finish(
            request.username,
            request.registration_record,
            credentials.credentials
        )
        logger.info(f"OPAQUE registration completed: space={space_id}, username={request.username}")
        return OpaqueRegisterFinishResponse(
            password_file=result["password_file"]
        )
    except ValueError as e:
        error_msg = str(e)
        logger.warning(f"OPAQUE register/finish failed: space={space_id}, username={request.username}, error={error_msg}")
        if "not enabled" in error_msg.lower() or "not available" in error_msg.lower():
            raise HTTPException(status_code=501, detail=error_msg)
        elif "not found" in error_msg.lower():
            raise HTTPException(status_code=404, detail=error_msg)
        elif "already registered" in error_msg.lower():
            raise HTTPException(status_code=409, detail=error_msg)
        elif "token" in error_msg.lower() or "must be completed by" in error_msg.lower():
            raise HTTPException(status_code=401, detail=error_msg)
        else:
            raise HTTPException(status_code=400, detail=error_msg)


@app.post("/spaces/{space_id}/opaque/login/init", response_model=OpaqueLoginInitResponse)
async def opaque_login_init(
    space_id: str,
    request: OpaqueLoginInitRequest
):
    """
    Start OPAQUE login.

    The client sends a credential request containing a blinded password element.
    The server responds with the OPRF evaluation, envelope, and key exchange message.
    """
    logger.debug(f"OPAQUE login/init: space={space_id}, username={request.username}")
    space = space_manager.get_space(space_id)

    try:
        result = space.opaque_login_init(request.username, request.credential_request)
        return OpaqueLoginInitResponse(credential_response=result["credential_response"])
    except ValueError as e:
        error_msg = str(e)
        logger.warning(f"OPAQUE login/init failed: space={space_id}, username={request.username}, error={error_msg}")
        if "not enabled" in error_msg.lower():
            raise HTTPException(status_code=501, detail=error_msg)
        elif "not found" in error_msg.lower():
            raise HTTPException(status_code=401, detail=error_msg)
        elif "rate limit" in error_msg.lower() or "locked" in error_msg.lower():
            raise HTTPException(status_code=429, detail=error_msg)
        else:
            raise HTTPException(status_code=400, detail=error_msg)


@app.post("/spaces/{space_id}/opaque/login/finish", response_model=OpaqueLoginFinishResponse)
async def opaque_login_finish(
    space_id: str,
    request: OpaqueLoginFinishRequest
):
    """
    Complete OPAQUE login.

    The client submits its key exchange finalization (KE3). The server validates
    the OPAQUE protocol completion and returns the encrypted credentials blob.

    Note: This does NOT return a session token. The client must still authenticate
    via /auth/challenge and /auth/verify using the recovered Ed25519 keypair.
    """
    logger.debug(f"OPAQUE login/finish: space={space_id}, username={request.username}")
    space = space_manager.get_space(space_id)

    try:
        result = space.opaque_login_finish(request.username, request.credential_finalization)
        logger.info(f"OPAQUE login completed: space={space_id}, username={request.username}")
        return OpaqueLoginFinishResponse(
            encrypted_credentials=result["encrypted_credentials"],
            public_key=result["public_key"]
        )
    except ValueError as e:
        error_msg = str(e)
        logger.warning(f"OPAQUE login/finish failed: space={space_id}, username={request.username}, error={error_msg}")
        if "not enabled" in error_msg.lower():
            raise HTTPException(status_code=501, detail=error_msg)
        elif "not found" in error_msg.lower() or "expired" in error_msg.lower():
            raise HTTPException(status_code=404, detail=error_msg)
        elif "authentication" in error_msg.lower() or "invalid" in error_msg.lower():
            raise HTTPException(status_code=401, detail=error_msg)
        elif "rate limit" in error_msg.lower() or "locked" in error_msg.lower():
            raise HTTPException(status_code=429, detail=error_msg)
        else:
            raise HTTPException(status_code=400, detail=error_msg)


# ============================================================================
# Data Endpoints (Simple Key-Value Store)
# ============================================================================

@app.get("/spaces/{space_id}/data/{path:path}", response_model=KVData)
async def get_data(
    space_id: str,
    path: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Get simple key-value data from space"""
    space = space_manager.get_space(space_id)

    try:
        state = space.get_data(path, credentials.credentials)
        return KVData(**state)
    except ValueError as e:
        error_msg = str(e)
        if "not found" in error_msg.lower():
            raise HTTPException(status_code=404, detail=error_msg)
        elif "permission" in error_msg.lower():
            raise HTTPException(status_code=403, detail=error_msg)
        else:
            raise HTTPException(status_code=401, detail=error_msg)


@app.put("/spaces/{space_id}/data/{path:path}")
async def put_data(
    space_id: str,
    path: str,
    kv_data: KVData,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Set simple key-value data in space"""
    space = space_manager.get_space(space_id)

    try:
        updated_at = space.set_data(
            path,
            kv_data.data,
            kv_data.signature,
            kv_data.signed_by,
            kv_data.signed_at,
            kv_data.state_head,
            credentials.credentials
        )
        return {"path": path, "signed_at": updated_at}
    except ChainConflictError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ValueError as e:
        error_msg = str(e)
        if "conflict" in error_msg.lower():
            raise HTTPException(status_code=409, detail=error_msg)
        if "permission" in error_msg.lower():
            raise HTTPException(status_code=403, detail=error_msg)
        elif "required" in error_msg.lower() or "must be" in error_msg.lower() or "invalid" in error_msg.lower() or "signature" in error_msg.lower():
            raise HTTPException(status_code=400, detail=error_msg)
        else:
            raise HTTPException(status_code=401, detail=error_msg)


@app.delete("/spaces/{space_id}/data/{path:path}")
async def delete_data(
    space_id: str,
    path: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Delete simple key-value data from space"""
    space = space_manager.get_space(space_id)

    try:
        space.delete_data(path, credentials.credentials)
        return Response(status_code=204)
    except ChainConflictError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ValueError as e:
        error_msg = str(e)
        if "not found" in error_msg.lower():
            raise HTTPException(status_code=404, detail=error_msg)
        elif "permission" in error_msg.lower():
            raise HTTPException(status_code=403, detail=error_msg)
        else:
            raise HTTPException(status_code=401, detail=error_msg)


# ============================================================================
# State Endpoints (Event-Sourced Key-Value Store)
# ============================================================================

@app.get("/spaces/{space_id}/state", response_model=MessagesResponse)
async def list_state(
    space_id: str,
    from_ts: Optional[int] = Query(None, alias="from"),
    to_ts: Optional[int] = Query(None, alias="to"),
    limit: int = Query(100, ge=1, le=1000),
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """
    Query all state messages from the 'state' topic.

    This is effectively an alias for GET /topics/state/messages.
    State is stored as messages with the state path in the 'type' field.
    """
    space = space_manager.get_space(space_id)

    try:
        messages = space.get_messages("state", credentials.credentials, from_ts, to_ts, limit + 1)

        has_more = len(messages) > limit
        if has_more:
            messages = messages[:limit]

        return MessagesResponse(
            messages=[Message(**msg) for msg in messages],
            has_more=has_more
        )
    except ValueError as e:
        error_msg = str(e)
        if "permission" in error_msg.lower():
            raise HTTPException(status_code=403, detail=error_msg)
        else:
            raise HTTPException(status_code=401, detail=error_msg)
    except Exception as e:
        logger.error(f"Error fetching state messages: space={space_id}, error={e}")
        raise HTTPException(status_code=503, detail="Message store unavailable")


@app.get("/spaces/{space_id}/state/{path:path}", response_model=Message)
async def get_state(
    space_id: str,
    path: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """
    Get current materialized state at a specific path.

    The server computes this from the state store (materialized view of state topic).
    """
    space = space_manager.get_space(space_id)

    try:
        state = space.get_state(path, credentials.credentials)
        return Message(**state)
    except ValueError as e:
        error_msg = str(e)
        if "not found" in error_msg.lower():
            raise HTTPException(status_code=404, detail=error_msg)
        elif "permission" in error_msg.lower():
            raise HTTPException(status_code=403, detail=error_msg)
        else:
            raise HTTPException(status_code=401, detail=error_msg)


@app.put("/spaces/{space_id}/state/{path:path}")
async def put_state(
    space_id: str,
    path: str,
    msg: MessagePost,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Set state value by posting a message to the 'state' topic"""
    if path != msg.type:
        raise HTTPException(400, detail="Path mismatch")

    space = space_manager.get_space(space_id)

    try:
        server_timestamp = await space.set_state(
            path=path,
            prev_hash=msg.prev_hash,
            state_head=msg.state_head,
            data=msg.data,
            message_hash=msg.message_hash,
            signature=msg.signature,
            token=credentials.credentials
        )
        return {"message_hash": msg.message_hash, "server_timestamp": server_timestamp}
    except ChainConflictError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ValueError as e:
        error_msg = str(e)
        if "permission" in error_msg.lower():
            raise HTTPException(status_code=403, detail=error_msg)
        elif "conflict" in error_msg.lower():
            raise HTTPException(status_code=409, detail=error_msg)
        elif "required" in error_msg.lower() or "must be" in error_msg.lower() or "invalid" in error_msg.lower() or "signature" in error_msg.lower() or "mismatch" in error_msg.lower():
            raise HTTPException(status_code=400, detail=error_msg)
        else:
            raise HTTPException(status_code=401, detail=error_msg)


# ============================================================================
# Message Endpoints
# ============================================================================

@app.get("/spaces/{space_id}/topics/{topic_id}/messages", response_model=MessagesResponse)
async def get_messages(
    space_id: str,
    topic_id: str,
    from_ts: Optional[int] = Query(None, alias="from"),
    to_ts: Optional[int] = Query(None, alias="to"),
    limit: int = Query(100, ge=1, le=1000),
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Query messages in a topic with time-based filtering"""
    validate_topic_id(topic_id)
    space = space_manager.get_space(space_id)

    try:
        messages = space.get_messages(topic_id, credentials.credentials, from_ts, to_ts, limit + 1)

        has_more = len(messages) > limit
        if has_more:
            messages = messages[:limit]

        return MessagesResponse(
            messages=[Message(**msg) for msg in messages],
            has_more=has_more
        )
    except ValueError as e:
        error_msg = str(e)
        if "permission" in error_msg.lower():
            raise HTTPException(status_code=403, detail=error_msg)
        else:
            raise HTTPException(status_code=401, detail=error_msg)
    except Exception as e:
        logger.error(f"Error fetching messages: space={space_id}, topic={topic_id}, error={e}")
        raise HTTPException(status_code=503, detail="Message store unavailable")


@app.post("/spaces/{space_id}/topics/{topic_id}/messages", status_code=201)
async def post_message(
    space_id: str,
    topic_id: str,
    message: MessagePost,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Post a new message to a topic"""
    validate_topic_id(topic_id)
    space = space_manager.get_space(space_id)

    try:
        server_timestamp = await space.post_message(
            topic_id=topic_id,
            message_hash=message.message_hash,
            msg_type=message.type,
            prev_hash=message.prev_hash,
            state_head=message.state_head,
            data=message.data,
            signature=message.signature,
            token=credentials.credentials
        )
        logger.debug(f"Message posted: space={space_id}, topic={topic_id}, hash={message.message_hash[:16]}...")

        return {
            "message_hash": message.message_hash,
            "server_timestamp": server_timestamp
        }
    except ChainConflictError as e:
        error_msg = str(e)
        logger.warning(f"Message post conflict: space={space_id}, topic={topic_id}, error={error_msg}")
        raise HTTPException(status_code=409, detail=error_msg)
    except ValueError as e:
        error_msg = str(e)
        logger.warning(f"Message post failed: space={space_id}, topic={topic_id}, error={error_msg}")
        if "permission" in error_msg.lower() or "exceeded use limit" in error_msg.lower():
            # Authenticated but forbidden writes include exhausted tool budgets.
            raise HTTPException(status_code=403, detail=error_msg)
        elif "conflict" in error_msg.lower():
            raise HTTPException(status_code=409, detail=error_msg)
        elif any(text in error_msg.lower() for text in ("mismatch", "signature", "must have", "required", "must be", "invalid")):
            raise HTTPException(status_code=400, detail=error_msg)
        else:
            raise HTTPException(status_code=401, detail=error_msg)


@app.get("/spaces/{space_id}/topics/{topic_id}/messages/{message_hash}", response_model=Message)
async def get_message_by_hash(
    space_id: str,
    topic_id: str,
    message_hash: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Get a specific message by its hash from a topic"""
    validate_topic_id(topic_id)
    validate_message_hash_param(message_hash)
    space = space_manager.get_space(space_id)

    try:
        message = space.get_message_by_hash(topic_id, message_hash, credentials.credentials)
        return Message(**message)
    except ValueError as e:
        error_msg = str(e)
        if "not found" in error_msg.lower():
            raise HTTPException(status_code=404, detail=error_msg)
        elif "permission" in error_msg.lower():
            raise HTTPException(status_code=403, detail=error_msg)
        else:
            raise HTTPException(status_code=401, detail=error_msg)


# ============================================================================
# Blob Endpoints
# ============================================================================


def _validate_blob_id_param(blob_id: str):
    try:
        identifier = decode_identifier(blob_id)
    except (ValueError, KeyError) as e:
        raise HTTPException(status_code=400, detail=f"Invalid blob_id: {e}")
    if identifier.id_type != IdType.BLOB:
        raise HTTPException(status_code=400, detail="blob_id must be BLOB type")


def _blob_jwt_payload(space, credentials):
    try:
        return space.verify_jwt(credentials.credentials)
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))


@app.put(
    "/spaces/{space_id}/blobs/{blob_id}",
    status_code=201,
    response_model=BlobUploadResponse,
)
async def upload_blob(
    space_id: str,
    blob_id: str,
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Upload an encrypted blob with explicit blob_id"""
    # Get space and extract user from token
    space = space_manager.get_space(space_id)
    _validate_blob_id_param(blob_id)
    payload = _blob_jwt_payload(space, credentials)
    user_id = payload.get("id")

    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token: missing user ID")

    # In particular, do not even generate a presigned URL for an expired or
    # malformed-expiry tool. Direct uploads are checked here as well.
    try:
        space.check_current_access(user_id)
    except ValueError as e:
        raise HTTPException(status_code=403, detail=str(e))

    # Get max blob size from config
    max_blob_size = config.server.max_blob_size

    # Direct upload to server - read request body with size limit
    content_length = request.headers.get("content-length")

    if content_length and int(content_length) > max_blob_size:
        raise HTTPException(
            status_code=413,
            detail=f"Blob too large. Maximum size is {max_blob_size} bytes ({max_blob_size // (1024*1024)} MB)"
        )

    # Read body in chunks to enforce size limit
    blob_data = bytearray()
    async for chunk in request.stream():
        blob_data.extend(chunk)
        if len(blob_data) > max_blob_size:
            raise HTTPException(
                status_code=413,
                detail=f"Blob too large. Maximum size is {max_blob_size} bytes ({max_blob_size // (1024*1024)} MB)"
            )

    # Use Space method for upload (handles authorization, validation, and storage)
    try:
        result = space.upload_blob(user_id, credentials.credentials, blob_id, bytes(blob_data))
        return BlobUploadResponse(**result)
    except BlobUploadError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post(
    "/spaces/{space_id}/blobs/{blob_id}/uploads",
    status_code=201,
    response_model=BlobUploadUrlResponse,
)
async def initiate_blob_upload(
    space_id: str,
    blob_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security),
):
    """Create a metadata-only presigned attempt, without reading blob bytes."""
    space = space_manager.get_space(space_id)
    _validate_blob_id_param(blob_id)
    payload = _blob_jwt_payload(space, credentials)
    user_id = payload.get("id")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token: missing user ID")

    try:
        attempt = space.create_blob_upload_attempt(
            user_id,
            credentials.credentials,
            blob_id,
            config.server.max_blob_size,
        )
    except BlobUploadError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=403, detail=str(e))
    if attempt is None:
        return JSONResponse(
            status_code=409,
            content={
                "code": "DIRECT_UPLOAD_REQUIRED",
                "message": "This blob store requires a direct PUT upload",
            },
        )
    return attempt


@app.post(
    "/spaces/{space_id}/blobs/{blob_id}/uploads/{upload_id}/complete",
    response_model=BlobUploadResponse,
)
async def complete_blob_upload(
    space_id: str,
    blob_id: str,
    upload_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security),
):
    """Verify a staged upload and create its reference after authorization."""
    space = space_manager.get_space(space_id)
    _validate_blob_id_param(blob_id)
    payload = _blob_jwt_payload(space, credentials)
    user_id = payload.get("id")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token: missing user ID")

    try:
        result = space.complete_blob_upload(
            user_id,
            credentials.credentials,
            blob_id,
            upload_id,
            config.server.max_blob_size,
        )
        return BlobUploadResponse(**result)
    except BlobUploadError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=403, detail=str(e))


@app.get("/spaces/{space_id}/blobs/{blob_id}")
async def download_blob(
    space_id: str,
    blob_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Download a blob by its ID"""
    # Get space and extract user from token
    space = space_manager.get_space(space_id)
    _validate_blob_id_param(blob_id)
    payload = _blob_jwt_payload(space, credentials)
    user_id = payload.get("id")

    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token: missing user ID")

    # Check if blob store supports pre-signed URLs (authorization happens inside method)
    try:
        download_url = space.get_blob_download_url(user_id, credentials.credentials, blob_id)
        if download_url:
            # Return presigned URL for client to download directly from S3
            # (Using redirect causes CORS issues with cross-origin requests)
            return BlobDownloadUrlResponse(
                blob_id=blob_id,
                download_url=download_url
            )
    except BlobUploadError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=403, detail=str(e))

    # Direct download from server - use Space method (authorization happens inside)
    try:
        blob_data = space.download_blob(user_id, credentials.credentials, blob_id)
        if not blob_data:
            raise HTTPException(status_code=404, detail="Blob not found")
        return Response(content=blob_data, media_type="application/octet-stream")
    except BlobUploadError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=403, detail=str(e))


@app.delete("/spaces/{space_id}/blobs/{blob_id}", status_code=204)
async def delete_blob(
    space_id: str,
    blob_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Delete a blob reference (needs delete on blobs/{blob_id})"""
    # Get space and extract user from token
    space = space_manager.get_space(space_id)
    _validate_blob_id_param(blob_id)
    payload = _blob_jwt_payload(space, credentials)
    user_id = payload.get("id")

    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token: missing user ID")

    # Use Space method for deletion (handles authorization and reference removal)
    try:
        space.delete_blob(user_id, credentials.credentials, blob_id)
        return Response(status_code=204)
    except BlobUploadError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
    except ValueError as e:
        # Blob not found or authorization failed
        if "not found" in str(e).lower():
            raise HTTPException(status_code=404, detail=str(e))
        raise HTTPException(status_code=403, detail=str(e))


# ============================================================================
# WebSocket Endpoint
# ============================================================================

async def authenticate_websocket(space_id: str, token: Optional[str]) -> dict:
    """Authenticate WebSocket connection using JWT token"""
    if not token:
        raise WebSocketDisconnect(code=1008, reason="Authentication required")

    space = space_manager.get_space(space_id)

    try:
        payload = space.authenticate_current(token)
        return payload
    except ValueError as e:
        raise WebSocketDisconnect(code=1008, reason=str(e))


@app.websocket("/spaces/{space_id}/stream")
async def websocket_stream(
    websocket: WebSocket,
    space_id: str,
    token: Optional[str] = Query(None)
):
    """
    WebSocket endpoint for streaming real-time messages from a space.

    Authentication: Provide JWT token via query parameter ?token=<jwt>

    The stream only carries messages on topics the member may read through
    the REST API. It closes removed/disabled members and expired or
    malformed-expiry tools with policy code 1008 (AUDIT_2026_11 H7, M4c).
    """
    # Authenticate the connection
    try:
        current_user = await authenticate_websocket(space_id, token)
    except WebSocketDisconnect as e:
        await websocket.close(code=e.code, reason=e.reason)
        return

    space = space_manager.get_space(space_id)

    # Handle the WebSocket connection (membership check, accept, keep-alive,
    # per-member filtered broadcasts, cleanup)
    await space.handle_websocket(websocket, current_user["id"])


# ============================================================================
# Health Check
# ============================================================================

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {"status": "healthy", "timestamp": int(time.time() * 1000)}


# ============================================================================
# Admin API Endpoints
# ============================================================================

def get_admin_space():
    """Get the admin space instance. Raises 404 if admin space is not configured."""
    if not config.admin.space_id:
        raise HTTPException(status_code=404, detail="Admin API not configured")
    return space_manager.get_space(config.admin.space_id)


@app.post("/admin/auth/challenge", response_model=ChallengeResponse)
async def admin_auth_challenge(request: ChallengeRequest):
    """
    Request an authentication challenge for the admin space.
    Convenience endpoint that doesn't require knowing the admin space ID.
    """
    admin_space = get_admin_space()
    logger.debug(f"Admin challenge requested: user={request.public_key[:16]}...")
    result = admin_space.create_challenge(request.public_key, CHALLENGE_EXPIRY_SECONDS)

    # The admin client doesn't know the admin space ID yet, but the signed
    # auth input includes it, so tell the client which space this is for.
    return ChallengeResponse(
        challenge=result["challenge"],
        expires_at=result["expires_at"],
        space_id=admin_space.space_id,
    )


@app.post("/admin/auth/verify", response_model=TokenResponse)
async def admin_auth_verify(request: VerifyRequest):
    """
    Verify signed challenge and issue JWT token for the admin space.
    Convenience endpoint that doesn't require knowing the admin space ID.
    """
    admin_space = get_admin_space()

    try:
        admin_space.verify_challenge(
            request.public_key,
            request.challenge,
            request.signature
        )
        logger.info(f"Admin user authenticated: user={request.public_key[:16]}...")
    except ValueError as e:
        error_msg = str(e)
        logger.warning(f"Admin authentication failed: user={request.public_key[:16]}..., error={error_msg}")
        if "not found" in error_msg or "expired" in error_msg or "mismatch" in error_msg:
            raise HTTPException(status_code=401, detail=error_msg)
        elif "Invalid" in error_msg:
            if "identifier" in error_msg:
                raise HTTPException(status_code=400, detail=error_msg)
            else:
                raise HTTPException(status_code=401, detail=error_msg)
        elif "Not a member" in error_msg:
            raise HTTPException(status_code=403, detail=error_msg)
        else:
            raise HTTPException(status_code=401, detail=error_msg)

    return admin_space.create_jwt(request.public_key)


@app.get("/admin/space")
async def admin_get_space_id(
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """
    Get the admin space ID.

    This allows clients to use the standard /spaces/{space_id}/* endpoints
    for admin operations. After obtaining the admin space ID, clients should
    use a regular Space client with this ID to perform admin operations
    through the standard state and message endpoints.
    """
    admin_space = get_admin_space()

    # Verify the JWT and current tool access for the admin space.
    try:
        payload = admin_space.authenticate_current(credentials.credentials)
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))

    return {"space_id": config.admin.space_id}


@app.delete("/admin/blobs/{blob_id}", status_code=204)
async def admin_delete_blob(
    blob_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """
    Delete a blob directly from storage.

    This is an admin operation that bypasses normal space-scoped blob deletion,
    allowing server admins to remove orphaned or problematic blobs.
    """
    admin_space = get_admin_space()

    try:
        payload = admin_space.authenticate_current(credentials.credentials)
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))

    admin_user_id = payload.get("id")
    if not admin_user_id:
        raise HTTPException(status_code=401, detail="Invalid token: missing user ID")

    if not admin_space.is_active_member(admin_user_id) or not admin_space.is_space_admin(admin_user_id):
        raise HTTPException(status_code=403, detail="Only active space admins can delete blobs")

    # Delete blob from storage
    try:
        deleted = blob_store.delete_blob(blob_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Blob {blob_id} not found")
    except BlobUploadError as e:
        raise HTTPException(status_code=e.status_code, detail=str(e))
    except Exception as e:
        if "not found" in str(e).lower():
            raise HTTPException(status_code=404, detail=f"Blob {blob_id} not found")
        raise HTTPException(status_code=500, detail=str(e))

    logger.info(f"Blob deleted by admin: {blob_id} by {admin_user_id[:16]}...")
    return Response(status_code=204)


# Application startup/shutdown events
@app.on_event("startup")
async def startup_event():
    """Log application startup"""
    logger.info(f"Application starting: environment={config.environment}, debug={config.debug}")
    logger.info(f"Server listening on {config.server.host}:{config.server.port}")
    if config.admin.space_id:
        logger.info(f"Admin API enabled: admin_space_id={config.admin.space_id[:16]}...")
    else:
        logger.info("Admin API disabled (no admin.space_id configured)")


@app.on_event("shutdown")
async def shutdown_event():
    """Log application shutdown"""
    logger.info("Application shutting down")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=config.server.host, port=config.server.port)
