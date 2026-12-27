from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    """Base schema that rejects any unknown/injected fields."""
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class QRCreateRequest(StrictModel):
    portal_client_id: str = Field(..., min_length=4, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")


class QRCreateResponse(StrictModel):
    nonce: str
    server_pub_b64: str
    expires_in: int


class QRPairRequest(StrictModel):
    nonce: str = Field(..., min_length=16, max_length=128)
    mobile_x25519_pub_b64: str = Field(..., min_length=40, max_length=64)
    mobile_ed25519_pub_b64: str = Field(..., min_length=40, max_length=64)
    device_id: str = Field(..., min_length=4, max_length=128)


class QRPairResponse(StrictModel):
    session_id: str
    status: Literal["ACTIVE"]
    viewer_token: str
    heartbeat_timeout_seconds: int
    stream_url: str | None = None
    stream_user: str | None = None
    stream_password: str | None = None


class SignedCommandRequest(StrictModel):
    session_id: str = Field(..., min_length=8, max_length=64)
    action: Literal["PAUSE", "RESUME", "SOFT_LOCK", "DESTROY"]
    seq_id: int = Field(..., ge=1)
    nonce: str = Field(..., min_length=8, max_length=128)
    timestamp_utc: int = Field(..., ge=1700000000)
    signature_b64: str = Field(..., min_length=64, max_length=128)


class SignedCommandResponse(StrictModel):
    session_id: str
    action: str
    status: str


class TeleportRequest(StrictModel):
    """Resume an existing PAUSED/ACTIVE session on a new Lab PC (revokes old PC)."""
    session_id: str = Field(..., min_length=8, max_length=64)
    qr_nonce: str = Field(..., min_length=16, max_length=128)
    seq_id: int = Field(..., ge=1)
    cmd_nonce: str = Field(..., min_length=8, max_length=128)
    timestamp_utc: int = Field(..., ge=1700000000)
    signature_b64: str = Field(..., min_length=64, max_length=128)


class TeleportResponse(StrictModel):
    session_id: str
    status: Literal["ACTIVE"]
    viewer_token: str
    stream_url: str | None = None
    stream_user: str | None = None
    stream_password: str | None = None


class HeartbeatRequest(StrictModel):
    session_id: str = Field(..., min_length=8, max_length=64)
    viewer_token: str = Field(..., min_length=16, max_length=128)


class HeartbeatResponse(StrictModel):
    session_id: str
    alive: bool
    status: str
    dropped_text: str | None = None