from pydantic import BaseModel, Field
import json
import os
import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import x25519
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import get_settings
from app.core.security_middleware import SecurityMiddleware
from app.crypto.engine import (
    DirectionalSessionKeys,
    b64d,
    derive_session_keys,
    verify_command_signature,
)
from app.models.schemas import (
    HeartbeatRequest,
    HeartbeatResponse,
    QRCreateRequest,
    QRCreateResponse,
    QRPairRequest,
    QRPairResponse,
    SignedCommandRequest,
    SignedCommandResponse,
    TeleportRequest,
    TeleportResponse,
)
from app.services.container_manager import ContainerSandboxManager, SandboxInstance
from app.services.redis_guard import RedisSecurityGuard


@dataclass
class SessionRecord:
    session_id: str
    device_id: str
    portal_client_id: str
    mobile_ed25519_pub_b64: str
    status: str  # ACTIVE, PAUSED, SOFT_LOCKED, DESTROYED
    keys: DirectionalSessionKeys
    sandbox: SandboxInstance | None = None


settings = get_settings()
guard = RedisSecurityGuard()
sandbox_mgr: ContainerSandboxManager | None = None
sessions: dict[str, SessionRecord] = {}


def _get_sandbox_mgr() -> ContainerSandboxManager | None:
    """Use real Docker containers in live server; skip during fast pytest unit runs."""
    global sandbox_mgr
    if "PYTEST_CURRENT_TEST" in os.environ:
        return None
    if sandbox_mgr is None:
        sandbox_mgr = ContainerSandboxManager()
    return sandbox_mgr


app = FastAPI(
    title=settings.app_name,
    version="2.0.0",
    docs_url="/docs" if settings.app_env != "production" else None,
    redoc_url=None,
)

# 1. Global Rate Limiting, Payload Cap, and Security/Zero-Cache Headers
app.add_middleware(SecurityMiddleware, guard=guard)

# 2. Strict CORS added LAST so it wraps outermost and handles browser OPTIONS preflight
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "redis_connected": guard.ping(),
        "active_sessions": sum(1 for s in sessions.values() if s.status != "DESTROYED"),
    }


@app.post("/api/v1/qr/create", response_model=QRCreateResponse)
def create_qr(req: QRCreateRequest):
    challenge = guard.create_qr_challenge(portal_client_id=req.portal_client_id)
    return QRCreateResponse(**challenge)


@app.get("/api/v1/portal/poll/{portal_client_id}")
def poll_portal_handoff(portal_client_id: str):
    """Single-use atomic poll so the Lab PC web portal receives stream details once."""
    raw = guard.client.getdel(f"portal_ready:{portal_client_id}")
    if not raw:
        return {"paired": False}
    return {"paired": True, **json.loads(raw)}


@app.post("/api/v1/qr/pair", response_model=QRPairResponse)
def pair_qr(req: QRPairRequest):
    active_for_device = sum(
        1 for s in sessions.values() if s.device_id == req.device_id and s.status != "DESTROYED"
    )
    if active_for_device >= settings.max_containers_per_user:
        raise HTTPException(status_code=429, detail="Maximum active sessions reached for this device.")

    challenge = guard.consume_qr_challenge(req.nonce)
    if not challenge:
        raise HTTPException(status_code=400, detail="QR code expired or already used.")

    try:
        server_priv = x25519.X25519PrivateKey.from_private_bytes(b64d(challenge["server_priv_b64"]))
        session_keys = derive_session_keys(server_priv, req.mobile_x25519_pub_b64, req.nonce)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid mobile public key.") from exc

    session_id = f"gs_{secrets.token_hex(12)}"
    viewer_token = guard.set_active_viewer(session_id)
    portal_id = challenge["portal_client_id"]

    mgr = _get_sandbox_mgr()
    sandbox = mgr.launch_sandbox(session_id) if mgr else None

    sessions[session_id] = SessionRecord(
        session_id=session_id,
        device_id=req.device_id,
        portal_client_id=portal_id,
        mobile_ed25519_pub_b64=req.mobile_ed25519_pub_b64,
        status="ACTIVE",
        keys=session_keys,
        sandbox=sandbox,
    )

    handoff = {
        "session_id": session_id,
        "status": "ACTIVE",
        "viewer_token": viewer_token,
        "heartbeat_timeout_seconds": settings.heartbeat_timeout_seconds,
        "stream_url": sandbox.stream_url if sandbox else None,
        "stream_user": sandbox.stream_user if sandbox else None,
        "stream_password": sandbox.stream_password if sandbox else None,
    }
    guard.client.set(f"portal_ready:{portal_id}", json.dumps(handoff), ex=30)

    return QRPairResponse(**handoff)


@app.post("/api/v1/sessions/command", response_model=SignedCommandResponse)
def execute_signed_command(req: SignedCommandRequest):
    session = sessions.get(req.session_id)
    if not session or session.status == "DESTROYED":
        raise HTTPException(status_code=404, detail="Session not found or already destroyed.")

    signed_payload = {
        "session_id": req.session_id,
        "action": req.action,
        "seq_id": req.seq_id,
        "nonce": req.nonce,
        "timestamp_utc": req.timestamp_utc,
    }
    if not verify_command_signature(session.mobile_ed25519_pub_b64, signed_payload, req.signature_b64):
        raise HTTPException(status_code=401, detail="Invalid Ed25519 command signature.")

    ok, reason = guard.verify_and_record_command(
        session_id=req.session_id,
        seq_id=req.seq_id,
        cmd_nonce=req.nonce,
        timestamp_utc=req.timestamp_utc,
    )
    if not ok:
        raise HTTPException(status_code=409, detail=reason)

    mgr = _get_sandbox_mgr()
    if req.action in ("PAUSE", "SOFT_LOCK"):
        guard.revoke_viewer(req.session_id)
        if mgr and session.sandbox:
            mgr.pause_sandbox(session.sandbox.container_id)
        session.status = "PAUSED" if req.action == "PAUSE" else "SOFT_LOCKED"
    elif req.action == "RESUME":
        if mgr and session.sandbox:
            mgr.unpause_sandbox(session.sandbox.container_id)
        new_viewer_token = guard.set_active_viewer(req.session_id)
        session.status = "ACTIVE"
        # Auto-unlock the exact same Lab PC tab without needing a new QR scan
        handoff = {
            "session_id": req.session_id,
            "status": "ACTIVE",
            "viewer_token": new_viewer_token,
            "heartbeat_timeout_seconds": settings.heartbeat_timeout_seconds,
            "stream_url": session.sandbox.stream_url if session.sandbox else None,
            "stream_user": session.sandbox.stream_user if session.sandbox else None,
            "stream_password": session.sandbox.stream_password if session.sandbox else None,
        }
        guard.client.set(f"portal_ready:{session.portal_client_id}", json.dumps(handoff), ex=30)
    elif req.action == "DESTROY":
        guard.revoke_viewer(req.session_id)
        if mgr and session.sandbox:
            mgr.destroy_sandbox(session.sandbox.container_id)
        session.keys.wipe()
        session.status = "DESTROYED"
        del sessions[req.session_id]

    return SignedCommandResponse(
        session_id=req.session_id,
        action=req.action,
        status=session.status,
    )


@app.post("/api/v1/sessions/teleport", response_model=TeleportResponse)
def teleport_session(req: TeleportRequest):
    """Cross-PC Session Teleport: unfreeze container on PC #2 and revoke PC #1."""
    session = sessions.get(req.session_id)
    if not session or session.status == "DESTROYED":
        raise HTTPException(status_code=404, detail="Session not found or already destroyed.")

    signed_payload = {
        "session_id": req.session_id,
        "qr_nonce": req.qr_nonce,
        "seq_id": req.seq_id,
        "cmd_nonce": req.cmd_nonce,
        "timestamp_utc": req.timestamp_utc,
    }
    if not verify_command_signature(session.mobile_ed25519_pub_b64, signed_payload, req.signature_b64):
        raise HTTPException(status_code=401, detail="Invalid Ed25519 teleport signature.")

    ok, reason = guard.verify_and_record_command(
        session_id=req.session_id,
        seq_id=req.seq_id,
        cmd_nonce=req.cmd_nonce,
        timestamp_utc=req.timestamp_utc,
    )
    if not ok:
        raise HTTPException(status_code=409, detail=reason)

    challenge = guard.consume_qr_challenge(req.qr_nonce)
    if not challenge:
        raise HTTPException(status_code=400, detail="Target PC QR expired or already used.")

    mgr = _get_sandbox_mgr()
    if mgr and session.sandbox:
        mgr.unpause_sandbox(session.sandbox.container_id)

    new_viewer_token = guard.set_active_viewer(req.session_id)
    session.status = "ACTIVE"
    session.portal_client_id = challenge["portal_client_id"]

    handoff = {
        "session_id": req.session_id,
        "status": "ACTIVE",
        "viewer_token": new_viewer_token,
        "heartbeat_timeout_seconds": settings.heartbeat_timeout_seconds,
        "stream_url": session.sandbox.stream_url if session.sandbox else None,
        "stream_user": session.sandbox.stream_user if session.sandbox else None,
        "stream_password": session.sandbox.stream_password if session.sandbox else None,
    }
    guard.client.set(f"portal_ready:{session.portal_client_id}", json.dumps(handoff), ex=30)

    return TeleportResponse(
        session_id=req.session_id,
        status="ACTIVE",
        viewer_token=new_viewer_token,
        stream_url=handoff["stream_url"],
        stream_user=handoff["stream_user"],
        stream_password=handoff["stream_password"],
    )


@app.post("/api/v1/sessions/heartbeat", response_model=HeartbeatResponse)
def session_heartbeat(req: HeartbeatRequest):
    session = sessions.get(req.session_id)
    if not session or session.status != "ACTIVE":
        raise HTTPException(status_code=401, detail="Session locked or terminated.")

    alive = guard.refresh_heartbeat(req.session_id, req.viewer_token)
    if not alive:
        raise HTTPException(status_code=401, detail="Viewing token expired or revoked.")

    dropped = guard.client.getdel(f"drop:{req.session_id}")

    return HeartbeatResponse(
        session_id=req.session_id,
        alive=True,
        status=session.status,

        dropped_text=dropped,
    )





class QuickDropRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=2000)

@app.post("/api/v1/sessions/{session_id}/drop")
def session_quick_drop(session_id: str, req: QuickDropRequest):
    session = sessions.get(session_id)
    if not session or session.status != "ACTIVE":
        raise HTTPException(status_code=400, detail="Session is not active.")
    guard.client.setex(f"drop:{session_id}", 60, req.text.strip())
    return {"ok": True}

@app.post("/api/v1/sessions/tab-closed")
def session_tab_closed(req: HeartbeatRequest):
    session = sessions.get(req.session_id)
    if not session or session.status != "ACTIVE":
        return {"status": "IGNORED"}
    current = guard.client.get(f"viewer:{req.session_id}")
    if not current or not secrets.compare_digest(current, req.viewer_token):
        return {"status": "IGNORED"}
    guard.revoke_viewer(req.session_id)
    session.status = "PAUSED"
    cid = getattr(session, "container_id", None)
    if cid:
        try:
            mgr.pause_sandbox(cid)
        except Exception:
            pass
    return {"status": "PAUSED"}

@app.get("/api/v1/sessions/{session_id}/status")
def session_status(session_id: str):
    session = sessions.get(session_id)
    if not session:
        return {"session_id": session_id, "status": "DESTROYED"}
    if session.status == "ACTIVE" and not guard.client.exists(f"viewer:{session_id}"):
        session.status = "PAUSED"
        cid = getattr(session, "container_id", None)
        if cid:
            try:
                mgr.pause_sandbox(cid)
            except Exception:
                pass
    return {"session_id": session_id, "status": session.status}

from pathlib import Path
from fastapi.staticfiles import StaticFiles

_portal_dist = Path(__file__).resolve().parents[2] / "web-portal" / "dist"
if _portal_dist.exists():
    app.mount("/", StaticFiles(directory=str(_portal_dist), html=True), name="web-portal")