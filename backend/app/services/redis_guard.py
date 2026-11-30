import json
import secrets
import time
from typing import Any

import redis
from cryptography.hazmat.primitives import serialization

from app.core.config import get_settings
from app.crypto.engine import b64d, b64e, generate_x25519_keypair


class RedisSecurityGuard:
    """Handles rate limiting, single-use QR nonces, anti-replay, and viewer locks."""

    def __init__(self, redis_url: str | None = None) -> None:
        settings = get_settings()
        self.settings = settings
        self.client = redis.from_url(
            redis_url or settings.redis_url,
            decode_responses=True,
            socket_connect_timeout=3,
            socket_timeout=3,
        )

    def ping(self) -> bool:
        return bool(self.client.ping())

    # 1. Anti-Brute-Force / DoS Rate Limiter
    def check_rate_limit(self, identifier: str, limit: int | None = None, window_sec: int = 60) -> bool:
        max_req = limit or self.settings.rate_limit_per_minute
        key = f"rl:{identifier}"
        pipe = self.client.pipeline()
        pipe.incr(key)
        pipe.expire(key, window_sec, nx=True)
        count, _ = pipe.execute()
        return int(count) <= max_req

    # 2. 60-Second Single-Use Cryptographic QR Pairing
    def create_qr_challenge(self, portal_client_id: str) -> dict[str, Any]:
        nonce = secrets.token_urlsafe(24)
        kp = generate_x25519_keypair()
        priv_raw = kp.private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        ttl = self.settings.qr_ttl_seconds
        record = {
            "portal_client_id": portal_client_id,
            "server_priv_b64": b64e(priv_raw),
            "server_pub_b64": kp.public_key_b64,
            "created_at": int(time.time()),
        }
        self.client.set(f"qr:{nonce}", json.dumps(record), ex=ttl)
        return {
            "nonce": nonce,
            "server_pub_b64": kp.public_key_b64,
            "expires_in": ttl,
        }

    def consume_qr_challenge(self, nonce: str) -> dict[str, Any] | None:
        """Atomically fetch and delete the QR challenge so it can NEVER be used twice."""
        raw = self.client.getdel(f"qr:{nonce}")
        if not raw:
            return None
        return json.loads(raw)

    # 3. Anti-Replay Guard (Timestamp Window + Unique Nonce + Monotonic seq_id)
    def verify_and_record_command(
        self,
        session_id: str,
        seq_id: int,
        cmd_nonce: str,
        timestamp_utc: int,
    ) -> tuple[bool, str]:
        now = int(time.time())
        window = self.settings.command_timestamp_window_seconds
        if abs(now - timestamp_utc) > window:
            return False, "Timestamp outside allowed UTC replay window."

        # Atomic single-use nonce check
        nonce_key = f"cmd_nonce:{session_id}:{cmd_nonce}"
        if not self.client.set(nonce_key, "1", nx=True, ex=window * 4):
            return False, "Replay detected: command nonce already used."

        # Strictly monotonic seq_id check
        seq_key = f"cmd_seq:{session_id}"
        last_seq_raw = self.client.get(seq_key)
        last_seq = int(last_seq_raw) if last_seq_raw is not None else 0
        if seq_id <= last_seq:
            return False, f"Replay detected: seq_id {seq_id} must be > {last_seq}."

        self.client.set(seq_key, str(seq_id), ex=86400)
        return True, "OK"

    # 4. Single-Active-Viewer Lock & Fail-Safe Heartbeat
    def set_active_viewer(self, session_id: str) -> str:
        """Issue a fresh RAM-only viewing token; immediately revokes any previous PC."""
        viewer_token = secrets.token_urlsafe(32)
        ttl = self.settings.heartbeat_timeout_seconds
        self.client.set(f"viewer:{session_id}", viewer_token, ex=ttl)
        return viewer_token

    def refresh_heartbeat(self, session_id: str, viewer_token: str) -> bool:
        """Extend viewer token TTL only if this PC still holds the Single-Active-Viewer Lock."""
        key = f"viewer:{session_id}"
        current = self.client.get(key)
        if not current or not secrets.compare_digest(current, viewer_token):
            return False
        self.client.expire(key, self.settings.heartbeat_timeout_seconds)
        return True

    def revoke_viewer(self, session_id: str) -> None:
        self.client.delete(f"viewer:{session_id}")