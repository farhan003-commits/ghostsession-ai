import time
import uuid

from fastapi.testclient import TestClient

from app.crypto.engine import (
    generate_ed25519_keypair,
    generate_x25519_keypair,
    sign_command,
)
from app.main import app

client = TestClient(app)


def test_security_headers_and_zero_cache_enforced():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert "no-store" in resp.headers.get("cache-control", "")
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert "default-src 'none'" in resp.headers.get("content-security-policy", "")


def test_parameter_pollution_extra_fields_rejected():
    resp = client.post(
        "/api/v1/qr/create",
        json={"portal_client_id": "lab-pc-01", "is_admin": True},
    )
    assert resp.status_code == 422


def test_full_cryptographic_session_lifecycle_and_attack_blocks():
    # 1. Lab PC creates 60s QR challenge
    qr_resp = client.post("/api/v1/qr/create", json={"portal_client_id": "lab-pc-07"})
    assert qr_resp.status_code == 200
    qr_data = qr_resp.json()

    # 2. Mobile scans QR with ephemeral X25519 + hardware Ed25519 keys
    mobile_x25519 = generate_x25519_keypair()
    mobile_ed_priv, mobile_ed_pub = generate_ed25519_keypair()
    attacker_ed_priv, _ = generate_ed25519_keypair()
    device_id = f"tecno-{uuid.uuid4().hex[:8]}"

    pair_payload = {
        "nonce": qr_data["nonce"],
        "mobile_x25519_pub_b64": mobile_x25519.public_key_b64,
        "mobile_ed25519_pub_b64": mobile_ed_pub,
        "device_id": device_id,
    }
    pair_resp = client.post("/api/v1/qr/pair", json=pair_payload)
    assert pair_resp.status_code == 200
    session_id = pair_resp.json()["session_id"]
    viewer_token = pair_resp.json()["viewer_token"]

    # 3. Attacker tries to double-scan same QR -> blocked (400)
    replay_qr = client.post("/api/v1/qr/pair", json=pair_payload)
    assert replay_qr.status_code == 400

    # 4. Lab PC heartbeat succeeds while ACTIVE
    hb_ok = client.post(
        "/api/v1/sessions/heartbeat",
        json={"session_id": session_id, "viewer_token": viewer_token},
    )
    assert hb_ok.status_code == 200

    # 5. Attacker sends forged DESTROY command -> blocked (401)
    now = int(time.time())
    forged_body = {
        "session_id": session_id,
        "action": "DESTROY",
        "seq_id": 1,
        "nonce": "forged-nonce-001",
        "timestamp_utc": now,
    }
    forged_sig = sign_command(attacker_ed_priv, forged_body)
    forged_resp = client.post(
        "/api/v1/sessions/command",
        json={**forged_body, "signature_b64": forged_sig},
    )
    assert forged_resp.status_code == 401

    # 6. Legitimate mobile sends signed PAUSE -> revokes Lab PC immediately
    pause_body = {
        "session_id": session_id,
        "action": "PAUSE",
        "seq_id": 1,
        "nonce": "pause-nonce-001",
        "timestamp_utc": now,
    }
    pause_sig = sign_command(mobile_ed_priv, pause_body)
    pause_resp = client.post(
        "/api/v1/sessions/command",
        json={**pause_body, "signature_b64": pause_sig},
    )
    assert pause_resp.status_code == 200
    assert pause_resp.json()["status"] == "PAUSED"

    # Lab PC heartbeat must now fail immediately (401)
    hb_revoked = client.post(
        "/api/v1/sessions/heartbeat",
        json={"session_id": session_id, "viewer_token": viewer_token},
    )
    assert hb_revoked.status_code == 401

    # 7. Attacker replays the exact valid PAUSE packet -> blocked (409)
    replay_cmd = client.post(
        "/api/v1/sessions/command",
        json={**pause_body, "signature_b64": pause_sig},
    )
    assert replay_cmd.status_code == 409

    # 8. Legitimate mobile sends signed DESTROY (seq_id=2) -> permanent wipe
    destroy_body = {
        "session_id": session_id,
        "action": "DESTROY",
        "seq_id": 2,
        "nonce": "destroy-nonce-002",
        "timestamp_utc": now,
    }
    destroy_sig = sign_command(mobile_ed_priv, destroy_body)
    destroy_resp = client.post(
        "/api/v1/sessions/command",
        json={**destroy_body, "signature_b64": destroy_sig},
    )
    assert destroy_resp.status_code == 200
    assert destroy_resp.json()["status"] == "DESTROYED"

    # Session is permanently gone (404)
    after_destroy = client.post(
        "/api/v1/sessions/command",
        json={**destroy_body, "signature_b64": destroy_sig},
    )
    assert after_destroy.status_code == 404