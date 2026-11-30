import time
import uuid

from app.services.redis_guard import RedisSecurityGuard


def test_qr_challenge_is_strictly_single_use():
    guard = RedisSecurityGuard()
    assert guard.ping() is True

    challenge = guard.create_qr_challenge(portal_client_id="lab-pc-01")
    first_scan = guard.consume_qr_challenge(challenge["nonce"])
    second_scan = guard.consume_qr_challenge(challenge["nonce"])

    assert first_scan is not None
    assert first_scan["portal_client_id"] == "lab-pc-01"
    assert second_scan is None  # Replay blocked!


def test_command_replay_and_expired_timestamp_blocked():
    guard = RedisSecurityGuard()
    sess_id = f"sess-{uuid.uuid4().hex[:8]}"
    now = int(time.time())

    # 1. Legitimate first command passes
    ok, _ = guard.verify_and_record_command(sess_id, seq_id=1, cmd_nonce="n1", timestamp_utc=now)
    assert ok is True

    # 2. Exact nonce replay blocked
    ok, reason = guard.verify_and_record_command(sess_id, seq_id=2, cmd_nonce="n1", timestamp_utc=now)
    assert ok is False
    assert "nonce" in reason.lower()

    # 3. Non-increasing seq_id blocked
    ok, reason = guard.verify_and_record_command(sess_id, seq_id=1, cmd_nonce="n2", timestamp_utc=now)
    assert ok is False
    assert "seq_id" in reason.lower()

    # 4. Expired timestamp (>30s old) blocked
    ok, reason = guard.verify_and_record_command(sess_id, seq_id=2, cmd_nonce="n3", timestamp_utc=now - 120)
    assert ok is False
    assert "timestamp" in reason.lower()

    # 5. Next valid monotonic command passes
    ok, _ = guard.verify_and_record_command(sess_id, seq_id=2, cmd_nonce="n4", timestamp_utc=now)
    assert ok is True


def test_single_active_viewer_lock_revokes_previous_pc():
    guard = RedisSecurityGuard()
    sess_id = f"sess-{uuid.uuid4().hex[:8]}"

    token_pc1 = guard.set_active_viewer(sess_id)
    assert guard.refresh_heartbeat(sess_id, token_pc1) is True

    # User teleports to PC #2 -> PC #1 must be revoked immediately
    token_pc2 = guard.set_active_viewer(sess_id)
    assert guard.refresh_heartbeat(sess_id, token_pc1) is False
    assert guard.refresh_heartbeat(sess_id, token_pc2) is True


def test_rate_limiter_blocks_flood():
    guard = RedisSecurityGuard()
    attacker_ip = f"test-ip-{uuid.uuid4().hex[:8]}"

    assert guard.check_rate_limit(attacker_ip, limit=3, window_sec=30) is True
    assert guard.check_rate_limit(attacker_ip, limit=3, window_sec=30) is True
    assert guard.check_rate_limit(attacker_ip, limit=3, window_sec=30) is True
    assert guard.check_rate_limit(attacker_ip, limit=3, window_sec=30) is False  # Blocked!