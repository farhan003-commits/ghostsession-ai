import pytest

from app.crypto.engine import (
    decrypt_aes_gcm,
    derive_session_keys,
    encrypt_aes_gcm,
    generate_ed25519_keypair,
    generate_x25519_keypair,
    sign_command,
    verify_command_signature,
)


def test_x25519_handshake_derives_matching_directional_keys():
    server_kp = generate_x25519_keypair()
    mobile_kp = generate_x25519_keypair()
    nonce = "qr-nonce-abc123"

    server_keys = derive_session_keys(server_kp.private_key, mobile_kp.public_key_b64, nonce)
    mobile_keys = derive_session_keys(mobile_kp.private_key, server_kp.public_key_b64, nonce)

    assert server_keys.c2s_key == mobile_keys.c2s_key
    assert server_keys.s2c_key == mobile_keys.s2c_key
    assert server_keys.c2s_key != server_keys.s2c_key

    # Different QR nonce must produce completely different keys
    other_keys = derive_session_keys(server_kp.private_key, mobile_kp.public_key_b64, "different-nonce")
    assert other_keys.c2s_key != server_keys.c2s_key


def test_aes_gcm_blocks_tampering_and_wrong_session_aad():
    key = bytes(range(32))
    aad = b"session-001"
    enc = encrypt_aes_gcm(key, b"sensitive-session-meta", aad=aad)

    # Legitimate decrypt works
    assert decrypt_aes_gcm(key, enc["nonce"], enc["ciphertext"], aad=aad) == b"sensitive-session-meta"

    # Cross-session AAD mismatch must fail
    with pytest.raises(ValueError):
        decrypt_aes_gcm(key, enc["nonce"], enc["ciphertext"], aad=b"session-999")

    # Tampered ciphertext must fail
    bad_ct = enc["ciphertext"][:-2] + ("AA" if not enc["ciphertext"].endswith("AA") else "BB")
    with pytest.raises(ValueError):
        decrypt_aes_gcm(key, enc["nonce"], bad_ct, aad=aad)


def test_ed25519_command_signature_and_tamper_rejection():
    priv, pub_b64 = generate_ed25519_keypair()
    attacker_priv, _ = generate_ed25519_keypair()

    payload = {
        "session_id": "sess_101",
        "action": "DESTROY",
        "seq_id": 1,
        "nonce": "cmd-nonce-1",
        "timestamp_utc": 1795970000,
    }
    sig = sign_command(priv, payload)

    assert verify_command_signature(pub_b64, payload, sig) is True

    # Attacker alters action
    tampered = dict(payload, action="PAUSE")
    assert verify_command_signature(pub_b64, tampered, sig) is False

    # Attacker signs with wrong key
    forged_sig = sign_command(attacker_priv, payload)
    assert verify_command_signature(pub_b64, payload, forged_sig) is False


def test_key_zeroization_wipes_ram_buffers():
    server_kp = generate_x25519_keypair()
    mobile_kp = generate_x25519_keypair()
    keys = derive_session_keys(server_kp.private_key, mobile_kp.public_key_b64, "nonce-wipe")

    assert any(b != 0 for b in keys.c2s_key)
    keys.wipe()
    assert keys.c2s_key == bytearray(32)
    assert keys.s2c_key == bytearray(32)