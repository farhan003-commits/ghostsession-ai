import base64
import ctypes
import json
import os
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def b64d(data: str) -> bytes:
    return base64.urlsafe_b64decode(data.encode("ascii"))


def secure_zeroize(buf: bytearray) -> None:
    """Overwrite sensitive key bytes in RAM with zeros (NIST SP 800-88 Rev. 2 CE)."""
    if not isinstance(buf, bytearray) or len(buf) == 0:
        return
    ptr = (ctypes.c_char * len(buf)).from_buffer(buf)
    ctypes.memset(ptr, 0, len(buf))


@dataclass
class EphemeralKeyPair:
    private_key: x25519.X25519PrivateKey
    public_key_b64: str


@dataclass
class DirectionalSessionKeys:
    c2s_key: bytearray  # Client (mobile) -> Server key (32 bytes)
    s2c_key: bytearray  # Server -> Client (mobile) key (32 bytes)

    def wipe(self) -> None:
        secure_zeroize(self.c2s_key)
        secure_zeroize(self.s2c_key)


def generate_x25519_keypair() -> EphemeralKeyPair:
    """Create a fresh ephemeral X25519 keypair for a single 60s QR handshake."""
    priv = x25519.X25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return EphemeralKeyPair(private_key=priv, public_key_b64=b64e(pub_bytes))


def derive_session_keys(
    my_private_key: x25519.X25519PrivateKey,
    peer_public_key_b64: str,
    pairing_nonce: str,
) -> DirectionalSessionKeys:
    """Run X25519 ECDH + HKDF-SHA256 to derive directional AES-256 keys."""
    peer_pub_bytes = b64d(peer_public_key_b64)
    if len(peer_pub_bytes) != 32:
        raise ValueError("Invalid X25519 public key length.")

    peer_pub = x25519.X25519PublicKey.from_public_bytes(peer_pub_bytes)
    shared_secret = bytearray(my_private_key.exchange(peer_pub))

    try:
        salt = pairing_nonce.encode("utf-8")
        c2s = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"ghostsession-v2-c2s",
        ).derive(bytes(shared_secret))

        s2c = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"ghostsession-v2-s2c",
        ).derive(bytes(shared_secret))
    finally:
        secure_zeroize(shared_secret)

    return DirectionalSessionKeys(c2s_key=bytearray(c2s), s2c_key=bytearray(s2c))


def encrypt_aes_gcm(key: bytes | bytearray, plaintext: bytes, aad: bytes = b"") -> dict[str, str]:
    """Authenticated encryption with AES-256-GCM and a fresh 96-bit random nonce."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key.")
    nonce = os.urandom(12)
    ciphertext = AESGCM(bytes(key)).encrypt(nonce, plaintext, aad or None)
    return {"nonce": b64e(nonce), "ciphertext": b64e(ciphertext)}


def decrypt_aes_gcm(
    key: bytes | bytearray,
    nonce_b64: str,
    ciphertext_b64: str,
    aad: bytes = b"",
) -> bytes:
    """Decrypt and authenticate AES-256-GCM payload; raises ValueError if tampered."""
    if len(key) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key.")
    try:
        return AESGCM(bytes(key)).decrypt(
            b64d(nonce_b64),
            b64d(ciphertext_b64),
            aad or None,
        )
    except InvalidTag as exc:
        raise ValueError("Decryption failed: payload tampered or wrong key.") from exc


def canonical_command_bytes(payload: dict[str, Any]) -> bytes:
    """Deterministic JSON encoding so signatures cannot be bypassed by key reordering."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def generate_ed25519_keypair() -> tuple[ed25519.Ed25519PrivateKey, str]:
    """Helper for tests/mobile simulation: creates Ed25519 signing keypair."""
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, b64e(pub_bytes)


def sign_command(private_key: ed25519.Ed25519PrivateKey, payload: dict[str, Any]) -> str:
    """Sign a canonical command payload using Ed25519."""
    sig = private_key.sign(canonical_command_bytes(payload))
    return b64e(sig)


def verify_command_signature(
    public_key_b64: str,
    payload: dict[str, Any],
    signature_b64: str,
) -> bool:
    """Verify Ed25519 signature over canonical command payload."""
    try:
        pub_bytes = b64d(public_key_b64)
        if len(pub_bytes) != 32:
            return False
        pub = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(b64d(signature_b64), canonical_command_bytes(payload))
        return True
    except (InvalidSignature, ValueError):
        return False