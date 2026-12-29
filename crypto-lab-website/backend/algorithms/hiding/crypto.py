"""Password-based authenticated encryption for hidden payloads (AES-256-GCM + scrypt)."""

import os
from typing import Tuple
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt
from .errors import StegoAuthError

SALT_LEN = 16
NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32
SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1


def _derive_key(password: str, salt: bytes) -> bytes:
    return scrypt(password.encode("utf-8"), salt, key_len=KEY_LEN, N=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)


def encrypt_body(plaintext: bytes, password: str) -> Tuple[bytes, bytes, bytes, bytes]:
    """Encrypt body bytes with AES-256-GCM using a fresh random salt and nonce."""
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = _derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return salt, nonce, ciphertext, tag


def decrypt_body(
    ciphertext: bytes,
    password: str,
    salt: bytes,
    nonce: bytes,
    tag: bytes,
) -> bytes:
    """Decrypt and verify body bytes with AES-256-GCM; raise one clear error on failure."""
    if not password:
        raise StegoAuthError("Wrong password or corrupted/tampered hidden data.")
    try:
        key = _derive_key(password, salt)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
        return cipher.decrypt_and_verify(ciphertext, tag)
    except Exception as exc:
        raise StegoAuthError("Wrong password or corrupted/tampered hidden data.") from exc
