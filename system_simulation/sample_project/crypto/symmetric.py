"""Symmetric crypto only. NOT quantum-vulnerable: must produce zero findings."""
import hashlib
import hmac

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def new_message_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def new_file_key() -> bytes:
    return Fernet.generate_key()


def sign_message(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()
