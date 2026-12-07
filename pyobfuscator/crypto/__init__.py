# -*- coding: utf-8 -*-
"""Cryptographic primitives and machine identifiers for Skjol."""

import hashlib
import os
import platform
import subprocess
import sys
import uuid
from typing import Any, List, Optional

from ..constants import CryptoConstants

AESGCM: Any
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
except ImportError:
    AESGCM = None
    HAS_CRYPTOGRAPHY = False
else:
    AESGCM = _AESGCM
    HAS_CRYPTOGRAPHY = True


class CryptoEngine:
    """AES-256-GCM with random salts/nonces and PBKDF2-HMAC-SHA256."""

    SALT_SIZE = CryptoConstants.SALT_SIZE
    NONCE_SIZE = CryptoConstants.NONCE_SIZE
    KEY_SIZE = CryptoConstants.KEY_SIZE
    ITERATIONS = CryptoConstants.PBKDF2_ITERATIONS
    AUTH_TAG_SIZE = CryptoConstants.AUTH_TAG_SIZE
    ENVELOPE_OVERHEAD = SALT_SIZE + NONCE_SIZE + AUTH_TAG_SIZE

    def __init__(self, key: bytes):
        if not isinstance(key, bytes) or len(key) != self.KEY_SIZE:
            raise ValueError("Encryption key must be exactly 32 bytes")
        if not HAS_CRYPTOGRAPHY:
            raise RuntimeError(
                "Encrypted protection requires the 'cryptography' package; "
                "the custom cipher fallback has been removed"
            )
        self.master_key = key

    def _derive_key(self, salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256",
            self.master_key,
            salt,
            self.ITERATIONS,
            dklen=self.KEY_SIZE,
        )

    def encrypt(self, data: bytes, associated_data: Optional[bytes] = None) -> bytes:
        salt = os.urandom(self.SALT_SIZE)
        nonce = os.urandom(self.NONCE_SIZE)
        key = self._derive_key(salt)
        ciphertext = AESGCM(key).encrypt(nonce, data, associated_data)
        return salt + nonce + ciphertext

    def decrypt(self, data: bytes, associated_data: Optional[bytes] = None) -> bytes:
        if not isinstance(data, bytes) or len(data) < self.ENVELOPE_OVERHEAD:
            raise ValueError("Encrypted payload is truncated")
        salt = data[: self.SALT_SIZE]
        nonce = data[self.SALT_SIZE : self.SALT_SIZE + self.NONCE_SIZE]
        ciphertext = data[self.SALT_SIZE + self.NONCE_SIZE :]
        key = self._derive_key(salt)
        return AESGCM(key).decrypt(nonce, ciphertext, associated_data)


def get_machine_id() -> str:
    """Return a stable, truncated SHA-256 identifier for local policy checks."""
    machine_info: List[str] = [
        platform.node(),
        platform.machine(),
        platform.processor(),
    ]

    try:
        mac = uuid.getnode()
        if not mac & (1 << 40):
            machine_info.append(str(mac))
    except (SystemExit, KeyboardInterrupt):
        raise
    except Exception:
        pass

    if sys.platform == "win32":
        try:
            result = subprocess.run(
                ["wmic", "diskdrive", "get", "serialnumber"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.returncode == 0:
                lines = [
                    line.strip()
                    for line in result.stdout.split("\n")
                    if line.strip() and line.strip() != "SerialNumber"
                ]
                if lines:
                    machine_info.append(lines[0])
        except (SystemExit, KeyboardInterrupt):
            raise
        except Exception:
            pass

    combined = "|".join(machine_info)
    return hashlib.sha256(combined.encode()).hexdigest()[:32]


from .whitebox import WhiteBoxAES, WhiteBoxEngine
