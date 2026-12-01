"""TOTP generation (RFC 4226 / RFC 6238) using only the Python standard library."""

import base64
import hashlib
import hmac
import struct
import time

ALGORITHMS = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


def normalize_seed(seed: str) -> str:
    """Return a canonical base32 seed: uppercase, no spaces or hyphens."""
    cleaned = "".join(seed.split()).replace("-", "").upper()
    if not cleaned:
        raise ValueError("seed is empty")
    # Validate by decoding; raises binascii.Error on bad input.
    decode_seed(cleaned)
    return cleaned


def decode_seed(seed: str) -> bytes:
    cleaned = "".join(seed.split()).replace("-", "").upper()
    padding = "=" * ((8 - len(cleaned) % 8) % 8)
    return base64.b32decode(cleaned + padding)


def hotp(seed: str, counter: int, digits: int = 6, algorithm: str = "SHA1") -> str:
    digestmod = ALGORITHMS[algorithm.upper()]
    key = decode_seed(seed)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, digestmod).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10**digits)).zfill(digits)


def totp(
    seed: str,
    digits: int = 6,
    period: int = 30,
    algorithm: str = "SHA1",
    at: float | None = None,
) -> tuple[str, int]:
    """Return (code, seconds remaining in the current period)."""
    now = time.time() if at is None else at
    counter = int(now // period)
    code = hotp(seed, counter, digits=digits, algorithm=algorithm)
    remaining = int(period - (now % period))
    return code, remaining
