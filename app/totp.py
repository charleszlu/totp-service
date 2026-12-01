"""TOTP generation (RFC 4226 / RFC 6238) using only the Python standard library."""

import base64
import hashlib
import hmac
import struct
import time
from urllib.parse import parse_qs, urlparse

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


def parse_otpauth(value: str) -> dict | None:
    """Parse an otpauth:// URI, the format Bitwarden and authenticator
    apps store TOTP secrets in, e.g.
    otpauth://totp/Issuer:user?secret=JBSWY3DPEHPK3PXP&digits=6&period=30

    Returns None when the value is not an otpauth URI. Otherwise returns
    {"seed", "digits", "period", "algorithm"} with None for any parameter
    the URI does not carry. Raises ValueError for a malformed URI, a
    counter based (hotp) URI, or a missing secret.
    """
    text = value.strip()
    if not text.lower().startswith("otpauth://"):
        return None
    parts = urlparse(text)
    kind = parts.netloc.lower()
    if kind == "hotp":
        raise ValueError("otpauth URI is counter based (hotp); only totp is supported")
    if kind != "totp":
        raise ValueError(f"unsupported otpauth type: {kind or 'missing'}")
    params = parse_qs(parts.query)

    def first(name):
        values = params.get(name)
        return values[0] if values else None

    secret = first("secret")
    if not secret:
        raise ValueError("otpauth URI has no secret parameter")
    parsed = {"seed": secret, "digits": None, "period": None, "algorithm": None}
    for name in ("digits", "period"):
        raw = first(name)
        if raw is not None:
            try:
                parsed[name] = int(raw)
            except ValueError:
                raise ValueError(f"otpauth URI has a non-numeric {name}: {raw!r}")
    algorithm = first("algorithm")
    if algorithm is not None:
        parsed["algorithm"] = algorithm.upper()
    return parsed


def expand_seed_input(seed, digits=None, period=None, algorithm=None):
    """Resolve a supplied seed into concrete (seed, digits, period,
    algorithm) values. The seed may be a bare base32 seed or a full
    otpauth:// URI; URI parameters fill any value not given explicitly,
    and the usual defaults (6 digits, 30 seconds, SHA1) fill the rest.
    A seed of None stays None (a seedless placeholder entry)."""
    parsed = parse_otpauth(seed) if seed else None
    if parsed is not None:
        seed = parsed["seed"]
        if digits is None:
            digits = parsed["digits"]
        if period is None:
            period = parsed["period"]
        if algorithm is None:
            algorithm = parsed["algorithm"]
    return (
        seed,
        6 if digits is None else digits,
        30 if period is None else period,
        "SHA1" if algorithm is None else algorithm,
    )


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
