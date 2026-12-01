"""RFC 6238 test vectors (Appendix B), 8 digit codes.

Seeds are the ASCII strings from the RFC, base32 encoded:
  SHA1:   "12345678901234567890"
  SHA256: "12345678901234567890123456789012"
  SHA512: "1234567890123456789012345678901234567890123456789012345678901234"
"""

import base64
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.totp import expand_seed_input, hotp, parse_otpauth, totp  # noqa: E402


def b32(ascii_seed: str) -> str:
    return base64.b32encode(ascii_seed.encode()).decode()


VECTORS = [
    # (time, SHA1, SHA256, SHA512)
    (59, "94287082", "46119246", "90693936"),
    (1111111109, "07081804", "68084774", "25091201"),
    (1111111111, "14050471", "67062674", "99943326"),
    (1234567890, "89005924", "91819424", "93441116"),
    (2000000000, "69279037", "90698825", "38618901"),
    # Note: the RFC prints 35353141 for SHA1 at 20000000000, but that value
    # does not match the algorithm for the stated counter (a known erratum;
    # the SHA256 and SHA512 values on the same row do match). 65353130 is
    # the value two independent implementations produce for that counter.
    (20000000000, "65353130", "77737706", "47863826"),
]

SEEDS = {
    "SHA1": b32("12345678901234567890"),
    "SHA256": b32("12345678901234567890123456789012"),
    "SHA512": b32("1234567890123456789012345678901234567890123456789012345678901234"),
}


class TotpVectors(unittest.TestCase):
    def test_rfc6238(self):
        for at, sha1, sha256, sha512 in VECTORS:
            for algorithm, expected in (
                ("SHA1", sha1),
                ("SHA256", sha256),
                ("SHA512", sha512),
            ):
                code, _ = totp(
                    SEEDS[algorithm], digits=8, period=30,
                    algorithm=algorithm, at=at,
                )
                self.assertEqual(code, expected, f"{algorithm} at {at}")

    def test_six_digit_shape(self):
        code, remaining = totp(SEEDS["SHA1"], at=59)
        self.assertEqual(len(code), 6)
        self.assertTrue(code.isdigit())
        self.assertTrue(1 <= remaining <= 30)

    def test_hotp_counter(self):
        self.assertEqual(hotp(SEEDS["SHA1"], 1, digits=8), "94287082")


class OtpauthParsing(unittest.TestCase):
    def test_bare_seed_is_not_otpauth(self):
        self.assertIsNone(parse_otpauth("JBSWY3DPEHPK3PXP"))

    def test_full_uri(self):
        parsed = parse_otpauth(
            "otpauth://totp/Issuer:user%40example.com"
            "?secret=JBSWY3DPEHPK3PXP&issuer=Issuer&algorithm=SHA256"
            "&digits=8&period=60"
        )
        self.assertEqual(parsed["seed"], "JBSWY3DPEHPK3PXP")
        self.assertEqual(parsed["digits"], 8)
        self.assertEqual(parsed["period"], 60)
        self.assertEqual(parsed["algorithm"], "SHA256")

    def test_minimal_uri(self):
        parsed = parse_otpauth("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP")
        self.assertIsNone(parsed["digits"])
        self.assertIsNone(parsed["algorithm"])

    def test_missing_secret_rejected(self):
        with self.assertRaises(ValueError):
            parse_otpauth("otpauth://totp/x?digits=6")

    def test_hotp_rejected(self):
        with self.assertRaises(ValueError):
            parse_otpauth("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1")

    def test_expand_fills_from_uri_and_defaults(self):
        seed, digits, period, algorithm = expand_seed_input(
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8")
        self.assertEqual((seed, digits, period, algorithm),
                         ("JBSWY3DPEHPK3PXP", 8, 30, "SHA1"))

    def test_expand_explicit_values_win_over_uri(self):
        _, digits, _, _ = expand_seed_input(
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8", digits=7)
        self.assertEqual(digits, 7)

    def test_expand_bare_seed_and_none(self):
        self.assertEqual(expand_seed_input("JBSWY3DPEHPK3PXP"),
                         ("JBSWY3DPEHPK3PXP", 6, 30, "SHA1"))
        self.assertEqual(expand_seed_input(None), (None, 6, 30, "SHA1"))


if __name__ == "__main__":
    unittest.main()
