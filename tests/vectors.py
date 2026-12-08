"""Official test vectors and their sources.

This module is data only.  Each phase appends its vectors here before the
implementation exists, so the tests are written first (TDD).

Every vector entry must carry:

* a stable ``id`` used in the test node id and in ``docs/TEST_RESULTS.md``;
* the module it validates;
* the official document and section;
* a short description;
* the exact inputs/expected values.

Never change a vector to make a test pass.  If a transcription is wrong,
re-extract it from the official source, compare with a reference
implementation, and record the correction in ``docs/TEST_RESULTS.md``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass


@dataclass(frozen=True)
class Vector:
    """One official test vector."""

    id: str
    module: str
    source: str
    description: str
    payload: Mapping[str, object]


# Official documents used by the project.  The tests and the generated test
# report cite these keys.
SOURCES: dict[str, str] = {
    "FIPS-197": (
        "NIST FIPS 197, Advanced Encryption Standard (AES), "
        "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf"
    ),
    "SP-800-38A": (
        "NIST SP 800-38A, Recommendation for Block Cipher Modes of Operation, "
        "https://nvlpubs.nist.gov/nistpubs/Legacy/SP/"
        "nistspecialpublication800-38a.pdf"
    ),
    "FIPS-180-4": (
        "NIST FIPS 180-4, Secure Hash Standard (SHS), "
        "https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf"
    ),
    "RFC-2104": "RFC 2104, HMAC: Keyed-Hashing for Message Authentication, https://www.rfc-editor.org/rfc/rfc2104",
    "RFC-4231": "RFC 4231, Identifiers and Test Vectors for HMAC-SHA-2, https://www.rfc-editor.org/rfc/rfc4231",
    "RFC-8017": "RFC 8017, PKCS #1: RSA Cryptography Specifications Version 2.2, https://www.rfc-editor.org/rfc/rfc8017",
    "RFC-5652": "RFC 5652, Cryptographic Message Syntax (CMS), PKCS #7 padding, https://www.rfc-editor.org/rfc/rfc5652",
    "NIST-CAVP": (
        "NIST Cryptographic Algorithm Validation Program test vectors, "
        "https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program"
    ),
}

# Populated phase by phase.  P0 deliberately contains no cryptographic vector:
# the only P0 tests are the AST rule-checker tests.
VECTORS: tuple[Vector, ...] = ()
