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

_MERSENNE_61 = (1 << 61) - 1
_MERSENNE_127 = (1 << 127) - 1


# Populated phase by phase.  P0 deliberately contains no cryptographic vector:
# the only P0 tests are the AST rule-checker tests.  P1 adds the number-theory
# cases from AGENTS.md section 5.
VECTORS: tuple[Vector, ...] = (
    Vector(
        id="V1-NT-EGCD-240-46",
        module="numtheory",
        source="AGENTS.md section 5; elementary extended-Euclid identity",
        description="egcd(240,46) = (2,-9,47), with 240*(-9)+46*47 = 2",
        payload={"a": 240, "b": 46, "g": 2, "x": -9, "y": 47},
    ),
    Vector(
        id="V1-NT-MODINV-3-11",
        module="numtheory",
        source="AGENTS.md section 5; elementary modular inverse",
        description="modinv(3,11) = 4 because 3*4 = 12 = 1 (mod 11)",
        payload={"a": 3, "m": 11, "expected": 4},
    ),
    Vector(
        id="V1-NT-MODEXP-4-13-497",
        module="numtheory",
        source="AGENTS.md section 5; square-and-multiply example",
        description="modexp(4,13,497) = 445",
        payload={"base": 4, "exp": 13, "mod": 497, "expected": 445},
    ),
    Vector(
        id="V1-NT-CRT-2-3-2",
        module="numtheory",
        source="AGENTS.md section 5; classic CRT example",
        description="CRT residues (2,3,2) modulo (3,5,7) = 23",
        payload={
            "residues": (2, 3, 2),
            "moduli": (3, 5, 7),
            "expected": 23,
        },
    ),
    Vector(
        id="V1-NT-PRIMES",
        module="numtheory",
        source="AGENTS.md section 5; known primes and Mersenne primes",
        description="small primes and the Mersenne primes 2^61-1 and 2^127-1",
        payload={
            "values": (
                2,
                3,
                5,
                7,
                11,
                13,
                17,
                19,
                23,
                29,
                31,
                37,
                41,
                43,
                47,
                _MERSENNE_61,
                _MERSENNE_127,
            )
        },
    ),
    Vector(
        id="V1-NT-COMPOSITES",
        module="numtheory",
        source="AGENTS.md section 5; composites and edge values",
        description="non-prime edge values and small composites",
        payload={
            "values": (
                -5,
                0,
                1,
                4,
                6,
                8,
                9,
                10,
                12,
                14,
                15,
                16,
                18,
                20,
                21,
                22,
                24,
                25,
                26,
                27,
                28,
                30,
                32,
                33,
                34,
                35,
                36,
                38,
                39,
                40,
                42,
                44,
                45,
                46,
                48,
                49,
                50,
                51,
                52,
                54,
                55,
                56,
                57,
                58,
                60,
                62,
                63,
                64,
                65,
                66,
                68,
                69,
                70,
                72,
                74,
                75,
                76,
                77,
                78,
                80,
                81,
                82,
                84,
                85,
                86,
                87,
                88,
                90,
                91,
                92,
                93,
                94,
                95,
                96,
                98,
                99,
                100,
            )
        },
    ),
    Vector(
        id="V1-NT-CARMICHAEL",
        module="numtheory",
        source="AGENTS.md section 5; known Carmichael numbers",
        description="Carmichael numbers must be rejected by Miller-Rabin",
        payload={"values": (561, 1105, 1729, 2465, 41041, 62745, 63973)},
    ),
    Vector(
        id="V1-NT-STRONG-PSEUDOPRIMES",
        module="numtheory",
        source="AGENTS.md section 5; strong pseudoprimes to base 2",
        description="strong pseudoprimes must be rejected by random-base Miller-Rabin",
        payload={
            "values": (
                2047,
                3277,
                4033,
                4681,
                8321,
                15841,
                29341,
                42799,
                49141,
                52633,
                65281,
                74665,
                80581,
                85489,
                88357,
                90751,
            )
        },
    ),
)
