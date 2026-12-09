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
    # -- P2: GF(2^8) and AES-128 ----------------------------------------
    Vector(
        id="V1-GF-MUL-57-83",
        module="gf256",
        source="FIPS 197 Section 4.2.1, example {57}*{83}={c1}",
        description="gf_mul(0x57, 0x83) = 0xc1",
        payload={"a": 0x57, "b": 0x83, "expected": 0xC1},
    ),
    Vector(
        id="V1-GF-MUL-57-13",
        module="gf256",
        source="FIPS 197 Section 4.2.1, example {57}*{13}={fe}",
        description="gf_mul(0x57, 0x13) = 0xfe",
        payload={"a": 0x57, "b": 0x13, "expected": 0xFE},
    ),
    Vector(
        id="V1-GF-INV",
        module="gf256",
        source="FIPS 197 Section 4.2 and Figure 7 (inverse used by the S-box)",
        description="gf_inv(0)=0, gf_inv(1)=1, gf_inv(2)=0x8d, gf_inv(0x53)=0xca",
        payload={
            "values": (
                (0x00, 0x00),
                (0x01, 0x01),
                (0x02, 0x8D),
                (0x53, 0xCA),
            )
        },
    ),
    Vector(
        id="V1-AES-SBOX",
        module="aes",
        source="FIPS 197 Figure 7 (S-box)",
        description="S-box sanity anchors S[00]=63, S[01]=7c, S[53]=ed, S[ff]=16",
        payload={"values": {0x00: 0x63, 0x01: 0x7C, 0x53: 0xED, 0xFF: 0x16}},
    ),
    Vector(
        id="V1-AES-APP-B",
        module="aes",
        source="FIPS 197 Appendix B (AES-128 cipher example)",
        description="encrypt 3243f6a8...0734 under 2b7e1516...4f3c",
        payload={
            "key": "2b7e151628aed2a6abf7158809cf4f3c",
            "plaintext": "3243f6a8885a308d313198a2e0370734",
            "ciphertext": "3925841d02dc09fbdc118597196a0b32",
        },
    ),
    Vector(
        id="V1-AES-APP-C1",
        module="aes",
        source="FIPS 197 Appendix C.1 (AES-128 cipher example)",
        description="encrypt 00112233...eeff under 00010203...0e0f",
        payload={
            "key": "000102030405060708090a0b0c0d0e0f",
            "plaintext": "00112233445566778899aabbccddeeff",
            "ciphertext": "69c4e0d86a7b0430d8cdb78070b4c55a",
        },
    ),
    Vector(
        id="V1-AES-EXPAND-A1",
        module="aes",
        source="FIPS 197 Appendix A.1 (AES-128 key expansion)",
        description=(
            "11 round keys; words 40..43 are "
            "d014f9a8 c9ee2589 e13f0cc8 b6630ca6"
        ),
        payload={
            "key": "2b7e151628aed2a6abf7158809cf4f3c",
            "round_keys": (
                "2b7e151628aed2a6abf7158809cf4f3c",
                "a0fafe1788542cb123a339392a6c7605",
                "f2c295f27a96b9435935807a7359f67f",
                "3d80477d4716fe3e1e237e446d7a883b",
                "ef44a541a8525b7fb671253bdb0bad00",
                "d4d1c6f87c839d87caf2b8bc11f915bc",
                "6d88a37a110b3efddbf98641ca0093fd",
                "4e54f70e5f5fc9f384a64fb24ea6dc4f",
                "ead27321b58dbad2312bf5607f8d292f",
                "ac7766f319fadc2128d12941575c006e",
                "d014f9a8c9ee2589e13f0cc8b6630ca6",
            ),
        },
    ),
    # -- P3: modes of operation ------------------------------------------
    Vector(
        id="V1-CBC-SP800-38A-F2",
        module="modes",
        source="NIST SP 800-38A Appendix F.2.1/F.2.2 (CBC-AES128)",
        description="four-block CBC-AES128 encrypt/decrypt vector with no padding",
        payload={
            "key": "2b7e151628aed2a6abf7158809cf4f3c",
            "iv": "000102030405060708090a0b0c0d0e0f",
            "plaintext": (
                "6bc1bee22e409f96e93d7e117393172a"
                "ae2d8a571e03ac9c9eb76fac45af8e51"
                "30c81c46a35ce411e5fbc1191a0a52ef"
                "f69f2445df4f9b17ad2b417be66c3710"
            ),
            "ciphertext": (
                "7649abac8119b246cee98e9b12e9197d"
                "5086cb9b507219ee95db113a917678b2"
                "73bed6b8e3c1743b7116e69e22229516"
                "3ff1caa1681fac09120eca307586e1a7"
            ),
        },
    ),
    Vector(
        id="V1-CTR-SP800-38A-F5",
        module="modes",
        source="NIST SP 800-38A Appendix F.5.1/F.5.2 (CTR-AES128)",
        description="four-block CTR-AES128 encrypt/decrypt vector",
        payload={
            "key": "2b7e151628aed2a6abf7158809cf4f3c",
            "counter_block": "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            "plaintext": (
                "6bc1bee22e409f96e93d7e117393172a"
                "ae2d8a571e03ac9c9eb76fac45af8e51"
                "30c81c46a35ce411e5fbc1191a0a52ef"
                "f69f2445df4f9b17ad2b417be66c3710"
            ),
            "ciphertext": (
                "874d6191b620e3261bef6864990db6ce"
                "9806f66b7970fdff8617187bb9fffdff"
                "5ae4df3edbd5d35e5b4f09020db03eab"
                "1e031dda2fbe03d1792170a0f3009cee"
            ),
        },
    ),
    Vector(
        id="V1-PKCS7-RFC5652",
        module="modes",
        source="RFC 5652 Section 6.3 (padding definition; derived examples)",
        description="PKCS#7 block size 16: empty, 3-byte and 16-byte inputs",
        payload={
            "block": 16,
            "examples": (
                ("", "10" * 16),
                ("616263", "616263" + "0d" * 13),
                (
                    "59454c4c4f57205355424d4152494e45",
                    "59454c4c4f57205355424d4152494e45" + "10" * 16,
                ),
            ),
        },
    ),
    # -- P3 (plan numbering) / C4: SHA-256 and HMAC ----------------------
    Vector(
        id="V1-SHA256-EMPTY",
        module="sha256",
        source="FIPS 180-4 / NIST SHA-256 example set (empty message)",
        description="SHA-256 of the empty message",
        payload={
            "message": "",
            "digest": (
                "e3b0c44298fc1c149afbf4c8996fb924"
                "27ae41e4649b934ca495991b7852b855"
            ),
        },
    ),
    Vector(
        id="V1-SHA256-ABC",
        module="sha256",
        source="FIPS 180-4 Appendix B, Example 1 (one-block message 'abc')",
        description="SHA-256 of the ASCII string 'abc'",
        payload={
            "message": "616263",
            "digest": (
                "ba7816bf8f01cfea414140de5dae2223"
                "b00361a396177a9cb410ff61f20015ad"
            ),
        },
    ),
    Vector(
        id="V1-SHA256-56BYTE",
        module="sha256",
        source="FIPS 180-4 / NIST SHA-256 two-block example message",
        description=(
            "SHA-256 of the 56-byte message "
            "'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'"
        ),
        payload={
            "message": (
                "6162636462636465636465666465666765666768666768696768696a"
                "68696a6b696a6b6c6a6b6c6d6b6c6d6e6c6d6e6f6d6e6f706e6f7071"
            ),
            "digest": (
                "248d6a61d20638b8e5c026930c3e6039"
                "a33ce45964ff2167f6ecedd419db06c1"
            ),
        },
    ),
    Vector(
        id="V1-SHA256-112BYTE",
        module="sha256",
        source="FIPS 180-4 Appendix B, Example 2 (two-block message)",
        description=(
            "SHA-256 of the 112-byte message beginning 'abcdefghbcdefghi' "
            "and ending 'mnopqrstnopqrstu'"
        ),
        payload={
            "message": (
                "61626364656667686263646566676869636465666768696a6465666768"
                "696a6b65666768696a6b6c666768696a6b6c6d6768696a6b6c6d6e68"
                "696a6b6c6d6e6f696a6b6c6d6e6f706a6b6c6d6e6f70716b6c6d6e6f"
                "7071726c6d6e6f707172736d6e6f70717273746e6f707172737475"
            ),
            "digest": (
                "cf5b16a778af8380036ce59e7b049237"
                "0b249b11e8f07a51afac45037afee9d1"
            ),
        },
    ),
    Vector(
        id="V1-SHA256-MILLION-A",
        module="sha256",
        source="FIPS 180-4 / NIST SHA-256 example (1,000,000 repetitions of 'a')",
        description="SHA-256 of one million ASCII 'a' bytes",
        payload={
            "message_byte": "61",
            "message_repeat": 1_000_000,
            "digest": (
                "cdc76e5c9914fb9281a1c7e284d73e67"
                "f1809a48a497200e046d39ccc7112cd0"
            ),
        },
    ),
    Vector(
        id="V1-HMAC-RFC4231-1",
        module="mac",
        source="RFC 4231 Section 4.2, test case 1",
        description="HMAC-SHA-256, 20-byte 0x0b key, 'Hi There'",
        payload={
            "key": "0b" * 20,
            "message": "4869205468657265",
            "digest": (
                "b0344c61d8db38535ca8afceaf0bf12b"
                "881dc200c9833da726e9376c2e32cff7"
            ),
        },
    ),
    Vector(
        id="V1-HMAC-RFC4231-2",
        module="mac",
        source="RFC 4231 Section 4.3, test case 2",
        description="HMAC-SHA-256, key 'Jefe', 'what do ya want for nothing?'",
        payload={
            "key": "4a656665",
            "message": (
                "7768617420646f2079612077616e742066"
                "6f72206e6f7468696e673f"
            ),
            "digest": (
                "5bdcc146bf60754e6a042426089575c75"
                "a003f089d2739839dec58b964ec3843"
            ),
        },
    ),
    Vector(
        id="V1-HMAC-RFC4231-3",
        module="mac",
        source="RFC 4231 Section 4.4, test case 3",
        description="HMAC-SHA-256, 20-byte 0xaa key, 50-byte 0xdd message",
        payload={
            "key": "aa" * 20,
            "message": "dd" * 50,
            "digest": (
                "773ea91e36800e46854db8ebd09181a7"
                "2959098b3ef8c122d9635514ced565fe"
            ),
        },
    ),
    Vector(
        id="V1-HMAC-RFC4231-4",
        module="mac",
        source="RFC 4231 Section 4.5, test case 4",
        description=(
            "HMAC-SHA-256, 25-byte sequential key, 50-byte 0xcd message"
        ),
        payload={
            "key": "0102030405060708090a0b0c0d0e0f10111213141516171819",
            "message": "cd" * 50,
            "digest": (
                "82558a389a443c0ea4cc819899f2083a"
                "85f0faa3e578f8077a2e3ff46729665b"
            ),
        },
    ),
    Vector(
        id="V1-HMAC-RFC4231-6",
        module="mac",
        source="RFC 4231 Section 4.7, test case 6",
        description=(
            "HMAC-SHA-256, 131-byte 0xaa key (larger than block size), "
            "'Test Using Larger Than Block-Size Key - Hash Key First'"
        ),
        payload={
            "key": "aa" * 131,
            "message": (
                "54657374205573696e67204c6172676572205468616e20426c6f636b"
                "2d53697a65204b6579202d2048617368204b6579204669727374"
            ),
            "digest": (
                "60e431591ee0b67f0d8a26aacbf5b77f"
                "8e0bc6213728c5140546040f0ee37f54"
            ),
        },
    ),
    Vector(
        id="V1-HMAC-RFC4231-7",
        module="mac",
        source="RFC 4231 Section 4.8, test case 7",
        description=(
            "HMAC-SHA-256, 131-byte 0xaa key and a 152-byte message, both "
            "larger than the 64-byte block size"
        ),
        payload={
            "key": "aa" * 131,
            "message": (
                "5468697320697320612074657374207573696e672061206c61726765"
                "72207468616e20626c6f636b2d73697a65206b657920616e64206120"
                "6c6172676572207468616e20626c6f636b2d73697a6520646174612e"
                "20546865206b6579206e6565647320746f2062652068617368656420"
                "6265666f7265206265696e6720757365642062792074686520484d41"
                "4320616c676f726974686d2e"
            ),
            "digest": (
                "9b09ffa71b942fcb27635fbcd5b0e944"
                "bfdc63644f0713938a7f51535c3a35e2"
            ),
        },
    ),
    # --- P5: RSA (C5) -----------------------------------------------------
    Vector(
        id="V1-RSA-TEXTBOOK-61-53-17",
        module="rsa",
        source=(
            "AGENTS.md section 5; elementary textbook RSA example "
            "(p=61, q=53, e=17, d=2753), cross-checked with modular "
            "exponentiation"
        ),
        description=(
            "Textbook RSA raw encryption with n=3233: m=65 -> c=2790. The "
            "tests also check all 3233 messages and the lambda-form exponent "
            "413 = 2753 mod lcm(60, 52)"
        ),
        payload={
            "n": 3233,
            "e": 17,
            "d": 2753,
            "p": 61,
            "q": 53,
            "dp": 53,
            "dq": 49,
            "qinv": 38,
            "m": 65,
            "c": 2790,
            "lambda_d": 413,
        },
    ),
    Vector(
        id="V1-RSA-DIGESTINFO-SHA256",
        module="rsa",
        source=(
            "RFC 8017 Section 9.2 step 1 and Appendix B.1 (DigestInfo DER "
            "for SHA-256, OID 2.16.840.1.101.3.4.2.1)"
        ),
        description=(
            "EMSA-PKCS1-v1_5 DigestInfo prefix for SHA-256: 19 bytes before "
            "the digest, tLen=51 and minimum modulus length k=62 bytes"
        ),
        payload={
            "prefix": "3031300d060960864801650304020105000420",
            "digest_len": 32,
            "t_len": 51,
            "min_k": 62,
        },
    ),
)
