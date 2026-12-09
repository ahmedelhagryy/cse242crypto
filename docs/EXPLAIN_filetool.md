# Explaining `filetool.py` (C6)

This is a plain-language walkthrough of the file tool: what each command does,
why the container looks the way it does, and which failure maps to which exit
code. It is written so a team member can answer oral questions without reading
the code first.

## The big picture

`python -m cse242crypto` exposes eight commands plus an interactive mode:

| Command | What it does |
|---|---|
| `keygen` | RSA key pair + random AES-128 key + random HMAC key |
| `encrypt` | encrypt a file into the CSE2 container |
| `decrypt` | verify the tag, then decrypt |
| `hash` | print SHA-256 of a file |
| `hmac` | print HMAC-SHA256 of a file |
| `sign` | sign a file's SHA-256 digest with the RSA private key |
| `verify` | check a signature and print VALID / INVALID |
| `all` | encrypt + HMAC + hash + sign in one run |

The module uses only this package: `modes` for AES-CBC, `sha256` for hashing,
`mac` for HMAC, and `rsa` for PKCS#1 v1.5 signatures.

## The container, byte by byte

```text
┌────────┬─────────┬──────────┬───────────────────────────┬──────────────┐
│ "CSE2" │ version │ IV       │ ciphertext                │ tag          │
│ 4 B    │ 1 B (1) │ 16 B     │ AES-128-CBC + PKCS#7      │ HMAC (32 B)  │
└────────┴─────────┴──────────┴───────────────────────────┴──────────────┘
 0        4         5          21                          21 + ct
```

- The ciphertext is always a multiple of 16 bytes and always at least one
  block (PKCS#7 pads even a multiple-of-16 input with a full block).
- Minimum container size: `21 + 16 + 32 = 69` bytes.
- The IV is 16 fresh random bytes from `secrets.token_bytes`, so two
  encryptions of the same file differ.
- The tag is `HMAC-SHA256(mac_key, everything before the tag)`, i.e. magic,
  version, IV and ciphertext. Flipping the version or the IV therefore breaks
  the tag, not just the ciphertext.

Why these byte counts? `header = magic(4) + version(1) + IV(16) = 21`.

## Why encrypt-then-MAC

Two orderings are common:

- MAC-then-encrypt: authenticate the plaintext, then encrypt. This has a long
  history of padding-oracle problems.
- encrypt-then-MAC: encrypt first, then authenticate the ciphertext.

This tool uses encrypt-then-MAC. On decrypt it computes the HMAC over the
file in 64 KiB chunks, compares it with `secrets.compare_digest`, and only
after a match reads the ciphertext and calls `modes.cbc_decrypt`. A wrong tag
produces `error: authentication failed: ...` and **no output file**. A spy
test proves `cbc_decrypt` is not called at all for a bad tag, so the CBC
padding-oracle risk is unreachable in this tool (the raw `modes` API still
documents that it has no oracle protection on its own).

## Key files

`keygen --out DIR` writes four files:

| File | Content | Mode |
|---|---|---|
| `aes.key` | hex of 16 random bytes | 0600 |
| `mac.key` | hex of 32 random bytes | 0600 |
| `rsa_private.key` | `n`, `d`, `p`, `q`, `dp`, `dq`, `qinv` as `name = hex` | 0600 |
| `rsa_public.key` | `n`, `e` as `name = hex` | 0644 |

Secret files are created with `os.open(path, ..., 0o600)`, so they never exist
with a looser mode, not even for a moment. `keygen` refuses to overwrite
existing files without `--force`.

Why two keys? If the same key did both jobs, an attacker who learns something
about one use could attack the other. The tool refuses `aes_key == mac_key`
and also refuses a MAC key that starts with the AES key, which is what an
accidental concatenation looks like.

The parser is deliberately strict: bad hex, odd-length hex, empty values,
unknown fields, duplicate fields and missing fields are all user errors. Blank
lines and `#` comments are allowed. The `hmac` command accepts any non-empty
key length because it is a general utility; container commands require a
32-byte MAC key.

## `hash`, `hmac`, `sign`, `verify`

These four stream the file in 64 KiB chunks:

```python
hasher = SHA256()
with open(path, "rb") as handle:
    while chunk := handle.read(65536):
        hasher.update(chunk)
digest = hasher.digest()
```

- `hash` prints the hex digest.
- `hmac` prints HMAC-SHA256 with the supplied key.
- `sign` feeds the digest to `rsa.sign_digest` and writes exactly `k` bytes
  (the modulus length) to `FILE.sig`.
- `verify` recomputes the digest, reads the signature, calls
  `rsa.verify_digest`, and prints `VALID` (exit 0) or `INVALID` (exit 1).

The signature is over the **digest**, never over the file name or metadata. A
mutation that signed the name was caught by the pycryptodome cross-check and
by our own `verify`.

## `encrypt` and `decrypt`

`encrypt`:

1. Validate the keys (16/32 bytes, distinct).
2. Read the whole plaintext (CBC needs it).
3. Draw a fresh random IV.
4. `modes.cbc_encrypt` (PKCS#7 padding is inside).
5. `header = magic || version || IV`.
6. `tag = HMAC(mac_key, header || ciphertext)`.
7. Atomically write `header || ciphertext || tag`.

`decrypt`:

1. Validate keys.
2. Check the file is at least 69 bytes.
3. Read and check the magic and version.
4. Compute the HMAC over the file minus the last 32 bytes, in 64 KiB chunks.
5. `secrets.compare_digest` against the stored tag.
6. Only then read the ciphertext and `modes.cbc_decrypt`.
7. Atomically write the plaintext.

If the tag fails, no output file is touched. If the tag passes but the AES
key is wrong, CBC padding validation fails and the tool reports a clean error;
on the (rare) wrong-key case where padding happens to be valid, the output is
simply wrong data. That is why the MAC key must stay secret: the tag, not the
padding, is what proves authenticity.

## `all` and interactive mode

`all FILE --keys DIR` computes the size, SHA-256 and HMAC, encrypts to
`FILE.enc`, signs to `FILE.sig`, verifies its own signature with the public
key, and prints a summary:

```text
file:            report.pdf
size:            12 bytes
sha256:          ...
hmac-sha256:     ...
encrypted:       report.pdf.enc (64 bytes)
signature:       report.pdf.sig (64 bytes)
signature check: VALID
```

With no command, the tool prompts `File name to protect:` and then runs `all`
against `./keys`. If `./keys` is absent it prints a notice and asks `[y/N]`.
Only `y`/`yes` generates a 2048-bit key set; anything else is a clean error.
It never generates keys silently.

## Exit codes and errors

| Situation | Output | Exit |
|---|---|---|
| success | normal output | 0 |
| `verify` mismatch | `INVALID` | 1 |
| user error | `error: ...` on stderr, no traceback | 1 |
| argparse misuse | usage message | 2 |
| Ctrl+C | `error: interrupted` | 130 |

User errors are raised as `FileToolError` and printed by `main`. Unexpected
exceptions are not swallowed, so a genuine bug still shows a traceback instead
of being mistaken for a user mistake.

## Atomic writes and overwrite policy

Every output is written to a unique temporary file in the destination
directory, flushed, `fsync`-ed, and renamed with `os.replace`. A failure
removes the temporary file, so there is never a half-written output.

Policies:

- default `encrypt` output: `FILE.enc`;
- default `decrypt` output: trailing `.enc` removed, then `.dec` appended
  (never the original name);
- default `sign` output: `FILE.sig`;
- input path == output path is always refused;
- an existing output is refused unless `--force`.

The existence check is best-effort; there is no file locking.

## Limits and security notes

- Hashing, HMAC, signing and tag verification are streaming (64 KiB), so file
  size is not a problem for them.
- CBC needs the whole file in memory; peak memory is about three times the
  file size (plaintext, ciphertext, container).
- Pure-Python AES measured about 0.04 MB/s on the development machine, so a
  1 MB round trip takes roughly a minute. The 1 MB test is marked slow.
- The container protects contents and integrity, not the file name, size or
  timestamps; it does not hide the plaintext length.
- Keys are plain files, not a keystore; there is no password-based KDF.
- `secrets.compare_digest` compares the tag, matching the policy used in
  `rsa.py`. No private helper is imported from another module.

## Quick oral checklist

1. Draw the container and give the minimum size.
2. Why does the tag cover the header, and what does that catch?
3. Why encrypt-then-MAC instead of MAC-then-encrypt?
4. Why is the tag checked before CBC decryption?
5. Why must the AES and MAC keys differ, and why does a prefix count?
6. Which operations stream and why can CBC not?
7. What is atomic about the writes?
8. What are the default output names, and why can decrypt never overwrite the
   original?
9. Which failures exit 0, 1, 2 and 130?
10. Why sign the digest rather than the file name?
