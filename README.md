<!--
SPDX-License-Identifier: AGPL-3.0-or-later
SPDX-FileCopyrightText: 2026 MarchBeta2087 <https://github.com/MarchBeta2087>
-->

# OTP Demo

A small **command-line demo** (purely local CLI, C99) that encrypts and
decrypts files with the **one-time pad (OTP)** construction:

- encrypt: generate a fresh key file of *exactly the same length* from a
  cryptographically secure random source, then XOR it byte-wise with the
  plaintext;
- decrypt: XOR the ciphertext with the same key file and recover the
  plaintext.

> ## ⚠️ This is a demo. Do not use it for production.
>
> 1. **The key file is the plaintext in disguise.** Anyone holding the key
>    file can read your message; protect it exactly as carefully as the
>    original data.
> 2. **Each key may be used exactly once.** Reusing a key against another
>    message destroys OTP secrecy outright. `encrypt` therefore always
>    generates a *new* key; there is deliberately no "encrypt with this
>    existing key" mode.
> 3. **No authentication.** The demo provides no integrity/tamper check:
>    flipping a bit in the ciphertext silently flips the corresponding bit
>    in the recovered plaintext. It is not an AEAD and prevents no forgery,
>    no replay, no substitution.
> 4. **No key management.** Storage, backup, rotation, destruction and
>    distribution of key files are entirely your problem.
> 5. **No secure erase.** Zeroing buffers in C and deleting files is
>    best-effort; neither is physical sanitization, and neither survives
>    swapping, journaling, snapshots, or backups.
> 6. **No side-channel hardening.** Timing, cache and power side channels
>    are out of scope.
> 7. **Key material is generated only from the OS CSPRNG** (`/dev/urandom`
>    or Windows `BCryptGenRandom`). If no secure source exists on the
>    platform, `encrypt` **fails closed** (exit code 4) — it never falls
>    back to `rand()` or time-seedable streams.

For real file encryption use a maintained, audited tool such as
[age](https://github.com/FiloSottile/age),
[sops](https://github.com/getsops/sops), or the XChaCha20-Poly1305 /
AES-GCM construction of a vetted library.

## Build

Requires CMake ≥ 3.16 and a C99 compiler (GCC/Clang/MSVC; MinGW-w64
tested):

```sh
cmake -S . -B build
cmake --build build
```

The binary is `build/otp-demo` (`build/otp-demo.exe` on Windows). No third
party runtime dependencies: C standard library plus the platform CSPRNG
(`bcrypt` on Windows, `/dev/urandom` on Linux/macOS/BSD).

## Usage

```text
otp-demo encrypt <plaintext> <key-file> <cipher-file> [options]
otp-demo decrypt <cipher-file> <key-file> <plaintext> [options]
otp-demo help
otp-demo version
```

Options:

| Option | Meaning |
| --- | --- |
| `--force` | Replace existing key/cipher/output files. Encryption still always writes a **fresh** key. |
| `--block-size N` | Streaming chunk size, 1..16777216 bytes (default 65536). Memory stays bounded by `2·N` regardless of file size. |
| `-h`, `--help` / `-V`, `--version` | Help / version (also `help` / `version` subcommands). |
| `--` | End of options: later arguments are file paths even if they start with `-`. |

Example:

```sh
$ ./build/otp-demo encrypt report.pdf report.key report.bin
otp-demo: encrypted 244912 bytes
otp-demo:   cipher : report.bin
otp-demo:   key    : report.key
otp-demo: WARNING: the key file is plaintext-equivalent; use it once, then destroy it.

$ ./build/otp-demo decrypt report.bin report.key report-copy.pdf
otp-demo: decrypted 244912 bytes
otp-demo:   plaintext : report-copy.pdf
otp-demo: NOTE: the key file was used once; destroy it now.
```

Guarantees enforced by the code:

- **Equal length**: `len(cipher) == len(key) == len(plaintext)`; the key is
  generated per byte-block from the CSPRNG.
- **Length check before decrypt**: if cipher and key sizes differ,
  decryption is refused (exit 5).
- **No accidental overwrite**: existing outputs are refused (exit 3)
  unless `--force`; input and output paths pointing at the same file are
  always refused, even with `--force`.
- **Atomic staging, clean failure**: outputs are written to
  `<target>.<pid>.<seq>.otp-tmp` in the same directory and published only at
  the end — `rename()`/`link()` on POSIX, `MoveFileEx` on Windows — so the
  target is never removed before the new content is ready to take its
  place, an existing output is refused (exit 3) even under a race, and on
  any failure the staged files and the partial key are deleted and a
  non-zero exit code is returned.
- **Secret hygiene**: diagnostics reference paths only — never key or
  plaintext bytes. On POSIX, key files are created `0600`. On Windows the
  tool best-effort applies an owner-only protected DACL
  (`D:P(A;;GA;;;OW)`) to the key file and warns when the filesystem cannot
  carry ACLs (FAT/exFAT) — so still **keep key files in a directory whose
  ACL grants access only to you** (right-click → Properties → Security, or
  `icacls`).
- **Empty files** round-trip (empty key, empty cipher).
- **Path caveats**: the shipped Windows executable embeds a UTF-8
  `activeCodePage` manifest, so UTF-8 file names work end to end on
  Windows 10 1903+ (on older systems the active ANSI code page applies).
  The staging suffix must still fit the platform limit (full path
  ≤ 260 chars unless long paths are enabled; basename ≤ 255 on POSIX);
  oversized or unsupported names fail closed with a non-zero exit and
  leave no partial outputs.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Command-line usage error |
| 2 | Input problem (missing/unreadable file) |
| 3 | Output problem (exists without `--force`, same path as input, unwritable) |
| 4 | No cryptographically secure random source |
| 5 | Cipher/key length mismatch |
| 6 | I/O failure (disk, memory, rename) |

## Tests

```sh
ctest --test-dir build --output-on-failure
```

- `unit` — dependency-free C unit/integration suite
  ([tests/unit/test_unit.c](tests/unit/test_unit.c)): XOR, size parsing,
  CSPRNG sanity, path identity, round-trips (empty / cross-block / 1 MiB),
  length-mismatch refusal, overwrite refusal, **injected RNG failure with
  cleanup verification** (AC-05), same-path refusal.
- `e2e` — black-box Python suite
  ([tests/e2e/run_e2e.py](tests/e2e/run_e2e.py)) driving the real binary
  through a coverage map of the acceptance criteria in
  [docs/需求分析.md](docs/需求分析.md) (AC-01…AC-13), including a 100 MiB
  round-trip with live RSS sampling (bounded memory, NFR-03) and
  "no plaintext/key bytes in any output" checks. AC-05/AC-11 fail-closed
  paths that cannot be forced from outside are covered by the C suite —
  the shipped binary intentionally contains no test hooks.

## Further reading (docs/)

- [docs/OTP未来展望.md](docs/OTP未来展望.md) — *Why OTP matters if
  P=NP is constructively proven, quantum computers mature, or AI
  breaks current assumptions*: speculative narrative with rigorous
  engineering sidebars (Shannon, Shor/Grover, OWF⇒P≠NP, QKD
  bootstrapping, Wegman–Carter, Shamir). Chinese, English summary.
- [docs/AGPL选型说明.md](docs/AGPL选型说明.md) — why AGPL: so that
  every user can understand from the code level how this program
  actually works; obligations quick-reference table.
- [docs/cases/](docs/cases/README.md) — five fictional case studies
  (2033–2112) that stress-test OTP in the field, including the
  "红白黑" consumer device (red = plaintext card, white = key card,
  black = cipher card). **These stories are dedicated CC0-1.0** —
  public domain, reuse freely.

## Repository layout

```text
src/        C99 sources: otp.h, main.c, otp.c, rng.c, pathio.c
tests/      unit/ (C), e2e/ (Python)
docs/       需求分析.md — requirements & acceptance criteria
            OTP未来展望.md — future outlook essay
            AGPL选型说明.md — license rationale (ADR)
            review/ — full-repo audit report (2026-12)
            cases/ — fictional case studies (CC0-1.0)
.github/    CI workflow (matrix build/test, tagged releases)
win32/      application manifest (UTF-8 code page) + resource script
CMakeLists.txt
CHANGELOG.md
REUSE.toml / AUTHORS.md
```

## License & AGPL compliance

Copyright (C) 2026 MarchBeta2087.
This program is free software: you can redistribute it and/or modify it
under the terms of the GNU **AGPL-3.0-or-later** as published by the Free
Software Foundation (full text: [LICENSE](LICENSE), the only binding
grant); [COPYING.txt](COPYING.txt) is this program's license notice with
the “or any later version” grant and the repository's split described
below — where the two differ, LICENSE governs. Every source file carries
the SPDX identifier `AGPL-3.0-or-later`.

- Distributing binaries of this project (or modified versions) requires
  providing the corresponding source under the same license (AGPL §3–§5).
- This tool is a **purely local CLI**: it never acts as a network server,
  so AGPL §13 ("remote network interface") is not triggered in its current
  form. **If you modify it to interact over a network**, §13 obliges you
  to offer the Corresponding Source to those remote users.
- No third-party components with AGPL-incompatible licenses are used:
  only the C standard library and OS-provided CSPRNG APIs.
- **License split (deliberate):** all code and technical docs above
  are AGPL-3.0-or-later; the fictional case studies in `docs/cases/`
  are dedicated under **CC0-1.0** (public domain, to the greatest
  extent permitted by law; CC0 does not waive patent or trademark
  rights — CC0 §4(a), and bundles a royalty-free fallback license
  where a waiver would be ineffective — §3; full text:
  `docs/cases/LICENSE-CC0.txt`) so stories can travel without
  copyleft strings. See
  [docs/AGPL选型说明.md](docs/AGPL选型说明.md) §5 for the boundary.
