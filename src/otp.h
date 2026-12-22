/* otp.h - OTP Demo public interfaces.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 MarchBeta2087 <https://github.com/MarchBeta2087>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 *
 * One-Time Pad file encryption DEMO. See README before using:
 * the key file is plaintext-equivalent and must be used exactly once.
 */
#ifndef OTP_H
#define OTP_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Process exit codes (core functions return the same values). */
#define EX_OK      0 /* success                                     */
#define EX_USAGE   1 /* bad command line                            */
#define EX_INPUT   2 /* input problem (missing/unreadable file)     */
#define EX_OUTPUT  3 /* output problem (exists, same path, unwritable) */
#define EX_RANDOM  4 /* cryptographically secure RNG unavailable    */
#define EX_LENGTH  5 /* cipher and key length mismatch              */
#define EX_IO      6 /* general I/O failure (disk, memory, rename)  */

#define OTP_PATH_MAX     4096
#define OTP_BLOCK_MIN    ((size_t)1)
#define OTP_BLOCK_MAX    ((size_t)16u * 1024u * 1024u)
#define OTP_BLOCK_DEFAULT ((size_t)64u * 1024u)

/* ---------------------------------------------------------------- rng.c */

/* 1 when a cryptographically secure RNG backend exists on this platform.
 * When 0, encryption MUST fail (never fall back to rand() etc.). */
int otp_rng_supported(void);

/* Fill buf with len CSPRNG bytes. Returns EX_OK or EX_RANDOM.
 * Never returns success with fewer than len bytes. */
int otp_rng_fill(uint8_t *buf, size_t len);

/* Human-readable name of the active RNG backend. */
const char *otp_rng_backend(void);

/* ---------------------------------------------------------------- otp.c */

typedef int (*otp_fill_fn)(uint8_t *buf, size_t len);

/* dst[i] ^= src[i] for i in [0, len). */
void otp_xor_blocks(uint8_t *dst, const uint8_t *src, size_t len);

/* Best-effort volatile clear. NOT a guaranteed secure erase: neither C
 * memory zeroing nor file deletion is a physical-media sanitization. */
void otp_zeroise(void *buf, size_t len);

/* Parse decimal size text; succeeds only for OTP_BLOCK_MIN..OTP_BLOCK_MAX.
 * Returns 0 on success and writes *out, -1 otherwise. */
int otp_parse_size(const char *text, size_t *out);

/* Encrypt plain_path -> (fresh key at key_path, cipher at cipher_path).
 * fill may be NULL to select the platform CSPRNG. overwrite: replace
 * existing key/cipher targets when nonzero. Streaming: memory is bounded
 * by block_size regardless of file size. */
int otp_encrypt_file(const char *plain_path, const char *key_path,
                     const char *cipher_path, size_t block_size,
                     int overwrite, otp_fill_fn fill);

/* Decrypt cipher_path with key_path -> plain_path. Requires equal
 * cipher/key length (fail closed with EX_LENGTH). No RNG is used. */
int otp_decrypt_file(const char *cipher_path, const char *key_path,
                     const char *plain_path, size_t block_size,
                     int overwrite);

/* ------------------------------------------------------------- pathio.c */

int otp_file_exists(const char *path);

/* st_size for regular files. Returns EX_OK / EX_INPUT. */
int otp_file_size(const char *path, long long *out);

/* 1 when both paths resolve to the same location (same-file identity on
 * POSIX via st_dev/st_ino; case-insensitive canonical paths on Windows). */
int otp_paths_same(const char *a, const char *b);

/* Canonical/absolute path (logical form; symlinks resolved on POSIX when
 * the path exists). */
int otp_normalize(const char *path, char *out, size_t outsz);

/* "<target>.<pid>.<seq>.otp-tmp" in the same directory as target. */
int otp_make_tmp_path(const char *target, char *out, size_t outsz);

/* Exclusive create for staging output. secret=1 forces 0600 on POSIX;
 * on Windows it applies an owner-only DACL best effort (warns on
 * filesystems without ACL support). */
FILE *otp_create_excl(const char *path, int secret);

/* Atomic publish: POSIX rename()/link() (+unlink of staging on success),
 * Windows MoveFileExA. Never removes target before staging is movable,
 * so failure cannot destroy a pre-existing file. Refuses (EX_OUTPUT)
 * when target exists and overwrite==0. */
int otp_commit_tmp(const char *tmp, const char *target, int overwrite);

void otp_unlink_quiet(const char *path);

#endif /* OTP_H */
