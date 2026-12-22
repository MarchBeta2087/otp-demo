/* otp.c - streaming OTP encrypt/decrypt core.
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
 * Design notes:
 *  - FR-19/FR-20: binary mode, fixed-block streaming, bounded memory.
 *  - FR-07/FR-12: outputs staged to "<target>.<pid>.<seq>.otp-tmp" then
 *    atomically published; existing targets are refused unless overwrite
 *    is explicitly requested.
 *  - FR-16/FR-23: any failure removes staged temps and never leaves a
 *    half-written key/cipher pair behind.
 *  - FR-27: diagnostics mention paths only, never file contents.
 */
#include "otp.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void otp_zeroise(void *buf, size_t len)
{
    volatile uint8_t *v = (volatile uint8_t *)buf;
    if (v == NULL) {
        return;
    }
    while (len-- > 0) {
        *v++ = 0;
    }
}

void otp_xor_blocks(uint8_t *dst, const uint8_t *src, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        dst[i] ^= src[i];
    }
}

int otp_parse_size(const char *text, size_t *out)
{
    unsigned long long acc;
    char *end = NULL;

    if (text == NULL || out == NULL || *text == '\0') {
        return -1;
    }
    /* Strict decimal: no sign, no leading whitespace, no base prefix. */
    if (*text < '0' || *text > '9') {
        return -1;
    }
    errno = 0;
    acc = strtoull(text, &end, 10);
    if (errno == ERANGE || end == text || *end != '\0') {
        return -1;
    }
    if (acc < (unsigned long long)OTP_BLOCK_MIN ||
        acc > (unsigned long long)OTP_BLOCK_MAX) {
        return -1;
    }
    *out = (size_t)acc;
    return 0;
}

static int refuse_if_exists(const char *path, int overwrite)
{
    if (otp_file_exists(path)) {
        if (!overwrite) {
            fprintf(stderr,
                    "otp-demo: output already exists (use --force to "
                    "replace): %s\n",
                    path);
            return EX_OUTPUT;
        }
        /* overwrite replaces regular files only. If the target is a
         * directory/device we must refuse BEFORE staging: committing a
         * staged temp onto it can fail after an earlier temp already
         * destroyed an existing sibling output (pair-consistency
         * unlink), so a late failure could lose user data. */
        if (otp_file_size(path, NULL) != EX_OK) {
            fprintf(stderr,
                    "otp-demo: output target exists but is not a regular "
                    "file: %s\n",
                    path);
            return EX_OUTPUT;
        }
    }
    return EX_OK;
}

int otp_encrypt_file(const char *plain_path, const char *key_path,
                     const char *cipher_path, size_t block_size,
                     int overwrite, otp_fill_fn fill)
{
    FILE *fp = NULL, *fk = NULL, *fc = NULL;
    uint8_t *inbuf = NULL, *keybuf = NULL;
    char keytmp[OTP_PATH_MAX], ciphertmp[OTP_PATH_MAX];
    long long total = 0;
    int rc = EX_IO;
    int key_committed = 0;

    if (!otp_rng_supported()) {
        fprintf(stderr, "otp-demo: no cryptographically secure random "
                        "source on this platform; refusing to encrypt\n");
        return EX_RANDOM;
    }
    if (fill == NULL) {
        fill = otp_rng_fill;
    }
    if (block_size < OTP_BLOCK_MIN || block_size > OTP_BLOCK_MAX) {
        fprintf(stderr, "otp-demo: invalid block size\n");
        return EX_USAGE;
    }

    if (otp_paths_same(plain_path, key_path) ||
        otp_paths_same(plain_path, cipher_path) ||
        otp_paths_same(key_path, cipher_path)) {
        fprintf(stderr, "otp-demo: plaintext, key and cipher paths must "
                        "be three different files\n");
        return EX_OUTPUT;
    }
    if (otp_file_size(plain_path, NULL) != EX_OK) {
        fprintf(stderr, "otp-demo: plaintext file is missing or not a "
                        "regular file: %s\n",
                plain_path);
        return EX_INPUT;
    }
    rc = refuse_if_exists(key_path, overwrite);
    if (rc != EX_OK) {
        return rc;
    }
    rc = refuse_if_exists(cipher_path, overwrite);
    if (rc != EX_OK) {
        return rc;
    }
    if (otp_make_tmp_path(key_path, keytmp, sizeof(keytmp)) != EX_OK ||
        otp_make_tmp_path(cipher_path, ciphertmp, sizeof(ciphertmp)) != EX_OK) {
        fprintf(stderr, "otp-demo: output path too long\n");
        return EX_IO;
    }

    inbuf = (uint8_t *)malloc(block_size);
    keybuf = (uint8_t *)malloc(block_size);
    if (inbuf == NULL || keybuf == NULL) {
        fprintf(stderr, "otp-demo: out of memory\n");
        rc = EX_IO;
        goto done;
    }

    fp = fopen(plain_path, "rb");
    if (fp == NULL) {
        fprintf(stderr, "otp-demo: cannot read plaintext %s: %s\n",
                plain_path, strerror(errno));
        rc = EX_INPUT;
        goto done;
    }
    fk = otp_create_excl(keytmp, 1);
    if (fk == NULL) {
        fprintf(stderr, "otp-demo: cannot create key staging file %s: %s\n",
                keytmp, strerror(errno));
        rc = EX_IO;
        goto done;
    }
    fc = otp_create_excl(ciphertmp, 0);
    if (fc == NULL) {
        fprintf(stderr, "otp-demo: cannot create cipher staging file %s: %s\n",
                ciphertmp, strerror(errno));
        rc = EX_IO;
        goto done;
    }

    for (;;) {
        size_t n = fread(inbuf, 1, block_size, fp);
        if (n == 0) {
            if (ferror(fp)) {
                fprintf(stderr, "otp-demo: read error on plaintext\n");
                rc = EX_INPUT;
                goto done;
            }
            break; /* clean EOF */
        }
        if (fill(keybuf, n) != EX_OK) {
            fprintf(stderr, "otp-demo: random source failed; aborting and "
                            "cleaning up partial outputs\n");
            rc = EX_RANDOM;
            goto done;
        }
        otp_xor_blocks(inbuf, keybuf, n);
        if (fwrite(inbuf, 1, n, fc) != n || fwrite(keybuf, 1, n, fk) != n) {
            fprintf(stderr, "otp-demo: write failed (disk full or "
                            "permission denied?)\n");
            rc = EX_IO;
            goto done;
        }
        total += (long long)n;
    }

    if (fclose(fc) != 0) {
        fc = NULL;
        fprintf(stderr, "otp-demo: flush of cipher staging file failed\n");
        rc = EX_IO;
        goto done;
    }
    fc = NULL;
    if (fclose(fk) != 0) {
        fk = NULL;
        fprintf(stderr, "otp-demo: flush of key staging file failed\n");
        rc = EX_IO;
        goto done;
    }
    fk = NULL;
    if (fclose(fp) != 0) {
        fp = NULL;
        fprintf(stderr, "otp-demo: input stream error\n");
        rc = EX_INPUT;
        goto done;
    }
    fp = NULL;

    rc = otp_commit_tmp(keytmp, key_path, overwrite);
    if (rc != EX_OK) {
        goto done;
    }
    key_committed = 1;
    rc = otp_commit_tmp(ciphertmp, cipher_path, overwrite);
    if (rc != EX_OK) {
        otp_unlink_quiet(key_path); /* keep the pair consistent */
        key_committed = 0;
        goto done;
    }

    printf("otp-demo: encrypted %lld bytes\n", total);
    printf("otp-demo:   cipher : %s\n", cipher_path);
    printf("otp-demo:   key    : %s\n", key_path);
    printf("otp-demo: WARNING: the key file is plaintext-equivalent; "
           "use it once, then destroy it.\n");
    rc = EX_OK;

done:
    if (fp != NULL) {
        fclose(fp);
    }
    if (fk != NULL) {
        fclose(fk);
    }
    if (fc != NULL) {
        fclose(fc);
    }
    if (rc != EX_OK) {
        otp_unlink_quiet(keytmp);
        otp_unlink_quiet(ciphertmp);
        if (key_committed) {
            otp_unlink_quiet(key_path);
        }
    }
    otp_zeroise(inbuf, block_size);
    free(inbuf);
    otp_zeroise(keybuf, block_size);
    free(keybuf);
    return rc;
}

int otp_decrypt_file(const char *cipher_path, const char *key_path,
                     const char *plain_path, size_t block_size,
                     int overwrite)
{
    FILE *fc = NULL, *fk = NULL, *fp = NULL;
    uint8_t *cipherbuf = NULL, *keybuf = NULL;
    char plaintexttmp[OTP_PATH_MAX];
    long long sc = -1, sk = -1;
    long long total = 0;
    int rc = EX_IO;

    if (block_size < OTP_BLOCK_MIN || block_size > OTP_BLOCK_MAX) {
        fprintf(stderr, "otp-demo: invalid block size\n");
        return EX_USAGE;
    }
    if (otp_paths_same(cipher_path, key_path) ||
        otp_paths_same(cipher_path, plain_path) ||
        otp_paths_same(key_path, plain_path)) {
        fprintf(stderr, "otp-demo: cipher, key and plaintext output paths "
                        "must be three different files\n");
        return EX_OUTPUT;
    }
    if (otp_file_size(cipher_path, &sc) != EX_OK) {
        fprintf(stderr, "otp-demo: cannot read cipher file: %s\n",
                cipher_path);
        return EX_INPUT;
    }
    if (otp_file_size(key_path, &sk) != EX_OK) {
        fprintf(stderr, "otp-demo: cannot read key file: %s\n", key_path);
        return EX_INPUT;
    }
    if (sc != sk) {
        fprintf(stderr, "otp-demo: cipher (%lld bytes) and key (%lld "
                        "bytes) differ in length; refusing to decrypt\n",
                sc, sk);
        return EX_LENGTH; /* FR-10, NFR-05: fail closed */
    }
    rc = refuse_if_exists(plain_path, overwrite);
    if (rc != EX_OK) {
        return rc;
    }
    if (otp_make_tmp_path(plain_path, plaintexttmp,
                          sizeof(plaintexttmp)) != EX_OK) {
        fprintf(stderr, "otp-demo: output path too long\n");
        return EX_IO;
    }

    cipherbuf = (uint8_t *)malloc(block_size);
    keybuf = (uint8_t *)malloc(block_size);
    if (cipherbuf == NULL || keybuf == NULL) {
        fprintf(stderr, "otp-demo: out of memory\n");
        rc = EX_IO;
        goto done;
    }

    fc = fopen(cipher_path, "rb");
    if (fc == NULL) {
        fprintf(stderr, "otp-demo: cannot open cipher %s: %s\n",
                cipher_path, strerror(errno));
        rc = EX_INPUT;
        goto done;
    }
    fk = fopen(key_path, "rb");
    if (fk == NULL) {
        fprintf(stderr, "otp-demo: cannot open key %s: %s\n",
                key_path, strerror(errno));
        rc = EX_INPUT;
        goto done;
    }
    fp = otp_create_excl(plaintexttmp, 0);
    if (fp == NULL) {
        fprintf(stderr, "otp-demo: cannot create output staging file %s: %s\n",
                plaintexttmp, strerror(errno));
        rc = EX_IO;
        goto done;
    }

    for (;;) {
        size_t n = fread(cipherbuf, 1, block_size, fc);
        size_t m = fread(keybuf, 1, block_size, fk);
        if ((n == 0 && ferror(fc)) || (m == 0 && ferror(fk))) {
            fprintf(stderr, "otp-demo: read error during decrypt\n");
            rc = EX_INPUT;
            goto done;
        }
        if (n == 0 && m == 0) {
            break;
        }
        if (n != m) { /* streams desynchronized: fail closed */
            fprintf(stderr, "otp-demo: cipher and key diverged during "
                            "decrypt; refusing\n");
            rc = EX_LENGTH;
            goto done;
        }
        otp_xor_blocks(cipherbuf, keybuf, n);
        if (fwrite(cipherbuf, 1, n, fp) != n) {
            fprintf(stderr, "otp-demo: write failed (disk full or "
                            "permission denied?)\n");
            rc = EX_IO;
            goto done;
        }
        total += (long long)n;
    }
    /* The stat sizes were taken before reading; a file truncated (or
     * grown) underneath us must not produce a silently short output. */
    if (total != sc || total != sk) {
        fprintf(stderr, "otp-demo: cipher/key changed while decrypting "
                        "(expected %lld bytes, processed %lld); refusing\n",
                sc, total);
        rc = EX_IO;
        goto done;
    }

    if (fclose(fp) != 0) {
        fp = NULL;
        fprintf(stderr, "otp-demo: flush of output failed\n");
        rc = EX_IO;
        goto done;
    }
    fp = NULL;
    if (fclose(fc) != 0) {
        fc = NULL;
        fprintf(stderr, "otp-demo: cipher stream error\n");
        rc = EX_INPUT;
        goto done;
    }
    fc = NULL;
    if (fclose(fk) != 0) {
        fk = NULL;
        fprintf(stderr, "otp-demo: key stream error\n");
        rc = EX_INPUT;
        goto done;
    }
    fk = NULL;

    rc = otp_commit_tmp(plaintexttmp, plain_path, overwrite);
    if (rc != EX_OK) {
        goto done;
    }
    printf("otp-demo: decrypted %lld bytes\n", total);
    printf("otp-demo:   plaintext : %s\n", plain_path);
    printf("otp-demo: NOTE: the key file was used once; destroy it now.\n");
    rc = EX_OK;

done:
    if (fc != NULL) {
        fclose(fc);
    }
    if (fk != NULL) {
        fclose(fk);
    }
    if (fp != NULL) {
        fclose(fp);
    }
    if (rc != EX_OK) {
        otp_unlink_quiet(plaintexttmp);
    }
    otp_zeroise(cipherbuf, block_size);
    free(cipherbuf);
    otp_zeroise(keybuf, block_size);
    free(keybuf);
    return rc;
}
