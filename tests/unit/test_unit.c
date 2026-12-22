/* test_unit.c - unit & integration tests for the otp-demo core.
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
 * Dependency-free mini harness: CHECK asserts, RUN registers a case.
 * main() returns 0 when every check passed, 1 otherwise.
 */
#include "otp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__GNUC__) && !defined(__clang__)
/* jp() joins a small literal name onto g_dir (always "."); gcc cannot
 * see the constant lengths through snprintf and warns spuriously. */
#pragma GCC diagnostic ignored "-Wformat-truncation"
#endif

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#include <io.h>
#include <process.h>
#include <sys/stat.h>
#define MKDIR(p) _mkdir(p)
#define RMDIR_SHIM(p) _rmdir(p)
#define GETPID() _getpid()
#else
#include <dirent.h>
#include <unistd.h>
#include <sys/stat.h>
#define MKDIR(p) mkdir((p), 0700)
#define RMDIR_SHIM(p) rmdir(p)
#define GETPID() getpid()
#endif

static int failures = 0;
static int checks = 0;
static char g_dir[OTP_PATH_MAX];
static char g_root[OTP_PATH_MAX]; /* original cwd, valid iff g_root_valid */
static int g_root_valid = 0;
static char g_scratch[OTP_PATH_MAX]; /* scratch dir path from root */

#define CHECK(cond)                                                       \
    do {                                                                  \
        checks++;                                                         \
        if (!(cond)) {                                                    \
            failures++;                                                   \
            printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
        }                                                                 \
    } while (0)

#define RUN(name)                                                         \
    do {                                                                  \
        int before = failures;                                            \
        printf("== %s\n", #name);                                         \
        name();                                                           \
        printf("   %s\n", failures == before ? "ok" : "FAILED");         \
    } while (0)

/* ------------------------------------------------------------- helpers */

/* Scratch lives under the current working directory (the build dir under
 * ctest): on some locked-down machines AV policy blocks freshly built
 * unsigned binaries from creating entries in the user TEMP, while the
 * workspace stays writable. */
static void make_scratch_dir(void)
{
    int counter = 0;
    char path[OTP_PATH_MAX];
    for (;;) {
        snprintf(path, sizeof(path), "./otp_scratch_%ld_%d", (long)GETPID(),
                 counter);
        if (MKDIR(path) == 0) {
            break;
        }
        if (++counter > 64) {
            printf("cannot create scratch dir: %s\n", path);
            exit(2);
        }
    }
#ifdef _WIN32
    g_root_valid = (_getcwd(g_root, sizeof(g_root)) != NULL);
    if (_chdir(path) != 0) {
        printf("cannot enter scratch dir: %s\n", path);
        exit(2);
    }
#else
    g_root_valid = (getcwd(g_root, sizeof(g_root)) != NULL);
    if (chdir(path) != 0) {
        printf("cannot enter scratch dir: %s\n", path);
        exit(2);
    }
#endif
    if (!g_root_valid) {
        /* e.g. UNC working directory under MSVC: cleanup of the scratch
         * dir will be skipped and reported instead of silently leaking. */
        printf("   note: cwd name unavailable; scratch dir left in place\n");
    }
    strcpy(g_scratch, path);
    strcpy(g_dir, ".");
}

static void remove_scratch_dir(void)
{
    if (!g_root_valid) {
        return;
    }
#ifdef _WIN32
    if (_chdir(g_root) == 0) {
        if (_rmdir(g_scratch) != 0) {
            printf("   note: scratch dir not empty, left behind: %s\n",
                   g_scratch);
        }
    }
#else
    if (chdir(g_root) == 0) {
        if (rmdir(g_scratch) != 0) {
            printf("   note: scratch dir not empty, left behind: %s\n",
                   g_scratch);
        }
    }
#endif
}

/* Number of leftover staging files in the scratch directory. Must be 0
 * after every case (FR-23). Scans real directory entries because the
 * staging name carries an auto-incrementing sequence we cannot predict
 * from outside the encryption call. */
static int count_tmp_files(void)
{
#ifdef _WIN32
    struct _finddata_t fd;
    intptr_t h = _findfirst("*.otp-tmp", &fd);
    int n = 0;
    if (h == (intptr_t)-1) {
        return 0;
    }
    do {
        n++;
    } while (_findnext(h, &fd) == 0);
    _findclose(h);
    return n;
#else
    DIR *d = opendir(".");
    struct dirent *de;
    int n = 0;
    if (d == NULL) {
        return -1;
    }
    while ((de = readdir(d)) != NULL) {
        size_t l = strlen(de->d_name);
        if (l >= 8 && strcmp(de->d_name + l - 8, ".otp-tmp") == 0) {
            n++;
        }
    }
    closedir(d);
    return n;
#endif
}

static void jp(char *out, size_t n, const char *name)
{
    snprintf(out, n, "%s/%s", g_dir, name);
}

static void write_file(const char *path, const uint8_t *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        printf("  FAIL cannot create %s\n", path);
        failures++;
        return;
    }
    if (len > 0 && fwrite(data, 1, len, f) != len) {
        printf("  FAIL cannot write %s\n", path);
        failures++;
    }
    fclose(f);
}

static uint8_t *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    long sz;
    uint8_t *buf;
    *len = 0;
    if (f == NULL) {
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    buf = (uint8_t *)malloc((size_t)sz + 1);
    if (buf != NULL && (size_t)sz > 0 && fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        buf = NULL;
    }
    if (buf != NULL) {
        *len = (size_t)sz;
    }
    fclose(f);
    return buf;
}

static void fill_pseudo(uint8_t *b, size_t n)
{
    static uint64_t seed = 0;
    size_t i;
    if (seed == 0) {
        seed = (uint64_t)(uintptr_t)b ^ (uint64_t)time(NULL) ^
               ((uint64_t)GETPID() << 17);
    }
    for (i = 0; i < n; i++) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        b[i] = (uint8_t)(seed >> 33);
    }
}

static int stub_calls;
static int stub_fail_after; /* return EX_RANDOM once calls >= this */

static int stub_rng(uint8_t *b, size_t n)
{
    if (stub_calls++ >= stub_fail_after) {
        return EX_RANDOM;
    }
    fill_pseudo(b, n);
    return EX_OK;
}

/* ---------------------------------------------------------------- tests */

static void test_xor(void)
{
    uint8_t a[6] = {0xff, 0x0f, 0x00, 0xaa, 0x55, 0x12};
    uint8_t b[6] = {0x0f, 0xff, 0xff, 0xaa, 0x55, 0xed};
    uint8_t a0[6];
    memcpy(a0, a, 6);
    otp_xor_blocks(a, b, 6);
    CHECK(a[0] == (uint8_t)(a0[0] ^ b[0]));
    CHECK(a[1] == (uint8_t)(a0[1] ^ b[1]));
    CHECK(a[2] == (uint8_t)(a0[2] ^ b[2]));
    CHECK(a[3] == 0x00);
    CHECK(a[4] == 0x00);
    CHECK(a[5] == (uint8_t)(0x12 ^ 0xed));
    otp_xor_blocks(a, b, 6); /* self-inverse */
    CHECK(memcmp(a, a0, 6) == 0);
}

static void test_parse_size(void)
{
    size_t v;
    CHECK(otp_parse_size("1", &v) == 0 && v == 1);
    CHECK(otp_parse_size("65536", &v) == 0 && v == 65536);
    CHECK(otp_parse_size("16777216", &v) == 0 && v == OTP_BLOCK_MAX);
    CHECK(otp_parse_size("0012", &v) == 0 && v == 12); /* leading zeros ok */
    CHECK(otp_parse_size("0", &v) == -1);
    CHECK(otp_parse_size("16777217", &v) == -1);
    CHECK(otp_parse_size("99999999999999999999999", &v) == -1);
    CHECK(otp_parse_size("abc", &v) == -1);
    CHECK(otp_parse_size("", &v) == -1);
    CHECK(otp_parse_size("42x", &v) == -1);
    CHECK(otp_parse_size("-5", &v) == -1);
    /* strict decimal: no whitespace, sign, base prefixes, exponents */
    CHECK(otp_parse_size(" 5", &v) == -1);
    CHECK(otp_parse_size("+5", &v) == -1);
    CHECK(otp_parse_size("0x10", &v) == -1);
    CHECK(otp_parse_size("1e3", &v) == -1);
    CHECK(otp_parse_size("5 ", &v) == -1);
    CHECK(otp_parse_size(NULL, &v) == -1);
}

static void test_zeroise(void)
{
    uint8_t buf[64];
    size_t i;
    memset(buf, 0xab, sizeof(buf));
    otp_zeroise(buf, sizeof(buf));
    for (i = 0; i < sizeof(buf); i++) {
        CHECK(buf[i] == 0);
    }
    otp_zeroise(NULL, 16); /* must not crash */
}

static void test_rng(void)
{
    uint8_t a[4096], b[4096];
    if (!otp_rng_supported()) {
        printf("   (platform has no CSPRNG; skipped)\n");
        return;
    }
    CHECK(otp_rng_backend() != NULL && otp_rng_backend()[0] != '\0');
    CHECK(otp_rng_fill(a, sizeof(a)) == EX_OK);
    CHECK(otp_rng_fill(b, sizeof(b)) == EX_OK);
    CHECK(memcmp(a, b, sizeof(a)) != 0); /* identical 4 KiB = broken RNG */
    CHECK(otp_rng_fill(a, 0) == EX_OK);
    CHECK(otp_rng_fill(b, 1) == EX_OK);
}

/* RNG chunking regression: the Windows backend shards at 4 KiB. A loop
 * that failed to advance (or skipped the tail) would repeat a chunk or
 * leave stale bytes; exact multiples AND +1 sizes catch both. */
static void test_rng_chunking(void)
{
    uint8_t big[65536 + 1];
    if (!otp_rng_supported()) {
        return;
    }
    memset(big, 0xa5, sizeof(big));
    CHECK(otp_rng_fill(big, 4097) == EX_OK); /* crosses one boundary */
    CHECK(big[4096] != 0xa5);                /* tail actually filled */
    memset(big, 0x5a, sizeof(big));
    CHECK(otp_rng_fill(big, 8192) == EX_OK); /* exactly two shards */
    CHECK(memcmp(big, big + 4096, 4096) != 0); /* shard1 != shard2 */
    memset(big, 0x33, sizeof(big));
    CHECK(otp_rng_fill(big, sizeof(big)) == EX_OK); /* 16 shards + 1 byte */
    CHECK(big[sizeof(big) - 1] != 0x33);
    /* no repeated 4 KiB block anywhere inside one 64 KiB fill */
    {
        int dup = 0;
        size_t x, y;
        for (x = 0; x + 4096 <= sizeof(big); x += 4096) {
            for (y = x + 4096; y + 4096 <= sizeof(big); y += 4096) {
                if (memcmp(big + x, big + y, 4096) == 0) {
                    dup = 1;
                }
            }
        }
        CHECK(!dup);
    }
}

static void test_paths_same(void)
{
    char p[OTP_PATH_MAX], q[OTP_PATH_MAX];
    jp(p, sizeof(p), "same1.bin");
    write_file(p, (const uint8_t *)"x", 1);
    jp(q, sizeof(q), "same2.bin");

    CHECK(otp_paths_same(p, p) == 1);
    CHECK(otp_paths_same(p, q) == 0);
    CHECK(otp_paths_same("./same1.bin", p) == 1);
    CHECK(otp_paths_same("sub/../same1.bin", p) == 1);
#ifdef _WIN32
    {
        char up[OTP_PATH_MAX];
        size_t i;
        strcpy(up, p);
        for (i = 0; up[i]; i++) {
            if (up[i] >= 'a' && up[i] <= 'z') {
                up[i] = (char)(up[i] - 'a' + 'A');
            }
        }
        CHECK(otp_paths_same(up, p) == 1); /* case-insensitive */
    }
#else
    { /* hardlink identity: same inode via different names */
        char lnk[OTP_PATH_MAX];
        jp(lnk, sizeof(lnk), "same1-link.bin");
        remove(lnk);
        if (link(p, lnk) == 0) {
            CHECK(otp_paths_same(p, lnk) == 1);
            remove(lnk);
        }
    }
    { /* symlink identity: same inode through a link (may lack perms) */
        char lnk[OTP_PATH_MAX];
        jp(lnk, sizeof(lnk), "same1-sym.bin");
        remove(lnk);
        if (symlink("same1.bin", lnk) == 0) {
            CHECK(otp_paths_same(lnk, p) == 1);
            CHECK(otp_paths_same("./same1-sym.bin", "same1.bin") == 1);
            remove(lnk);
        }
    }
    { /* a dangling symlink compares equal to other spellings of the
       * same link path; two differently-named links to the same MISSING
       * target are conservatively different (no target resolution for
       * paths that do not exist — a false negative here is safe: the
       * later exclusive create still fails closed) */
        char l1[OTP_PATH_MAX];
        jp(l1, sizeof(l1), "dangling-a.bin");
        remove(l1);
        if (symlink("no-such-target.bin", l1) == 0) {
            CHECK(otp_paths_same(l1, "dangling-a.bin") == 1);
            remove(l1);
        }
    }
#endif
    remove(p);
}

#ifndef _WIN32
static void test_normalize(void)
{
    char out[OTP_PATH_MAX];
    char cwd[OTP_PATH_MAX];

    CHECK(otp_normalize("/a/b/../c", out, sizeof(out)) == EX_OK);
    CHECK(strcmp(out, "/a/c") == 0);
    CHECK(otp_normalize("/a/./b", out, sizeof(out)) == EX_OK);
    CHECK(strcmp(out, "/a/b") == 0);
    CHECK(otp_normalize("/a/b/", out, sizeof(out)) == EX_OK);
    CHECK(strcmp(out, "/a/b") == 0);
    CHECK(otp_normalize("//a///b", out, sizeof(out)) == EX_OK);
    CHECK(strcmp(out, "/a/b") == 0);
    CHECK(otp_normalize("/..", out, sizeof(out)) == EX_OK);
    CHECK(strcmp(out, "/") == 0);
    CHECK(otp_normalize("/a/../../b", out, sizeof(out)) == EX_OK);
    CHECK(strcmp(out, "/b") == 0);
    /* relative: anchored at cwd */
    CHECK(getcwd(cwd, sizeof(cwd)) != NULL);
    CHECK(otp_normalize("a", out, sizeof(out)) == EX_OK);
    CHECK(strcmp(out + strlen(cwd), "/a") == 0);
    CHECK(otp_normalize("./a", out, sizeof(out)) == EX_OK);
    CHECK(strcmp(out + strlen(cwd), "/a") == 0);
    /* escaping the cwd fails closed */
    CHECK(otp_normalize("x/../..", out, sizeof(out)) == EX_IO);
    /* more components than MAX_PARTS fails closed, never truncates */
    {
        char deep[OTP_PATH_MAX];
        size_t i;
        strcpy(deep, "/");
        for (i = 0; i < 300; i++) {
            strcat(deep, "x/");
        }
        CHECK(otp_normalize(deep, out, sizeof(out)) == EX_IO);
    }
    /* output size respected exactly */
    CHECK(otp_normalize("/ab", out, 3) == EX_IO);
    CHECK(otp_normalize("/ab", out, 4) == EX_OK);
    CHECK(strcmp(out, "/ab") == 0);
}
#endif

static void test_tmp_path(void)
{
    char out[OTP_PATH_MAX], out2[OTP_PATH_MAX], pat[64];
    snprintf(pat, sizeof(pat), ".%ld.", (long)GETPID());
    CHECK(otp_make_tmp_path("/x/y.bin", out, sizeof(out)) == EX_OK);
    /* form: /x/y.bin.<pid>.<seq>.otp-tmp  (prefix + pid token + suffix) */
    CHECK(strncmp(out, "/x/y.bin.", 9) == 0);
    CHECK(strstr(out, pat) != NULL);
    CHECK(strcmp(out + strlen(out) - 8, ".otp-tmp") == 0);

    CHECK(otp_make_tmp_path("/x/y.bin", out2, sizeof(out2)) == EX_OK);
    CHECK(strcmp(out, out2) != 0); /* in-process sequence differs */

    CHECK(otp_make_tmp_path("/x/y.bin", out, 8) == EX_IO); /* too small */

    { /* over-long targets are refused, not truncated */
        char huge[OTP_PATH_MAX + 64];
        size_t i;
        for (i = 0; i < OTP_PATH_MAX + 1; i++) {
            huge[i] = 'a';
        }
        huge[OTP_PATH_MAX + 1] = '\0';
        CHECK(otp_make_tmp_path(huge, out, sizeof(out)) == EX_IO);
    }
}

static void test_create_excl(void)
{
    char f[OTP_PATH_MAX];
    FILE *a, *b;
    jp(f, sizeof(f), "ce.bin");
    remove(f);
    a = otp_create_excl(f, 1);
    CHECK(a != NULL);
    if (a != NULL) {
        fclose(a);
    }
    b = otp_create_excl(f, 1); /* second exclusive create must fail */
    CHECK(b == NULL);
    if (b != NULL) {
        fclose(b);
    }
#ifndef _WIN32
    { /* secret key staging file must land exactly 0600 (AC-08) */
        struct stat st;
        CHECK(stat(f, &st) == 0);
        CHECK((st.st_mode & 07777) == 0600);
    }
#endif
    remove(f);
}

static void test_commit_tmp(void)
{
    char tmp[OTP_PATH_MAX], tgt[OTP_PATH_MAX], dir[OTP_PATH_MAX];
    jp(tmp, sizeof(tmp), "cm.tmp");
    jp(tgt, sizeof(tgt), "cm.bin");
    remove(tmp);
    remove(tgt);

    write_file(tmp, (const uint8_t *)"NEW", 3);
    CHECK(otp_commit_tmp(tmp, tgt, 0) == EX_OK); /* publish fresh */
    CHECK(!otp_file_exists(tmp));                /* staging name gone */
    {
        size_t len;
        uint8_t *d = read_file(tgt, &len);
        CHECK(d != NULL && len == 3);
        free(d);
    }

    /* no-overwrite must refuse an existing target */
    write_file(tmp, (const uint8_t *)"X", 1);
    CHECK(otp_commit_tmp(tmp, tgt, 0) == EX_OUTPUT);
    {
        size_t len;
        uint8_t *d = read_file(tgt, &len);
        CHECK(d != NULL && len == 3); /* original untouched */
        free(d);
    }
    remove(tmp);

    /* overwrite replaces atomically */
    write_file(tmp, (const uint8_t *)"YY", 2);
    CHECK(otp_commit_tmp(tmp, tgt, 1) == EX_OK);
    {
        size_t len;
        uint8_t *d = read_file(tgt, &len);
        CHECK(d != NULL && len == 2);
        free(d);
    }
    remove(tgt);

    /* a directory target never accepts a commit and is never destroyed */
    jp(dir, sizeof(dir), "cm.dir");
    MKDIR(dir);
    write_file(tmp, (const uint8_t *)"Z", 1);
    CHECK(otp_commit_tmp(tmp, dir, 1) != EX_OK);
    CHECK(otp_file_exists(tmp)); /* failed commit keeps the staged data */
    remove(tmp);
    CHECK(otp_file_exists(dir));
    RMDIR_SHIM(dir);
}

static void test_roundtrip(size_t size, size_t bs, const char *tag)
{
    char p[OTP_PATH_MAX], k[OTP_PATH_MAX], c[OTP_PATH_MAX], o[OTP_PATH_MAX];
    uint8_t *data, *back, *kbuf;
    size_t dlen, klen;
    int rc;

    { /* unique names per tag */
        char kk[OTP_PATH_MAX];
        snprintf(kk, sizeof(kk), "%s.p", tag);
        jp(p, sizeof(p), kk);
        snprintf(kk, sizeof(kk), "%s.key", tag);
        jp(k, sizeof(k), kk);
        snprintf(kk, sizeof(kk), "%s.bin", tag);
        jp(c, sizeof(c), kk);
        snprintf(kk, sizeof(kk), "%s.out", tag);
        jp(o, sizeof(o), kk);
    }

    data = (uint8_t *)malloc(size ? size : 1);
    if (data == NULL) {
        CHECK(data != NULL);
        return;
    }
    if (size > 0) {
        fill_pseudo(data, size);
    }
    write_file(p, data, size);

    rc = otp_encrypt_file(p, k, c, bs, 0, NULL);
    CHECK(rc == EX_OK);
    CHECK(otp_file_exists(k));
    CHECK(otp_file_exists(c));
    CHECK(count_tmp_files() == 0); /* no staging leftovers */

    {
        long long sc, sk;
        CHECK(otp_file_size(c, &sc) == EX_OK && (size_t)sc == size);
        CHECK(otp_file_size(k, &sk) == EX_OK && (size_t)sk == size); /* FR-05 */
    }

    kbuf = read_file(k, &klen);
    CHECK(kbuf != NULL && klen == size);
    if (size > 0 && kbuf != NULL) {
        CHECK(memcmp(kbuf, data, size) != 0); /* key is not the plaintext */
    }
    free(kbuf);

    rc = otp_decrypt_file(c, k, o, bs, 0);
    CHECK(rc == EX_OK);
    CHECK(count_tmp_files() == 0);
    back = read_file(o, &dlen);
    CHECK(back != NULL && dlen == size);
    if (back != NULL && size > 0) {
        CHECK(memcmp(back, data, size) == 0); /* AC-01 */
    }
    free(back);
    free(data);

    remove(p);
    remove(k);
    remove(c);
    remove(o);
}

static void test_roundtrip_small(void)  { test_roundtrip(12345, 65536, "rt-a"); }
static void test_roundtrip_empty(void)  { test_roundtrip(0, 4096, "rt-e"); }
static void test_roundtrip_cross(void)  { test_roundtrip(1000, 7, "rt-c"); }
static void test_roundtrip_onebyte(void){ test_roundtrip(300, 1, "rt-b"); }
static void test_roundtrip_large(void)  { test_roundtrip(1u << 20, 1024, "rt-l"); }
static void test_roundtrip_maxblock(void)
{ /* OTP_BLOCK_MAX actually runs end to end (bounded-memory claim) */
    test_roundtrip(70000, OTP_BLOCK_MAX, "rt-m");
}

static void test_length_mismatch(void)
{
    char p[OTP_PATH_MAX], k[OTP_PATH_MAX], c[OTP_PATH_MAX], o[OTP_PATH_MAX];
    uint8_t data[100];
    int rc;
    jp(p, sizeof(p), "len.p");
    jp(k, sizeof(k), "len.k");
    jp(c, sizeof(c), "len.c");
    jp(o, sizeof(o), "len.o");
    fill_pseudo(data, sizeof(data));
    write_file(p, data, sizeof(data));
    CHECK(otp_encrypt_file(p, k, c, 32, 0, NULL) == EX_OK);

    { /* grow the key by 3 bytes */
        FILE *f = fopen(k, "ab");
        CHECK(f != NULL);
        if (f) {
            fwrite("xyz", 1, 3, f);
            fclose(f);
        }
    }
    rc = otp_decrypt_file(c, k, o, 32, 0);
    CHECK(rc == EX_LENGTH); /* AC-04 */
    CHECK(!otp_file_exists(o));

    { /* truncate the key below cipher length (98 < 100) */
        size_t len;
        uint8_t *kb = read_file(k, &len);
        CHECK(kb != NULL && len == sizeof(data) + 3);
        if (kb != NULL) {
            FILE *f = fopen(k, "wb");
            if (f) {
                fwrite(kb, 1, len - 5, f);
                fclose(f);
            }
            free(kb);
        }
    }
    rc = otp_decrypt_file(c, k, o, 32, 0);
    CHECK(rc == EX_LENGTH);
    CHECK(!otp_file_exists(o)); /* FR-24: no half output */

    remove(p);
    remove(k);
    remove(c);
    remove(o);
}

static void test_overwrite_refused(void)
{
    char p[OTP_PATH_MAX], k[OTP_PATH_MAX], c[OTP_PATH_MAX], o[OTP_PATH_MAX];
    uint8_t data[64];
    size_t len;
    uint8_t *kb;
    jp(p, sizeof(p), "ow.p");
    jp(k, sizeof(k), "ow.k");
    jp(c, sizeof(c), "ow.c");
    jp(o, sizeof(o), "ow.o");
    fill_pseudo(data, sizeof(data));
    write_file(p, data, sizeof(data));

    write_file(k, (const uint8_t *)"OLDKEY-CONTENT", 14);
    CHECK(otp_encrypt_file(p, k, c, 16, 0, NULL) == EX_OUTPUT); /* FR-08 */
    kb = read_file(k, &len);
    CHECK(kb != NULL && len == 14 && memcmp(kb, "OLDKEY-CONTENT", 14) == 0);
    free(kb);
    CHECK(!otp_file_exists(c));
    CHECK(count_tmp_files() == 0);

    /* --force replaces the key with a fresh, correct one */
    CHECK(otp_encrypt_file(p, k, c, 16, 1, NULL) == EX_OK); /* AC-12 */
    kb = read_file(k, &len);
    CHECK(kb != NULL && len == sizeof(data));
    CHECK(kb == NULL || memcmp(kb, "OLDKEY-CONTENT", 14) != 0);
    free(kb);

    /* refuse to overwrite the decrypt target too */
    write_file(o, (const uint8_t *)"keepme", 6);
    CHECK(otp_decrypt_file(c, k, o, 16, 0) == EX_OUTPUT); /* FR-12 */
    remove(p);
    remove(k);
    remove(c);
    remove(o);
}

/* --force regression (data-loss class): a staged output that cannot be
 * published must never have destroyed user data mid-flight. A directory
 * cipher target must be rejected BEFORE staging, leaving the
 * pre-existing key intact. */
static void test_force_dir_target_keeps_data(void)
{
    char p[OTP_PATH_MAX], k[OTP_PATH_MAX], c[OTP_PATH_MAX];
    uint8_t data[64];
    size_t len;
    uint8_t *kb;
    jp(p, sizeof(p), "fd.p");
    jp(k, sizeof(k), "fd.k");
    jp(c, sizeof(c), "fd.dir");
    fill_pseudo(data, sizeof(data));
    write_file(p, data, sizeof(data));

    write_file(k, (const uint8_t *)"PRECIOUS", 8);
    remove(c);
    MKDIR(c);

    CHECK(otp_encrypt_file(p, k, c, 16, 1, NULL) == EX_OUTPUT);
    kb = read_file(k, &len);
    CHECK(kb != NULL && len == 8 && memcmp(kb, "PRECIOUS", 8) == 0);
    free(kb);
    CHECK(count_tmp_files() == 0);
    CHECK(otp_file_exists(c)); /* the directory is untouched */

    remove(p);
    remove(k);
    RMDIR_SHIM(c);
}

static void test_rng_failure_cleanup(void)
{
    char p[OTP_PATH_MAX], k[OTP_PATH_MAX], c[OTP_PATH_MAX];
    uint8_t data[128];
    int rc;
    jp(p, sizeof(p), "rf.p");
    jp(k, sizeof(k), "rf.k");
    jp(c, sizeof(c), "rf.c");
    fill_pseudo(data, sizeof(data));
    write_file(p, data, sizeof(data));

    /* block size 32 => 4 blocks; fail on the 3rd fill (calls seen: 2) */
    stub_calls = 0;
    stub_fail_after = 2;
    rc = otp_encrypt_file(p, k, c, 32, 0, stub_rng);
    CHECK(rc == EX_RANDOM); /* AC-05 */
    CHECK(!otp_file_exists(k));
    CHECK(!otp_file_exists(c));
    CHECK(count_tmp_files() == 0); /* staged temps cleaned (FR-23) */
    remove(p);
}

static void test_same_path_refused(void)
{
    char p[OTP_PATH_MAX], k[OTP_PATH_MAX], c[OTP_PATH_MAX];
    uint8_t data[16];
    jp(p, sizeof(p), "sp.p");
    jp(k, sizeof(k), "sp.k");
    jp(c, sizeof(c), "sp.c");
    fill_pseudo(data, sizeof(data));
    write_file(p, data, sizeof(data));

    /* output == input must fail even with --force (FR-21 / AC-07) */
    CHECK(otp_encrypt_file(p, k, p, 16, 1, NULL) == EX_OUTPUT);
    CHECK(otp_encrypt_file(p, p, c, 16, 1, NULL) == EX_OUTPUT);
    CHECK(otp_encrypt_file(p, c, c, 16, 1, NULL) == EX_OUTPUT);
    CHECK(otp_decrypt_file(c, k, c, 16, 1) == EX_OUTPUT);
    CHECK(otp_decrypt_file(c, k, k, 16, 1) == EX_OUTPUT);

    remove(p);
    remove(k);
    remove(c);
}

static void test_missing_input(void)
{
    char p[OTP_PATH_MAX], k[OTP_PATH_MAX], c[OTP_PATH_MAX];
    jp(p, sizeof(p), "mi.nope");
    jp(k, sizeof(k), "mi.k");
    jp(c, sizeof(c), "mi.c");
    CHECK(otp_encrypt_file(p, k, c, 16, 0, NULL) == EX_INPUT);
    CHECK(!otp_file_exists(k) && !otp_file_exists(c));
    /* decrypt with a missing cipher and a missing (distinct) key */
    CHECK(otp_decrypt_file(p, "otp-missing-key.bin", c, 16, 0) == EX_INPUT);
}

/* Non-regular inputs are rejected: a directory can never be plaintext,
 * cipher, or key (otp_file_size enforces S_IFREG on both platforms). */
static void test_nonregular_input(void)
{
    char p[OTP_PATH_MAX], k[OTP_PATH_MAX], c[OTP_PATH_MAX], o[OTP_PATH_MAX];
    char dir[OTP_PATH_MAX];
    long long sz;
    jp(p, sizeof(p), "nr.p");
    jp(k, sizeof(k), "nr.k");
    jp(c, sizeof(c), "nr.c");
    jp(o, sizeof(o), "nr.o");
    jp(dir, sizeof(dir), "nr-data.dir");

    write_file(p, (const uint8_t *)"hello", 5);
    remove(dir);
    CHECK(MKDIR(dir) == 0);

    CHECK(otp_file_size(dir, &sz) == EX_INPUT); /* dir is not a file */
    CHECK(otp_encrypt_file(dir, k, c, 16, 0, NULL) == EX_INPUT);
    CHECK(otp_decrypt_file(dir, k, o, 16, 0) == EX_INPUT);
    CHECK(otp_decrypt_file(c, dir, o, 16, 0) == EX_INPUT);

    remove(p);
    remove(k);
    remove(c);
    remove(o);
    RMDIR_SHIM(dir);
}

/* Core-level block-size validation (independent of the CLI parser). */
static void test_block_bounds(void)
{
    char p[OTP_PATH_MAX], k[OTP_PATH_MAX], c[OTP_PATH_MAX];
    jp(p, sizeof(p), "bb.p");
    jp(k, sizeof(k), "bb.k");
    jp(c, sizeof(c), "bb.c");
    write_file(p, (const uint8_t *)"x", 1);
    CHECK(otp_encrypt_file(p, k, c, 0, 0, NULL) == EX_USAGE);
    CHECK(otp_encrypt_file(p, k, c, OTP_BLOCK_MAX + 1, 0, NULL) == EX_USAGE);
    CHECK(otp_decrypt_file(c, k, p, 0, 0) == EX_USAGE);
    CHECK(otp_decrypt_file(c, k, p, OTP_BLOCK_MAX + 1, 0) == EX_USAGE);
    CHECK(count_tmp_files() == 0);
    remove(p);
    remove(k);
    remove(c);
}

int main(void)
{
    make_scratch_dir();
    printf("otp-demo unit tests (scratch: %s)\n", g_dir);

    RUN(test_xor);
    RUN(test_parse_size);
    RUN(test_zeroise);
    RUN(test_rng);
    RUN(test_rng_chunking);
    RUN(test_paths_same);
#ifndef _WIN32
    RUN(test_normalize);
#endif
    RUN(test_tmp_path);
    RUN(test_create_excl);
    RUN(test_commit_tmp);
    RUN(test_roundtrip_small);
    RUN(test_roundtrip_empty);
    RUN(test_roundtrip_cross);
    RUN(test_roundtrip_onebyte);
    RUN(test_roundtrip_large);
    RUN(test_roundtrip_maxblock);
    RUN(test_length_mismatch);
    RUN(test_overwrite_refused);
    RUN(test_force_dir_target_keeps_data);
    RUN(test_rng_failure_cleanup);
    RUN(test_same_path_refused);
    RUN(test_missing_input);
    RUN(test_nonregular_input);
    RUN(test_block_bounds);

    printf("\n%d checks, %d failures\n", checks, failures);
    remove_scratch_dir();
    return failures == 0 ? 0 : 1;
}
