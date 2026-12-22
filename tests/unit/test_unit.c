/* test_unit.c - unit & integration tests for the otp-demo core.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026-2027 MarchBeta2087
 *
 * Dependency-free mini harness: CHECK asserts, RUN registers a case,
 * main() returns the number of failed assertions.
 */
#include "otp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#include <process.h>
#include <sys/stat.h>
#define MKDIR(p) _mkdir(p)
#define GETPID() _getpid()
#else
#include <unistd.h>
#include <sys/stat.h>
#define MKDIR(p) mkdir((p), 0700)
#define GETPID() getpid()
#endif

static int failures = 0;
static int checks = 0;
static char g_dir[OTP_PATH_MAX];
static char g_root[OTP_PATH_MAX]; /* original cwd */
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
    if (_getcwd(g_root, sizeof(g_root)) == NULL) {
        strcpy(g_root, ".");
    }
    if (_chdir(path) != 0) {
        printf("cannot enter scratch dir: %s\n", path);
        exit(2);
    }
#else
    if (getcwd(g_root, sizeof(g_root)) == NULL) {
        strcpy(g_root, ".");
    }
    if (chdir(path) != 0) {
        printf("cannot enter scratch dir: %s\n", path);
        exit(2);
    }
#endif
    strcpy(g_scratch, path);
    strcpy(g_dir, ".");
}

static void remove_scratch_dir(void)
{
#ifdef _WIN32
    if (_chdir(g_root) == 0) {
        _rmdir(g_scratch);
    }
#else
    if (chdir(g_root) == 0) {
        rmdir(g_scratch);
    }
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
    CHECK(otp_parse_size("0", &v) == -1);
    CHECK(otp_parse_size("16777217", &v) == -1);
    CHECK(otp_parse_size("99999999999999999999999", &v) == -1);
    CHECK(otp_parse_size("abc", &v) == -1);
    CHECK(otp_parse_size("", &v) == -1);
    CHECK(otp_parse_size("42x", &v) == -1);
    CHECK(otp_parse_size("-5", &v) == -1);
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

static void test_paths_same(void)
{
    char p[OTP_PATH_MAX], q[OTP_PATH_MAX], r[OTP_PATH_MAX];
    jp(p, sizeof(p), "same1.bin");
    write_file(p, (const uint8_t *)"x", 1);
    jp(q, sizeof(q), "same2.bin");

    CHECK(otp_paths_same(p, p) == 1);
    CHECK(otp_paths_same(p, q) == 0);
    CHECK(otp_paths_same("./same1.bin", p) == 1);
    CHECK(otp_paths_same("sub/../same1.bin", p) == 1);
#ifdef _WIN32
    CHECK(otp_paths_same(p, q) == 0);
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
    CHECK(otp_paths_same(p, q) == 0);
    { /* hardlink identity: same inode via different names */
        char link[OTP_PATH_MAX];
        jp(link, sizeof(link), "same1-link.bin");
        remove(link);
        if (link(p, link) == 0) {
            CHECK(otp_paths_same(p, link) == 1);
            remove(link);
        }
    }
#endif
    (void)r;
    remove(p);
}

static void test_tmp_path(void)
{
    char out[OTP_PATH_MAX];
    char want[OTP_PATH_MAX];
    CHECK(otp_make_tmp_path("/x/y.bin", out, sizeof(out)) == EX_OK);
    snprintf(want, sizeof(want), "/x/y.bin.%ld.otp-tmp", (long)GETPID());
    CHECK(strcmp(out, want) == 0);
    CHECK(otp_make_tmp_path("/x/y.bin", out, 8) == EX_IO); /* too small */
}

static void test_roundtrip(size_t size, size_t bs, const char *tag)
{
    char p[OTP_PATH_MAX], k[OTP_PATH_MAX], c[OTP_PATH_MAX], o[OTP_PATH_MAX];
    uint8_t *data, *back, *kbuf;
    size_t dlen, klen;
    int rc;

    jp(p, sizeof(p), tag);
    jp(k, sizeof(k), "k-");
    jp(c, sizeof(c), "c-");
    jp(o, sizeof(o), "o-");
    { /* unique names per tag */
        char kk[OTP_PATH_MAX];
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
    if (size == 0) {
        /* empty file */
    } else {
        fill_pseudo(data, size);
        /* embed a self-inverse sanity: plaintext must not equal cipher */
    }
    write_file(p, data, size);

    rc = otp_encrypt_file(p, k, c, bs, 0, NULL);
    CHECK(rc == EX_OK);
    CHECK(otp_file_exists(k));
    CHECK(otp_file_exists(c));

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

static void test_rng_failure_cleanup(void)
{
    char p[OTP_PATH_MAX], k[OTP_PATH_MAX], c[OTP_PATH_MAX];
    char ktmp[OTP_PATH_MAX], ctmp[OTP_PATH_MAX];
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
    CHECK(otp_make_tmp_path(k, ktmp, sizeof(ktmp)) == EX_OK);
    CHECK(otp_make_tmp_path(c, ctmp, sizeof(ctmp)) == EX_OK);
    CHECK(!otp_file_exists(ktmp)); /* staged temps cleaned (FR-23) */
    CHECK(!otp_file_exists(ctmp));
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

int main(void)
{
    make_scratch_dir();
    printf("otp-demo unit tests (scratch: %s)\n", g_dir);

    RUN(test_xor);
    RUN(test_parse_size);
    RUN(test_zeroise);
    RUN(test_rng);
    RUN(test_paths_same);
    RUN(test_tmp_path);
    RUN(test_roundtrip_small);
    RUN(test_roundtrip_empty);
    RUN(test_roundtrip_cross);
    RUN(test_roundtrip_onebyte);
    RUN(test_roundtrip_large);
    RUN(test_length_mismatch);
    RUN(test_overwrite_refused);
    RUN(test_rng_failure_cleanup);
    RUN(test_same_path_refused);
    RUN(test_missing_input);

    printf("\n%d checks, %d failures\n", checks, failures);
    remove_scratch_dir();
    return failures == 0 ? 0 : 1;
}
