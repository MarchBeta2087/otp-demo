/* main.c - otp-demo command line front end.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026-2027 MarchBeta2087
 */
#include "otp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef OTP_VERSION
#define OTP_VERSION "0.0.0-unknown"
#endif

static void print_usage(FILE *f)
{
    fputs(
        "otp-demo - one-time-pad file encryption DEMO (not for production)\n"
        "\n"
        "Usage:\n"
        "  otp-demo encrypt <plaintext> <key-file> <cipher-file> [options]\n"
        "  otp-demo decrypt <cipher-file> <key-file> <plaintext> [options]\n"
        "  otp-demo help\n"
        "  otp-demo version\n"
        "\n"
        "Options:\n"
        "  --force             Replace existing key/cipher/output files.\n"
        "  --block-size N      Streaming chunk in bytes, 1..16777216\n"
        "                      (default 65536). Memory stays bounded.\n"
        "  -h, --help          Show this help.\n"
        "  -V, --version       Show version.\n"
        "\n"
        "Semantics:\n"
        "  * encrypt always generates a FRESH key file, exactly as long as\n"
        "    the plaintext; using an existing key for encryption is not\n"
        "    offered (key reuse breaks OTP security).\n"
        "  * cipher == plaintext XOR key, byte-wise, binary mode.\n"
        "  * decrypt requires len(cipher) == len(key), else fails closed.\n"
        "  * No authentication: tampering is silent. No key management.\n"
        "\n"
        "Exit codes:\n"
        "  0 ok | 1 usage | 2 input | 3 output/overwrite/same-path |\n"
        "  4 random source | 5 length mismatch | 6 I/O failure\n",
        f);
}

static void print_version(void)
{
    printf("otp-demo %s\n", OTP_VERSION);
    printf("License: GNU AGPL-3.0-or-later "
           "<https://www.gnu.org/licenses/agpl-3.0.html>\n");
    printf("This is free software: you are free to change and redistribute "
           "it. There is NO WARRANTY, to the extent permitted by law.\n");
    printf("Random source: %s\n", otp_rng_backend());
}

static int parse_block_size(const char *value, size_t *bs)
{
    if (otp_parse_size(value, bs) != 0) {
        fprintf(stderr, "otp-demo: invalid --block-size '%s' (want %llu..%llu)\n",
                value == NULL ? "" : value,
                (unsigned long long)OTP_BLOCK_MIN,
                (unsigned long long)OTP_BLOCK_MAX);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *pos[3];
    size_t npos = 0;
    size_t block_size = OTP_BLOCK_DEFAULT;
    int overwrite = 0;
    int i;
    const char *cmd;

    if (argc < 2) {
        print_usage(stderr);
        return EX_USAGE;
    }
    cmd = argv[1];

    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "-h") == 0 ||
        strcmp(cmd, "--help") == 0) {
        print_usage(stdout);
        return EX_OK;
    }
    if (strcmp(cmd, "version") == 0 || strcmp(cmd, "-V") == 0 ||
        strcmp(cmd, "--version") == 0) {
        print_version();
        return EX_OK;
    }
    if (strcmp(cmd, "encrypt") != 0 && strcmp(cmd, "decrypt") != 0) {
        fprintf(stderr, "otp-demo: unknown command: %s\n", cmd);
        print_usage(stderr);
        return EX_USAGE;
    }

    for (i = 2; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--force") == 0) {
            overwrite = 1;
        } else if (strcmp(a, "--block-size") == 0) {
            if (++i >= argc || parse_block_size(argv[i], &block_size) != 0) {
                return EX_USAGE;
            }
        } else if (strncmp(a, "--block-size=", 13) == 0) {
            if (parse_block_size(a + 13, &block_size) != 0) {
                return EX_USAGE;
            }
        } else if (a[0] == '-' && a[1] != '\0') {
            fprintf(stderr, "otp-demo: unknown option: %s\n", a);
            print_usage(stderr);
            return EX_USAGE;
        } else {
            if (npos >= 3) {
                fprintf(stderr, "otp-demo: too many arguments for '%s'\n",
                        cmd);
                print_usage(stderr);
                return EX_USAGE;
            }
            pos[npos++] = a;
        }
    }

    if (npos != 3) {
        fprintf(stderr, "otp-demo: '%s' requires exactly 3 file arguments\n",
                cmd);
        print_usage(stderr);
        return EX_USAGE;
    }

    if (strcmp(cmd, "encrypt") == 0) {
        return otp_encrypt_file(pos[0], pos[1], pos[2], block_size,
                                overwrite, otp_rng_fill);
    }
    return otp_decrypt_file(pos[0], pos[1], pos[2], block_size, overwrite);
}
