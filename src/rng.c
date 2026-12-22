/* rng.c - platform cryptographically secure random source.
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
 * FR-14: POSIX    -> /dev/urandom, looping over short reads.
 * FR-15: Windows  -> BCryptGenRandom, chunked under the API limit.
 * FR-17/FR-18:   never fall back to rand()/time-seeded output; unknown
 *                platforms fail closed.
 */
#include "otp.h"

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)

#include <windows.h>
#include <bcrypt.h>

/* Conservative per-call limit; BCryptGenRandom rejects oversized
 * requests, so we shard at 4 KiB. */
#define RNG_CHUNK 4096u

int otp_rng_supported(void) { return 1; }

int otp_rng_fill(uint8_t *buf, size_t len)
{
    while (len > 0) {
        ULONG chunk = (ULONG)(len > RNG_CHUNK ? RNG_CHUNK : len);
        NTSTATUS st = BCryptGenRandom(NULL, (PUCHAR)buf, chunk,
                                      BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (st != 0 /* STATUS_SUCCESS */) {
            return EX_RANDOM;
        }
        buf += chunk;
        len -= chunk;
    }
    return EX_OK;
}

const char *otp_rng_backend(void) { return "Windows BCryptGenRandom (bcrypt)"; }

#elif defined(__unix__) || defined(__APPLE__) || defined(unix)

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0 /* pre-2008 kernels: harmless leak window */
#endif

int otp_rng_supported(void) { return 1; }

int otp_rng_fill(uint8_t *buf, size_t len)
{
    int fd;
    size_t got = 0;

    if (len == 0) {
        return EX_OK;
    }
    fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return EX_RANDOM;
    }
    while (got < len) {
        ssize_t r = read(fd, buf + got, len - got);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return EX_RANDOM;
        }
        if (r == 0) { /* unexpected EOF: fail closed, never pad */
            close(fd);
            return EX_RANDOM;
        }
        got += (size_t)r;
    }
    close(fd);
    return EX_OK;
}

const char *otp_rng_backend(void) { return "/dev/urandom"; }

#else /* unsupported platform: fail closed */

int otp_rng_supported(void) { return 0; }

int otp_rng_fill(uint8_t *buf, size_t len)
{
    (void)buf;
    (void)len;
    return EX_RANDOM;
}

const char *otp_rng_backend(void) { return "none (no CSPRNG backend)"; }

#endif
