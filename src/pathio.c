/* pathio.c - portable filesystem helpers (binary-safe, C99 only).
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
 */
#include "otp.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WINVER
#define WINVER 0x0A00
#endif
#include <windows.h>
#include <sddl.h>
#include <fcntl.h>
#include <io.h>
#include <process.h>
#define OTP_PID() _getpid()
#ifdef _MSC_VER
/* MSVC maps stat() to the 32-bit variant; opt into the 64-bit one. */
#define OTP_STAT_T struct _stati64
#define OTP_STAT(p, s) _stati64((p), (s))
#else
#define OTP_STAT_T struct stat
#define OTP_STAT(p, s) stat((p), (s))
#endif
#else
#include <fcntl.h>
#include <unistd.h>
#define OTP_PID() getpid()
#define OTP_STAT_T struct stat
#define OTP_STAT(p, s) stat((p), (s))
#endif

/* True only for regular files (rejects directories, FIFOs, ...).
 * stat() follows symlinks, so a symlink to a regular file counts. */
static int otp_is_regular(const char *path, long long *size_out)
{
    OTP_STAT_T st;
    if (path == NULL || OTP_STAT(path, &st) != 0) {
        return 0;
    }
    if ((st.st_mode & S_IFMT) != S_IFREG) {
        return 0;
    }
    if (size_out != NULL) {
        *size_out = (long long)st.st_size;
    }
    return 1;
}

/* Existence of ANY filesystem entry (including directories): an output
 * target that is a directory must be refused, not overwritten. Use
 * otp_file_size when a readable regular file is required. */
int otp_file_exists(const char *path)
{
    OTP_STAT_T st;
    return path != NULL && OTP_STAT(path, &st) == 0;
}

int otp_file_size(const char *path, long long *out)
{
    long long sz = 0;
    if (!otp_is_regular(path, &sz)) {
        return EX_INPUT;
    }
    if (out != NULL) {
        *out = sz;
    }
    return EX_OK;
}

/* ------------------------------------------------------------- normalize */

#ifdef _WIN32

int otp_normalize(const char *path, char *out, size_t outsz)
{
    if (path == NULL || out == NULL || outsz == 0) {
        return EX_IO;
    }
    if (_fullpath(out, path, outsz) == NULL) {
        return EX_IO; /* buffer too small or malformed */
    }
    return EX_OK;
}

#else /* POSIX: logical normalization, realpath when possible */

#define MAX_PARTS 256

#ifdef PATH_MAX
#define OTP_CANON_MAX PATH_MAX
#else
#define OTP_CANON_MAX 4096
#endif

int otp_normalize(const char *path, char *out, size_t outsz)
{
    char cwd[OTP_PATH_MAX];
    char rest[OTP_PATH_MAX];
    char canon[OTP_CANON_MAX];
    char *parts[MAX_PARTS];
    size_t nparts = 0, floor = 0, pos = 0;
    int is_abs;
    char *tok;

    if (path == NULL || out == NULL || outsz < 2) {
        return EX_IO;
    }
    is_abs = (path[0] == '/');
    if (strlen(path) >= sizeof(rest)) {
        return EX_IO;
    }

    /* Symlink-resolving fast path when the target exists. realpath() may
     * write up to PATH_MAX bytes no matter what the caller's buffer size
     * is, so it lands in a local canonical-size buffer first and is only
     * copied to out when it fits. */
    if (realpath(path, canon) != NULL) {
        if (strlen(canon) + 1 > outsz) {
            return EX_IO;
        }
        strcpy(out, canon);
        return EX_OK;
    }

    if (!is_abs) {
        if (getcwd(cwd, sizeof(cwd)) == NULL) {
            return EX_IO;
        }
        /* Single pass: tokens are consumed once; re-running strtok over
         * an already-split buffer stops after the first token on glibc
         * (the embedded NUL looks like end-of-string). */
        for (tok = strtok(cwd, "/"); tok != NULL; tok = strtok(NULL, "/")) {
            if (strcmp(tok, ".") != 0) {
                if (nparts >= MAX_PARTS) {
                    return EX_IO; /* refuse to silently truncate */
                }
                parts[nparts++] = tok;
            }
        }
        floor = nparts; /* ".." can never pop above the cwd anchor */
    }

    strcpy(rest, path);
    for (tok = strtok(rest, "/"); tok != NULL; tok = strtok(NULL, "/")) {
        if (strcmp(tok, ".") == 0) {
            continue;
        }
        if (strcmp(tok, "..") == 0) {
            if (nparts > floor) {
                nparts--;
            } else if (!is_abs) {
                return EX_IO; /* escapes the current directory */
            }             /* absolute path: ".." at root is ignored */
            continue;
        }
        if (nparts >= MAX_PARTS) {
            return EX_IO;
        }
        parts[nparts++] = tok;
    }

    out[0] = '\0';
    if (nparts == 0) {
        out[0] = '/';
        out[1] = '\0';
        return EX_OK;
    }
    for (size_t i = 0; i < nparts; i++) {
        size_t l = strlen(parts[i]);
        /* need: '/' + l chars + '\0' => pos + l + 1 <= outsz - 1 */
        if (pos + l + 2 > outsz) {
            return EX_IO;
        }
        out[pos++] = '/';
        memcpy(out + pos, parts[i], l);
        pos += l;
    }
    out[pos] = '\0';
    return EX_OK;
}

#endif /* _WIN32 */

int otp_paths_same(const char *a, const char *b)
{
    char na[OTP_PATH_MAX], nb[OTP_PATH_MAX];

    if (a == NULL || b == NULL) {
        return 0;
    }
#ifndef _WIN32
    {
        struct stat sa, sb;
        if (stat(a, &sa) == 0 && stat(b, &sb) == 0) {
            return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
        }
    }
#endif
    if (otp_normalize(a, na, sizeof(na)) != EX_OK) {
        return strcmp(a, b) == 0;
    }
    if (otp_normalize(b, nb, sizeof(nb)) != EX_OK) {
        return strcmp(a, b) == 0;
    }
#ifdef _WIN32
    return _stricmp(na, nb) == 0;
#else
    return strcmp(na, nb) == 0;
#endif
}

/* ---------------------------------------------------------- staging I/O */

int otp_make_tmp_path(const char *target, char *out, size_t outsz)
{
    /* pid makes the name unique across processes; the in-process counter
     * keeps repeated calls for the same target distinct. */
    static unsigned seq = 0;
    int k;
    if (target == NULL || out == NULL) {
        return EX_IO;
    }
    seq++;
    k = snprintf(out, outsz, "%s.%ld.%u.otp-tmp", target,
                 (long)OTP_PID(), seq % 1000u);
    if (k < 0 || (size_t)k >= outsz) {
        return EX_IO; /* path too long */
    }
    return EX_OK;
}

#ifdef _WIN32
/* Best effort: replace the inherited directory ACL with an owner-only
 * protected DACL ("D:P(A;;GA;;;OW)") for secret files. Filesystems
 * without ACL support (FAT/exFAT) cannot restrict anything; the caller
 * warns. Requires advapi32 (SDDL conversion). */
static int otp_apply_owner_only_dacl(const char *path)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    int ok = 0;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorA(
            "D:P(A;;GA;;;OW)", SDDL_REVISION_1, &sd, NULL)) {
        ok = SetFileSecurityA(path, DACL_SECURITY_INFORMATION, sd) != 0;
        (void)LocalFree(sd);
    }
    return ok;
}
#endif

FILE *otp_create_excl(const char *path, int secret)
{
    int fd;
#ifdef _WIN32
    fd = _open(path, _O_CREAT | _O_EXCL | _O_WRONLY | _O_BINARY,
               _S_IREAD | _S_IWRITE);
#else
    mode_t mask = umask(0);
    mode_t mode;
    umask(mask);
    mode = secret ? (mode_t)0600 : (mode_t)(0666 & ~mask);
    fd = open(path, O_CREAT | O_EXCL | O_WRONLY, mode);
#endif
    if (fd < 0) {
        return NULL;
    }
#ifdef _WIN32
    if (secret && !otp_apply_owner_only_dacl(path)) {
        fprintf(stderr, "otp-demo: warning: could not restrict key file "
                        "permissions; it inherits the directory ACL "
                        "(FAT/exFAT cannot restrict at all): %s\n",
                path);
    }
#endif
    {
        FILE *f = fdopen(fd, "wb");
        if (f == NULL) {
            int saved = errno;
#ifdef _WIN32
            _close(fd);
#else
            close(fd);
#endif
            errno = saved;
            return NULL;
        }
        return f;
    }
}

/* Atomic publish of the staged file:
 *  - POSIX: overwrite -> rename(2) replaces the target atomically;
 *    no overwrite -> link(2) publishes exclusively and fails with
 *    EEXIST if the target appeared since staging started (closes the
 *    old check-then-rename race).
 *  - Windows: MoveFileExA; with MOVEFILE_REPLACE_EXISTING the rename
 *    replaces atomically, without it an existing target fails with
 *    ERROR_FILE_EXISTS. The staged temp is never unlinked first, so a
 *    failure can never destroy a pre-existing target.
 */
int otp_commit_tmp(const char *tmp, const char *target, int overwrite)
{
#ifdef _WIN32
    DWORD flags = MOVEFILE_WRITE_THROUGH;
    if (overwrite) {
        flags |= MOVEFILE_REPLACE_EXISTING;
    }
    if (MoveFileExA(tmp, target, flags)) {
        return EX_OK;
    }
    {
        DWORD e = GetLastError();
        if (!overwrite &&
            (e == ERROR_FILE_EXISTS || e == ERROR_ALREADY_EXISTS)) {
            fprintf(stderr,
                    "otp-demo: refusing to overwrite existing file: %s\n",
                    target);
            return EX_OUTPUT;
        }
        fprintf(stderr,
                "otp-demo: cannot move staged output to %s "
                "(Windows error %lu)\n",
                target, (unsigned long)e);
        return EX_IO;
    }
#else
    if (overwrite) {
        if (rename(tmp, target) != 0) {
            int e = errno; /* keep errno stable across fprintf */
            fprintf(stderr, "otp-demo: cannot rename staged output to "
                            "%s: %s\n",
                    target, strerror(e));
            /* Directory/permission problems are output-target problems
             * (exit 3); anything else is a general I/O failure. */
            if (e == EISDIR || e == ENOTDIR || e == EPERM ||
                e == EACCES) {
                return EX_OUTPUT;
            }
            return EX_IO;
        }
        return EX_OK;
    }
    if (link(tmp, target) == 0) {
        unlink(tmp); /* published: drop the staging name, keep content */
        return EX_OK;
    }
    if (errno == EEXIST) {
        fprintf(stderr,
                "otp-demo: refusing to overwrite existing file: %s\n",
                target);
        return EX_OUTPUT;
    }
    if (errno == EPERM || errno == ENOTSUP || errno == EOPNOTSUPP) {
        /* Filesystems without hardlink support (FAT/exFAT, some 9p/
         * virtiofs): fall back to rename(). A small check-then-rename
         * race window remains there; on link-capable filesystems the
         * exclusive link() path above closes it completely. */
        if (otp_file_exists(target)) {
            fprintf(stderr,
                    "otp-demo: refusing to overwrite existing file: %s\n",
                    target);
            return EX_OUTPUT;
        }
        if (rename(tmp, target) == 0) {
            return EX_OK;
        }
        fprintf(stderr, "otp-demo: cannot rename staged output to "
                        "%s: %s\n",
                target, strerror(errno));
        return EX_IO;
    }
    {
        int e = errno;
        fprintf(stderr, "otp-demo: cannot publish staged output to %s: %s\n",
                target, strerror(e));
        if (e == EISDIR || e == ENOTDIR || e == EPERM || e == EACCES) {
            return EX_OUTPUT;
        }
        return EX_IO;
    }
#endif
}

void otp_unlink_quiet(const char *path)
{
    if (path != NULL) {
        remove(path); /* best effort; failure of cleanup is not fatal */
    }
}
