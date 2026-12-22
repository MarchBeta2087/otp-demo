/* pathio.c - portable filesystem helpers (binary-safe, C99 only).
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026-2027 MarchBeta2087
 */
#include "otp.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifdef _WIN32
#include <windows.h>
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

int otp_file_exists(const char *path)
{
    OTP_STAT_T st;
    return path != NULL && OTP_STAT(path, &st) == 0;
}

int otp_file_size(const char *path, long long *out)
{
    OTP_STAT_T st;
    if (path == NULL || OTP_STAT(path, &st) != 0) {
        return EX_INPUT;
    }
    *out = (long long)st.st_size;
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

static size_t count_parts(char *buf)
{
    size_t n = 0;
    char *tok;
    for (tok = strtok(buf, "/"); tok != NULL; tok = strtok(NULL, "/")) {
        if (strcmp(tok, ".") != 0) {
            n++;
        }
    }
    return n;
}

int otp_normalize(const char *path, char *out, size_t outsz)
{
    char cwd[OTP_PATH_MAX];
    char rest[OTP_PATH_MAX];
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

    /* Symlink-resolving fast path when the target exists. */
    strcpy(rest, path);
    if (realpath(rest, out) != NULL) {
        return EX_OK;
    }

    if (!is_abs) {
        if (getcwd(cwd, sizeof(cwd)) == NULL) {
            return EX_IO;
        }
        floor = count_parts(cwd);
        if (floor > MAX_PARTS) {
            return EX_IO;
        }
        for (tok = strtok(cwd, "/"); tok != NULL && nparts < MAX_PARTS;
             tok = strtok(NULL, "/")) {
            if (strcmp(tok, ".") != 0) {
                parts[nparts++] = tok;
            }
        }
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
        if (pos + l + 2 >= outsz) {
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
    int k;
    if (target == NULL || out == NULL) {
        return EX_IO;
    }
    k = snprintf(out, outsz, "%s.%ld.otp-tmp", target, (long)OTP_PID());
    if (k < 0 || (size_t)k >= outsz) {
        return EX_IO; /* path too long */
    }
    return EX_OK;
}

FILE *otp_create_excl(const char *path, int secret)
{
    int fd;
#ifdef _WIN32
    (void)secret; /* Windows: inherits directory ACL; see README warning */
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
    return fdopen(fd, "wb");
}

int otp_commit_tmp(const char *tmp, const char *target, int overwrite)
{
    if (otp_file_exists(target)) {
        if (!overwrite) {
            fprintf(stderr,
                    "otp-demo: refusing to overwrite existing file: %s\n",
                    target);
            return EX_OUTPUT;
        }
        if (remove(target) != 0) {
            fprintf(stderr, "otp-demo: cannot replace %s: %s\n",
                    target, strerror(errno));
            return EX_OUTPUT;
        }
    }
    if (rename(tmp, target) != 0) {
        fprintf(stderr, "otp-demo: cannot rename staged output to %s: %s\n",
                target, strerror(errno));
        return EX_IO;
    }
    return EX_OK;
}

void otp_unlink_quiet(const char *path)
{
    if (path != NULL) {
        remove(path); /* best effort; failure of cleanup is not fatal */
    }
}
