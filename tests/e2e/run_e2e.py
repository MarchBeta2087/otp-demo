#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 MarchBeta2087 <https://github.com/MarchBeta2087>
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""End-to-end black-box acceptance suite for otp-demo.

Usage:
    python run_e2e.py <path-to-otp-demo-binary>
    (or set OTP_DEMO_BIN)

Coverage map against docs/需求分析.md acceptance criteria:

    AC-01  roundtrip            this suite
    AC-02  empty file           this suite
    AC-03  cross-block          this suite
    AC-04  length mismatch      this suite
    AC-05  random-source fail   C unit test test_rng_failure_cleanup
                                (a real binary cannot be forced to lose its
                                OS CSPRNG without a test hook, which would
                                itself be a security liability)
    AC-06  overwrite guard      this suite
    AC-07  same-path guard      this suite
    AC-08  key file 0600        POSIX here; Windows owner-only DACL here
    AC-09  license materials    this suite
    AC-10  bounded memory       this suite (peak RSS via VmHWM /
                                PeakWorkingSetSize - kernel-recorded, so
                                no sampling blind spots)
    AC-11  unsafe platform      C unit test test_rng (platform guard)
    AC-12  key reuse refusal    this suite
    AC-13  no secrets in logs   this suite

Robustness rules honoured by this suite itself:
  * every case runs isolated: an exception is recorded as FAIL and the
    remaining cases still run;
  * every subprocess call carries a timeout;
  * after file-producing cases we assert no "<target>.<pid>.<seq>.otp-tmp"
    staging leftovers exist (FR-23);
  * temp files are only removed when present.

Exit status: 0 = all pass (skips allowed), 1 = failures present,
2 = the binary under test could not be located.
"""

import fnmatch
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

EXIT = {"ok": 0, "usage": 1, "input": 2, "output": 3, "random": 4,
        "length": 5, "io": 6}

RUN_TIMEOUT = 120       # seconds for a normal invocation
BIG_TIMEOUT = 600       # seconds for the 100 MiB bounded-memory case

results = []


def record(ac, name, status, detail=""):
    results.append((ac, status))
    line = f"[{status:4s}] {ac:6s} {name}"
    if detail:
        line += f"  ({detail})"
    print(line)


def default_bin():
    exe = "otp-demo.exe" if os.name == "nt" else "otp-demo"
    for cand in (os.path.join(ROOT, "build", exe),
                 os.path.join(ROOT, "build", "Release", exe),
                 os.path.join(ROOT, "build", "Debug", exe),
                 os.path.join(ROOT, exe), exe):
        if os.path.isfile(cand):
            return cand
    return exe


BIN = (sys.argv[1] if len(sys.argv) > 1
       else os.environ.get("OTP_DEMO_BIN") or default_bin())


def run(*args, cwd=None, timeout=RUN_TIMEOUT):
    return subprocess.run([BIN, *args], capture_output=True, cwd=cwd,
                          timeout=timeout)


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def read(path):
    with open(path, "rb") as f:
        return f.read()


def rm(*paths):
    for p in paths:
        try:
            os.remove(p)
        except (FileNotFoundError, NotADirectoryError):
            pass
        except OSError as e:              # e.g. read-only bit on Windows
            print(f"   cleanup warning: {p}: {e}")


def leftover_tmps(base):
    """All *.otp-tmp staging files under base (must be empty per FR-23)."""
    found = []
    for dp, _, names in os.walk(base):
        for n in names:
            if fnmatch.fnmatch(n, "*.otp-tmp"):
                found.append(os.path.join(dp, n))
    return found


def check_tmp_clean(ac, base):
    lft = leftover_tmps(base)
    record(ac, "no staging leftovers", "PASS" if not lft else "FAIL",
           ", ".join(os.path.basename(x) for x in lft[:4]))
    for p in lft:
        rm(p)


# --------------------------------------------------------------- CLI basics

def test_cli(tmp):
    r = run("help")
    ok = r.returncode == 0 and b"Usage:" in r.stdout
    record("FR-03", "help exits 0 with usage", "PASS" if ok else "FAIL")
    r = run("version")
    ok = r.returncode == 0 and b"otp-demo" in r.stdout
    record("FR-03", "version exits 0", "PASS" if ok else "FAIL")
    r = run("-h")
    record("FR-03", "-h exits 0", "PASS" if r.returncode == 0 else "FAIL",
           f"rc={r.returncode}")
    r = run("--version")
    ok = r.returncode == 0 and b"License:" in r.stdout
    record("FR-03", "--version prints license line",
           "PASS" if ok else "FAIL", f"rc={r.returncode}")

    weird = os.path.join(tmp, "-weird.p")
    write(weird, b"x" * 16)
    cases = [
        (["frobnicate"], EXIT["usage"]),          # unknown command
        (["encrypt"], EXIT["usage"]),             # missing args
        (["encrypt", "a", "b", "c", "d"], EXIT["usage"]),  # too many
        (["encrypt", "a", "b", "c", "--wat"], EXIT["usage"]),  # unknown flag
        (["encrypt", "a", "b", "c", "--block-size"], EXIT["usage"]),
        (["encrypt", "a", "b", "c", "--block-size", "0"], EXIT["usage"]),
        (["encrypt", "a", "b", "c", "--block-size", "x"], EXIT["usage"]),
        (["encrypt", "a", "b", "c", "--block-size", " 8"], EXIT["usage"]),
        (["encrypt", "a", "b", "c", "--block-size", "+8"], EXIT["usage"]),
        ([], EXIT["usage"]),
        (["encrypt", os.path.join(tmp, "nope"),
           os.path.join(tmp, "k"), os.path.join(tmp, "c")], EXIT["input"]),
    ]
    for args, want in cases:
        r = run(*args)
        ok = r.returncode == want
        record("FR-04", f"exit {want}: otp-demo {' '.join(args) or '(none)'}",
               "PASS" if ok else "FAIL",
               "" if ok else f"got {r.returncode}")

    # the trailing --block-size rejection must be explained, not silent
    r = run("encrypt", "a", "b", "c", "--block-size")
    record("FR-04", "missing --block-size value reports to stderr",
           "PASS" if r.returncode == EXIT["usage"] and r.stderr else "FAIL",
           f"stderr={r.stderr[:40]!r}")

    # -- ends option parsing: a leading-dash file name is usable
    r = run("encrypt", "--", weird, os.path.join(tmp, "-weird.k"),
            os.path.join(tmp, "-weird.c"))
    ok = r.returncode == 0 and os.path.isfile(os.path.join(tmp, "-weird.k"))
    record("FR-04", "-- lets file names start with '-'",
           "PASS" if ok else "FAIL", f"rc={r.returncode}")
    rm(weird, os.path.join(tmp, "-weird.k"), os.path.join(tmp, "-weird.c"))


# ------------------------------------------------------------------ AC core

def test_roundtrip(tmp):
    p = os.path.join(tmp, "plain.bin")
    k = os.path.join(tmp, "key.bin")
    c = os.path.join(tmp, "cipher.bin")
    o = os.path.join(tmp, "out.bin")
    data = os.urandom(1 << 20)
    write(p, data)
    r = run("encrypt", p, k, c)
    ok = r.returncode == 0 and os.path.isfile(k) and os.path.isfile(c)
    record("AC-01", "1 MiB encrypt", "PASS" if ok else "FAIL",
           f"rc={r.returncode}")
    if not ok:
        rm(p, k, c, o)
        return
    m = re.search(rb"encrypted (\d+) bytes", r.stdout)
    record("FR-27", "stdout reports exact byte count",
           "PASS" if m and int(m.group(1)) == len(data) else "FAIL",
           f"stdout={r.stdout[:60]!r}")
    ok = (os.path.getsize(k) == len(data)
          and os.path.getsize(c) == len(data))
    record("FR-05", "key/cipher length == plaintext",
           "PASS" if ok else "FAIL")
    xor_expect = bytes(a ^ b for a, b in zip(data, read(k)))
    record("FR-06", "cipher == plaintext XOR key",
           "PASS" if xor_expect == read(c) else "FAIL")
    r = run("decrypt", c, k, o)
    ok = r.returncode == 0 and read(o) == data
    record("AC-01", "decrypt restores plaintext byte-for-byte",
           "PASS" if ok else "FAIL")
    check_tmp_clean("FR-23", tmp)
    rm(p, k, c, o)


def test_binary_safe(tmp):
    """Every byte value 0x00..0xFF must survive both directions: binary
    mode must never translate (Windows text-mode CRLF regression)."""
    p = os.path.join(tmp, "allbytes.p")
    k = os.path.join(tmp, "allbytes.k")
    c = os.path.join(tmp, "allbytes.c")
    o = os.path.join(tmp, "allbytes.o")
    data = bytes(range(256)) * 64
    write(p, data)
    r = run("encrypt", p, k, c)
    ok = r.returncode == 0
    record("FR-19", "all-byte-values encrypt", "PASS" if ok else "FAIL",
           f"rc={r.returncode}")
    if ok:
        r = run("decrypt", c, k, o)
        ok = r.returncode == 0 and read(o) == data
        record("FR-19", "all-byte-values roundtrip byte-exact",
               "PASS" if ok else "FAIL", f"rc={r.returncode}")
    check_tmp_clean("FR-23", tmp)
    rm(p, k, c, o)


def test_empty(tmp):
    p = os.path.join(tmp, "e.p")
    k = os.path.join(tmp, "e.k")
    c = os.path.join(tmp, "e.c")
    o = os.path.join(tmp, "e.o")
    write(p, b"")
    r = run("encrypt", p, k, c)
    ok = (r.returncode == 0 and os.path.isfile(k) and os.path.isfile(c)
          and os.path.getsize(k) == 0 and os.path.getsize(c) == 0)
    record("AC-02", "empty file encrypt", "PASS" if ok else "FAIL",
           f"rc={r.returncode}")
    if ok:
        r = run("decrypt", c, k, o)
        ok = r.returncode == 0 and os.path.isfile(o) and os.path.getsize(o) == 0
        record("AC-02", "empty file decrypt", "PASS" if ok else "FAIL",
               f"rc={r.returncode}")
    check_tmp_clean("FR-23", tmp)
    rm(p, k, c, o)


def test_cross_block(tmp):
    for size, bs in (((1 << 20) + 7, None), (300, "1"), (100000, "4096"),
                     (65537, "65536"), (12345, "16777216")):
        p = os.path.join(tmp, f"x{size}.p")
        k = os.path.join(tmp, f"x{size}.k")
        c = os.path.join(tmp, f"x{size}.c")
        o = os.path.join(tmp, f"x{size}.o")
        data = os.urandom(size)
        write(p, data)
        args = ["encrypt", p, k, c]
        if bs:
            args += ["--block-size", bs]
        r = run(*args)
        ok = r.returncode == 0
        if not ok:
            record("AC-03", f"cross-block size={size} bs={bs}", "FAIL",
                   f"rc={r.returncode}")
            rm(p, k, c, o)
            continue
        args = ["decrypt", c, k, o]
        if bs:
            args += ["--block-size", bs]
        r = run(*args)
        ok = r.returncode == 0 and read(o) == data
        record("AC-03", f"cross-block size={size} bs={bs or 'default'}",
               "PASS" if ok else "FAIL", f"rc={r.returncode}")
        rm(p, k, c, o)
    check_tmp_clean("FR-23", tmp)


def test_length_mismatch(tmp):
    p = os.path.join(tmp, "m.p")
    k = os.path.join(tmp, "m.k")
    c = os.path.join(tmp, "m.c")
    o = os.path.join(tmp, "m.o")
    write(p, os.urandom(1000))
    r = run("encrypt", p, k, c)
    if r.returncode != 0:
        record("AC-04", "setup encrypt", "FAIL", f"rc={r.returncode}")
        rm(p, k, c, o)
        return

    with open(k, "ab") as f:  # key longer than cipher
        f.write(b"extra")
    r = run("decrypt", c, k, o)
    ok = r.returncode == EXIT["length"] and not os.path.exists(o)
    record("AC-04", "key longer than cipher -> exit 5, no output",
           "PASS" if ok else "FAIL", f"rc={r.returncode}")

    write(k, read(k)[:999])  # key shorter than cipher
    r = run("decrypt", c, k, o)
    ok = r.returncode == EXIT["length"] and not os.path.exists(o)
    record("AC-04", "key shorter than cipher -> exit 5, no output",
           "PASS" if ok else "FAIL", f"rc={r.returncode}")

    check_tmp_clean("FR-23", tmp)
    rm(p, k, c, o)


def test_overwrite_guard(tmp):
    p = os.path.join(tmp, "o.p")
    k = os.path.join(tmp, "o.k")
    c = os.path.join(tmp, "o.c")
    o = os.path.join(tmp, "o.o")
    data = os.urandom(64)
    write(p, data)
    r = run("encrypt", p, k, c)
    if r.returncode != 0:
        record("AC-06", "setup encrypt", "FAIL", f"rc={r.returncode}")
        rm(p, k, c, o)
        return

    r = run("encrypt", p, k, c)  # key and cipher exist
    ok = r.returncode == EXIT["output"]
    record("AC-06", "re-encrypt without --force refused",
           "PASS" if ok else "FAIL", f"rc={r.returncode}")

    r = run("decrypt", c, k, o)
    if r.returncode == 0:
        r = run("decrypt", c, k, o)
        ok = r.returncode == EXIT["output"]
        record("AC-06", "decrypt over existing output refused",
               "PASS" if ok else "FAIL", f"rc={r.returncode}")

    r = run("encrypt", p, k, c, "--force")
    ok = r.returncode == 0
    record("AC-12", "--force generates a fresh key (no reuse)",
           "PASS" if ok else "FAIL", f"rc={r.returncode}")
    rm(o)
    r = run("decrypt", c, k, o)
    ok = r.returncode == 0 and read(o) == data
    record("AC-06", "forced re-encrypt roundtrips",
           "PASS" if ok else "FAIL")
    check_tmp_clean("FR-23", tmp)
    rm(p, k, c, o)


def test_key_reuse_refused(tmp):
    """Encrypting can never consume an existing key: pre-creating the key
    path is refused without --force, and with --force the key is replaced
    by a fresh CSPRNG block (AC-12)."""
    p = os.path.join(tmp, "r.p")
    k = os.path.join(tmp, "r.k")
    c = os.path.join(tmp, "r.c")
    o = os.path.join(tmp, "r.o")
    data = os.urandom(2048)
    write(p, data)
    old_key = b"S" * 4096  # old key longer than plaintext
    write(k, old_key)

    r = run("encrypt", p, k, c)
    ok = r.returncode == EXIT["output"] and read(k) == old_key
    record("AC-12", "existing key path refused without --force",
           "PASS" if ok else "FAIL", f"rc={r.returncode}")

    r = run("encrypt", p, k, c, "--force")
    new_key = read(k) if os.path.isfile(k) else b""
    ok = (r.returncode == 0 and len(new_key) == len(data)
          and new_key != old_key[:len(data)])
    record("AC-12", "with --force a brand-new key replaces the old one",
           "PASS" if ok else "FAIL")
    r = run("decrypt", c, k, o)
    ok = r.returncode == 0 and read(o) == data
    record("AC-12", "roundtrip with fresh key", "PASS" if ok else "FAIL")
    check_tmp_clean("FR-23", tmp)
    rm(p, k, c, o)


def test_same_path_guard(tmp):
    p = os.path.join(tmp, "s.p")
    k = os.path.join(tmp, "s.k")
    c = os.path.join(tmp, "s.c")
    write(p, os.urandom(16))
    before = read(p)

    cases = [
        (["encrypt", p, k, p], "output == input"),
        (["encrypt", p, p, c], "key == input"),
        (["encrypt", p, c, c], "key == cipher"),
        (["encrypt", p, k, p, "--force"], "same path even with --force"),
    ]
    for args, name in cases:
        r = run(*args)
        ok = r.returncode == EXIT["output"]
        record("AC-07", f"encrypt refused: {name}", "PASS" if ok else "FAIL",
               f"rc={r.returncode}")

    r = run("encrypt", p, k, c)
    if r.returncode == 0:
        r = run("decrypt", c, k, c, "--force")
        ok = r.returncode == EXIT["output"]
        record("AC-07", "decrypt refused: output == cipher",
               "PASS" if ok else "FAIL", f"rc={r.returncode}")
    ok = read(p) == before
    record("AC-07", "inputs untouched after refusals",
           "PASS" if ok else "FAIL")
    check_tmp_clean("FR-23", tmp)
    rm(p, k, c)


# ------------------------------------------------------ path/permission edge

def test_nonregular_targets(tmp):
    """Directories must never pass as plaintext, key or cipher
    (otp_file_size enforces regular files; exit 2)."""
    p = os.path.join(tmp, "nr.p")
    k = os.path.join(tmp, "nr.k")
    c = os.path.join(tmp, "nr.c")
    d = os.path.join(tmp, "nr.dir")
    o = os.path.join(tmp, "nr.o")
    os.makedirs(d, exist_ok=True)
    write(p, os.urandom(64))

    r = run("encrypt", d, k, c)
    record("FR-24", "encrypt: directory as plaintext -> exit 2",
           "PASS" if r.returncode == EXIT["input"] else "FAIL",
           f"rc={r.returncode}")
    r = run("decrypt", d, k, o)
    record("FR-24", "decrypt: directory as cipher -> exit 2",
           "PASS" if r.returncode == EXIT["input"] else "FAIL",
           f"rc={r.returncode}")
    r = run("decrypt", c, d, o)
    record("FR-24", "decrypt: directory as key -> exit 2",
           "PASS" if r.returncode == EXIT["input"] else "FAIL",
           f"rc={r.returncode}")
    check_tmp_clean("FR-23", tmp)
    rm(p, k, c, o)
    os.rmdir(d)


def test_force_dir_target(tmp):
    """--force with a directory as cipher target must fail BEFORE staging
    and must not destroy the existing key file (data-loss regression)."""
    p = os.path.join(tmp, "fd.p")
    k = os.path.join(tmp, "fd.k")
    d = os.path.join(tmp, "fd.dir")
    write(p, os.urandom(64))
    write(k, b"PRECIOUS-KEY")
    os.makedirs(d, exist_ok=True)

    r = run("encrypt", p, k, d, "--force")
    ok = (r.returncode == EXIT["output"] and read(k) == b"PRECIOUS-KEY"
          and os.path.isdir(d))
    record("FR-24", "--force onto directory keeps old key intact",
           "PASS" if ok else "FAIL",
           f"rc={r.returncode}, key={'intact' if os.path.isfile(k) else 'GONE'}")
    check_tmp_clean("FR-23", tmp)
    rm(p, k)
    os.rmdir(d)


def _windows_dacl_owner_only(path):
    """Parse the file DACL as SDDL via advapi32; our secret files must be
    protected (P) and grant nothing beyond the owner."""
    import ctypes

    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    adv.GetNamedSecurityInfoW.restype = ctypes.c_uint
    adv.GetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_int, ctypes.c_uint,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p)]
    adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = \
        ctypes.c_int
    adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint,
        ctypes.POINTER(ctypes.c_wchar_p), ctypes.c_void_p]
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.LocalFree.restype = ctypes.c_void_p
    k32.LocalFree.argtypes = [ctypes.c_void_p]

    sd = ctypes.c_void_p()
    SE_FILE_OBJECT = 1
    DACL_SECURITY_INFORMATION = 4
    res = adv.GetNamedSecurityInfoW(path, SE_FILE_OBJECT,
                                    DACL_SECURITY_INFORMATION,
                                    None, None, None, None,
                                    ctypes.byref(sd))
    if res != 0:
        return None  # cannot evaluate
    SDDL_REVISION_1 = 1
    sstr = ctypes.c_wchar_p()
    if not adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION,
            ctypes.byref(sstr), None):
        return None
    sddl = sstr.value or ""
    k32.LocalFree(sstr)
    # every ACE must name exactly the owner as trustee; SDDL ACE fields are
    # semicolon-separated with the trustee last: (A;;GA;;;OW)
    aces = re.findall(r"\(([^)]*)\)", sddl)
    trustees = [a.split(";")[-1] for a in aces]
    return sddl, sddl.startswith("D:P") and all(t == "OW" for t in trustees)


def test_key_permissions(tmp):
    p = os.path.join(tmp, "perm.p")
    k = os.path.join(tmp, "perm.k")
    c = os.path.join(tmp, "perm.c")
    write(p, os.urandom(32))
    r = run("encrypt", p, k, c)
    if r.returncode != 0:
        record("AC-08", "encrypt for permission probe", "FAIL",
               f"rc={r.returncode}")
        rm(p, k, c)
        return
    if os.name == "nt":
        got = _windows_dacl_owner_only(k)
        if got is None:
            record("AC-08", "key owner-only DACL (Windows)", "SKIP",
                   "SDDL query unavailable on this system/filesystem")
        else:
            sddl, ok = got
            record("AC-08", "key owner-only DACL (Windows)",
                   "PASS" if ok else "FAIL", sddl)
    else:
        mode = stat.S_IMODE(os.stat(k).st_mode)
        record("AC-08", "key file 0600",
               "PASS" if mode == 0o600 else "FAIL", f"mode={oct(mode)}")
        # cipher and output have no such restriction (they are the user's
        # own choice), only the key must be private
    check_tmp_clean("FR-23", tmp)
    rm(p, k, c)


def _posix_unwritable_dir_probe(tmp):
    if os.name == "nt":
        record("FR-24", "unwritable output dir -> exit 6 (POSIX)", "SKIP",
               "chmod not enforced on Windows")
        return
    p = os.path.join(tmp, "uw.p")
    k = os.path.join(tmp, "uw.k")
    ro = os.path.join(tmp, "uw.ro")
    write(p, os.urandom(64))
    os.makedirs(ro, exist_ok=True)
    os.chmod(ro, 0o555)
    try:
        r = run("encrypt", p, k, os.path.join(ro, "out.c"))
        record("FR-24", "unwritable output dir -> exit 6",
               "PASS" if r.returncode == EXIT["io"] else "FAIL",
               f"rc={r.returncode}")
        check_tmp_clean("FR-23", tmp)
    finally:
        os.chmod(ro, 0o755)
        shutil.rmtree(ro, ignore_errors=True)
        rm(p, k)
        if leftover_tmps(tmp):
            check_tmp_clean("FR-23", tmp)


def test_unwritable_dir(tmp):
    _posix_unwritable_dir_probe(tmp)


def test_concurrent_encrypt(tmp):
    """Two processes encrypting to the same outputs: exactly one wins,
    the loser exits with the overwrite refusal, and the winner's pair is
    a valid decryptable roundtrip afterwards."""
    p = os.path.join(tmp, "cc.p")
    k = os.path.join(tmp, "cc.k")
    c = os.path.join(tmp, "cc.c")
    o = os.path.join(tmp, "cc.o")
    data = os.urandom(64 * 1024)
    write(p, data)

    procs = [subprocess.Popen([BIN, "encrypt", p, k, c],
                              stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
             for _ in range(2)]
    rcs = sorted(pr.wait(timeout=RUN_TIMEOUT) for pr in procs)
    ok = rcs == [EXIT["ok"], EXIT["output"]]
    record("FR-23", "concurrent encrypt: exactly one publishes",
           "PASS" if ok else "FAIL", f"rcs={rcs}")
    if ok:
        r = run("decrypt", c, k, o)
        ok = r.returncode == 0 and read(o) == data
        record("FR-23", "winner's key/cipher pair decrypts",
               "PASS" if ok else "FAIL", f"rc={r.returncode}")
    check_tmp_clean("FR-23", tmp)
    rm(p, k, c, o)


def test_midstream_truncate(tmp):
    """A cipher file truncated during decrypt must either complete fully
    or fail closed with a clear code and no output (never silently
    short). Sized/blocking chosen so even fast machines spend a visible
    number of iterations inside the race window."""
    size = 16 << 20
    p = os.path.join(tmp, "mt.p")
    k = os.path.join(tmp, "mt.k")
    c = os.path.join(tmp, "mt.c")
    o = os.path.join(tmp, "mt.o")
    write(p, os.urandom(size))
    if run("encrypt", p, k, c).returncode != 0:
        record("FR-24", "midstream truncate setup", "FAIL")
        rm(p, k, c, o)
        return

    proc = subprocess.Popen([BIN, "decrypt", c, k, o, "--block-size", "2048"],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    time.sleep(0.02)
    try:
        with open(c, "r+b") as f:
            f.truncate(size >> 1)
    except OSError:
        pass
    rc = proc.wait(timeout=BIG_TIMEOUT)
    # either completed fully, or failed closed with a clear diagnostic:
    # EX_IO (size precheck vs processed bytes), EX_LENGTH (block-boundary
    # desync), EX_INPUT (open failure). Never a silently short output.
    ok = rc in (EXIT["ok"], EXIT["io"], EXIT["length"], EXIT["input"])
    if ok and rc != EXIT["ok"]:
        ok = not os.path.exists(o)
    if ok and rc == EXIT["ok"]:
        ok = os.path.isfile(o) and os.path.getsize(o) == size
    record("FR-24", "cipher truncated mid-decrypt: full or fail-closed",
           "PASS" if ok else "FAIL", f"rc={rc}")
    check_tmp_clean("FR-23", tmp)
    rm(p, k, c, o)


def test_unicode_names(tmp):
    if os.name == "nt":
        # Deterministic manifest gate: the shipped exe must embed the
        # activeCodePage UTF-8 manifest (RT_MANIFEST is raw XML bytes in
        # both MSVC /MANIFESTINPUT and windres embeds). Without it,
        # non-ASCII names depend on the runner's ANSI code page.
        blob = open(BIN, "rb").read()
        ok = b"activeCodePage>UTF-8<" in blob
        record("FR-19", "exe embeds UTF-8 activeCodePage manifest",
               "PASS" if ok else "FAIL")
    p = os.path.join(tmp, "密钥-ünïcode.bin")
    k = os.path.join(tmp, "密钥-key.bin")
    c = os.path.join(tmp, "密钥-cipher.bin")
    o = os.path.join(tmp, "密钥-out.bin")
    data = os.urandom(512)
    write(p, data)
    r = run("encrypt", p, k, c)
    if r.returncode == 0:
        r = run("decrypt", c, k, o)
        ok = r.returncode == 0 and read(o) == data
        record("FR-19", "non-ASCII file names roundtrip",
               "PASS" if ok else "FAIL", f"rc={r.returncode}")
    elif os.name == "nt":
        # Windows CRT narrow APIs go through the ANSI code page: non-ACP
        # names are a documented limitation (README), not a silent bug.
        record("FR-19", "non-ASCII file names", "SKIP",
               "Windows ANSI code page limitation (see README)")
    else:
        record("FR-19", "non-ASCII file names", "FAIL",
               f"rc={r.returncode}")
    rm(p, k, c, o)


def test_long_names(tmp):
    """Staging suffix budget: the tmp name adds ".<pid>.<seq>.otp-tmp"
    (~22 chars) to the target. It must fit the platform limit (Windows
    MAX_PATH on the FULL path; POSIX NAME_MAX on the BASENAME), and when
    it cannot, the tool must fail closed with a clear code and no
    leftovers."""
    suf = 23  # max length of ".<pid>.<seq>.otp-tmp" (pid<=7, seq<=3)
    data = os.urandom(64)
    if os.name == "nt":
        fit = 259 - len(tmp) - 1 - 2 - suf  # room for "<name>.p" + suffix
    else:
        fit = 255 - 2 - suf                  # basename NAME_MAX
    if fit >= 16:
        base = os.path.join(tmp, "n" * fit)
        p, k, c, o = base + ".p", base + ".k", base + ".c", base + ".o"
        write(p, data)
        r = run("encrypt", p, k, c)
        ok = r.returncode == 0
        if ok:
            r = run("decrypt", c, k, o)
            ok = r.returncode == 0 and read(o) == data
        record("FR-24", f"long name (full={len(p)}) stages and roundtrips",
               "PASS" if ok else "FAIL", f"rc={r.returncode}")
        rm(p, k, c, o)
    else:
        record("FR-24", "long name fits budget", "SKIP",
               f"scratch path too long for positive budget ({fit})")

    over_base = "m" * (fit + 10 if fit >= 16 else 250)
    if os.name == "nt":
        # Windows honors the per-component NAME_MAX (255) always, but the
        # full-path MAX_PATH (260) is opt-out (LongPathsEnabled/manifest),
        # so an oversized STAGING name fails deterministically only when
        # the basename itself crosses 255. Assert the invariant instead:
        # success must be a full roundtrip; failure must be clean.
        over_base = "m" * max(16, 259 - len(tmp) - 3)
        p = os.path.join(tmp, over_base + ".p")
    else:
        p = os.path.join(tmp, "m" * 250 + ".p")
    k, c = p[:-2] + ".k", p[:-2] + ".c"
    try:
        write(p, data)
    except OSError:
        record("FR-24", "oversized staging name fails closed", "SKIP",
               "filesystem refused even the plaintext name")
        return
    r = run("encrypt", p, k, c)
    if r.returncode == EXIT["ok"]:
        o = p[:-2] + ".o"
        r2 = run("decrypt", c, k, o)
        ok = r2.returncode == EXIT["ok"] and read(o) == data
        rm(o)
        note = "long paths enabled: full roundtrip"
    else:
        ok = (r.returncode in (EXIT["io"], EXIT["input"], EXIT["output"])
              and not os.path.exists(k))
        note = f"refused early (rc={r.returncode})"
    ok = ok and not leftover_tmps(tmp)
    record("FR-24", "oversized staging name: success or clean failure",
           "PASS" if ok else "FAIL", note)
    check_tmp_clean("FR-23", tmp)
    rm(p, k, c)


# ---------------------------------------------------------- AC-10 big file

def _windows_peak_sampler(proc, peak, box, stop):
    """Sample PeakWorkingSetSize (kernel-maintained, immune to polling
    blind spots). `box['ok']` becomes True on the first successful query."""
    import ctypes

    class PMC(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_ulong),
            ("PageFaultCount", ctypes.c_ulong),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.OpenProcess.argtypes = [ctypes.c_uint, ctypes.c_int,
                                ctypes.c_uint]
    k32.K32GetProcessMemoryInfo.restype = ctypes.c_int
    k32.K32GetProcessMemoryInfo.argtypes = [ctypes.c_void_p,
                                            ctypes.c_void_p,
                                            ctypes.c_uint]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    PROCESS_QUERY_INFORMATION = 0x0400
    PROCESS_VM_READ = 0x0010
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                        False, proc.pid)
    if not h:
        box["error"] = f"OpenProcess failed ({ctypes.get_last_error()})"
        return
    pmc = PMC()
    pmc.cb = ctypes.sizeof(PMC)

    def one_sample():
        if k32.K32GetProcessMemoryInfo(h, ctypes.byref(pmc), pmc.cb):
            box["ok"] = True
            for v in (pmc.PeakWorkingSetSize, pmc.WorkingSetSize):
                if v > peak[0]:
                    peak[0] = v
            return True
        return False

    try:
        while not stop.is_set():
            one_sample()
            time.sleep(0.02)
        one_sample()  # final read; Peak* survives process exit briefly
    finally:
        k32.CloseHandle(h)


def _posix_peak_sampler(proc, peak, box, stop):
    """Prefer /proc VmHWM (kernel peak); fall back to VmRSS polling at a
    rate that cannot swamp the machine; ps fallback only at 100 ms."""
    status = f"/proc/{proc.pid}/status"

    def sample_procfs():
        try:
            with open(status) as f:
                txt = f.read()
        except OSError:
            return None
        best = None
        for tag in ("VmHWM", "VmRSS"):
            m = re.search(rf"{tag}:\s+(\d+)\s+kB", txt)
            if m:
                v = int(m.group(1)) * 1024
                if best is None or v > best:
                    best = v
        return best

    def sample_ps():
        try:
            out = subprocess.run(["ps", "-o", "rss=", "-p", str(proc.pid)],
                                 capture_output=True, timeout=5)
            txt = out.stdout.decode(errors="replace").strip()
            return int(txt) * 1024 if txt else None
        except Exception:
            return None

    while not stop.is_set():
        v = sample_procfs()
        interval = 0.05
        if v is None and not box.get("procfs_dead"):
            box["procfs_dead"] = True
        if box.get("procfs_dead"):
            v = sample_ps()
            interval = 0.1
        if v is not None:
            box["ok"] = True
            if v > peak[0]:
                peak[0] = v
        time.sleep(interval)


def test_bounded_memory(tmp):
    size = 100 << 20  # 100 MiB
    p = os.path.join(tmp, "big.p")
    k = os.path.join(tmp, "big.k")
    c = os.path.join(tmp, "big.c")
    o = os.path.join(tmp, "big.o")
    chunk = os.urandom(1 << 20)
    with open(p, "wb") as f:
        for _ in range(100):
            f.write(chunk)
    digest = sha(p)

    peak = [0]
    box = {"ok": False, "error": None}
    make_sampler = (_windows_peak_sampler if os.name == "nt"
                    else _posix_peak_sampler)
    try:
        for stage, args in (("encrypt", ["encrypt", p, k, c]),
                            ("decrypt", ["decrypt", c, k, o])):
            proc = subprocess.Popen([BIN, *args],
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
            stop = threading.Event()      # fresh event per stage
            th = threading.Thread(target=make_sampler,
                                  args=(proc, peak, box, stop), daemon=True)
            th.start()
            try:
                rc = proc.wait(timeout=BIG_TIMEOUT)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                stop.set()
                th.join(timeout=10)
                record("AC-10", f"100 MiB {stage}", "FAIL", "timeout")
                return
            stop.set()
            th.join(timeout=30)
            if th.is_alive():
                box["error"] = "sampler thread stuck; discarding its data"
            if rc != 0:
                record("AC-10", f"100 MiB {stage}", "FAIL", f"rc={rc}")
                return

        ok = sha(o) == digest
        peak_mb = peak[0] / (1 << 20)
        if not ok:
            record("AC-10", "100 MiB roundtrip", "FAIL", "content mismatch")
        elif not box["ok"]:
            record("AC-10", "100 MiB roundtrip (memory bound unverified)",
                   "SKIP", box["error"] or "no sample source available")
        else:
            record("AC-10", "100 MiB roundtrip, peak RSS bounded",
                   "PASS" if peak_mb < 48 else "FAIL",
                   f"peak {peak_mb:.1f} MiB (limit 48)")
        check_tmp_clean("FR-23", tmp)
    finally:
        rm(p, k, c, o)


def test_no_secrets_in_errors(tmp):
    marker = b"PLAINTEXT-MARKER-7a1f-DO-NOT-LEAK-" + os.urandom(64)
    p = os.path.join(tmp, "sec.p")
    k = os.path.join(tmp, "sec.k")
    c = os.path.join(tmp, "sec.c")
    o = os.path.join(tmp, "sec.o")
    write(p, marker * 4)
    r = run("encrypt", p, k, c)
    if r.returncode != 0:
        record("AC-13", "setup encrypt", "FAIL", f"rc={r.returncode}")
        rm(p, k, c, o)
        return
    key = read(k)
    with open(k, "ab") as f:
        f.write(b"x" * 5)                           # length mismatch
    for args in (["encrypt", p, k, c],
                 ["decrypt", c, k + "missing", o],
                 ["encrypt", p, p, c],
                 ["encrypt", p, k, c, "--block-size", "x"],
                 ["decrypt", c, k, o]):
        r = run(*args)
        blob = r.stdout + r.stderr
        leaks = []
        if marker[:32] in blob or b"DO-NOT-LEAK" in blob:
            leaks.append("plaintext marker")
        if len(key) >= 96:
            for name, frag in (("key head", key[:32]),
                               ("key mid", key[len(key) // 2:][:32]),
                               ("key tail", key[-32:])):
                if frag in blob:
                    leaks.append(name)
        if leaks:
            record("AC-13", f"leak in stderr/stdout: {' '.join(args)}",
                   "FAIL", "; ".join(leaks))
            break
    else:
        record("AC-13", "no plaintext/key content in stdout/stderr", "PASS")
    check_tmp_clean("FR-23", tmp)
    rm(p, k, c, o)


def test_rng_platform_policy(tmp):
    r = run("version")
    ok = r.returncode == 0 and b"Random source:" in r.stdout
    record("AC-11", "version reports random source backend",
           "PASS" if ok else "FAIL")
    if os.name not in ("nt", "posix"):
        p = os.path.join(tmp, "u.p")
        write(p, b"x")
        r = run("encrypt", p, p + ".k", p + ".c")
        record("AC-11", "unsupported platform refuses encryption",
               "PASS" if r.returncode == EXIT["random"] else "FAIL")
    else:
        record("AC-11", "fail-closed on CSPRNG loss", "SKIP",
               "covered by C unit test with injected RNG failure")


def test_license_materials():
    lic = os.path.join(ROOT, "LICENSE")
    ok = os.path.isfile(lic)
    if ok:
        with open(lic, "r", encoding="utf-8", errors="replace") as f:
            head = f.read(400)
        ok = ("GNU AFFERO GENERAL PUBLIC LICENSE" in head
              and "Version 3, 19 November 2007" in head)
    record("AC-09", "LICENSE contains the AGPL-3.0 text",
           "PASS" if ok else "FAIL")

    cop = os.path.join(ROOT, "COPYING.txt")
    ok = os.path.isfile(cop)
    text = ""
    if ok:
        with open(cop, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
        ok = ("any later version" in text
              and "GNU Affero General Public License" in text)
        banned = [w for w in ("both licenses", "as a library",
                              "Lesser General Public",
                              "General Public License version 2")
                  if w.lower() in text.lower()]
        ok = ok and not banned
    record("AC-09", "COPYING.txt: AGPL-3.0-or-later, no template residue",
           "PASS" if ok else "FAIL",
           "banned fragments present" if ok is False else "")

    cc0 = os.path.join(ROOT, "docs", "cases", "LICENSE-CC0.txt")
    record("AC-09", "CC0 legal text shipped with cases",
           "PASS" if os.path.isfile(cc0) else "FAIL")

    spdx = "SPDX-License-Identifier: AGPL-3.0-or-later"
    files = []
    for rel in ("src", "tests/unit"):
        d = os.path.join(ROOT, *rel.split("/"))
        if os.path.isdir(d):
            for name in sorted(os.listdir(d)):
                if name.endswith((".c", ".h")):
                    files.append(os.path.join(d, name))
    for rel in ("CMakeLists.txt", os.path.join(".github", "workflows",
                                               "ci.yml"),
                os.path.join("tests", "e2e", "run_e2e.py")):
        files.append(os.path.join(ROOT, rel))
    missing = []
    for f in files:
        with open(f, encoding="utf-8", errors="replace") as fh:
            if spdx not in fh.read():
                missing.append(os.path.basename(f))
    record("FR-30", f"SPDX header in {len(files)} code/build files",
           "PASS" if files and not missing else "FAIL",
           ", ".join(missing))

    for readme in ("README.md", "README-zh_CN.md"):
        path = os.path.join(ROOT, readme)
        text = ""
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read().lower()
        ok = ("agpl" in text and "production" in text
              and ("one-time" in text or "一次性" in text))
        record("FR-31", f"{readme} states demo/OTP/security premises",
               "PASS" if ok else "FAIL")


# -------------------------------------------------------------------- main

def guarded(fn, name=None):
    name = name or getattr(fn, "__name__", "case")
    try:
        fn()
    except subprocess.TimeoutExpired:
        record("suite", f"{name} timed out", "FAIL")
    except Exception as e:  # noqa: BLE001 - the whole point of the wrapper
        record("suite", f"{name} crashed: {type(e).__name__}: {e}", "FAIL")


def pick_tmp_root():
    """Prefer repo-local scratch (AV/lockdown friendly), degrade to the
    build dir and finally the system temp so a read-only checkout still
    runs the suite."""
    candidates = [os.path.join(ROOT, ".e2e-tmp"),
                  os.path.join(os.path.dirname(BIN), "..", "e2e-tmp"),
                  os.path.join(tempfile.gettempdir(), "otp-e2e")]
    for cand in candidates:
        try:
            os.makedirs(cand, exist_ok=True)
            probe = os.path.join(cand, ".probe")
            write(probe, b"x")
            os.remove(probe)
            return os.path.realpath(cand)
        except OSError:
            continue
    return None


def main():
    if not os.path.isfile(BIN):
        print(f"otp-demo binary not found: {BIN}", file=sys.stderr)
        return 2
    print(f"otp-demo e2e: {BIN}\nrepo root: {ROOT}\n")
    tmproot = pick_tmp_root()
    if tmproot is None:
        print("cannot create a writable scratch location", file=sys.stderr)
        return 2
    tmp = tempfile.mkdtemp(prefix="otp_e2e_", dir=tmproot)
    try:
        for name in ("test_cli", "test_roundtrip", "test_binary_safe",
                     "test_empty", "test_cross_block", "test_length_mismatch",
                     "test_overwrite_guard", "test_key_reuse_refused",
                     "test_same_path_guard", "test_nonregular_targets",
                     "test_force_dir_target", "test_key_permissions",
                     "test_unwritable_dir", "test_concurrent_encrypt",
                     "test_midstream_truncate", "test_unicode_names",
                     "test_long_names", "test_rng_platform_policy",
                     "test_no_secrets_in_errors", "test_bounded_memory",
                     "test_license_materials"):
            fn = globals()[name]
            if name == "test_license_materials":
                guarded(fn, name)
            else:
                guarded(lambda fn=fn: fn(tmp), name)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if leftover_tmps(tmproot):
            print("   warning: staging files survived cleanup in "
                  f"{tmproot}")
        try:
            if tmproot != os.path.realpath(tempfile.gettempdir()):
                os.rmdir(tmproot)
        except OSError:
            pass

    npass = sum(1 for _, s in results if s == "PASS")
    nskip = sum(1 for _, s in results if s == "SKIP")
    nfail = sum(1 for _, s in results if s == "FAIL")
    print(f"\n{npass} pass, {nskip} skip, {nfail} fail")
    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main())
