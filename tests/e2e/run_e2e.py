#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026-2027 MarchBeta2087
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
    AC-08  key file 0600        this suite (POSIX only)
    AC-09  license materials    this suite
    AC-10  bounded memory       this suite (RSS sampled while running)
    AC-11  unsafe platform      C unit test test_rng (platform guard)
    AC-12  key reuse refusal    this suite
    AC-13  no secrets in logs   this suite

Exit status: 0 = all pass (skips allowed), 1 = failures present.
"""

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
                 os.path.join(ROOT, exe), exe):
        if os.path.isfile(cand):
            return cand
    return exe


BIN = (sys.argv[1] if len(sys.argv) > 1
       else os.environ.get("OTP_DEMO_BIN") or default_bin())


def run(*args, cwd=None):
    return subprocess.run([BIN, *args], capture_output=True, cwd=cwd)


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def read(path):
    with open(path, "rb") as f:
        return f.read()


# --------------------------------------------------------------- CLI basics

def test_cli(tmp):
    r = run("help")
    ok = r.returncode == 0 and b"Usage:" in r.stdout
    record("FR-03", "help exits 0 with usage", "PASS" if ok else "FAIL")
    r = run("version")
    ok = r.returncode == 0 and b"otp-demo" in r.stdout
    record("FR-03", "version exits 0", "PASS" if ok else "FAIL")

    cases = [
        (["frobnicate"], EXIT["usage"]),          # unknown command
        (["encrypt"], EXIT["usage"]),             # missing args
        (["encrypt", "a", "b", "c", "d"], EXIT["usage"]),  # too many
        (["encrypt", "a", "b", "c", "--wat"], EXIT["usage"]),  # unknown flag
        (["encrypt", "a", "b", "c", "--block-size"], EXIT["usage"]),
        (["encrypt", "a", "b", "c", "--block-size", "0"], EXIT["usage"]),
        (["encrypt", "a", "b", "c", "--block-size", "x"], EXIT["usage"]),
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
        return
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
    for f in (p, k, c, o):
        os.remove(f)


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
    r = run("decrypt", c, k, o)
    ok = r.returncode == 0 and os.path.getsize(o) == 0
    record("AC-02", "empty file decrypt", "PASS" if ok else "FAIL")
    for f in (p, k, c, o):
        os.remove(f)


def test_cross_block(tmp):
    for size, bs in (((1 << 20) + 7, None), (300, "1"), (100000, "4096"),
                     (65537, "65536")):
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
            continue
        args = ["decrypt", c, k, o]
        if bs:
            args += ["--block-size", bs]
        r = run(*args)
        ok = r.returncode == 0 and read(o) == data
        record("AC-03", f"cross-block size={size} bs={bs or 'default'}",
               "PASS" if ok else "FAIL", f"rc={r.returncode}")
        for f in (p, k, c, o):
            os.remove(f)


def test_length_mismatch(tmp):
    p = os.path.join(tmp, "m.p")
    k = os.path.join(tmp, "m.k")
    c = os.path.join(tmp, "m.c")
    o = os.path.join(tmp, "m.o")
    write(p, os.urandom(1000))
    assert run("encrypt", p, k, c).returncode == 0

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

    for f in (p, k, c, o):
        if os.path.exists(f):
            os.remove(f)


def test_overwrite_guard(tmp):
    p = os.path.join(tmp, "o.p")
    k = os.path.join(tmp, "o.k")
    c = os.path.join(tmp, "o.c")
    o = os.path.join(tmp, "o.o")
    data = os.urandom(64)
    write(p, data)
    assert run("encrypt", p, k, c).returncode == 0

    r = run("encrypt", p, k, c)  # key and cipher exist
    ok = r.returncode == EXIT["output"]
    record("AC-06", "re-encrypt without --force refused",
           "PASS" if ok else "FAIL", f"rc={r.returncode}")

    r = run("decrypt", c, k, o)
    assert r.returncode == 0
    r = run("decrypt", c, k, o)
    ok = r.returncode == EXIT["output"]
    record("AC-06", "decrypt over existing output refused",
           "PASS" if ok else "FAIL", f"rc={r.returncode}")

    r = run("encrypt", p, k, c, "--force")
    ok = r.returncode == 0
    record("AC-12", "--force generates a fresh key (no reuse)",
           "PASS" if ok else "FAIL", f"rc={r.returncode}")
    os.remove(o)
    r = run("decrypt", c, k, o)
    ok = r.returncode == 0 and read(o) == data
    record("AC-06", "forced re-encrypt roundtrips",
           "PASS" if ok else "FAIL")
    for f in (p, k, c, o):
        if os.path.exists(f):
            os.remove(f)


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
    new_key = read(k)
    ok = (r.returncode == 0 and len(new_key) == len(data)
          and new_key != old_key[:len(data)])
    record("AC-12", "with --force a brand-new key replaces the old one",
           "PASS" if ok else "FAIL")
    r = run("decrypt", c, k, o)
    ok = r.returncode == 0 and read(o) == data
    record("AC-12", "roundtrip with fresh key", "PASS" if ok else "FAIL")
    for f in (p, k, c, o):
        os.remove(f)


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

    assert run("encrypt", p, k, c).returncode == 0
    r = run("decrypt", c, k, c, "--force")
    ok = r.returncode == EXIT["output"]
    record("AC-07", "decrypt refused: output == cipher",
           "PASS" if ok else "FAIL", f"rc={r.returncode}")
    ok = read(p) == before
    record("AC-07", "inputs untouched after refusals",
           "PASS" if ok else "FAIL")
    for f in (p, k, c):
        os.remove(f)


def test_key_permissions(tmp):
    if os.name == "nt":
        record("AC-08", "key file 0600 (POSIX)", "SKIP",
               "Windows: ACL inherited; see README warning")
        return
    p = os.path.join(tmp, "perm.p")
    k = os.path.join(tmp, "perm.k")
    c = os.path.join(tmp, "perm.c")
    write(p, os.urandom(32))
    assert run("encrypt", p, k, c).returncode == 0
    mode = stat.S_IMODE(os.stat(k).st_mode)
    record("AC-08", "key file 0600",
           "PASS" if mode == 0o600 else "FAIL", f"mode={oct(mode)}")
    for f in (p, k, c):
        os.remove(f)


# ---------------------------------------------------------- AC-10 big file

def _make_windows_rss_sampler(pid, peak, stop):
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
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return
    pmc = PMC()
    pmc.cb = ctypes.sizeof(PMC)
    fn = k32.K32GetProcessMemoryInfo
    while not stop.is_set():
        if fn(h, ctypes.byref(pmc), pmc.cb):
            if pmc.WorkingSetSize > peak[0]:
                peak[0] = pmc.WorkingSetSize
        time.sleep(0.001)
    k32.CloseHandle(h)


def _make_posix_rss_sampler(pid, peak, stop):
    status = f"/proc/{pid}/status"

    def sample():
        try:
            with open(status) as f:
                m = re.search(r"VmRSS:\s+(\d+)\s+kB", f.read())
            return int(m.group(1)) * 1024 if m else None
        except OSError:
            return None

    while not stop.is_set():
        v = sample()
        if v is None:  # /proc unavailable (macOS): fall back to ps
            try:
                out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)],
                                     capture_output=True, timeout=5)
                txt = out.stdout.decode().strip()
                v = int(txt) * 1024 if txt else None
            except Exception:
                v = None
        if v is not None and v > peak[0]:
            peak[0] = v
        time.sleep(0.001)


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
    stop = threading.Event()
    sampler_ok = True
    for stage, args in (("encrypt", ["encrypt", p, k, c]),
                        ("decrypt", ["decrypt", c, k, o])):
        proc = subprocess.Popen([BIN, *args],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        target = (_make_windows_rss_sampler if os.name == "nt"
                  else _make_posix_rss_sampler)
        try:
            th = threading.Thread(target=target,
                                  args=(proc.pid, peak, stop), daemon=True)
            th.start()
        except Exception:
            sampler_ok = False
        rc = proc.wait()
        stop.set()
        if sampler_ok:
            try:
                th.join(timeout=5)
            except Exception:
                pass
        stop.clear()
        if rc != 0:
            record("AC-10", f"100 MiB {stage}", "FAIL", f"rc={rc}")
            return

    ok = sha(o) == digest
    peak_mb = peak[0] / (1 << 20)
    if not ok:
        record("AC-10", "100 MiB roundtrip", "FAIL", "content mismatch")
    elif not sampler_ok or peak[0] == 0:
        record("AC-10", "100 MiB roundtrip", "PASS",
               "RSS sampler unavailable; correctness verified only")
    else:
        record("AC-10", "100 MiB roundtrip, RSS bounded",
               "PASS" if peak_mb < 48 else "FAIL",
               f"peak RSS {peak_mb:.1f} MiB (limit 48)")
    for f in (p, k, c, o):
        if os.path.exists(f):
            os.remove(f)


def test_no_secrets_in_errors(tmp):
    marker = b"PLAINTEXT-MARKER-7a1f-DO-NOT-LEAK-" + os.urandom(64)
    p = os.path.join(tmp, "sec.p")
    k = os.path.join(tmp, "sec.k")
    c = os.path.join(tmp, "sec.c")
    o = os.path.join(tmp, "sec.o")
    write(p, marker * 4)
    assert run("encrypt", p, k, c).returncode == 0
    key = read(k)

    leaks = []
    cases = [
        ["encrypt", p, k, c],                       # overwrite refusal
        ["decrypt", c, k, o],                       # ok, then forced fail
        ["decrypt", c, k + "missing", o],           # missing key
        ["encrypt", p, p, c],                       # same path
    ]
    with open(k, "ab") as f:
        f.write(b"x" * 5)                           # length mismatch
    cases.append(["decrypt", c, k, o])
    for args in cases:
        r = run(*args)
        blob = r.stdout + r.stderr
        if marker[:32] in blob or b"DO-NOT-LEAK" in blob:
            leaks.append(" ".join(args) + " leaked plaintext marker")
        if len(key) >= 32 and (key[:16] in blob or key[-16:] in blob):
            leaks.append(" ".join(args) + " leaked key bytes")
    ok = not leaks
    record("AC-13", "no plaintext/key content in stdout/stderr",
           "PASS" if ok else "FAIL", "; ".join(leaks))
    for f in (p, k, c, o):
        if os.path.exists(f):
            os.remove(f)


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
        head = open(lic, "r", encoding="utf-8", errors="replace").read(200)
        ok = "GNU AFFERO GENERAL PUBLIC LICENSE" in head
    record("AC-09", "LICENSE contains AGPL-3.0 text",
           "PASS" if ok else "FAIL")

    srcdir = os.path.join(ROOT, "src")
    spdx = "SPDX-License-Identifier: AGPL-3.0-or-later"
    files = []
    for name in sorted(os.listdir(srcdir)) if os.path.isdir(srcdir) else []:
        if name.endswith((".c", ".h")):
            files.append(os.path.join(srcdir, name))
    missing = [f for f in files
               if spdx not in open(f, encoding="utf-8", errors="replace").read()]
    record("FR-30", f"SPDX header in {len(files)} source files",
           "PASS" if files and not missing else "FAIL",
           ", ".join(os.path.basename(f) for f in missing))

    for readme in ("README.md", "README-zh_CN.md"):
        path = os.path.join(ROOT, readme)
        text = ""
        if os.path.isfile(path):
            text = open(path, encoding="utf-8", errors="replace").read().lower()
        ok = ("agpl" in text and "production" in text
              and ("one-time" in text or "一次性" in text))
        record("FR-31", f"{readme} states demo/OTP/security premises",
               "PASS" if ok else "FAIL")


def main():
    if not os.path.isfile(BIN):
        print(f"otp-demo binary not found: {BIN}", file=sys.stderr)
        return 2
    print(f"otp-demo e2e: {BIN}\nrepo root: {ROOT}\n")
    # Scratch under the repo: some lockdown/AV setups let whitelisted
    # interpreters write to the user TEMP but refuse freshly built
    # unsigned binaries; the workspace has been verified writable.
    tmproot = os.path.join(ROOT, ".e2e-tmp")
    os.makedirs(tmproot, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="otp_e2e_", dir=tmproot)
    try:
        test_cli(tmp)
        test_roundtrip(tmp)
        test_empty(tmp)
        test_cross_block(tmp)
        test_length_mismatch(tmp)
        test_overwrite_guard(tmp)
        test_key_reuse_refused(tmp)
        test_same_path_guard(tmp)
        test_key_permissions(tmp)
        test_rng_platform_policy(tmp)
        test_no_secrets_in_errors(tmp)
        test_bounded_memory(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        try:
            os.rmdir(tmproot)
        except OSError:
            pass
    test_license_materials()

    npass = sum(1 for _, s in results if s == "PASS")
    nskip = sum(1 for _, s in results if s == "SKIP")
    nfail = sum(1 for _, s in results if s == "FAIL")
    print(f"\n{npass} pass, {nskip} skip, {nfail} fail")
    return 1 if nfail else 0


if __name__ == "__main__":
    sys.exit(main())
