#!/usr/bin/env python3
"""scrub_bundle.py — JFrog Support Bundle Scrubber

Anonymises IP addresses and customer usernames in JFrog Platform support
bundles while preserving log structure and JFrog system identities for
debugging utility.

Scrubbing rules
  IPs         127.0.0.1 and 0.0.0.0 are preserved.  Every other IPv4
              address gets a stable, deterministic replacement (10.0.0.1,
              10.0.0.2, …) so traffic patterns remain visible.
  Usernames   JFrog internal service identities (jfac@…, jfrt@…, etc.)
              and "anonymous" are preserved.  All customer usernames are
              replaced with user0001, user0002, … (deterministic).

A companion *-mapping.json is written alongside the output so you can
look up original values when needed (keep it private!).

Usage
    python3 scrub_bundle.py <bundle.zip> [-o output.zip]
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
import shutil
import sys
import tempfile
import time
import zipfile
from pathlib import Path

# ─── Constants ────────────────────────────────────────────────────────────────

PRESERVE_IPS = frozenset({"127.0.0.1", "0.0.0.0"})

SYSTEM_NAMES = frozenset({
    "anonymous", "unknown", "federation", "na", "--una", "system",
    "admin", "null", "none", "n/a", "",
    "user", "token", "tokens", "realms", "groups", "permissions",
    "user_profile", "total_count", "accepted", "denied", "expired",
    "access-admin", "ci-server", "internal",
})

_SVC_RE = re.compile(r"^jf[a-z]{2,6}@")
_XRAY_WORKER_RE = re.compile(
    r"^jfxr@(?:extra_analysis|cve_applicability)_[0-9a-f]+$"
)

IP_RE = re.compile(
    r"(?<![:=\-\.])"
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    r"(?![.\w\-/])"
)

BINARY_SUFFIXES = frozenset({
    ".pprof", ".png", ".jpg", ".jpeg", ".gif", ".ico",
    ".jar", ".class", ".so", ".dll", ".bin",
})

TEXT_SUFFIXES = frozenset({
    ".log", ".yml", ".yaml", ".json", ".toml", ".xml",
    ".properties", ".cfg", ".conf", ".txt", ".out", ".csv",
})

# Discovery patterns — extract customer usernames from structured log fields
_P_SUBJ_USER = re.compile(r"/users/([^\s'\",:|\]}>]+)")
_P_JSON_USER = re.compile(r'"username"\s*:\s*"([^"]+)"')
_P_LDAP_USER = re.compile(r"/\(cn=\{0\}\)/([^|]+)")
_P_TRACE_ID = re.compile(r"^[0-9a-f]{16,}$")
_P_IP_LIKE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


# ─── Scrubber ─────────────────────────────────────────────────────────────────

# Matches tokens that could be usernames (word chars plus hyphens / dots)
_TOKEN_RE = re.compile(r"\b([a-zA-Z0-9][\w.\-]*[a-zA-Z0-9]|[a-zA-Z0-9])\b")


class Scrubber:
    """Deterministic, consistent anonymisation engine."""

    def __init__(self) -> None:
        self.ip_map: dict[str, str] = {}
        self._ip_n = 1
        self.user_map: dict[str, str] = {}
        self._usr_n = 1
        self.found_users: set[str] = set()

    @staticmethod
    def _is_system(name: str) -> bool:
        if not name:
            return True
        low = name.lower()
        if low in SYSTEM_NAMES:
            return True
        if _SVC_RE.match(low):
            return True
        if _XRAY_WORKER_RE.match(low):
            return True
        return False

    # ── IP anonymisation ──

    def _anon_ip(self, ip: str) -> str:
        if ip in PRESERVE_IPS:
            return ip
        first_octet = int(ip.split(".")[0])
        if first_octet == 0:
            return ip
        if ip not in self.ip_map:
            n = self._ip_n
            self._ip_n += 1
            self.ip_map[ip] = f"10.0.{(n >> 8) & 0xFF}.{n & 0xFF}"
        return self.ip_map[ip]

    def scrub_ips(self, text: str) -> str:
        return IP_RE.sub(lambda m: self._anon_ip(m.group()), text)

    # ── Username discovery ──

    def _record(self, raw: str) -> None:
        name = raw.strip().rstrip("'\".,;:)]}>")
        if not name or len(name) > 128 or self._is_system(name):
            return
        low = name.lower()
        if _P_TRACE_ID.match(low):
            return
        if _P_IP_LIKE.match(low):
            return
        if low.startswith(("/", "http")):
            return
        if low.isdigit():
            return
        if len(low) < 2:
            return
        self.found_users.add(low)

    def discover_line(self, line: str) -> None:
        for m in _P_SUBJ_USER.finditer(line):
            self._record(m.group(1))
        for m in _P_JSON_USER.finditer(line):
            self._record(m.group(1))
        for m in _P_LDAP_USER.finditer(line):
            self._record(m.group(1))

    def discover_pipe_user(self, line: str) -> None:
        """Extract the user field (index 3) from pipe-delimited log lines."""
        parts = line.split("|")
        if len(parts) >= 5:
            self._record(parts[3])

    def compile(self) -> int:
        """Finalise the username set after discovery. Returns count."""
        return len(self.found_users)

    # ── Username anonymisation ──

    def _anon_user(self, name: str) -> str:
        key = name.lower()
        if key not in self.user_map:
            self.user_map[key] = f"user{self._usr_n:04d}"
            self._usr_n += 1
        return self.user_map[key]

    def scrub_users(self, text: str) -> str:
        if not self.found_users:
            return text

        def _replace_token(m: re.Match) -> str:
            token = m.group(1)
            low = token.lower()
            if low in self.found_users:
                return self._anon_user(token)
            return token

        return _TOKEN_RE.sub(_replace_token, text)

    # ── Combined ──

    def scrub(self, text: str) -> str:
        return self.scrub_users(self.scrub_ips(text))


# ─── File helpers ─────────────────────────────────────────────────────────────

def _is_text(path: str) -> bool:
    s = Path(path).suffix.lower()
    if s in BINARY_SUFFIXES:
        return False
    if s in TEXT_SUFFIXES:
        return True
    try:
        with open(path, "rb") as fh:
            chunk = fh.read(8192)
            return len(chunk) == 0 or b"\x00" not in chunk
    except OSError:
        return False


def _read(path: str) -> str | None:
    try:
        if path.endswith(".gz"):
            with gzip.open(path, "rt", errors="replace") as fh:
                return fh.read()
        with open(path, "r", errors="replace") as fh:
            return fh.read()
    except Exception:
        return None


def _write(path: str, text: str) -> None:
    if path.endswith(".gz"):
        with gzip.open(path, "wt") as fh:
            fh.write(text)
    else:
        with open(path, "w") as fh:
            fh.write(text)


# ─── Discovery pass ──────────────────────────────────────────────────────────

def _is_discovery_target(filename: str) -> bool:
    low = filename.lower().replace(".gz", "")
    return "audit" in low or "request" in low


def _run_discovery(scrubber: Scrubber, tree: str) -> int:
    scanned = 0
    for root, _, files in os.walk(tree):
        for fn in files:
            raw = fn.lower().replace(".gz", "")
            if not _is_discovery_target(raw):
                continue
            text = _read(os.path.join(root, fn))
            if text is None:
                continue
            use_pipe = (
                "security-audit" in raw
                or ("request" in raw and "request-out" not in raw)
            )
            for line in text.splitlines():
                scrubber.discover_line(line)
                if use_pipe:
                    scrubber.discover_pipe_user(line)
            scanned += 1
    return scanned


# ─── Scrubbing pass ──────────────────────────────────────────────────────────

def _scrub_tree(scrubber: Scrubber, tree: str) -> tuple[int, int, int]:
    ok = skip = fail = 0
    for root, _, files in os.walk(tree):
        for fn in files:
            fp = os.path.join(root, fn)
            if not (fn.endswith(".gz") or _is_text(fp)):
                skip += 1
                continue
            text = _read(fp)
            if text is None:
                fail += 1
                continue
            try:
                _write(fp, scrubber.scrub(text))
                ok += 1
            except Exception:
                fail += 1
    return ok, skip, fail


# ─── ZIP helpers ─────────────────────────────────────────────────────────────

def _rezip(src_dir: str, dst_zip: str) -> None:
    with zipfile.ZipFile(dst_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(src_dir):
            for fn in files:
                fp = os.path.join(root, fn)
                zf.write(fp, os.path.relpath(fp, src_dir))


# ─── Pipeline ────────────────────────────────────────────────────────────────

def _log(msg: str) -> None:
    print(msg, flush=True)


def process(src_zip: str, dst_zip: str) -> None:
    scrubber = Scrubber()
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="jfrog_scrub_") as tmp:
        # 1 — extract outer zip
        _log(f"[1/4] Extracting outer bundle: {os.path.basename(src_zip)}")
        with zipfile.ZipFile(src_zip) as zf:
            zf.extractall(tmp)

        # find + extract inner zips
        inners: list[tuple[str, str]] = []
        for root, _, files in os.walk(tmp):
            for fn in sorted(files):
                if not fn.lower().endswith(".zip"):
                    continue
                zp = os.path.join(root, fn)
                ed = zp + ".d"
                os.makedirs(ed, exist_ok=True)
                try:
                    with zipfile.ZipFile(zp) as zf:
                        zf.extractall(ed)
                    inners.append((zp, ed))
                    _log(f"      | {fn}")
                except zipfile.BadZipFile:
                    _log(f"      | {fn}  [skipped - bad zip]")
        _log(f"      +-- {len(inners)} inner archives\n")

        # 2 — discover customer usernames
        _log("[2/4] Discovering customer usernames ...")
        n_files = sum(_run_discovery(scrubber, ed) for _, ed in inners)
        n_users = scrubber.compile()
        _log(f"      {n_files} files scanned -> {n_users} customer usernames\n")

        # 3 — scrub
        _log("[3/4] Scrubbing files ...")
        tot_ok = tot_sk = tot_fl = 0
        for i, (_, ed) in enumerate(inners, 1):
            a, b, c = _scrub_tree(scrubber, ed)
            tot_ok += a
            tot_sk += b
            tot_fl += c
            _log(f"      archive {i}/{len(inners)} done ({a} files)")
        # scrub outer-level files (service_manifest.json, etc.)
        for fn in os.listdir(tmp):
            fp = os.path.join(tmp, fn)
            if os.path.isfile(fp) and _is_text(fp):
                text = _read(fp)
                if text:
                    _write(fp, scrubber.scrub(text))
                    tot_ok += 1
        _log(f"      {tot_ok} scrubbed, {tot_sk} skipped, {tot_fl} failed\n")

        # 4 — repackage
        _log("[4/4] Re-packaging bundle ...")
        for i, (zp, ed) in enumerate(inners, 1):
            os.remove(zp)
            _rezip(ed, zp)
            shutil.rmtree(ed)
            _log(f"      archive {i}/{len(inners)} zipped")
        _rezip(tmp, dst_zip)

    elapsed = time.time() - t0

    # write mapping file
    mp = os.path.splitext(dst_zip)[0] + "-mapping.json"
    mapping = {
        "ip_mapping": {
            v: k
            for k, v in sorted(scrubber.ip_map.items(), key=lambda x: x[1])
        },
        "user_mapping": {
            v: k
            for k, v in sorted(scrubber.user_map.items(), key=lambda x: x[1])
        },
    }
    with open(mp, "w") as fh:
        json.dump(mapping, fh, indent=2, sort_keys=False)

    print(f"\n{'=' * 60}")
    print(f"  Done in {elapsed:.1f}s")
    print(f"  IPs anonymised  : {len(scrubber.ip_map)}")
    print(f"  Users anonymised: {len(scrubber.user_map)}")
    print(f"  Output bundle   : {dst_zip}")
    print(f"  Mapping file    : {mp}")
    print(f"  WARNING: keep the mapping file private (has originals)")
    print(f"{'=' * 60}\n")


# ─── CLI ─────────────────────────────────────────────────────────────────────

def main() -> None:
    ap = argparse.ArgumentParser(
        description="Anonymise IPs & usernames in JFrog support bundles",
    )
    ap.add_argument("bundle", help="path to the support bundle ZIP")
    ap.add_argument(
        "-o", "--output",
        help="output path  [default: <input>-scrubbed.zip]",
    )
    args = ap.parse_args()

    if not os.path.isfile(args.bundle):
        sys.exit(f"error: {args.bundle} not found")

    base, ext = os.path.splitext(args.bundle)
    out = args.output or f"{base}-scrubbed{ext}"
    process(args.bundle, out)


if __name__ == "__main__":
    main()
