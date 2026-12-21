#!/usr/bin/env python3
"""Manage the Sparkle Ed25519 signing key for the Burrow auto-updater.

The private key never lives in this repository.  By default it is created on
first use at ~/Library/Application Support/Burrow/sparkle_ed_private.pem
(mode 0600); set SPARKLE_ED_KEY_FILE to use another path, or set
SPARKLE_ED_PRIVATE_KEY to the PEM contents (as in the GitHub workflow).

OpenSSL 3+/4+ is required for Ed25519 `pkeyutl -rawin`; LibreSSL is not enough.
"""
import base64
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

BURROW_DIR = Path(os.environ.get(
    "BURROW_AUTOUPDATE_DIR",
    os.path.expanduser("~/Library/Application Support/Burrow"),
))
DEFAULT_KEY_FILE = Path(os.environ.get("SPARKLE_ED_KEY_FILE") or (BURROW_DIR / "sparkle_ed_private.pem"))


def find_openssl():
    for candidate in (
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        shutil.which("openssl3") or "",
        shutil.which("openssl") or "",
        "/opt/homebrew/bin/openssl",
    ):
        if candidate and Path(candidate).exists():
            ver = subprocess.run([candidate, "version"], capture_output=True, text=True).stdout
            if ver.startswith(("OpenSSL 3", "OpenSSL 4")):
                return candidate
    raise SystemExit("ERROR: need OpenSSL 3+ for Ed25519 signing (set OPENSSL or install openssl@3)")


def _run(cmd, binary=False):
    res = subprocess.run(cmd, capture_output=True)
    if res.returncode != 0:
        raise SystemExit("ERROR: %s failed:\n%s" % (" ".join(cmd), res.stderr.decode("utf-8", "replace").strip()))
    return res.stdout if binary else res.stdout.decode("utf-8", "replace")


def _temp_keyfile(pem_text):
    """Write PEM to a private temp file; caller unlinks."""
    fd, path = tempfile.mkstemp(prefix="br-ed-key-", suffix=".pem")
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(pem_text)
    return path


def default_key_file():
    return DEFAULT_KEY_FILE


def load_or_create_key(key_file=None):
    """Return (pem_text, path_or_None).  Generates the key file on first use."""
    env_pem = os.environ.get("SPARKLE_ED_PRIVATE_KEY", "")
    if env_pem:
        return env_pem, None
    path = Path(key_file) if key_file else DEFAULT_KEY_FILE
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            path.parent.chmod(0o700)
        except OSError:
            pass
        openssl = find_openssl()
        subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(path)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        path.chmod(0o600)
        print("generated new Sparkle EdDSA key: %s" % path)
    return path.read_text(), path


def public_key_b64(key_pem):
    """Derive the 32-byte Ed25519 public key (base64) for SUPublicEDKey."""
    path = _temp_keyfile(key_pem)
    try:
        der = _run([find_openssl(), "pkey", "-in", path, "-pubout", "-outform", "DER"], binary=True)
    finally:
        os.unlink(path)
    if len(der) < 32:
        raise SystemExit("ERROR: could not derive Ed25519 public key")
    return base64.b64encode(der[-32:]).decode("ascii")


def sign_file(path, key_pem):
    """Return base64 Ed25519 signature of the raw bytes of path."""
    key_path = _temp_keyfile(key_pem)
    try:
        sig = _run([find_openssl(), "pkeyutl", "-sign", "-inkey", key_path, "-rawin", "-in", str(path)],
                   binary=True)
    finally:
        os.unlink(key_path)
    if len(sig) != 64:
        raise SystemExit("ERROR: expected a 64-byte Ed25519 signature, got %d" % len(sig))
    return base64.b64encode(sig).decode("ascii")


def verify_file_signature(path, sig_b64, pub_b64):
    """Verify a base64 Ed25519 signature (used by tests)."""
    raw = base64.b64decode(pub_b64)
    if len(raw) != 32:
        return False
    der = bytes.fromhex("302a300506032b6570032100") + raw
    fd, kp = tempfile.mkstemp(prefix="br-ed-pub-", suffix=".der")
    os.close(fd)
    sig_fd, sp = tempfile.mkstemp(prefix="br-ed-sig-")
    os.close(sig_fd)
    try:
        Path(kp).write_bytes(der)
        Path(sp).write_bytes(base64.b64decode(sig_b64))
        res = subprocess.run([find_openssl(), "pkeyutl", "-verify", "-pubin", "-inkey", kp,
                              "-keyform", "DER", "-rawin", "-in", str(path), "-sigfile", sp],
                             capture_output=True)
        return res.returncode == 0
    finally:
        for p in (kp, sp):
            try:
                os.unlink(p)
            except OSError:
                pass


if __name__ == "__main__":
    pem, path = load_or_create_key()
    print("key file : %s" % (path or "<SPARKLE_ED_PRIVATE_KEY env>"))
    print("public   : %s" % public_key_b64(pem))
