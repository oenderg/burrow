#!/usr/bin/env python3
"""Build a macOS application DMG and Sparkle appcast from an upstream release.

Fetches the upstream DMG from its Sparkle feed (or uses --dmg), runs the
anchor-based resolver to apply the local modifications, points Sparkle at our
own appcast with our own EdDSA public key, re-signs the bundle recursively,
packages the DMG, and writes a signed appcast.

Usage:
    ./build.py --upstream-feed URL
    ./build.py --upstream-feed URL --version 1.2.3
    ./build.py --dmg /path/to/input.dmg

The Ed25519 private key is never stored in the repo: it is created on first use
under ~/Library/Application Support/Burrow/ (or supplied via
SPARKLE_ED_PRIVATE_KEY / SPARKLE_ED_KEY_FILE).
"""
import argparse
import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import appcast  # noqa: E402
import keys  # noqa: E402

RESOLVER = ROOT / "patcher.py"
DEFAULT_UPSTREAM_FEED = os.environ.get("UPSTREAM_FEED", "")
DEFAULT_FEED_URL = os.environ.get("BURROW_FEED_URL", "http://127.0.0.1:8765/appcast.xml")
SPARKLE_NS = "{http://www.andymatuschak.org/xml-namespaces/sparkle}"


def die(message):
    raise SystemExit("ERROR: %s" % message)


def run(cmd, *, env=None, check=True, quiet=False):
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0 and check:
        sys.stderr.write(res.stdout or "")
        sys.stderr.write(res.stderr or "")
        die("command failed (%d): %s" % (res.returncode, " ".join(str(c) for c in cmd)))
    if not quiet and res.stdout:
        print(res.stdout, end="")
    return res


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(url, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": "burrow-build"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def latest_from_feed(feed_url, version=None):
    """Return the newest usable item {short_version, build, url, length}."""
    if not feed_url:
        die("--upstream-feed is required (or set UPSTREAM_FEED)")
    try:
        root = ET.fromstring(fetch(feed_url))
    except Exception as exc:
        die("could not read upstream feed: %s" % exc)
    items = []
    for item in root.findall("./channel/item"):
        if item.find(SPARKLE_NS + "channel") is not None:
            continue
        short = (item.findtext(SPARKLE_NS + "shortVersionString") or "").strip()
        build = (item.findtext(SPARKLE_NS + "version") or "").strip()
        enc = item.find("enclosure")
        url = enc.get("url") if enc is not None else ""
        length = enc.get("length") if enc is not None else ""
        if not (short and build and url):
            continue
        items.append({
            "short_version": short,
            "build": build,
            "url": url,
            "length": int(length) if length.isdigit() else None,
        })
    if not items:
        die("upstream feed has no usable items")
    if version:
        want = str(version).lstrip("vV")
        matches = [i for i in items if i["short_version"] == want or i["build"] == want]
        if not matches:
            die("upstream feed has no release matching %s" % version)
        return matches[0]
    return max(items, key=lambda i: (int(i["build"]) if i["build"].isdigit() else 0,
                                    i["short_version"]))


def download_dmg(item, dest_dir):
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / ("upstream-%s.dmg" % item["short_version"])
    if dest.exists() and (item["length"] is None or dest.stat().st_size == item["length"]):
        return dest
    tmp = dest.with_suffix(".dmg.part")
    req = urllib.request.Request(item["url"], headers={"User-Agent": "burrow-build"})
    with urllib.request.urlopen(req, timeout=180) as resp, open(tmp, "wb") as fh:
        shutil.copyfileobj(resp, fh)
    if item["length"] is not None and tmp.stat().st_size != item["length"]:
        tmp.unlink(missing_ok=True)
        die("downloaded DMG size does not match the upstream feed")
    tmp.replace(dest)
    return dest


def extract_app(dmg, work):
    mount = work / "mnt"
    mount.mkdir()
    subprocess.run(["hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", str(mount), str(dmg)],
                   check=True, capture_output=True)
    try:
        apps = list(mount.glob("*.app"))
        if len(apps) != 1:
            die("expected one .app in %s, found %d" % (dmg, len(apps)))
        app = work / apps[0].name
        run(["ditto", str(apps[0]), str(app)], quiet=True)
        return app
    finally:
        subprocess.run(["hdiutil", "detach", str(mount), "-quiet"], check=False, capture_output=True)


def read_plist(app):
    path = app / "Contents" / "Info.plist"
    with open(path, "rb") as fh:
        raw = fh.read()
    fmt = plistlib.FMT_BINARY if raw.startswith(b"bplist") else plistlib.FMT_XML
    return plistlib.loads(raw), fmt, path


def write_plist(info, fmt, path):
    with open(path, "wb") as fh:
        plistlib.dump(info, fh, fmt=fmt, sort_keys=False)


def sign_recursive(app, identity, keychain=None):
    """Re-sign nested code first, then the app, with hardened runtime off."""
    command = ["codesign", "--force", "--sign", identity, "--options", "0",
               "--preserve-metadata=entitlements"]
    if keychain:
        command += ["--keychain", keychain]

    def is_code(path):
        res = subprocess.run(["file", "-b", str(path)], capture_output=True, text=True)
        return "Mach-O" in (res.stdout or "")

    nested = []
    for root, dirs, files in os.walk(app / "Contents"):
        for name in files:
            path = Path(root) / name
            if path.is_file() and is_code(path):
                nested.append(path)
        for name in dirs:
            path = Path(root) / name
            if path.suffix in (".app", ".xpc", ".framework") or name.endswith(".dylib"):
                nested.append(path)
    nested.sort(key=lambda p: (len(p.parts), str(p)), reverse=True)
    for path in nested:
        run([*command, str(path)], quiet=True)
    run([*command, str(app)], quiet=True)
    run(["codesign", "--verify", "--deep", "--strict", str(app)], quiet=True)


def apply_sites(app, feed_url, public_key, backup_root):
    env = os.environ.copy()
    env["BURROW_BACKUP_ROOT"] = str(backup_root)
    res = run([sys.executable, str(RESOLVER), "--app", str(app),
               "--feed-url", feed_url, "--sparkle-public-key", public_key],
              env=env, check=False, quiet=True)
    if res.returncode != 0:
        sys.stderr.write(res.stdout or "")
        sys.stderr.write(res.stderr or "")
        die("resolver failed")
    ver = run([sys.executable, str(RESOLVER), "--app", str(app), "--verify",
               "--feed-url", feed_url, "--sparkle-public-key", public_key],
              env=env, check=False, quiet=True)
    text = (ver.stdout or "") + (ver.stderr or "")
    if ver.returncode != 0 or " 0 todo" not in text or "UNEXPECTED" in text:
        sys.stderr.write(text)
        die("output app failed --verify")
    return res.stdout or ""


def derive_download_url(feed_url, filename, base_url=None, download_url=None):
    if download_url:
        return download_url
    if base_url:
        return base_url.rstrip("/") + "/" + filename
    from urllib.parse import urlsplit, urlunsplit
    parts = urlsplit(feed_url)
    if parts.scheme not in ("http", "https"):
        die("cannot derive download URL from feed URL %r; pass --base-url or --download-url" % feed_url)
    directory = parts.path.rsplit("/", 1)[0] if "/" in parts.path else ""
    base = urlunsplit((parts.scheme, parts.netloc, directory, "", ""))
    return base.rstrip("/") + "/" + filename


def build(*, upstream_feed=DEFAULT_UPSTREAM_FEED, version=None, dmg=None, out_dir=None,
          feed_url=DEFAULT_FEED_URL, base_url=None, download_url=None,
          identity=None, keychain=None, key_file=None, keep_app_dir=None):
    out_dir = Path(out_dir) if out_dir else ROOT / "dist"
    out_dir.mkdir(parents=True, exist_ok=True)
    key_pem, key_path = keys.load_or_create_key(key_file)
    public_key = keys.public_key_b64(key_pem)

    work = Path(tempfile.mkdtemp(prefix="burrow-build-"))
    item = None
    try:
        if dmg is not None:
            dmg_path = Path(dmg).resolve()
            if not dmg_path.is_file():
                die("no such DMG: %s" % dmg_path)
            print("using DMG : %s" % dmg_path)
        else:
            item = latest_from_feed(upstream_feed, version)
            dmg_path = download_dmg(item, ROOT / "releases" / item["short_version"])
            print("upstream  : %s (%s)" % (item["short_version"], item["build"]))

        print("sha256    : %s" % digest(dmg_path))
        app = extract_app(dmg_path, work)
        info, fmt, info_path = read_plist(app)
        short_version = str(info.get("CFBundleShortVersionString", "?"))
        build_number = str(info.get("CFBundleVersion", "?"))
        min_system = str(info.get("LSMinimumSystemVersion", "14.0"))
        if version:
            want = str(version).lstrip("vV")
            if short_version != want:
                die("DMG contains version %s, expected %s" % (short_version, want))
        print("building  : %s (%s)" % (short_version, build_number))

        out = apply_sites(app, feed_url, public_key, work / "backup")
        for line in out.splitlines():
            if line.startswith(("sites", "plist", "patched")):
                print(line)

        if identity:
            sign_recursive(app, identity, keychain)
            print("signed by : %s" % identity)
        else:
            sign_recursive(app, "-", None)
            print("signed    : ad-hoc (nested helpers + app, verified)")

        dmg_name = "Burrow-%s.dmg" % short_version
        dmg_out = out_dir / dmg_name
        stage = work / "stage"
        stage.mkdir()
        run(["ditto", str(app), str(stage / app.name)], quiet=True)
        (stage / "Applications").symlink_to("/Applications")
        dmg_tmp = work / dmg_name
        run(["hdiutil", "create", "-quiet", "-volname", "Burrow %s" % short_version,
             "-srcfolder", str(stage), "-format", "UDZO", "-ov", str(dmg_tmp)], quiet=True)
        shutil.move(str(dmg_tmp), str(dmg_out))
        print("built DMG : %s (%d bytes, sha256 %s)" % (dmg_out, dmg_out.stat().st_size, digest(dmg_out)))

        dl_url = derive_download_url(feed_url, dmg_name, base_url, download_url)
        appcast.write_appcast(
            out_dir / "appcast.xml",
            short_version=short_version,
            build=build_number,
            dmg_path=dmg_out,
            download_url=dl_url,
            key_pem=key_pem,
            minimum_system_version=min_system,
            release_notes_url=None,
            channel_link="",
        )
        manifest = {
            "short_version": short_version,
            "build": build_number,
            "bundle_id": str(info.get("CFBundleIdentifier")),
            "dmg_name": dmg_name,
            "dmg_sha256": digest(dmg_out),
            "dmg_size": dmg_out.stat().st_size,
            "download_url": dl_url,
            "feed_url": feed_url,
            "public_key": public_key,
            "identity": identity or "ad-hoc",
            "upstream": item["short_version"] if item else None,
        }
        (out_dir / "latest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        print("appcast   : %s" % (out_dir / "appcast.xml"))
        print("feed URL  : %s" % feed_url)
        print("SUPublicEDKey: %s" % public_key)
        if keep_app_dir:
            keep = Path(keep_app_dir)
            keep.mkdir(parents=True, exist_ok=True)
            target = keep / app.name
            if target.exists():
                shutil.rmtree(target)
            run(["ditto", str(app), str(target)], quiet=True)
            manifest["kept_app"] = str(target)
        return manifest
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--upstream-feed", default=DEFAULT_UPSTREAM_FEED,
                        help="upstream Sparkle feed URL (or $UPSTREAM_FEED)")
    parser.add_argument("--version", help="release version, e.g. 1.2.3 (also select that release)")
    parser.add_argument("--dmg", type=Path, help="use this local DMG instead of downloading a release")
    parser.add_argument("--out", type=Path, default=ROOT / "dist", help="output directory (default ./dist)")
    parser.add_argument("--feed-url", default=DEFAULT_FEED_URL, help="Sparkle feed URL embedded in the app")
    parser.add_argument("--base-url", help="base URL for the appcast enclosure (DMG served alongside)")
    parser.add_argument("--download-url", help="explicit appcast enclosure URL for the DMG")
    parser.add_argument("--identity", default=os.environ.get("SIGN_IDENTITY"),
                        help="codesign identity (default: $SIGN_IDENTITY, else ad-hoc)")
    parser.add_argument("--keychain", default=os.environ.get("SIGN_KEYCHAIN"))
    parser.add_argument("--key-file", type=Path, help="Ed25519 private key PEM path")
    parser.add_argument("--keep-app-dir", type=Path, help="also copy the built app here (for local installers)")
    parser.add_argument("--latest-version", action="store_true",
                        help="print the newest upstream version and exit")
    args = parser.parse_args()
    if args.latest_version:
        print(latest_from_feed(args.upstream_feed, args.version)["short_version"])
        return
    if sys.platform != "darwin":
        die("macOS only")
    if args.dmg is None and not args.upstream_feed:
        die("--upstream-feed is required when no --dmg is given (or set UPSTREAM_FEED)")
    build(upstream_feed=args.upstream_feed, version=args.version, dmg=args.dmg, out_dir=args.out,
          feed_url=args.feed_url, base_url=args.base_url, download_url=args.download_url,
          identity=args.identity, keychain=args.keychain, key_file=args.key_file,
          keep_app_dir=args.keep_app_dir)


if __name__ == "__main__":
    main()
