#!/usr/bin/env python3
"""Local updater for a Burrow build.

One run:
  1. read the latest release from the upstream feed;
  2. compare it with the target app's CFBundleShortVersionString;
  3. if newer (or --force), build the DMG + signed appcast via build.py and
     install the new app into the target, backing up the old app and
     relaunching after the swap unless --no-relaunch.

The build writes dist/appcast.xml and embeds our feed URL + SUPublicEDKey in
the installed app, so Sparkle's update checks stay pointed at our feed.

The target app path comes from --target-app, $BURROW_TARGET_APP, or the
"target_app" key of ~/.config/burrow.json.

Examples:
    update.py --check
    update.py --no-install --out dist
    update.py --target-app /Applications/<app>.app
    update.py --target-app /path/to/Test.app --no-relaunch --force
"""
import argparse
import json
import os
import plistlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import build as buildmod  # noqa: E402
import keys  # noqa: E402

AUTOUPDATE_DIR = keys.BURROW_DIR


def die(message):
    raise SystemExit("ERROR: %s" % message)


def version_tuple(text):
    nums = re.findall(r"\d+", str(text).split("-")[0].split("+")[0])
    return tuple(int(x) for x in nums[:3]) if nums else (0,)


def read_info(app):
    with open(Path(app) / "Contents" / "Info.plist", "rb") as fh:
        info = plistlib.load(fh)
    return (str(info.get("CFBundleShortVersionString", "0")),
            str(info.get("CFBundleVersion", "0")),
            str(info.get("CFBundleIdentifier", "")),
            str(info.get("CFBundleExecutable", "")))


def default_target():
    value = os.environ.get("BURROW_TARGET_APP", "")
    if value:
        return value
    cfg = Path(os.path.expanduser("~/.config/burrow.json"))
    if cfg.is_file():
        try:
            return str(json.loads(cfg.read_text()).get("target_app", ""))
        except (OSError, ValueError):
            pass
    return ""


def stop_running(target_app, executable_name):
    exe = str(Path(target_app) / "Contents" / "MacOS" / executable_name)
    res = subprocess.run(["pgrep", "-f", re.escape(exe)], capture_output=True, text=True)
    pids = [int(x) for x in res.stdout.split() if x.strip().isdigit()]
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    if pids:
        for _ in range(20):
            time.sleep(0.25)
            left = subprocess.run(["pgrep", "-f", re.escape(exe)], capture_output=True, text=True).stdout.strip()
            if not left:
                break
        else:
            for pid in pids:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
    return pids


def install_app(new_app, target_app, old_version, old_build):
    target = Path(target_app)
    backup_root = AUTOUPDATE_DIR / "backups"
    backup_root.mkdir(parents=True, exist_ok=True)
    backup = backup_root / ("Burrow-%s-%s.app" % (old_version, old_build))
    if target.exists() and not backup.exists():
        subprocess.run(["ditto", str(target), str(backup)], check=True)
        print("backup   : %s" % backup)
    old_exe = read_info(target)[3]
    pids = stop_running(target, old_exe)
    if pids:
        print("stopped  : %s" % ", ".join(str(p) for p in pids))
    staging = target.with_name(target.name + ".new-%d" % os.getpid())
    if staging.exists():
        shutil.rmtree(staging)
    subprocess.run(["ditto", str(new_app), str(staging)], check=True)
    subprocess.run(["xattr", "-cr", str(staging)], check=False)
    if target.exists():
        shutil.rmtree(target)
    staging.rename(target)
    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(target)], check=True)
    print("installed: %s" % target)
    return target


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--target-app", default=default_target(),
                    help="app bundle to update (or $BURROW_TARGET_APP / ~/.config/burrow.json)")
    ap.add_argument("--upstream-feed", default=buildmod.DEFAULT_UPSTREAM_FEED)
    ap.add_argument("--out", type=Path, default=ROOT / "dist",
                    help="build output directory for DMG/appcast (default ./dist)")
    ap.add_argument("--feed-url", default=buildmod.DEFAULT_FEED_URL)
    ap.add_argument("--base-url")
    ap.add_argument("--download-url")
    ap.add_argument("--identity", default=os.environ.get("SIGN_IDENTITY"))
    ap.add_argument("--keychain", default=os.environ.get("SIGN_KEYCHAIN"))
    ap.add_argument("--key-file", type=Path)
    ap.add_argument("--check", action="store_true", help="only report installed vs latest")
    ap.add_argument("--force", action="store_true", help="build/install even if versions match")
    ap.add_argument("--no-install", action="store_true", help="build DMG/appcast only")
    ap.add_argument("--no-relaunch", action="store_true", help="do not relaunch after install")
    args = ap.parse_args()

    if not args.target_app:
        die("no target app: pass --target-app, set BURROW_TARGET_APP, or put target_app in ~/.config/burrow.json")
    target = Path(args.target_app)
    if not (target / "Contents" / "Info.plist").is_file():
        die("target app not found: %s" % target)
    old_short, old_build, _bundle_id, _old_exe = read_info(target)
    if not args.upstream_feed:
        die("--upstream-feed is required (or set UPSTREAM_FEED)")

    item = buildmod.latest_from_feed(args.upstream_feed, None)
    upstream_version = item["short_version"]
    print("installed: %s (%s)  %s" % (old_short, old_build, target))
    print("upstream : %s (%s)" % (upstream_version, item["build"]))

    newer = version_tuple(upstream_version) > version_tuple(old_short)
    if args.check:
        print("update   : %s" % ("available" if newer else "up to date"))
        return
    if not newer and not args.force:
        print("up to date - nothing to do (use --force to rebuild anyway)")
        return
    if not newer and args.force:
        print("forcing rebuild of %s" % upstream_version)

    keep_root = Path(tempfile.mkdtemp(prefix="burrow-update-"))
    try:
        manifest = buildmod.build(
            upstream_feed=args.upstream_feed,
            version=upstream_version,
            out_dir=args.out,
            feed_url=args.feed_url,
            base_url=args.base_url,
            download_url=args.download_url,
            identity=args.identity,
            keychain=args.keychain,
            key_file=args.key_file,
            keep_app_dir=keep_root,
        )
        if args.no_install:
            print("built only: %s" % (args.out / manifest["dmg_name"]))
            return
        new_app = Path(manifest["kept_app"])
        install_app(new_app, target, old_short, old_build)
        if not args.no_relaunch:
            subprocess.run(["open", "-n", str(target)], check=False)
            print("launched : %s" % target)
    finally:
        shutil.rmtree(keep_root, ignore_errors=True)


if __name__ == "__main__":
    main()
