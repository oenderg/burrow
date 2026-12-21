#!/usr/bin/env python3
# ---------------------------------------------------------------------------
#  Burrow anchor resolver - no fixed build offsets
#
#  Sites are located from instruction patterns and structural anchors, then
#  checked against the pristine bundle before anything is written.  A missing
#  or ambiguous anchor aborts with the rule name.
# ---------------------------------------------------------------------------
"""
Burrow anchor resolver
======================

Usage
-----
    python3 patcher.py --app <bundle> --dry-run
    python3 patcher.py --app <bundle>
    python3 patcher.py --app <bundle> --verify
    python3 patcher.py --app <bundle> --revert
    python3 patcher.py --app <bundle> --list
    ... --feed-url URL                 # point Sparkle at our own feed
    ... --sparkle-public-key BASE64    # replace SUPublicEDKey with our EdDSA key

--app is required (or set BURROW_TARGET_APP).
For --verify the reference is the backup made by the previous run,
~/Library/Application Support/BurrowBackups/<ver>-<build>/
(override the root with BURROW_BACKUP_ROOT).  Use --dry-run on a bundle to
inspect it without writing.

arm64 slice only; the x86_64 slice stays pristine.

Plist edits: SUFeedURL (default: closed loopback), SUPublicEDKey when
--sparkle-public-key is given, SUEnableAutomaticChecks (false for the
loopback feed, true for a custom feed), and the SMPrivilegedExecutables
helper requirement loosened to a plain identifier.  The bundle is re-signed
ad-hoc with its original entitlements preserved.

Manual "Check for Updates" is left intact: with a real feed it works as
usual; with the default loopback feed Sparkle reports an offline error.
"""

import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile

DEFAULT_APP = os.environ.get("BURROW_TARGET_APP", "")
BACKUP_ROOT = os.environ.get(
    "BURROW_BACKUP_ROOT",
    os.path.expanduser("~/Library/Application Support/BurrowBackups"),
)
ARM64_CPU = 0x0100000C
SLICE_VA_BASE = 0x100000000
BACKUP_BINARY = "app-binary"
INFO_PLIST = "Contents/Info.plist"
MAX_APPCAST_URL = "https://127.0.0.1:1/appcast.xml"

RET = 0xD65F03C0


class PatchError(Exception):
    pass


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def u64(buf, off):
    return struct.unpack_from("<Q", buf, off)[0]


def is_bl(word):
    return (word & 0xFC000000) == 0x94000000


def w2b(word):
    return struct.pack("<I", word)


def mov_w(rd, imm16):
    return 0x52800000 | ((imm16 & 0xFFFF) << 5) | (rd & 31)


def mov_x_zero(rd):
    return 0xD2800000 | (rd & 31)


def bl_target(word, pc_va):
    imm = word & 0x03FFFFFF
    if imm & 0x02000000:
        imm -= 0x04000000
    return pc_va + (imm << 2)


def adrp_target(word, pc_va):
    if (word & 0x9F000000) != 0x90000000:
        raise PatchError("not an ADRP")
    immlo = (word >> 29) & 3
    immhi = (word >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    if imm & (1 << 20):
        imm -= (1 << 21)
    return (pc_va & ~0xFFF) + (imm << 12)


def add_imm(word):
    if (word & 0xFF800000) != 0x91000000:
        raise PatchError("not an ADD immediate")
    value = (word >> 10) & 0xFFF
    return value << (12 if (word >> 22) & 1 else 0)


# ---------------------------------------------------------------------------
# Mach-O helpers
# ---------------------------------------------------------------------------

def unpack_arm64_slice(data):
    """Return (slice_bytes, slice_file_offset) for the arm64 slice."""
    if len(data) < 32:
        raise PatchError("file too small to be a Mach-O binary")
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic in (0xCAFEBABE, 0xCAFEBABF):
        is64 = magic == 0xCAFEBABF
        count = struct.unpack_from(">I", data, 4)[0]
        for i in range(min(count, 16)):
            base = 8 + (32 if is64 else 20) * i
            cputype = struct.unpack_from(">I", data, base)[0]
            if cputype == ARM64_CPU:
                if is64:
                    off, size = struct.unpack_from(">QQ", data, base + 16)
                else:
                    off, size = struct.unpack_from(">II", data, base + 8)
                return data[off:off + size], off
        raise PatchError("no arm64 slice in the universal binary")
    cputype = struct.unpack_from("<I", data, 4)[0]
    if cputype != ARM64_CPU:
        raise PatchError("thin binary is not arm64")
    return data, 0


class MachO:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as fh:
            self.raw = fh.read()
        self.slice, self.slice_file_off = unpack_arm64_slice(self.raw)
        if len(self.slice) < 32 or struct.unpack_from("<I", self.slice, 0)[0] != 0xFEEDFACF:
            raise PatchError("arm64 slice is not a 64-bit Mach-O")
        self.sections = self._find_sections()
        text = self.sections.get("__text")
        if not text:
            raise PatchError("no __TEXT,__text section in arm64 slice")
        self.text_va, self.text_size, self.text_off = text
        self.va_base = self.text_va - self.text_off
        if self.va_base != SLICE_VA_BASE:
            raise PatchError("unexpected Mach-O image base 0x%X" % self.va_base)
        self.function_starts = self._find_function_starts()

    def _find_sections(self):
        sl = self.slice
        ncmds = u32(sl, 16)
        p = 32
        sections = {}
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", sl, p)
            if cmd == 0x19:  # LC_SEGMENT_64
                nsects = struct.unpack_from("<I", sl, p + 64)[0]
                q = p + 72
                for _ in range(nsects):
                    name = sl[q:q + 16].split(b"\0")[0].decode("ascii", "replace")
                    addr, size = struct.unpack_from("<QQ", sl, q + 32)
                    off = struct.unpack_from("<I", sl, q + 48)[0]
                    sections[name] = (addr, size, off)
                    q += 80
            p += cmdsize
        return sections

    def section_range(self, name):
        if name not in self.sections:
            raise PatchError("missing section %s" % name)
        return self.sections[name]

    def _find_function_starts(self):
        sl = self.slice
        ncmds = u32(sl, 16)
        p = 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", sl, p)
            if cmd == 0x26:  # LC_FUNCTION_STARTS
                dataoff, datasize = struct.unpack_from("<II", sl, p + 8)
                buf = sl[dataoff:dataoff + datasize]
                starts = []
                cur = 0
                i = 0
                while i < len(buf):
                    val = 0
                    shift = 0
                    while True:
                        b = buf[i]
                        i += 1
                        val |= (b & 0x7F) << shift
                        if not (b & 0x80):
                            break
                        shift += 7
                    if val == 0:
                        break
                    cur += val
                    starts.append(cur)
                return starts
            p += cmdsize
        raise PatchError("no LC_FUNCTION_STARTS in arm64 slice")

    def function_start_at(self, slice_off):
        best = None
        for start in self.function_starts:
            if start <= slice_off:
                best = start
            else:
                break
        if best is None:
            raise PatchError("no function start before 0x%X" % slice_off)
        return best

    def va(self, slice_off):
        return self.va_base + slice_off


# ---------------------------------------------------------------------------
# Bundle helpers
# ---------------------------------------------------------------------------

def app_info(app):
    try:
        with open(os.path.join(app, INFO_PLIST), "rb") as fh:
            return plistlib.load(fh)
    except OSError as exc:
        raise PatchError("cannot read %s: %s" % (INFO_PLIST, exc))


def app_version(app):
    info = app_info(app)
    return (str(info.get("CFBundleShortVersionString", "?")),
            str(info.get("CFBundleVersion", "?")))


def binary_path(app):
    info = app_info(app)
    exe = info.get("CFBundleExecutable")
    if not exe:
        raise PatchError("Info.plist has no CFBundleExecutable")
    path = os.path.join(app, "Contents", "MacOS", exe)
    if not os.path.isfile(path):
        raise PatchError("executable not found: %s" % path)
    return path


def backup_path(version, build):
    return os.path.join(BACKUP_ROOT, "%s-%s" % (version, build))


def injected_present(app, macho=None):
    fw = os.path.join(app, "Contents", "Frameworks")
    if os.path.isdir(fw):
        for name in sorted(os.listdir(fw)):
            if name.endswith(".dylib"):
                return "a loose framework dylib is present (%s)" % name
    raw = macho.raw if macho is not None else None
    if raw is None:
        try:
            with open(binary_path(app), "rb") as fh:
                raw = fh.read()
        except OSError:
            return None
    if b"@executable_path/../Frameworks/" in raw:
        return "a framework dylib load command is present"
    return None


def helper_requirement(name):
    return 'identifier "%s"' % name


# ---------------------------------------------------------------------------
# Site resolver
# ---------------------------------------------------------------------------

class Site:
    __slots__ = ("off", "old", "new", "label", "group")

    def __init__(self, off, old, new, label, group):
        self.off = off
        self.old = bytes(old)
        self.new = bytes(new)
        self.label = label
        self.group = group


CLOSURE_TAIL_WORDS = [
    0xAA0003F5, 0xAA0103F6, 0xAA0203F7, 0xF9400708,
    0xAA1403E0, 0xAA1303E1, 0xD63F0100, 0x120002A0,
    0xAA1603E1, 0xAA1703E2, 0xD100C3BF, 0xA9437BFD,
    0xA9424FF4, 0xA94157F6, 0xA8C45FF8, 0xD65F03C0,
]
VERIFIER_ENTRY_FIRST_WORD = 0xA9BA6FFC


class Resolver:
    def __init__(self, macho):
        self.m = macho
        self.text_off = macho.text_off
        self.text_size = macho.text_size
        self.text = macho.slice[macho.text_off:macho.text_off + macho.text_size]
        self.sites = []

    def add(self, slice_off, old, new, label, group):
        self.sites.append(Site(slice_off, old, new, label, group))

    def expect_one(self, hits, rule):
        if not hits:
            raise PatchError("%s: anchor not found (compiler or code changed)" % rule)
        if len(hits) > 1:
            raise PatchError("%s: anchor matched %d candidates (ambiguous)"
                             % (rule, len(hits)))
        return hits[0]

    def insn_at(self, text_rel):
        return u32(self.text, text_rel)

    # -- rule: verifier core + closure guard --------------------------------
    def resolve_verifier(self):
        rule = "verifier (closure tail anchor)"
        pat = b"".join(w2b(w) for w in CLOSURE_TAIL_WORDS)
        hits = []
        i = self.text.find(pat)
        while i >= 0:
            hits.append(i)
            i = self.text.find(pat, i + 1)
        tail = self.expect_one(hits, rule)
        bl_off = tail - 4
        if bl_off < 0 or not is_bl(self.insn_at(bl_off)):
            raise PatchError("%s: no BL before closure tail" % rule)
        entry_text_rel = (bl_target(self.insn_at(bl_off),
                                    self.m.va(self.text_off + bl_off))
                          - self.m.va_base - self.text_off)
        if entry_text_rel < 0 or entry_text_rel + 16 > self.text_size:
            raise PatchError("%s: verifier entry out of __text range" % rule)
        if self.insn_at(entry_text_rel) != VERIFIER_ENTRY_FIRST_WORD:
            raise PatchError(
                "%s: verifier entry at 0x%X does not start with the expected "
                "prologue (found %08x) - refusing to patch"
                % (rule, self.m.va(self.text_off + entry_text_rel),
                   self.insn_at(entry_text_rel)))
        old = self.text[entry_text_rel:entry_text_rel + 16]
        new = b"".join(w2b(w) for w in (mov_w(0, 1), mov_x_zero(1), mov_x_zero(2), RET))
        self.add(self.text_off + entry_text_rel, old, new,
                 "verifier core -> true verdict", "verifier")
        and_off = tail + 7 * 4
        self.add(self.text_off + and_off, self.text[and_off:and_off + 4],
                 w2b(mov_w(0, 1)),
                 "verify closure guard -> 1", "verifier")

    # -- rule: licensed sync -------------------------------------------------
    def resolve_licensed_sync(self):
        rule = "licensed sync (cmp/cset/strb #0x70)"
        hits = []
        for o in range(0, self.text_size - 12, 4):
            w_cmp = self.insn_at(o)
            if (w_cmp & 0x7F80001F) != 0x7100001F or ((w_cmp >> 10) & 0xFFF) != 0:
                continue
            n = (w_cmp >> 5) & 31
            if self.insn_at(o + 4) != (0x1A9F17E0 | n):
                continue
            w_strb = self.insn_at(o + 8)
            if (w_strb & 0xFFC00000) != 0x39000000:
                continue
            if (w_strb & 31) != n or ((w_strb >> 10) & 0xFFF) != 0x70:
                continue
            hits.append((o + 4, n))
        off, n = self.expect_one(hits, rule)
        self.add(self.text_off + off, self.text[off:off + 4], w2b(mov_w(n, 1)),
                 "licensed sync: cset -> mov w%d,#1" % n, "licensed")

    # -- rule: licensed init -------------------------------------------------
    def resolve_licensed_init(self):
        rule = "licensed init store (mov #0x200 / strh #0x70)"
        hits = []
        for o in range(0, self.text_size - 8, 4):
            w_mov = self.insn_at(o)
            if (w_mov & 0xFFE00000) != 0x52800000 or ((w_mov >> 5) & 0xFFFF) != 0x200:
                continue
            n = w_mov & 31
            w_strh = self.insn_at(o + 4)
            if (w_strh & 0xFFC00000) != 0x79000000:
                continue
            if (w_strh & 31) != n or ((w_strh >> 10) & 0xFFF) != 0x38:
                continue
            hits.append(o)
        off = self.expect_one(hits, rule)
        old_word = self.insn_at(off)
        new_word = (old_word & ~(0xFFFF << 5)) | (0x201 << 5)
        self.add(self.text_off + off, self.text[off:off + 4], w2b(new_word),
                 "licensed init: imm 0x200 -> 0x201 (licensed=true)", "licensed")

    # -- rule: status storage ------------------------------------------------
    def resolve_license_status_assign(self):
        rule = "LicenseStatus assignWithCopy wrapper"
        sl = self.m.slice
        names = []
        i = sl.find(b"LicenseStatus\0")
        while i >= 0:
            names.append(i)
            i = sl.find(b"LicenseStatus\0", i + 1)
        if not names:
            raise PatchError("%s: type name string not found" % rule)
        descs = []
        for d in range(0, len(sl) - 32, 4):
            flags = u32(sl, d)
            if (flags & 0x1F) not in (0x06, 0x12):
                continue
            rel = struct.unpack_from("<i", sl, d + 8)[0]
            if d + 8 + rel not in names:
                continue
            if (u32(sl, d + 20) & 0xFFFF) != 1 or u32(sl, d + 24) != 4:
                continue
            descs.append(d)
        desc = self.expect_one(descs, rule + " (descriptor)")
        accessor = desc + 12 + struct.unpack_from("<i", sl, desc + 12)[0]
        acc_va = self.m.va(accessor)
        prologue = [0xA9BE4FF4, 0xA9017BFD, 0x910043FD,
                    0xAA0103F3, 0xAA0003F4, 0xD2800000]
        tail = [0xAA0003E2, 0xF85F8008, 0xF9400D08, 0xAA1303E0,
                0xAA1403E1, 0xD63F0100, 0xAA1303E0, 0xA9417BFD,
                0xA8C24FF4, 0xD65F03C0]
        hits = []
        for o in range(self.text_off, self.text_off + self.text_size - 4, 4):
            w = u32(sl, o)
            if not is_bl(w):
                continue
            if bl_target(w, self.m.va(o)) != acc_va:
                continue
            sk = o - 4 * len(prologue)
            if sk < self.text_off:
                continue
            if [u32(sl, sk + 4 * k) for k in range(len(prologue))] != prologue:
                continue
            if [u32(sl, o + 4 * k) for k in range(1, 1 + len(tail))] != tail:
                continue
            hits.append(sk)
        start = self.expect_one(hits, rule)
        old = sl[start:start + 0x44]
        new_words = [
            0xF900003F,   # str  xzr, [x1]
            0x52800022,   # mov  w2, #1
            0x39002022,   # strb w2, [x1, #8]
            0x3900243F,   # strb wzr, [x1, #9]
            0xAA0103E0,   # mov  x0, x1
            RET,
        ]
        new_words += [0xD503201F] * ((len(old) // 4) - len(new_words))
        self.add(start, old, b"".join(w2b(w) for w in new_words),
                 "LicenseStatus assign -> active(nil)", "status")

    # -- rule: Sparkle beta-feed override ------------------------------------
    def resolve_sparkle_feed_override(self):
        rule = "Sparkle feedURLStringForUpdater override"
        sl = self.m.slice
        sel = b"feedURLStringForUpdater:\0"
        sel_hits = []
        i = sl.find(sel)
        while i >= 0:
            sel_hits.append(i)
            i = sl.find(sel, i + 1)
        if len(sel_hits) != 1:
            raise PatchError("%s: selector string found %d times (expected 1)"
                             % (rule, len(sel_hits)))
        sel_va = self.m.va(sel_hits[0])
        key = b"updates.previewChannelEnabled\0"
        key_hits = []
        i = sl.find(key)
        while i >= 0:
            key_hits.append(i)
            i = sl.find(key, i + 1)
        if len(key_hits) != 1:
            raise PatchError("%s: key string found %d times (expected 1)"
                             % (rule, len(key_hits)))
        key_va = self.m.va(key_hits[0])

        # Selector name string lives in __objc_methname; relative method-list
        # entries reference a selector slot in __objc_selrefs.
        _sva, ssize, soff = self.m.section_range("__objc_selrefs")
        slots = set()
        for so in range(soff, min(soff + ssize, len(sl)) - 7, 8):
            val = u64(sl, so)
            low = val & 0xFFFFFFFFF
            bind = (val >> 63) & 1
            if val == sel_va or (bind == 0 and
                                 (self.m.va_base + low == sel_va or low == sel_va)):
                slots.add(self.m.va(so))
        if not slots:
            raise PatchError("%s: selector reference not found" % rule)

        _mva, msize, moff = self.m.section_range("__objc_methlist")
        text_va = self.m.va(self.text_off)
        text_end = text_va + self.text_size
        cands = []
        for fo in range(moff, min(moff + msize, len(sl)) - 11, 4):
            rel = struct.unpack_from("<i", sl, fo)[0]
            if self.m.va_base + fo + rel not in slots:
                continue
            reli = struct.unpack_from("<i", sl, fo + 8)[0]
            imp = self.m.va_base + fo + 8 + reli
            if text_va <= imp < text_end and imp not in cands:
                cands.append(imp)

        starts = set(self.m.function_starts)
        matched = []
        for imp in cands:
            start = imp - self.m.va_base
            if start not in starts:
                continue
            nxt = next((s for s in self.m.function_starts if s > start), None)
            end = nxt if nxt is not None else self.text_off + self.text_size
            for o in range(start, end - 8, 4):
                w = u32(sl, o)
                if (w & 0x9F000000) != 0x90000000:
                    continue
                w2 = u32(sl, o + 4)
                if (w2 & 0xFF800000) != 0x91000000:
                    continue
                if adrp_target(w, self.m.va(o)) + add_imm(w2) == key_va:
                    matched.append(imp)
                    break
        imp = self.expect_one(matched, rule)
        start = imp - self.m.va_base
        first = u32(sl, start)
        if first in (RET, 0xD503201F) or (first & 0x7C000000) in (0x14000000, 0x94000000):
            raise PatchError("%s: 0x%X does not look like a function entry"
                             % (rule, imp))
        old = sl[start:start + 8]
        new = w2b(mov_x_zero(0)) + w2b(RET)
        self.add(start, old, new,
                 "Sparkle feed override -> nil (beta feed inert)", "sparkle")

    def resolve_all(self):
        self.resolve_verifier()
        self.resolve_licensed_sync()
        self.resolve_licensed_init()
        self.resolve_license_status_assign()
        self.resolve_sparkle_feed_override()
        self.sites.sort(key=lambda s: s.off)
        for a, b in zip(self.sites, self.sites[1:]):
            if a.off + len(a.new) > b.off:
                raise PatchError("internal error: overlapping sites at 0x%X/0x%X"
                                 % (a.off, b.off))
        return self.sites


# ---------------------------------------------------------------------------
# Info.plist / signing helpers
# ---------------------------------------------------------------------------

def load_plist(app):
    path = os.path.join(app, INFO_PLIST)
    with open(path, "rb") as fh:
        raw = fh.read()
    fmt = plistlib.FMT_BINARY if raw.startswith(b"bplist") else plistlib.FMT_XML
    return path, plistlib.loads(raw), fmt


def plist_state(app):
    try:
        _path, info, _fmt = load_plist(app)
    except Exception:
        return {}
    priv = info.get("SMPrivilegedExecutables")
    return {
        "feed": info.get("SUFeedURL"),
        "pubkey": info.get("SUPublicEDKey"),
        "auto": info.get("SUEnableAutomaticChecks"),
        "helpers": priv if isinstance(priv, dict) else {},
    }


def expected_auto(feed_url):
    return feed_url != MAX_APPCAST_URL


def helpers_loosened(helpers):
    if not helpers:
        return False
    return all(value == helper_requirement(name)
               for name, value in helpers.items())


def edit_plist(app, feed_url=MAX_APPCAST_URL, sparkle_key=None):
    """Point Sparkle at feed_url, optionally set SUPublicEDKey, and loosen the
    helper requirement."""
    path, info, fmt = load_plist(app)
    changed = False
    cur = info.get("SUFeedURL")
    if cur is not None and cur != feed_url:
        info["SUFeedURL"] = feed_url
        changed = True
        print("  plist    patched                      Sparkle SUFeedURL %s -> %s"
              % (cur, feed_url))
    if sparkle_key is not None and info.get("SUPublicEDKey") != sparkle_key:
        info["SUPublicEDKey"] = sparkle_key
        changed = True
        print("  plist    patched                      Sparkle SUPublicEDKey")
    want_auto = expected_auto(feed_url)
    cur_auto = info.get("SUEnableAutomaticChecks")
    if cur_auto is not want_auto:
        info["SUEnableAutomaticChecks"] = want_auto
        changed = True
        print("  plist    patched                      Sparkle SUEnableAutomaticChecks "
              "%s -> %s" % (cur_auto, str(want_auto).lower()))
    priv = info.get("SMPrivilegedExecutables")
    if isinstance(priv, dict):
        for name in list(priv):
            want = helper_requirement(name)
            if priv[name] != want:
                priv[name] = want
                changed = True
                print("  plist    patched                      SMPrivilegedExecutables "
                      "helper requirement loosened")
    if changed:
        with open(path, "wb") as fh:
            plistlib.dump(info, fh, fmt=fmt)
    return changed


def get_entitlements(app):
    res = subprocess.run(["codesign", "-d", "--entitlements", ":-", app],
                         capture_output=True, text=True)
    text = res.stdout + "\n" + res.stderr
    marker = "---\n"
    idx = text.rfind(marker)
    if idx < 0:
        return None
    payload = text[idx + len(marker):].strip()
    if not payload.startswith("<"):
        return None
    try:
        return plistlib.loads(payload.encode())
    except Exception:
        return None


def write_entitlements_file(entitlements, directory):
    if not entitlements:
        return None
    path = os.path.join(directory, "entitlements.plist")
    with open(path, "wb") as fh:
        plistlib.dump(entitlements, fh, fmt=plistlib.FMT_XML)
    return path


def sign(app, entitlements_path=None):
    subprocess.run(["xattr", "-cr", app], check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cmd = ["codesign", "-f", "-s", "-"]
    if entitlements_path:
        cmd += ["--entitlements", entitlements_path]
    cmd.append(app)
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise PatchError("codesign failed:\n" + res.stderr.strip())


def ensure_backup(app, version, build, entitlements):
    dst_dir = backup_path(version, build)
    os.makedirs(dst_dir, exist_ok=True)
    for src_path, name in ((binary_path(app), BACKUP_BINARY),
                           (os.path.join(app, INFO_PLIST), "Info.plist")):
        dst = os.path.join(dst_dir, name)
        if os.path.exists(dst):
            continue
        with open(src_path, "rb") as src, open(dst, "wb") as dst_fh:
            dst_fh.write(src.read())
    ent_dst = os.path.join(dst_dir, "entitlements.plist")
    if entitlements and not os.path.exists(ent_dst):
        with open(ent_dst, "wb") as fh:
            plistlib.dump(entitlements, fh, fmt=plistlib.FMT_XML)
    print("backup   : %s" % dst_dir)
    return dst_dir


def app_running(app):
    exe = os.path.basename(binary_path(app))
    res = subprocess.run(["pgrep", "-f", "MacOS/%s$" % exe],
                         capture_output=True, text=True)
    return bool(res.stdout.strip())


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def resolve_for_app(app):
    m = MachO(binary_path(app))
    sites = Resolver(m).resolve_all()
    return m, sites


def print_plist_state(state, feed_url, sparkle_key):
    feed_ok = state.get("feed") == feed_url
    auto_ok = state.get("auto") is expected_auto(feed_url)
    helper_ok = helpers_loosened(state.get("helpers") or {})
    pub_ok = sparkle_key is None or state.get("pubkey") == sparkle_key
    print("  plist    %-28s Sparkle SUFeedURL (%s)"
          % ("done" if feed_ok else "todo", state.get("feed")))
    if sparkle_key is not None:
        print("  plist    %-28s Sparkle SUPublicEDKey (%s)"
              % ("done" if pub_ok else "todo", state.get("pubkey")))
    print("  plist    %-28s Sparkle SUEnableAutomaticChecks (%s)"
          % ("done" if auto_ok else "todo", state.get("auto")))
    helpers = state.get("helpers") or {}
    detail = "; ".join("%s=%s" % (k, v) for k, v in sorted(helpers.items())) or "absent"
    print("  plist    %-28s helper requirement loosened (%s)"
          % ("done" if helper_ok else "todo", detail))
    return feed_ok and pub_ok and auto_ok and helper_ok


def main():
    args = sys.argv[1:]

    def arg_value(name):
        if name not in args:
            return None
        i = args.index(name)
        if i + 1 >= len(args):
            raise PatchError("%s needs a value" % name)
        return args[i + 1]

    mode = "patch"
    if "--dry-run" in args:
        mode = "dry-run"
    elif "--verify" in args:
        mode = "verify"
    elif "--revert" in args:
        mode = "revert"
    elif "--list" in args:
        mode = "list"
    app = arg_value("--app") or DEFAULT_APP
    feed_url = arg_value("--feed-url") or MAX_APPCAST_URL
    sparkle_key = arg_value("--sparkle-public-key")
    if not app:
        raise PatchError("--app is required (or set BURROW_TARGET_APP)")
    if not os.path.isdir(app):
        raise PatchError("%s not found" % app)

    try:
        version, build = app_version(app)
        print("target   : %s" % app)
        print("version  : %s (%s)" % (version, build))

        injected = injected_present(app)

        if mode == "revert":
            bak_dir = backup_path(version, build)
            bak = os.path.join(bak_dir, BACKUP_BINARY)
            if not os.path.exists(bak):
                raise PatchError("no backup at %s" % bak)
            if injected:
                raise PatchError("refusing to revert a bundle with an injected "
                                 "dylib (%s); start from pristine" % injected)
            with open(bak, "rb") as fh:
                original = fh.read()
            with open(binary_path(app), "wb") as fh:
                fh.write(original)
            bak_info = os.path.join(bak_dir, "Info.plist")
            if os.path.exists(bak_info):
                with open(bak_info, "rb") as src, \
                        open(os.path.join(app, INFO_PLIST), "wb") as dst:
                    dst.write(src.read())
            ent_path = os.path.join(bak_dir, "entitlements.plist")
            sign(app, ent_path if os.path.exists(ent_path) else None)
            print("reverted : original binary + Info.plist restored and re-signed")
            return

        if mode in ("verify", "list"):
            bak_dir = backup_path(version, build)
            ref_path = binary_path(app)
            ref_file = os.path.join(bak_dir, BACKUP_BINARY)
            used_backup = os.path.exists(ref_file)
            if used_backup:
                ref_path = ref_file
            m_ref = MachO(ref_path)
            sites = Resolver(m_ref).resolve_all()
            if mode == "list":
                for s in sites:
                    print("0x%08X  %-24s -> %-24s %s"
                          % (s.off, s.old.hex(), s.new.hex(), s.label))
                return
            m_cur = MachO(binary_path(app))
            print("slice    : arm64 at file offset 0x%X" % m_cur.slice_file_off)
            if used_backup:
                print("reference: pristine backup (%s)" % ref_file)
            print("precheck : %s" % ("INJECTED (%s)" % injected if injected else "clean"))
            ok = not injected
            done = todo = 0
            for s in sites:
                cur = m_cur.slice[s.off:s.off + len(s.new)]
                if cur == s.new:
                    state = "done"
                    done += 1
                elif cur == s.old:
                    state = "todo"
                    todo += 1
                else:
                    state = "UNEXPECTED (%s)" % cur.hex()
                    ok = False
                print("  0x%08X  %-28s %s" % (s.off, state, s.label))
            plist_ok = print_plist_state(plist_state(app), feed_url, sparkle_key)
            print("summary  : %d done, %d todo" % (done, todo))
            if not ok or not plist_ok:
                raise PatchError("current bundle does not match the expected "
                                 "patched state")
            return

        if injected:
            raise PatchError("refusing to patch a bundle with an injected dylib "
                             "(%s); start from a pristine vendor DMG" % injected)
        m, sites = resolve_for_app(app)
        print("slice    : arm64 at file offset 0x%X" % m.slice_file_off)
        if mode == "list":
            for s in sites:
                print("0x%08X  %-24s -> %-24s %s"
                      % (s.off, s.old.hex(), s.new.hex(), s.label))
            return

        for s in sites:
            cur = m.slice[s.off:s.off + len(s.old)]
            if cur != s.old:
                raise PatchError("site 0x%08X (%s) is not pristine: expected %s, "
                                 "found %s" % (s.off, s.label, s.old.hex(), cur.hex()))
        print("sites    : %d code patches resolved" % len(sites))
        for s in sites:
            print("  0x%08X  %-28s %s" % (s.off, "todo", s.label))

        print_plist_state(plist_state(app), feed_url, sparkle_key)

        if mode == "dry-run":
            print("dry-run  : no change written")
            return

        if app_running(app):
            print("WARNING  : the app is running - quit it before continuing")
        entitlements = get_entitlements(app)
        ensure_backup(app, version, build, entitlements)
        data = bytearray(m.raw)
        base = m.slice_file_off
        for s in sites:
            data[base + s.off:base + s.off + len(s.new)] = s.new
        with open(binary_path(app), "wb") as fh:
            fh.write(data)
        edit_plist(app, feed_url=feed_url, sparkle_key=sparkle_key)
        with tempfile.TemporaryDirectory(prefix="burrow-patcher-") as td:
            ent_path = write_entitlements_file(entitlements, td)
            sign(app, ent_path)
        print("patched  : done - ad-hoc signature, original entitlements; "
              "relaunch the app")
    except PatchError as exc:
        print("ERROR    : %s" % exc, file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
