#!/usr/bin/env python3
"""Write a Sparkle 2 appcast for one release.

The enclosure is signed with the Ed25519 key whose public half is embedded as
SUPublicEDKey in the app. Sparkle compares sparkle:version against
CFBundleVersion (the numeric build), so that field carries the build number and
sparkle:shortVersionString carries the marketing version.
"""
from email.utils import formatdate
from pathlib import Path
from xml.sax.saxutils import escape

import keys


def write_appcast(out_path, *, short_version, build, dmg_path, download_url, key_pem,
                  minimum_system_version="14.0", release_notes_url=None,
                  channel_title="Burrow", channel_link="",
                  channel_description="Automated macOS builds."):
    dmg_path = Path(dmg_path)
    signature = keys.sign_file(dmg_path, key_pem)
    notes = ""
    if release_notes_url:
        notes = "\n      <sparkle:releaseNotesLink>%s</sparkle:releaseNotesLink>" % escape(release_notes_url)
    link_el = "\n    <link>%s</link>" % escape(channel_link) if channel_link else ""
    xml = f"""<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
  <channel>
    <title>{escape(channel_title)}</title>{link_el}
    <description>{escape(channel_description)}</description>
    <language>en</language>
    <item>
      <title>{escape(short_version)}</title>
      <pubDate>{formatdate(localtime=False, usegmt=True)}</pubDate>
      <sparkle:version>{escape(str(build))}</sparkle:version>
      <sparkle:shortVersionString>{escape(str(short_version))}</sparkle:shortVersionString>
      <sparkle:minimumSystemVersion>{escape(str(minimum_system_version))}</sparkle:minimumSystemVersion>{notes}
      <enclosure url="{escape(download_url)}"
                 length="{dmg_path.stat().st_size}"
                 type="application/octet-stream"
                 sparkle:edSignature="{escape(signature)}" />
    </item>
  </channel>
</rss>
"""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_suffix(out_path.suffix + ".tmp")
    tmp.write_text(xml)
    tmp.replace(out_path)
    return signature
