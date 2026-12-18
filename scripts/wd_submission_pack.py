#!/usr/bin/env python3
"""Create local release metadata and a client-only ZIP. No network or signing."""

import hashlib
import json
from pathlib import Path
import shutil
from struct import error as StructError
import sys
from tempfile import TemporaryDirectory
from xml.etree.ElementTree import ParseError
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

sys.dont_write_bytecode = True
from manifest_pe import LEVELS, MANIFEST_DIR, verify

VERSION = "0.2.0"
DIST = Path(__file__).resolve().parents[1] / "dist"
SERVER = "remotecat-server"
LINUX = "remotecat-agent-linux-amd64"
WINDOWS = {"remotecat-agent-windows-amd64.exe": "user",
           "remotecat-agent-windows-amd64-admin.exe": "admin"}
REPORT = "wd_submission_report.json"
ARCHIVE = f"remotecat-{VERSION}.zip"
SUMS = "SHA256SUMS.txt"
BEHAVIOR = [
    "RemoteCat is a visible, consent-based remote support agent. The local browser UI provides disconnect. No persistence or unattended installation.",
    "After visible local consent the agent invokes the separate official tailcat executable: tailcat serve all --allow <controller-nodekey>. Automatic test consent is restricted to offline loopback tests.",
    "The agent polls for encrypted webhook messages. Received files are staged and not automatically executed. Launching an executable with arguments requires local approval.",
    "Screen capture uses external ffmpeg with explicit consent. Mouse and text requests are previews only; no OS input injection.",
    "Normal Windows UAC applies. No UAC bypass, uiAccess, packing, UPX, obfuscation, or security exclusions. tailcat and ffmpeg are not bundled.",
]


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def describe(name):
    path = DIST / name
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected regular file {path}; run scripts/build.sh first")
    info = {"name": name, "role": "server" if name == SERVER else "agent",
            "os": "windows" if name in WINDOWS else "linux", "arch": "amd64",
            "size_bytes": path.stat().st_size, "sha256": digest(path)}
    if name in WINDOWS:
        variant = WINDOWS[name]
        verify(variant, path)
        info["requestedExecutionLevel"] = LEVELS[variant]
        info["uiAccess"] = False
    else:
        with path.open("rb") as f:
            header = f.read(20)
        if not header.startswith(b"\x7fELF\x02\x01") or header[18:] != b"\x3e\x00":
            raise ValueError(f"{name}: expected AMD64 ELF")
    return info


def make_zip(path, entries):
    # Fixed timestamps/modes, no host paths or wildcard inclusion from dist/.
    with ZipFile(path, "w") as z:
        for name, src in entries.items():
            if src.is_symlink() or not src.is_file():
                raise ValueError(f"expected regular file {src}")
            item = ZipInfo(name)
            item.create_system = 3
            item.external_attr = (0o100755 if name == LINUX else 0o100644) << 16
            item.compress_type = ZIP_DEFLATED
            with src.open("rb") as f, z.open(item, "w") as dst:
                shutil.copyfileobj(f, dst)


def main():
    files = [describe(name) for name in (SERVER, LINUX, *WINDOWS)]
    report = {"product": "RemoteCat", "version": VERSION, "files": files,
              "behavior": BEHAVIOR, "submission": "Local report only; no upload or Defender verdict."}
    with TemporaryDirectory(prefix=".pack-", dir=DIST) as tmp:
        stage = Path(tmp)
        (stage / REPORT).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        entries = {name: DIST / name for name in (LINUX, *WINDOWS)}
        entries[REPORT] = stage / REPORT
        for name in ("README.md", "remotecat-user.manifest", "remotecat-admin.manifest"):
            entries[f"deploy/windows/{name}"] = MANIFEST_DIR / name
        make_zip(stage / ARCHIVE, entries)
        hashes = {item["name"]: item["sha256"] for item in files}
        hashes.update({name: digest(stage / name) for name in (REPORT, ARCHIVE)})
        (stage / SUMS).write_bytes("".join(f"{sha}  {name}\n" for name, sha in hashes.items()).encode("ascii"))
        for name in (REPORT, ARCHIVE, SUMS):
            (stage / name).replace(DIST / name)
    print(f"Created dist/{REPORT}, dist/{ARCHIVE}, dist/{SUMS} (local only)")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, ParseError, StructError) as exc:
        raise SystemExit(f"release pack: {exc}") from exc
