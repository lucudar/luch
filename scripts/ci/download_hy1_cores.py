#!/usr/bin/env python3
"""Download only version/hash-pinned, official HY1 interoperability test cores."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tarfile
import urllib.request
import zipfile


# Hysteria: official v1.3.5/hashes.txt. Xray/sing-box: official GitHub
# release-asset SHA-256 digests, checked 2026-12-24. No "latest" or build from HEAD.
CORES = {
    "linux": {
        "hysteria1": (
            "https://github.com/HyNetworks/hysteria/releases/download/v1.3.5/hysteria-linux-amd64",
            "41dc8bc3fff6fc1f031666eb294f10b481b80b66229d7c6aca88398d0fba839d",
            None, "hysteria1",
        ),
        "singbox": (
            "https://github.com/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-linux-amd64.tar.gz",
            "4ee312005becc6cdb9315508f42238d2908eac62cde895d2000aa278ec7feeec",
            "sing-box-1.14.11-linux-amd64/sing-box", "sing-box",
        ),
        "xray": (
            "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-64.zip",
            "70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e",
            "xray", "xray",
        ),
    },
    "windows": {
        "hysteria1": (
            "https://github.com/HyNetworks/hysteria/releases/download/v1.3.5/hysteria-windows-amd64.exe",
            "1001bd4a83f6addac166bfdfc3e777f3b751bb397e11b5d8f1d6ec1c2dd44023",
            None, "hysteria1.exe",
        ),
        "singbox": (
            "https://github.com/SagerNet/sing-box/releases/download/v1.14.11/sing-box-1.14.11-windows-amd64.zip",
            "8cccfc8e6c8f1fe5c52095f62140b86c0b507a94b94010db4281b7dec7c27405",
            "sing-box-1.14.11-windows-amd64/sing-box.exe", "sing-box.exe",
        ),
        "xray": (
            "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-64.zip",
            "911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d",
            "xray.exe", "xray.exe",
        ),
    },
}


def fetch(url, destination, expected):
    digest = hashlib.sha256()
    request = urllib.request.Request(url, headers={"User-Agent": "luch-hy1-ci/1"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response, destination.open("wb") as out:
            size = 0
            while chunk := response.read(1024 * 1024):
                size += len(chunk)
                if size > 256 * 1024 * 1024:
                    raise ValueError("release asset exceeds 256 MiB")
                digest.update(chunk)
                out.write(chunk)
        if digest.hexdigest() != expected:
            raise ValueError(f"SHA256 mismatch for {destination.name}")
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def unpack(archive, member, destination):
    # Never extract an archive wholesale or execute before checking its hash.
    if member is None:
        shutil.copyfile(archive, destination)
    elif zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as z:
            item = z.getinfo(member)
            if item.file_size > 256 * 1024 * 1024:
                raise ValueError("binary exceeds 256 MiB")
            with z.open(item) as source, destination.open("wb") as output:
                shutil.copyfileobj(source, output)
    else:
        with tarfile.open(archive, "r:gz") as t:
            item = t.getmember(member)
            if not item.isfile() or item.size > 256 * 1024 * 1024:
                raise ValueError("invalid binary archive member")
            with t.extractfile(item) as source, destination.open("wb") as output:
                shutil.copyfileobj(source, output)
    if os.name != "nt":
        destination.chmod(destination.stat().st_mode | stat.S_IXUSR)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os", choices=CORES, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    parser.add_argument("--github-env", type=Path)
    args = parser.parse_args()
    args.destination.mkdir(parents=True, exist_ok=True)
    verified = []
    environment = {"HYSTERIA1_DIAGNOSTIC": "1"}
    for name, (url, sha256, member, filename) in CORES[args.os].items():
        archive = args.destination / (name + ".download")
        executable = (args.destination / filename).resolve()
        fetch(url, archive, sha256)
        unpack(archive, member, executable)
        archive.unlink()
        verified.append({"name": name, "url": url, "sha256": sha256, "binary": filename})
        environment[{"hysteria1": "HYSTERIA1_BIN", "singbox": "SINGBOX_BIN", "xray": "XRAY_BIN"}[name]] = str(executable)
        print(f"verified {name}: SHA256 {sha256}", flush=True)
    (args.destination / "integrity.json").write_text(json.dumps(verified, indent=2) + "\n")
    if args.github_env:
        with args.github_env.open("a", encoding="utf-8") as out:
            for key, value in environment.items():
                out.write(f"{key}={value}\n")
    else:
        print(json.dumps(environment, indent=2))


if __name__ == "__main__":
    main()
