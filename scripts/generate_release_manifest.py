#!/usr/bin/env python3
"""Generate apps/kuropass_web/downloads/latest.json and checksums.txt cleanly."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Ordered catalog mapping release archive filename -> metadata
ARTIFACT_CATALOG: list[tuple[str, str, str, str, str | None]] = [
    ("KuroPass-macos-arm64.zip", "macos-arm64", "macOS Desktop", "macOS 13+ arm64", "14.6 MB"),
    ("KuroPass-cli-macos-arm64.tar.gz", "macos-cli-arm64", "macOS CLI & Daemon", "macOS arm64 CLI & Daemon", None),
    ("KuroPass-linux-x86_64.tar.gz", "linux-x86_64", "Linux Desktop", "Linux x86_64 Desktop GUI", "19.4 MB"),
    ("KuroPass-cli-linux-x86_64.tar.gz", "linux-cli-x86_64", "Linux CLI & Daemon", "Linux x86_64 CLI & Daemon", "16.5 MB"),
    ("KuroPass-windows-x64.zip", "windows-x64", "Windows Desktop & CLI", "Windows x64", None),
    ("KuroPass-android-arm64.apk", "android-arm64", "Android Release", "Android arm64-v8a", "41.5 MB"),
    ("KuroPass-chrome-mv3.zip", "chrome-mv3", "Chrome / Edge / Brave", "Chrome / Edge MV3", "34 KB"),
]


def parse_workspace_version(cargo_toml: Path) -> str:
    text = cargo_toml.read_text(encoding="utf-8")
    m = re.search(
        r'^\[workspace\.package\]\s*(?:[^\[]*?)\bversion\s*=\s*"([^"]+)"',
        text,
        re.MULTILINE | re.DOTALL,
    )
    if not m:
        raise ValueError(f"Could not find [workspace.package] version in {cargo_toml}")
    return m.group(1).strip()


def format_size_human(num_bytes: int) -> str:
    if num_bytes >= 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.1f} MB"
    if num_bytes >= 1024:
        return f"{round(num_bytes / 1024)} KB"
    return f"{num_bytes} B"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_seed_checksums(path: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            digest = parts[0].lower()
            filename = Path(parts[1].lstrip("*")).name
            if re.fullmatch(r"[0-9a-f]{64}", digest):
                entries[filename] = digest
    return entries


def parse_seed_manifest(path: Path) -> dict[str, dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    platforms = data.get("platforms")
    if not isinstance(platforms, dict):
        return {}
    return {str(k): dict(v) for k, v in platforms.items() if isinstance(v, dict)}


def build_manifest(
    downloads_dir: Path,
    version: str,
    tag: str,
    base_url: str,
    github_repo: str,
    notes: str,
    min_supported_version: str,
    seed_checksums: Path | None,
    seed_manifest: Path | None = None,
) -> tuple[dict[str, Any], list[tuple[str, str]]]:
    base_url = base_url.rstrip("/")
    seeded = parse_seed_checksums(seed_checksums) if seed_checksums and seed_checksums.is_file() else {}
    seeded_manifest = (
        parse_seed_manifest(seed_manifest) if seed_manifest and seed_manifest.is_file() else {}
    )

    platforms: dict[str, dict[str, Any]] = {}
    checksum_rows: list[tuple[str, str]] = []

    for filename, platform_key, label, target, fallback_size in ARTIFACT_CATALOG:
        file_path = downloads_dir / filename
        digest: str | None = None
        size_bytes: int | None = None
        size_human: str | None = fallback_size
        github_url = f"https://github.com/{github_repo}/releases/download/{tag}/{filename}"

        if file_path.is_file():
            digest = sha256_file(file_path)
            size_bytes = file_path.stat().st_size
            size_human = format_size_human(size_bytes)
        elif platform_key in seeded_manifest:
            prev = seeded_manifest[platform_key]
            prev_sha = str(prev.get("sha256", "")).strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", prev_sha):
                digest = prev_sha
            if isinstance(prev.get("size_bytes"), int):
                size_bytes = prev["size_bytes"]
            if isinstance(prev.get("size_human"), str) and prev["size_human"].strip():
                size_human = prev["size_human"].strip()
            if isinstance(prev.get("github_url"), str) and prev["github_url"].strip():
                github_url = prev["github_url"].strip()
        elif filename in seeded:
            digest = seeded[filename]

        if not digest:
            continue

        checksum_rows.append((digest, filename))
        entry: dict[str, Any] = {
            "label": label,
            "target": target,
            "filename": filename,
            "url": f"{base_url}/{filename}",
            "github_url": github_url,
            "sha256": digest,
        }
        if size_bytes is not None:
            entry["size_bytes"] = size_bytes
        if size_human is not None:
            entry["size_human"] = size_human
        platforms[platform_key] = entry

    manifest: dict[str, Any] = {
        "schema_version": 1,
        "version": version,
        "tag": tag,
        "published_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "release_notes_url": f"https://github.com/{github_repo}/releases/tag/{tag}",
        "downloads_page_url": "https://kuropass.com/downloads.html",
        "min_supported_version": min_supported_version,
        "notes": notes,
        "platforms": platforms,
    }
    return manifest, checksum_rows


def atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    tmp.write_text(content, encoding="utf-8")
    os.replace(tmp, path)


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    default_dl = repo_root / "apps" / "kuropass_web" / "downloads"

    parser = argparse.ArgumentParser(description="Generate KuroPass latest.json release manifest and checksums.txt")
    parser.add_argument("--downloads-dir", type=Path, default=default_dl)
    parser.add_argument("--version", default=None)
    parser.add_argument("--tag", default=None)
    parser.add_argument("--base-url", default="https://kuropass.com/downloads")
    parser.add_argument("--github-repo", default="chengzi0103/kuropass")
    parser.add_argument(
        "--notes",
        default="KuroPass Open-Core release: password-only zero-knowledge sync, CLI self-update, and multi-platform installers.",
    )
    parser.add_argument("--min-supported-version", default="1.0.0")
    parser.add_argument("--seed-checksums", type=Path, default=None)
    parser.add_argument("--seed-manifest", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--no-write-checksums", action="store_true")
    args = parser.parse_args()

    downloads_dir = args.downloads_dir.resolve()
    version = args.version or parse_workspace_version(repo_root / "Cargo.toml")
    tag = args.tag or f"v{version.lstrip('v')}"
    out_path = (args.out or (downloads_dir / "latest.json")).resolve()

    manifest, checksum_rows = build_manifest(
        downloads_dir=downloads_dir,
        version=version,
        tag=tag,
        base_url=args.base_url,
        github_repo=args.github_repo,
        notes=args.notes,
        min_supported_version=args.min_supported_version,
        seed_checksums=args.seed_checksums,
        seed_manifest=args.seed_manifest,
    )

    atomic_write_text(out_path, json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
    if not args.no_write_checksums and checksum_rows:
        checksum_body = "".join(f"{digest}  {fname}\n" for digest, fname in checksum_rows)
        atomic_write_text(downloads_dir / "checksums.txt", checksum_body)

    print(f"Wrote {out_path} ({len(manifest['platforms'])} platforms, version={version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
