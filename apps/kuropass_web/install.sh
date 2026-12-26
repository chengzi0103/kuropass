#!/bin/sh
# KuroPass CLI & Daemon one-line installer (macOS arm64 & Linux x86_64)
# Usage: curl -fsSL https://kuropass.com/install.sh | sh
# Options:
#   KUROPASS_PREFIX=/usr/local  (or --prefix <dir>, default: $HOME/.local)
#   KUROPASS_BASE_URL=https://kuropass.com/downloads
set -eu

BASE_URL="${KUROPASS_BASE_URL:-https://kuropass.com/downloads}"
PREFIX="${KUROPASS_PREFIX:-$HOME/.local}"

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix)
      if [ $# -lt 2 ]; then
        echo "ERROR: --prefix requires a directory path" >&2
        exit 1
      fi
      PREFIX="$2"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
KuroPass CLI & Daemon Installer

Usage:
  curl -fsSL https://kuropass.com/install.sh | sh
  curl -fsSL https://kuropass.com/install.sh | sh -s -- --prefix "$HOME/.local"

Environment variables:
  KUROPASS_PREFIX     Install prefix (default: $HOME/.local)
  KUROPASS_BASE_URL   Download base URL (default: https://kuropass.com/downloads)
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "ERROR: required command '$1' not found in PATH" >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
  Darwin:arm64|Darwin:aarch64)
    ARCHIVE="KuroPass-cli-macos-arm64.tar.gz"
    ;;
  Linux:x86_64|Linux:amd64)
    ARCHIVE="KuroPass-cli-linux-x86_64.tar.gz"
    ;;
  *)
    echo "ERROR: Prebuilt CLI archive is currently published for macOS arm64 and Linux x86_64 (detected ${OS}/${ARCH})." >&2
    echo "See https://kuropass.com/downloads.html or build from source at https://github.com/chengzi0103/kuropass" >&2
    exit 1
    ;;
esac

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kuropass-install.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

echo "==> Fetching official SHA-256 checksums from ${BASE_URL}/checksums.txt..."
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

EXPECTED_SHA="$(awk -v target="$ARCHIVE" '$2 == target || $2 == ("*" target) { print tolower($1); exit }' "${TMP_DIR}/checksums.txt")"
if [ -z "$EXPECTED_SHA" ]; then
  echo "ERROR: Could not find ${ARCHIVE} in ${BASE_URL}/checksums.txt" >&2
  exit 1
fi

echo "==> Downloading ${ARCHIVE}..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"

echo "==> Verifying SHA-256 integrity..."
if command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print tolower($1)}')"
elif command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print tolower($1)}')"
else
  echo "ERROR: neither shasum nor sha256sum is available to verify download integrity" >&2
  exit 1
fi

if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "ERROR: SHA-256 mismatch for ${ARCHIVE}!" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual  : ${ACTUAL_SHA}" >&2
  exit 1
fi
echo "    SHA-256 verified: ${ACTUAL_SHA}"

echo "==> Installing to ${PREFIX}/bin..."
tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "$TMP_DIR"
BUNDLE_DIR="$(find "$TMP_DIR" -mindepth 1 -maxdepth 1 -type d -name 'KuroPass-cli-*' | head -n 1)"
if [ -z "$BUNDLE_DIR" ] || [ ! -f "${BUNDLE_DIR}/install.sh" ]; then
  echo "ERROR: Unexpected archive layout in ${ARCHIVE}" >&2
  exit 1
fi

PREFIX="$PREFIX" sh "${BUNDLE_DIR}/install.sh"

echo ""
echo "==> KuroPass CLI installed successfully!"
if [ -x "${PREFIX}/bin/kuropass" ]; then
  "${PREFIX}/bin/kuropass" --version || true
fi
case ":${PATH}:" in
  *":${PREFIX}/bin:"*) ;;
  *)
    echo ""
    echo "Add KuroPass to your PATH:"
    echo "  export PATH=\"${PREFIX}/bin:\$PATH\""
    ;;
esac
echo ""
echo "Next steps:"
echo "  1. Wire MCP + global Agent Skill across Claude Code, Codex, Cursor, Antigravity:"
echo "     kuropass install-mcp --client all && kuropass install-skill --client all"
echo "  2. Check environment health:"
echo "     kuropass doctor"
echo "  3. Desktop & mobile apps: https://kuropass.com/downloads.html"
