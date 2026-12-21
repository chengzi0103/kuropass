#!/usr/bin/env bash
set -euo pipefail

if [ "$(uname -s)" != "Linux" ]; then
  echo "Error: scripts/build_linux_cli.sh must run on Linux (got $(uname -s))." >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DL_DIR="${OUT_DIR:-$REPO_ROOT/apps/kuropass_web/downloads}"
ARCH="$(uname -m)"

if ! command -v cargo >/dev/null 2>&1 && [ -x "$HOME/.cargo/bin/cargo" ]; then
  export PATH="$HOME/.cargo/bin:$PATH"
fi

cd "$REPO_ROOT"
cargo build --release -p veyl-cli -p veyl-daemon -p veyl-relay

PKG_NAME="KuroPass-cli-linux-${ARCH}"
STAGE_PARENT="$(mktemp -d)"
STAGE_DIR="$STAGE_PARENT/$PKG_NAME"
cleanup() {
  rm -rf "$STAGE_PARENT"
}
trap cleanup EXIT

mkdir -p "$STAGE_DIR" "$DL_DIR"
for bin in kuropass kuropass-native-host kuropassd kuropass-relay; do
  install -m 755 "$REPO_ROOT/target/release/$bin" "$STAGE_DIR/$bin"
done

cat > "$STAGE_DIR/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
PREFIX="${PREFIX:-$HOME/.local}"
BIN_DIR="$PREFIX/bin"
mkdir -p "$BIN_DIR"

for bin in kuropass kuropass-native-host kuropassd kuropass-relay; do
  install -m 755 "$SRC_DIR/$bin" "$BIN_DIR/${bin}.new"
  mv -f "$BIN_DIR/${bin}.new" "$BIN_DIR/$bin"
  echo "Installed $BIN_DIR/$bin"
done

echo ""
echo "Ensure $BIN_DIR is in your PATH, then initialize or log in:"
echo "  kuropass init --email you@kuropass.com"
echo "  kuropass install-chrome-host"
EOF
chmod +x "$STAGE_DIR/install.sh"

cat > "$STAGE_DIR/README.txt" <<'EOF'
KuroPass CLI, Daemon, Native Host & Sync Relay for Linux

Included binaries:
  - kuropass              CLI vault manager, run/hook injector & MCP server
  - kuropassd             Local proxy daemon & SSH agent
  - kuropass-native-host  Chrome/Brave/Edge Native Messaging host
  - kuropass-relay        Self-hosted zero-knowledge sync & share relay

Install:
  ./install.sh                  # installs to ~/.local/bin
  PREFIX=/usr/local ./install.sh
EOF

OUT_TAR="$DL_DIR/${PKG_NAME}.tar.gz"
tar -C "$STAGE_PARENT" -czf "$OUT_TAR.new" "$PKG_NAME"
mv -f "$OUT_TAR.new" "$OUT_TAR"
sha256sum "$OUT_TAR"
echo "Linux CLI bundle built at: $OUT_TAR"
