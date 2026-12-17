#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ORCA_HOME="${ORCA_HOME:-$HOME/.orca}"
INSTALL_BIN_DIR="${1:-$ORCA_HOME/bin}"
INSTALL_BOTS_DIR="$ORCA_HOME/bots"

echo "[orca-kernel] Building single static release binary..."
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release --bin orca-kernel

BIN_PATH="$ROOT_DIR/target/release/orca-kernel"
echo "[orca-kernel] Validating 6 native Orca Agent bot packs against live CLI surface..."
"$BIN_PATH" validate-packs --dir "$ROOT_DIR/bot-packs"

mkdir -p "$INSTALL_BIN_DIR" "$INSTALL_BOTS_DIR"
cp "$BIN_PATH" "$INSTALL_BIN_DIR/orca-kernel"
chmod +x "$INSTALL_BIN_DIR/orca-kernel"

for bot in lead core backend frontend audit ops; do
  rm -rf "$INSTALL_BOTS_DIR/$bot"
  cp -R "$ROOT_DIR/bot-packs/$bot" "$INSTALL_BOTS_DIR/$bot"
done

"$INSTALL_BIN_DIR/orca-kernel" validate-packs --dir "$INSTALL_BOTS_DIR" >/dev/null
echo "[orca-kernel] Installed binary:    $INSTALL_BIN_DIR/orca-kernel"
echo "[orca-kernel] Installed bot packs: $INSTALL_BOTS_DIR/{lead,core,backend,frontend,audit,ops}"
"$INSTALL_BIN_DIR/orca-kernel" --version
