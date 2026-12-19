#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ORCA_HOME="${ORCA_HOME:-$HOME/.orca}"
INSTALL_BIN_DIR="${1:-$ORCA_HOME/bin}"
INSTALL_BOTS_DIR="$ORCA_HOME/bots"

echo "[orca-kernel] Building single static release binary..."
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release --bin orca-kernel

BIN_PATH="$ROOT_DIR/target/release/orca-kernel"
echo "[orca-kernel] Validating native Orca Agent bot packs against 5 formal CS/OCap axioms..."
"$BIN_PATH" validate-packs --dir "$ROOT_DIR/bot-packs"

mkdir -p "$INSTALL_BIN_DIR" "$INSTALL_BOTS_DIR"
cp "$BIN_PATH" "$INSTALL_BIN_DIR/orca-kernel"
chmod +x "$INSTALL_BIN_DIR/orca-kernel"

installed_packs=()
for pack_dir in "$ROOT_DIR"/bot-packs/*; do
  if [ -d "$pack_dir" ] && [ -f "$pack_dir/role.json" ]; then
    bot="$(basename "$pack_dir")"
    rm -rf "$INSTALL_BOTS_DIR/$bot"
    cp -R "$pack_dir" "$INSTALL_BOTS_DIR/$bot"
    installed_packs+=("$bot")
  fi
done

"$INSTALL_BIN_DIR/orca-kernel" validate-packs --dir "$INSTALL_BOTS_DIR" >/dev/null
echo "[orca-kernel] Installed binary:    $INSTALL_BIN_DIR/orca-kernel"
echo "[orca-kernel] Installed bot packs: $INSTALL_BOTS_DIR/ (${installed_packs[*]})"
"$INSTALL_BIN_DIR/orca-kernel" --version
