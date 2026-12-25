#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ORCA_KERNEL_HOME="${ORCA_KERNEL_HOME:-$HOME/.orca/kernel}"
INSTALL_BIN_DIR="${1:-$ORCA_KERNEL_HOME/bin}"
INSTALL_PACKS_DIR="$ORCA_KERNEL_HOME/packs"

echo "[orca-kernel] Building single static release binary..."
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --release --bin orca-kernel

BIN_PATH="$ROOT_DIR/target/release/orca-kernel"
echo "[orca-kernel] Validating governance packs against 5 formal CS/OCap axioms..."
"$BIN_PATH" validate-packs --dir "$ROOT_DIR/bot-packs"

mkdir -p "$INSTALL_BIN_DIR" "$INSTALL_PACKS_DIR"
cp "$BIN_PATH" "$INSTALL_BIN_DIR/orca-kernel"
chmod +x "$INSTALL_BIN_DIR/orca-kernel"

installed_packs=()
for pack_dir in "$ROOT_DIR"/bot-packs/*; do
  if [ -d "$pack_dir" ] && [ -f "$pack_dir/role.json" ]; then
    role="$(basename "$pack_dir")"
    rm -rf "$INSTALL_PACKS_DIR/$role"
    cp -R "$pack_dir" "$INSTALL_PACKS_DIR/$role"
    installed_packs+=("$role")
  fi
done

"$INSTALL_BIN_DIR/orca-kernel" validate-packs --dir "$INSTALL_PACKS_DIR" >/dev/null
"$INSTALL_BIN_DIR/orca-kernel" skills install-worker-stub >/dev/null

# Ensure `orca-kernel` is on default non-interactive PATH (e.g. StablyAI Orca worker shells).
# Prefer `$HOME/.cargo/bin` (guaranteed present on Rust hosts), falling back to `$HOME/.local/bin`.
SYMLINK_PATH=""
if [ "${ORCA_KERNEL_NO_PATH_LINK:-0}" != "1" ]; then
  if [ -d "$HOME/.cargo/bin" ] && [ -w "$HOME/.cargo/bin" ]; then
    SYMLINK_PATH="$HOME/.cargo/bin/orca-kernel"
  else
    mkdir -p "$HOME/.local/bin"
    SYMLINK_PATH="$HOME/.local/bin/orca-kernel"
  fi
  if [ "$SYMLINK_PATH" != "$INSTALL_BIN_DIR/orca-kernel" ]; then
    ln -sf "$INSTALL_BIN_DIR/orca-kernel" "$SYMLINK_PATH"
  fi
fi

echo "[orca-kernel] Installed binary:       $INSTALL_BIN_DIR/orca-kernel"
if [ -n "$SYMLINK_PATH" ]; then
  echo "[orca-kernel] PATH symlink:           $SYMLINK_PATH -> $INSTALL_BIN_DIR/orca-kernel"
fi
echo "[orca-kernel] Installed packs:        $INSTALL_PACKS_DIR/ (${installed_packs[*]})"
echo "[orca-kernel] Installed worker skill: $HOME/.agents/skills/orca-kernel-worker/SKILL.md"
"$INSTALL_BIN_DIR/orca-kernel" --version
echo ""
echo "Next steps for StablyAI Orca:"
echo "  1. In Orca Settings -> MCP servers, add ONE Host MCP server (command, Shared process = OFF):"
echo "       $INSTALL_BIN_DIR/orca-kernel serve-mcp --auto-discover"
echo "  2. Create your 6 Control Bots (lead, core, backend, frontend, audit, ops) in Orca UI"
echo "     with 'Use host MCP servers' enabled and add them to a Bot Group."
echo "  3. Sync SOUL.md (Mode S1) and skills/orca-kernel-<role>/ safely without touching MEMORY.md:"
echo "       $INSTALL_BIN_DIR/orca-kernel sync-bots"
