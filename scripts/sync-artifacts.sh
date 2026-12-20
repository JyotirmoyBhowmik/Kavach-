#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BRAIN_DIR="$ROOT_DIR/.aistudio/artifacts/brain"
OUT_DIR="$ROOT_DIR/artifacts/sessions"

if [ ! -d "$BRAIN_DIR" ]; then
  echo "No .aistudio/artifacts/brain directory found; nothing to sync."
  exit 0
fi

mkdir -p "$OUT_DIR"
moved_count=0

for session_dir in "$BRAIN_DIR"/*; do
  [ -d "$session_dir" ] || continue
  sid="$(basename "$session_dir")"
  target="$OUT_DIR/$sid"

  if [ -d "$session_dir/.tempmediaStorage" ] && [ -n "$(ls -A "$session_dir/.tempmediaStorage" 2>/dev/null || true)" ]; then
    mkdir -p "$target/screenshots"
    mv "$session_dir/.tempmediaStorage/"* "$target/screenshots/"
    moved_count=$((moved_count + 1))
  fi

  if [ -d "$session_dir/.system_generated" ] && [ -n "$(ls -A "$session_dir/.system_generated" 2>/dev/null || true)" ]; then
    mkdir -p "$target/logs"
    cp -r "$session_dir/.system_generated/." "$target/logs/"
    rm -rf "$session_dir/.system_generated"
    moved_count=$((moved_count + 1))
  fi

  for item in "$session_dir"/*; do
    [ -e "$item" ] || continue
    base="$(basename "$item")"
    case "$base" in
      .tempmediaStorage|.system_generated) continue ;;
    esac
    mkdir -p "$target"
    mv "$item" "$target/"
    moved_count=$((moved_count + 1))
  done
done

echo "Synced artifacts into $OUT_DIR ($moved_count item group(s) moved)."
