#!/usr/bin/env bash
# Renders every docs/diagrams/*.mmd to SVG and PNG.
# Engine mmdc: @mermaid-js/mermaid-cli 12.2.0 through npx (pinned, no global install); it drives Chrome through puppeteer.
# Engine chrome: scripts/render_diagrams.py, the self-contained mermaid 12.4.1 bundle in a file:// page and the system Chrome in headless mode; no puppeteer.
# On this Mac puppeteer cannot launch Chrome (an x64 Node under Rosetta waits 30 s for the WebSocket endpoint and gives up), so the default engine is chrome.
# Usage: scripts/render-diagrams.sh [directory]          H1BRIDGE_RENDER_ENGINE=mmdc|chrome|auto (default chrome)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIAGRAMS_DIR="${1:-$ROOT/docs/diagrams}"
ENGINE="${H1BRIDGE_RENDER_ENGINE:-chrome}"
CHROME_PATH="${H1BRIDGE_CHROME_PATH:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"

shopt -s nullglob
sources=("$DIAGRAMS_DIR"/*.mmd)
if [ "${#sources[@]}" -eq 0 ]; then
  echo "no .mmd files in $DIAGRAMS_DIR" >&2
  exit 1
fi

render_mmdc() {
  local config
  config="$(mktemp -t h1bridge-puppeteer).json"
  if [ -x "$CHROME_PATH" ]; then
    printf '{"executablePath": "%s", "args": ["--no-sandbox", "--disable-setuid-sandbox"]}\n' "$CHROME_PATH" > "$config"
  else
    printf '{"args": ["--no-sandbox", "--disable-setuid-sandbox"]}\n' > "$config"
  fi
  local source base
  for source in "${sources[@]}"; do
    base="${source%.mmd}"
    npx --yes "@mermaid-js/mermaid-cli@12.2.0" -i "$source" -o "$base.svg" -b white -p "$config"
    npx --yes "@mermaid-js/mermaid-cli@12.2.0" -i "$source" -o "$base.png" -b white -p "$config" -w 2400
    echo "rendered $(basename "$base").svg and $(basename "$base").png"
  done
  rm -f "$config"
}

render_chrome() {
  python3 "$ROOT/scripts/render_diagrams.py" --chrome "$CHROME_PATH" "$DIAGRAMS_DIR"
}

case "$ENGINE" in
  mmdc)
    render_mmdc
    ;;
  chrome)
    render_chrome
    ;;
  auto)
    render_mmdc || { echo "mmdc failed; falling back to the headless Chrome engine" >&2; render_chrome; }
    ;;
  *)
    echo "unknown engine $ENGINE; use mmdc, chrome or auto" >&2
    exit 2
    ;;
esac
