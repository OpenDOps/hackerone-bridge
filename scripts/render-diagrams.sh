#!/usr/bin/env bash
# Renders the Mermaid diagram blocks of docs/*.md to SVG and PNG in docs/diagrams/.
# The canonical sources are the fenced ```mermaid blocks in the markdown (VS Code and GitHub render them in place); each block opens with `%% id: <name>`, which names its exports.
# The renderer is scripts/render_diagrams.py: the self-contained mermaid 12.4.1 bundle in a file:// page and the system Chrome in headless mode, no puppeteer (mermaid-cli's puppeteer cannot launch Chrome on this machine).
# Usage: scripts/render-diagrams.sh            render every block of docs/*.md
#        scripts/render-diagrams.sh docs/design.md
#        H1BRIDGE_CHROME_PATH=/path/to/Chrome scripts/render-diagrams.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHROME_PATH="${H1BRIDGE_CHROME_PATH:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"

if [ "$#" -ge 1 ]; then
  python3 "$ROOT/scripts/render_diagrams.py" --out-dir "$ROOT/docs/diagrams" --chrome "$CHROME_PATH" "$@"
else
  python3 "$ROOT/scripts/render_diagrams.py" --out-dir "$ROOT/docs/diagrams" --chrome "$CHROME_PATH" "$ROOT/docs"/*.md
fi
