#!/usr/bin/env python3
"""Renders Mermaid sources to SVG and PNG with headless Chrome, without puppeteer.

mermaid-cli drives Chrome through puppeteer, which cannot launch on every machine (an x64 Node under Rosetta on an arm64 Mac times out waiting for the WebSocket endpoint). This renderer loads the self-contained mermaid UMD bundle into a file:// page, asks Chrome for the DOM of the rendered page (`--dump-dom`) and writes the SVG from it, then screenshots the SVG page for the PNG.

Usage: render_diagrams.py [--mermaid-js PATH] [--chrome PATH] [--scale 2] DIRECTORY_OR_FILE...
The bundle is taken from --mermaid-js, then from ~/.cache/hackerone-bridge/mermaid/<version>/mermaid.min.js, and is otherwise downloaded with `npm pack mermaid@<version>` into that cache.
"""

from __future__ import annotations

import argparse
import html
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

MERMAID_VERSION = "12.4.1"
DEFAULT_CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
CACHE_DIR = Path.home() / ".cache" / "hackerone-bridge" / "mermaid" / MERMAID_VERSION
VIRTUAL_TIME_BUDGET_MS = 60_000

PAGE_TEMPLATE = """<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta id="viewbox" content="">
<style>
  body {{ margin: 0; background: #ffffff; }}
  #stage {{ width: 20000px; }}
  pre#out {{ display: none; }}
</style>
</head>
<body>
<pre id="out"></pre>
<div id="stage"></div>
<script type="text/plain" id="source">{source}</script>
<script src="{mermaid_url}"></script>
<script>
  (async () => {{
    const source = document.getElementById('source').textContent;
    mermaid.initialize({{
      startOnLoad: false,
      securityLevel: 'loose',
      theme: 'base',
      fontFamily: 'Helvetica Neue, Arial, sans-serif',
      flowchart: {{ htmlLabels: false, useMaxWidth: false, wrappingWidth: 440, nodeSpacing: 40, rankSpacing: 60 }},
      sequence: {{ useMaxWidth: false }}
    }});
    try {{
      const {{ svg }} = await mermaid.render('diagram', source);
      document.getElementById('out').textContent = svg;
      const stage = document.getElementById('stage');
      stage.innerHTML = svg;
      const element = stage.querySelector('svg');
      const box = element.getBoundingClientRect();
      document.getElementById('viewbox').setAttribute('content', box.width + 'x' + box.height);
      document.title = 'rendered ' + box.width + 'x' + box.height;
    }} catch (error) {{
      document.getElementById('out').textContent = 'RENDER ERROR: ' + String(error);
      document.title = 'render-error';
    }}
  }})();
</script>
</body>
</html>
"""

SHOT_TEMPLATE = """<!doctype html>
<html>
<head>
<meta charset="utf-8">
<style>
  html, body {{ margin: 0; padding: 0; background: #ffffff; overflow: hidden; }}
  svg {{ display: block; }}
</style>
</head>
<body>
{svg}
</body>
</html>
"""


def ensure_bundle(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit)
    cached = CACHE_DIR / "mermaid.min.js"
    if cached.is_file():
        return cached
    if shutil.which("npm") is None:
        sys.exit("npm is required to download mermaid " + MERMAID_VERSION)
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as work:
        subprocess.run(["npm", "pack", f"mermaid@{MERMAID_VERSION}", "--silent"], cwd=work, check=True, capture_output=True, text=True)
        archive = next(Path(work).glob("mermaid-*.tgz"))
        with tarfile.open(archive) as tar:
            member = tar.extractfile("package/dist/mermaid.min.js")
            if member is None:
                sys.exit("mermaid.min.js is not in the package")
            cached.write_bytes(member.read())
    return cached


def chrome_command(chrome: str) -> list[str]:
    """The Chrome launcher: a universal binary started from an x64 shell runs its x64 slice under Rosetta, so an arm64 Mac starts it as arm64."""
    arm64_hardware = subprocess.run(["sysctl", "-n", "hw.optional.arm64"], capture_output=True, text=True).stdout.strip() == "1"
    if arm64_hardware and os.uname().machine == "x86_64":
        return ["arch", "-arm64", chrome]
    return [chrome]


def run_chrome(chrome: str, profile: Path, arguments: list[str]) -> str:
    # Every switch value is joined with "=", because headless Chrome reads a separate value as a second target and exits with "Multiple targets are not supported".
    command = [
        *chrome_command(chrome),
        "--headless=new",
        "--no-sandbox",
        "--disable-setuid-sandbox",
        "--disable-gpu",
        "--hide-scrollbars",
        "--allow-file-access-from-files",
        f"--user-data-dir={profile}",
        *arguments,
    ]
    completed = subprocess.run(command, capture_output=True, text=True, timeout=180)
    if completed.returncode != 0:
        sys.exit(f"chrome exited with {completed.returncode}: {completed.stderr[-800:]}")
    return completed.stdout


def render(source: Path, work: Path, bundle: Path, chrome: str, scale: float) -> tuple[str, tuple[int, int]]:
    diagram_text = source.read_text(encoding="utf-8").replace("</script>", "<\\/script>")
    page = work / (source.stem + ".html")
    page.write_text(PAGE_TEMPLATE.format(source=diagram_text, mermaid_url=bundle.resolve().as_uri()), encoding="utf-8")
    profile = work / "profile"
    profile.mkdir(exist_ok=True)
    dump = run_chrome(chrome, profile, [f"--virtual-time-budget={VIRTUAL_TIME_BUDGET_MS}", "--dump-dom", page.resolve().as_uri()])
    match = re.search(r'<pre id="out">(.*?)</pre>', dump, re.S)
    if match is None:
        sys.exit(f"{source.name}: the rendered page has no output; Chrome printed {dump[:300]!r}")
    svg = html.unescape(match.group(1))
    if svg.startswith("RENDER ERROR") or "Syntax error in text" in svg:
        sys.exit(f"{source.name}: {svg[:800]}")
    measured = re.search(r'<meta id="viewbox" content="([\d.]+)x([\d.]+)"', dump)
    root = svg[: svg.index(">") + 1]
    fallback = re.search(r'viewBox="[-\d.]+ [-\d.]+ ([\d.]+) ([\d.]+)"', root)
    if measured:
        width, height = float(measured.group(1)), float(measured.group(2))
    elif fallback:
        width, height = float(fallback.group(1)), float(fallback.group(2))
    else:
        sys.exit(f"{source.name}: neither the measured size nor a root viewBox was found")
    header = f'<?xml version="1.0" encoding="UTF-8" standalone="no"?>\n<!-- Rendered from {source.name} with mermaid {MERMAID_VERSION} through headless Chrome; scripts/render-diagrams.sh regenerates it. -->\n'
    svg = re.sub(r"^(<\?xml[^>]*>\s*)+", "", svg.lstrip())
    root_end = svg.index(">") + 1
    root_tag = svg[:root_end]
    root_tag = re.sub(r'\s(width|height)="[^"]*"', "", root_tag)
    root_tag = re.sub(r'max-width:\s*[^;"]*;?', "", root_tag)
    svg = root_tag + svg[root_end:]
    (source.with_suffix(".svg")).write_text(header + svg, encoding="utf-8")

    shot = work / (source.stem + "-shot.html")
    sized = re.sub(r'<svg([^>]*?)style="[^"]*"', lambda m: f'<svg{m.group(1)}style="width: {width}px; height: {height}px"', svg, count=1)
    shot.write_text(SHOT_TEMPLATE.format(svg=sized), encoding="utf-8")
    shot_profile = work / "shot-profile"
    shot_profile.mkdir(exist_ok=True)
    run_chrome(
        chrome,
        shot_profile,
        [
            f"--force-device-scale-factor={scale}",
            f"--window-size={int(width)},{int(height)}",
            "--virtual-time-budget=5000",
            f"--screenshot={source.with_suffix('.png').resolve()}",
            shot.resolve().as_uri(),
        ],
    )
    return svg, (int(width), int(height))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("targets", nargs="+", type=Path, help="a directory of .mmd files or one .mmd file")
    parser.add_argument("--mermaid-js", help="path to mermaid.min.js; default is the pinned cache")
    parser.add_argument("--chrome", default=os.environ.get("H1BRIDGE_CHROME_PATH", DEFAULT_CHROME))
    parser.add_argument("--scale", type=float, default=2.0, help="device scale factor of the PNG")
    arguments = parser.parse_args()

    chrome = arguments.chrome
    if not Path(chrome).is_file():
        sys.exit(f"Chrome not found at {chrome}; pass --chrome PATH")
    bundle = ensure_bundle(arguments.mermaid_js)

    sources: list[Path] = []
    for target in arguments.targets:
        if target.is_dir():
            sources.extend(sorted(target.glob("*.mmd")))
        else:
            sources.append(target)
    if not sources:
        sys.exit("no .mmd files to render")

    failures = 0
    with tempfile.TemporaryDirectory(prefix="h1bridge-diagrams-") as temporary:
        work = Path(temporary)
        for source in sources:
            try:
                svg, (width, height) = render(source, work, bundle, chrome, arguments.scale)
            except SystemExit as error:
                print(f"FAIL {source.name}: {error}", file=sys.stderr)
                failures += 1
                continue
            print(f"rendered {source.with_suffix('.svg').name} ({width}x{height}) and {source.with_suffix('.png').name}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
