"""Capture docs screenshots of docs/report.html with headless Microsoft Edge (or Chrome).

    python docs/screenshots.py

Set EDGE to the browser executable if it is not in a standard location.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

DOCS = Path(__file__).resolve().parent
SHOTS = {"overview-light.png": "overview&theme=light", "findings-dark.png": "findings&theme=dark"}
CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "/usr/bin/microsoft-edge",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
]


def browser() -> str:
    for c in [os.environ.get("EDGE", ""), *CANDIDATES, shutil.which("msedge") or "", shutil.which("chromium") or ""]:
        if c and Path(c).exists():
            return c
    sys.exit("no Edge/Chromium found; set EDGE=/path/to/browser")


def main() -> None:
    exe = browser()
    page = (DOCS / "report.html").as_uri()
    for name, frag in SHOTS.items():
        out = DOCS / name
        subprocess.run([exe, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--window-size=1280,1500",
                        "--force-prefers-reduced-motion", "--virtual-time-budget=3000", f"--screenshot={out}", f"{page}#{frag}"],
                       check=True, capture_output=True)
        print(f"wrote docs/{name}")


if __name__ == "__main__":
    main()
