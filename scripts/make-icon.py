# Builds public/icon.svg (and assets/icon.svg): the spherein.space portrait (sphere-auth's
# logo, assets/logo-192.png there) cropped to her face on the status page's navy tile, with
# a teal padlock badge in the corner like the status logo's green dot.
#   python -I scripts/make-icon.py [path\to\logo-192.png]
import base64
import io
import sys
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
src = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT.parent / "auth-spherein-space" / "assets" / "logo-192.png"
im = Image.open(src).convert("RGBA")
# The whole portrait at its own size (the browser scales it); the tile crops it to head and shoulders.
face = im
buf = io.BytesIO()
face.save(buf, "PNG", optimize=True)
data = base64.b64encode(buf.getvalue()).decode()

svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#1b2230"/><stop offset="1" stop-color="#0b0e13"/>
    </linearGradient>
    <radialGradient id="glow" cx=".5" cy=".42" r=".55">
      <stop offset="0" stop-color="#2bd9a0" stop-opacity=".30"/><stop offset="1" stop-color="#2bd9a0" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="badge" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#7ff0c8"/><stop offset=".5" stop-color="#22b38a"/><stop offset="1" stop-color="#1a4fb8"/>
    </linearGradient>
    <clipPath id="tile"><rect width="512" height="512" rx="112"/></clipPath>
  </defs>
  <g clip-path="url(#tile)">
    <rect width="512" height="512" fill="url(#bg)"/>
    <rect width="512" height="512" fill="url(#glow)"/>
    <image href="data:image/png;base64,{data}" x="-40" y="20" width="592" height="592"/>
  </g>
  <circle cx="430" cy="430" r="62" fill="url(#badge)" stroke="#0b0e13" stroke-width="14"/>
  <path d="M414 428v-14a16 16 0 0 1 32 0v14" fill="none" stroke="#fff" stroke-width="10" stroke-linecap="round"/>
  <rect x="404" y="424" width="52" height="40" rx="9" fill="#fff"/>
  <circle cx="430" cy="442" r="6" fill="#1a4fb8"/>
</svg>
"""
for out in (ROOT / "public" / "icon.svg", ROOT / "assets" / "icon.svg"):
    out.write_text(svg, encoding="utf-8")
print(f"icon.svg written ({len(svg) // 1024} KB)")
