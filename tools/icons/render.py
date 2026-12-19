"""Renders the app, tray and in-app icons from the Green Ping logo.

Run from the repository root (needs Pillow): python3 tools/icons/render.py
Reads tools/icons/logo.png and writes packaging/windows/icon.ico and
appicon.png, cmd/wgclient/assets/* and frontend/src/assets/logo.png.
"""

import io
import struct

from PIL import Image, ImageDraw

SRC = "tools/icons/logo.png"


def tile(logo: Image.Image, size: int, radius: float = 0.22) -> Image.Image:
    """The logo on its own dark background, in a rounded square."""
    img = logo.resize((size, size), Image.LANCZOS).convert("RGBA")
    mask = Image.new("L", (size * 4, size * 4), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, size * 4 - 1, size * 4 - 1), radius=int(size * 4 * radius), fill=255)
    img.putalpha(mask.resize((size, size), Image.LANCZOS))
    return img


def with_dot(img: Image.Image, color: str) -> Image.Image:
    """Adds a status dot in the bottom right corner (tray icons)."""
    size = img.width
    big = img.resize((size * 4, size * 4), Image.LANCZOS)
    d = ImageDraw.Draw(big)
    r = size * 4 * 0.2
    cx = cy = size * 4 - r * 1.3
    ring = r * 1.3
    d.ellipse((cx - ring, cy - ring, cx + ring, cy + ring), fill=(5, 12, 6, 255))
    d.ellipse((cx - r, cy - r, cx + r, cy + r), fill=color)
    return big.resize((size, size), Image.LANCZOS)


def png(img: Image.Image) -> bytes:
    out = io.BytesIO()
    img.save(out, "PNG", optimize=True)
    return out.getvalue()


def ico(images) -> bytes:
    """An ICO holding PNG images (Windows Vista and later)."""
    head = struct.pack("<HHH", 0, 1, len(images))
    entries, blobs = b"", b""
    offset = 6 + 16 * len(images)
    for img in images:
        data = png(img)
        s = img.width % 256
        entries += struct.pack("<BBBBHHII", s, s, 0, 0, 1, 32, len(data), offset)
        blobs += data
        offset += len(data)
    return head + entries + blobs


def main():
    logo = Image.open(SRC).convert("RGB")
    app_sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    with open("packaging/windows/icon.ico", "wb") as f:
        f.write(ico([tile(logo, s) for s in app_sizes]))
    tile(logo, 512).save("packaging/windows/appicon.png", optimize=True)
    tile(logo, 256).save("cmd/wgclient/assets/app.png", optimize=True)
    tile(logo, 128, radius=0.5).save("frontend/src/assets/logo.png", optimize=True)
    dots = {"off": "#9aa3c0", "on": "#34d399", "busy": "#fbbf24", "err": "#f87171"}
    for name, color in dots.items():
        imgs = [with_dot(tile(logo, s), color) for s in [16, 20, 24, 32, 48]]
        with open(f"cmd/wgclient/assets/tray-{name}.ico", "wb") as f:
            f.write(ico(imgs))


if __name__ == "__main__":
    main()
