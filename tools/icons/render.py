"""Renders the app and tray icons from the Green Ping logo.

Run from the repository root (needs Pillow): python3 tools/icons/render.py
Reads tools/icons/logo.png (the logo on black) and writes
packaging/windows/icon.ico and appicon.png and cmd/wgclient/assets/*.

The icons have no background: the logo is cut out of its black square
(its own black outlines stay), as the user asked. The logo appears only
as the program icon, not inside the app.
"""

import io
import struct

from PIL import Image, ImageChops, ImageDraw, ImageFilter

SRC = "tools/icons/logo.png"


def cutout(logo: Image.Image) -> Image.Image:
    """The logo with a transparent background, cropped to a square."""
    g = logo.getchannel("G")
    # The logo's green is bright; the haze around it stays below ~35.
    fg = g.point(lambda v: 255 if v > 55 else 0)
    # Close the black outlines between green parts, then fill holes
    # (everything the outside cannot reach belongs to the logo).
    fg = fg.filter(ImageFilter.MaxFilter(17)).filter(ImageFilter.MinFilter(17))
    outside = fg.copy()
    ImageDraw.floodfill(outside, (0, 0), 128)
    mask = outside.point(lambda v: 0 if v == 128 else 255)
    # Shrink back over the closing's rounding and soften the edge.
    mask = mask.filter(ImageFilter.MinFilter(3)).filter(ImageFilter.GaussianBlur(1.2))
    img = logo.convert("RGBA")
    img.putalpha(mask)
    box = mask.point(lambda v: 255 if v > 8 else 0).getbbox()
    img = img.crop(box)
    side = int(max(img.size) * 1.04)
    out = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    out.paste(img, ((side - img.width) // 2, (side - img.height) // 2), img)
    return out


def sized(img: Image.Image, size: int) -> Image.Image:
    return img.resize((size, size), Image.LANCZOS)


def with_dot(img: Image.Image, color: str) -> Image.Image:
    """Adds a status dot in the bottom right corner (tray icons)."""
    size = img.width
    big = img.resize((size * 4, size * 4), Image.LANCZOS)
    r = size * 4 * 0.2
    cx = cy = size * 4 - r * 1.3
    ring = r * 1.3
    # A transparent ring separates the dot from the logo on any taskbar.
    hole = Image.new("L", big.size, 255)
    ImageDraw.Draw(hole).ellipse((cx - ring, cy - ring, cx + ring, cy + ring), fill=0)
    big.putalpha(ImageChops.multiply(big.getchannel("A"), hole))
    ImageDraw.Draw(big).ellipse((cx - r, cy - r, cx + r, cy + r), fill=color)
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
    logo = cutout(Image.open(SRC).convert("RGB"))
    app_sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    with open("packaging/windows/icon.ico", "wb") as f:
        f.write(ico([sized(logo, s) for s in app_sizes]))
    sized(logo, 512).save("packaging/windows/appicon.png", optimize=True)
    sized(logo, 256).save("cmd/wgclient/assets/app.png", optimize=True)
    dots = {"off": "#8fa89a", "on": "#34d399", "busy": "#fbbf24", "err": "#f87171"}
    for name, color in dots.items():
        imgs = [with_dot(sized(logo, s), color) for s in [16, 20, 24, 32, 48]]
        with open(f"cmd/wgclient/assets/tray-{name}.ico", "wb") as f:
            f.write(ico(imgs))


if __name__ == "__main__":
    main()
