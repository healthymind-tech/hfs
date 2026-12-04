#!/usr/bin/env python3
"""Regenerates the MedWeave brand assets from the official logo sources.

Usage: python3 crates/ui/dev/brand-assets.py <logo-dir> <repo-root>

<logo-dir> holds the brand sources (transparent, 1536x1024 unless noted):

  5.png   icon + "MedWeave" wordmark
  6.webp  the same plus the tagline under the wordmark
  7.png   icon only (480x370)

Needs only Pillow (with WebP). Re-run whenever the official logos change and
commit the outputs.

What it does to the sources:

* The white medical cross inside the "M" is a transparent hole in every
  source, so on the dark theme it showed the page background. It is filled
  white (the hole is the transparent region enclosed by the ribbon, found by
  flood fill from the image border; edge pixels are composited over white).
* Dark-theme variants: "Med" is dark navy (#002a5d) and disappears on the
  dark theme, so its pixels become near-white (#f1f5f9); "Weave" keeps its
  teal (5.3:1 on the dark sidebar); the grey tagline is lightened to
  #b8c2cf (it is 3.3:1 on dark otherwise).
* Everything is cropped to its ink and saved at 1x/2x/3x display heights.

The gradient ribbon does not vectorise cleanly, so there is no traced SVG:
the favicons are PNG + a multi-size ICO.
"""
import json
import sys
from collections import deque
from pathlib import Path

from PIL import Image

SRC = Path(sys.argv[1])
ROOT = Path(sys.argv[2])
UI = ROOT / "crates/ui/assets/brand"
DOCS = ROOT / "docs/images/brand"
UI.mkdir(parents=True, exist_ok=True)
DOCS.mkdir(parents=True, exist_ok=True)

LIGHT_TEXT = (241, 245, 249)  # "Med" on the dark theme (slate-100)
LIGHT_TAGLINE = (184, 194, 207)


def load(name):
    im = Image.open(SRC / name).convert("RGBA")
    # Drop the faint alpha noise around the ink so the crop is tight.
    a = im.getchannel("A").point(lambda v: 0 if v < 8 else v)
    im.putalpha(a)
    return im


def fill_cross(im, x_max=None):
    """Fills transparent holes enclosed by the icon ink (the cross) with white.

    Only columns left of `x_max` (the wordmark start) count, so the counters
    of the letters stay transparent.
    """
    w, h = im.size
    x_max = w if x_max is None else x_max
    a = im.getchannel("A").load()
    outside = bytearray(w * h)
    q = deque()
    for x in range(w):
        q.extend([(x, 0), (x, h - 1)])
    for y in range(h):
        q.extend([(0, y), (w - 1, y)])
    while q:
        x, y = q.popleft()
        i = y * w + x
        if outside[i] or a[x, y] >= 128:
            continue
        outside[i] = 1
        if x > 0:
            q.append((x - 1, y))
        if x < w - 1:
            q.append((x + 1, y))
        if y > 0:
            q.append((x, y - 1))
        if y < h - 1:
            q.append((x, y + 1))
    # Holes: transparent and not reachable from the border. Grow the mask by
    # 2 px so the anti-aliased rim is composited over white too.
    hole = Image.new("L", (w, h), 0)
    hp = hole.load()
    for y in range(h):
        for x in range(w):
            if x < x_max and a[x, y] < 128 and not outside[y * w + x]:
                hp[x, y] = 255
    from PIL import ImageFilter

    hole = hole.filter(ImageFilter.MaxFilter(5))
    white = Image.new("RGBA", (w, h), (255, 255, 255, 255))
    white.alpha_composite(im)
    out = im.copy()
    out.paste(white, (0, 0), hole)
    return out


def dark_variant(im, text_x):
    """Recolours the navy "Med" (and a grey tagline) right of `text_x`."""
    out = im.copy()
    px = out.load()
    w, h = out.size
    for y in range(h):
        for x in range(text_x, w):
            r, g, b, al = px[x, y]
            if al == 0:
                continue
            if b - r > 35 and b > g + 12 and g < 110:  # navy: "Med" (teal has g > 120)
                px[x, y] = (*LIGHT_TEXT, al)
            elif abs(r - g) < 22 and abs(g - b) < 22 and r < 170:  # grey tagline
                px[x, y] = (*LIGHT_TAGLINE, al)
    return out


def crop(im):
    return im.crop(im.getchannel("A").getbbox())


def at_height(im, h):
    w = round(im.width * h / im.height)
    return im.resize((w, h), Image.LANCZOS)


def save(im, path):
    im.save(path, optimize=True)
    print(f"{path.relative_to(ROOT)}  {im.width}x{im.height}  {path.stat().st_size} B")


def text_start(im):
    """First x of the wordmark: the first wide transparent gap after the icon."""
    a = im.getchannel("A")
    cols = [a.crop((x, 0, x + 1, im.height)).getbbox() is not None for x in range(im.width)]
    x = next(i for i, c in enumerate(cols) if c)
    gap = 0
    while x < im.width:
        gap = gap + 1 if not cols[x] else 0
        if gap > 12:
            break
        x += 1
    while x < im.width and not cols[x]:
        x += 1
    return x


# ---- icon ------------------------------------------------------------------
icon = crop(fill_cross(load("7.png")))
# Sidebar rail / topbar: 28 px tall.
for scale in (1, 2, 3):
    suffix = "" if scale == 1 else f"@{scale}x"
    save(at_height(icon, 28 * scale), UI / f"medweave-mark{suffix}.png")


def square(im, size, pad=0.06, bg=None):
    side = max(im.size)
    p = round(side * pad)
    sq = Image.new("RGBA", (side + 2 * p, side + 2 * p), bg or (0, 0, 0, 0))
    sq.alpha_composite(im, ((sq.width - im.width) // 2, (sq.height - im.height) // 2))
    return sq.resize((size, size), Image.LANCZOS)


for size in (16, 32, 48):
    save(square(icon, size, pad=0.02), UI / f"favicon-{size}.png")
ico = square(icon, 256, pad=0.02)
ico.save(UI / "favicon.ico", sizes=[(16, 16), (32, 32), (48, 48)])
print("crates/ui/assets/brand/favicon.ico", (UI / "favicon.ico").stat().st_size, "B")
save(square(icon, 192), UI / "icon-192.png")
save(square(icon, 512), UI / "icon-512.png")
# Apple touch / maskable icons want an opaque background and a safe zone.
save(square(icon, 180, pad=0.14, bg=(255, 255, 255, 255)).convert("RGB"), UI / "apple-touch-icon-180.png")
save(square(icon, 512, pad=0.22, bg=(255, 255, 255, 255)).convert("RGB"), UI / "icon-maskable-512.png")

# ---- horizontal logos ------------------------------------------------------


def horizontal(name):
    raw = load(name)
    x = text_start(raw)
    im = fill_cross(raw, x)
    dark = dark_variant(im, x)
    box = im.getchannel("A").getbbox()
    return im.crop(box), dark.crop(box), x


logo, logo_dark, wx = horizontal("5.png")
# Wordmark alone (no icon): the expanded sidebar sets it beside the icon,
# 16 px tall (1x-3x).
raw = load("5.png")
wm = crop(raw.crop((wx, 0, raw.width, raw.height)))
wm_dark = crop(dark_variant(raw, wx).crop((wx, 0, raw.width, raw.height)))
for scale in (1, 2, 3):
    suffix = "" if scale == 1 else f"@{scale}x"
    save(at_height(wm, 16 * scale), UI / f"medweave-wordmark{suffix}.png")
    save(at_height(wm_dark, 16 * scale), UI / f"medweave-wordmark-dark{suffix}.png")
tag, tag_dark, _ = horizontal("6.webp")

# Console: the sign-in card shows it 40 px tall, the About page 56 px;
# 48/96/144 covers both at 1x-3x.
for scale in (1, 2, 3):
    suffix = "" if scale == 1 else f"@{scale}x"
    save(at_height(logo, 48 * scale), UI / f"medweave-logo{suffix}.png")
    save(at_height(logo_dark, 48 * scale), UI / f"medweave-logo-dark{suffix}.png")
# README: the tagline version, 1040 px wide (shown at 520).
save(tag.resize((1040, round(tag.height * 1040 / tag.width)), Image.LANCZOS), DOCS / "medweave-logo-tagline.png")
save(tag_dark.resize((1040, round(tag.height * 1040 / tag.width)), Image.LANCZOS), DOCS / "medweave-logo-tagline-dark.png")

(UI / "manifest.webmanifest").write_text(json.dumps({
    "name": "MedWeave",
    "short_name": "MedWeave",
    "description": "FHIR Native Healthcare Data Infrastructure",
    "start_url": "/ui",
    "scope": "/ui",
    "display": "standalone",
    "background_color": "#F6F8FC",
    "theme_color": "#2F5BE0",
    "icons": [
        {"src": "/ui/assets/brand/icon-192.png", "sizes": "192x192", "type": "image/png"},
        {"src": "/ui/assets/brand/icon-512.png", "sizes": "512x512", "type": "image/png"},
        {"src": "/ui/assets/brand/icon-maskable-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
    ],
}, indent=2) + "\n")
