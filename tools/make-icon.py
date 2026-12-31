#!/usr/bin/env python3
"""Generate ARJO Vault icons programmatically: flat 2D vault door,
ARJO red-dominant with glossy black and gold. No white anywhere."""
import math
import os
from PIL import Image, ImageDraw

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

RED_DARK = (122, 8, 26, 255)
RED = (200, 16, 46, 255)
RED_BRIGHT = (232, 50, 74, 255)
BLACK = (13, 13, 15, 255)
BLACK_SOFT = (28, 24, 28, 255)
GOLD = (212, 160, 23, 255)
GOLD_BRIGHT = (240, 192, 64, 255)
GOLD_DARK = (138, 102, 8, 255)


def draw_icon(size):
    s = size * 4  # supersample, then downscale for clean edges
    img = Image.new("RGBA", (s, s), RED_DARK)
    d = ImageDraw.Draw(img)
    # Red field with a darker diagonal band (flat shapes only).
    d.rectangle([0, 0, s, s], fill=RED)
    d.polygon([(0, s), (s, int(s * 0.35)), (s, s)], fill=RED_DARK)
    d.polygon([(0, 0), (int(s * 0.55), 0), (0, int(s * 0.45))], fill=RED_BRIGHT)

    cx = cy = s // 2
    # Vault door: black disc, gold ring, inner black disc.
    r_outer = int(s * 0.40)
    d.ellipse([cx - r_outer, cy - r_outer, cx + r_outer, cy + r_outer], fill=BLACK)
    r_gold = int(s * 0.365)
    d.ellipse([cx - r_gold, cy - r_gold, cx + r_gold, cy + r_gold], fill=GOLD)
    r_inner = int(s * 0.325)
    d.ellipse([cx - r_inner, cy - r_inner, cx + r_inner, cy + r_inner], fill=BLACK_SOFT)

    # Bolts around the ring.
    for i in range(8):
        ang = math.radians(i * 45 + 22.5)
        bx = cx + int(math.cos(ang) * s * 0.345)
        by = cy + int(math.sin(ang) * s * 0.345)
        br = int(s * 0.022)
        d.ellipse([bx - br, by - br, bx + br, by + br], fill=GOLD_DARK)

    # Spoked handle wheel.
    r_wheel = int(s * 0.20)
    wheel_w = max(4, int(s * 0.035))
    d.ellipse([cx - r_wheel, cy - r_wheel, cx + r_wheel, cy + r_wheel],
              outline=GOLD, width=wheel_w)
    for i in range(4):
        ang = math.radians(i * 90 + 45)
        x2 = cx + int(math.cos(ang) * r_wheel)
        y2 = cy + int(math.sin(ang) * r_wheel)
        d.line([cx, cy, x2, y2], fill=GOLD, width=wheel_w)
        kr = int(s * 0.038)
        d.ellipse([x2 - kr, y2 - kr, x2 + kr, y2 + kr], fill=GOLD_BRIGHT)

    # Red hub with gold keyhole.
    r_hub = int(s * 0.105)
    d.ellipse([cx - r_hub, cy - r_hub, cx + r_hub, cy + r_hub], fill=RED)
    d.ellipse([cx - r_hub, cy - r_hub, cx + r_hub, cy + r_hub], outline=GOLD_BRIGHT,
              width=max(3, int(s * 0.012)))
    kr = int(s * 0.034)
    d.ellipse([cx - kr, cy - int(s * 0.055), cx + kr, cy + int(s * 0.013)], fill=GOLD_BRIGHT)
    d.polygon([(cx - int(s * 0.020), cy), (cx + int(s * 0.020), cy),
               (cx + int(s * 0.032), cy + int(s * 0.065)),
               (cx - int(s * 0.032), cy + int(s * 0.065))], fill=GOLD_BRIGHT)

    return img.resize((size, size), Image.LANCZOS)


def main():
    for size, name in [(1024, "icon-1024.png"), (512, "icon-512.png"), (192, "icon-192.png")]:
        icon = draw_icon(size)
        # Hard rule: no white / near-white pixels anywhere.
        pixels = list(icon.convert("RGBA").getdata())
        near_white = [p for p in pixels if p[0] > 240 and p[1] > 240 and p[2] > 240]
        assert not near_white, f"{name} contains near-white pixels: {near_white[:3]}"
        icon.save(os.path.join(ROOT, name))
        print(f"{name}: {size}x{size}, near-white pixels = 0")


if __name__ == "__main__":
    main()
