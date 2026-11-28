#!/usr/bin/env python3
"""Generate wol-lite icons: rounded gradient square + power glyph -> ICON.PNG(64), ICON_256.PNG(256), ui/images copies."""
import os
from PIL import Image, ImageDraw

BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
TOP = (16, 185, 129)     # teal
BOT = (23, 68, 133)      # deep blue


def make(size):
    r = size // 6
    # vertical gradient
    grad = Image.new("RGB", (size, size))
    gd = ImageDraw.Draw(grad)
    for y in range(size):
        t = y / (size - 1)
        gd.line([(0, y), (size - 1, y)],
                fill=tuple(int(TOP[i] * (1 - t) + BOT[i] * t) for i in range(3)))
    mask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, size - 1, size - 1], radius=r, fill=255)
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    img.paste(grad, (0, 0), mask)

    d = ImageDraw.Draw(img)
    w = max(3, size // 13)
    m = size // 5
    # power ring with gap at 12 o'clock (PIL angles: 0=east, clockwise, 270=north)
    d.arc([m, m, size - m, size - m], start=300, end=600, fill=(255, 255, 255, 255), width=w)
    # vertical bar through the gap
    bx = size // 2
    d.line([(bx, int(size * 0.16)), (bx, size // 2)], fill=(255, 255, 255, 255), width=w)
    return img


def main():
    big = make(256)
    small = big.resize((64, 64), Image.LANCZOS)
    paths = {
        "ICON.PNG": small,
        "ICON_256.PNG": big,
        os.path.join("app", "ui", "images", "icon_64.png"): small,
        os.path.join("app", "ui", "images", "icon_256.png"): big,
    }
    for rel, im in paths.items():
        p = os.path.normpath(os.path.join(BASE, rel))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        im.save(p)
        print("saved", p)


if __name__ == "__main__":
    main()
