"""Draw Seal's app icon and write it in every format the platforms need.

Run from the project root after changing the design:

    python packaging/make_icons.py

Writes:
    src/seal/assets/icon.png    window icon (Linux, macOS when run from source)
    src/seal/assets/icon.ico    window and .exe icon (Windows)
    packaging/icons/Seal.icns   app bundle icon (macOS)
    packaging/icons/seal.png    1024 px master (Linux desktop entry, store pages)
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
SIZE = 1024
SCALE = 4  # draw at 4x and downsample for smooth edges

TOP = (52, 120, 246)  # gradient, top
BOTTOM = (24, 62, 168)  # gradient, bottom
WHITE = (255, 255, 255)


def draw(size: int = SIZE) -> Image.Image:
    s = size * SCALE

    def px(v: float) -> int:
        return round(v * s / 1024)

    # Rounded-square background with a vertical gradient (macOS-style proportions:
    # ~10% margin, corner radius ~22% of the tile).
    gradient = Image.new("RGB", (1, s))
    for y in range(s):
        t = y / (s - 1)
        gradient.putpixel(
            (0, y), tuple(round(a + (b - a) * t) for a, b in zip(TOP, BOTTOM, strict=True))
        )
    gradient = gradient.resize((s, s))
    mask = Image.new("L", (s, s), 0)
    ImageDraw.Draw(mask).rounded_rectangle(
        (px(100), px(100), px(924), px(924)), radius=px(185), fill=255
    )
    icon = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    icon.paste(gradient, (0, 0), mask)

    d = ImageDraw.Draw(icon)
    # Padlock shackle: a thick arc, drawn as an outer rounded shape minus the inner one.
    # Both extend below the body top so their rounded bottom corners stay hidden.
    d.rounded_rectangle((px(352), px(230), px(672), px(760)), radius=px(160), fill=WHITE)
    d.rounded_rectangle((px(420), px(298), px(604), px(760)), radius=px(92), fill=(0, 0, 0, 0))
    # Restore the gradient inside the shackle opening (it was cleared above).
    inner = Image.new("L", (s, s), 0)
    ImageDraw.Draw(inner).rounded_rectangle(
        (px(420), px(298), px(604), px(760)), radius=px(92), fill=255
    )
    icon.paste(gradient, (0, 0), inner)

    # Lock body.
    d.rounded_rectangle((px(282), px(470), px(742), px(800)), radius=px(64), fill=WHITE)

    # Keyhole in the background colour sampled at its height.
    key_color = gradient.getpixel((0, px(640)))
    d.ellipse((px(470), px(570), px(554), px(654)), fill=key_color)
    d.polygon(
        [(px(486), px(630)), (px(538), px(630)), (px(552), px(722)), (px(472), px(722))],
        fill=key_color,
    )

    return icon.resize((size, size), Image.Resampling.LANCZOS)


def main() -> None:
    master = draw()
    assets = ROOT / "src" / "seal" / "assets"
    icons = ROOT / "packaging" / "icons"
    assets.mkdir(parents=True, exist_ok=True)
    icons.mkdir(parents=True, exist_ok=True)

    master.save(icons / "seal.png")
    master.resize((256, 256), Image.Resampling.LANCZOS).save(assets / "icon.png")
    master.save(
        assets / "icon.ico",
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    master.save(icons / "Seal.icns")
    for path in (icons / "seal.png", assets / "icon.png", assets / "icon.ico", icons / "Seal.icns"):
        print(f"wrote {path.relative_to(ROOT)} ({path.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
