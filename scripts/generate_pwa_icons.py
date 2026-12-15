"""Generate the PWA icon set for Scan WiFi JoshBen."""

from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw

OUT_DIR = Path(__file__).resolve().parents[1] / "frontend" / "public" / "icons"
SIZE = 1024


def render(*, full_bleed: bool) -> Image.Image:
    image = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    background = "#0c1520"
    border = "#25384f"
    accent = "#5b9dff"

    if full_bleed:
        draw.rectangle((0, 0, SIZE, SIZE), fill=background)
    else:
        margin = 48
        draw.rounded_rectangle(
            (margin, margin, SIZE - margin, SIZE - margin),
            radius=210,
            fill=background,
            outline=border,
            width=18,
        )

    cx = cy = SIZE // 2
    for radius, width, alpha in ((345, 34, 104), (224, 32, 164), (108, 28, 236)):
        draw.ellipse(
            (cx - radius, cy - radius, cx + radius, cy + radius),
            outline=(91, 157, 255, alpha),
            width=width,
        )

    angle = math.radians(-42)
    end_x = cx + int(278 * math.cos(angle))
    end_y = cy + int(278 * math.sin(angle))
    draw.line((cx, cy, end_x, end_y), fill=accent, width=40)
    draw.ellipse((end_x - 24, end_y - 24, end_x + 24, end_y + 24), fill=accent)
    draw.ellipse((cx - 72, cy - 72, cx + 72, cy + 72), fill=accent)
    draw.ellipse((cx - 34, cy - 34, cx + 34, cy + 34), fill=background)
    return image


def save(image: Image.Image, path: Path, size: int) -> None:
    resized = image.resize((size, size), Image.Resampling.LANCZOS)
    resized.save(path, format="PNG", optimize=True)
    print(f"Generado {path.name} ({size}x{size})")


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rounded = render(full_bleed=False)
    bleed = render(full_bleed=True)
    save(rounded, OUT_DIR / "icon-192.png", 192)
    save(rounded, OUT_DIR / "icon-512.png", 512)
    save(bleed, OUT_DIR / "icon-maskable-192.png", 192)
    save(bleed, OUT_DIR / "icon-maskable-512.png", 512)
    save(bleed, OUT_DIR / "apple-touch-icon.png", 180)


if __name__ == "__main__":
    main()
