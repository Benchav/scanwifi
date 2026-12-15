"""Generate the multi-resolution Windows application icon."""

from __future__ import annotations

import math
from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent / "scanwifi.ico"
SIZE = 1024


def render() -> Image.Image:
    image = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)

    margin = 48
    draw.rounded_rectangle(
        (margin, margin, SIZE - margin, SIZE - margin),
        radius=210,
        fill="#0c1520",
        outline="#25384f",
        width=18,
    )

    cx = cy = SIZE // 2
    accent = "#5b9dff"
    for radius, width, alpha in ((360, 34, 92), (232, 32, 150), (110, 28, 220)):
        color = (91, 157, 255, alpha)
        draw.ellipse(
            (cx - radius, cy - radius, cx + radius, cy + radius),
            outline=color,
            width=width,
        )

    # Radar sweep line
    end_x = cx + int(290 * math.cos(math.radians(-42)))
    end_y = cy + int(290 * math.sin(math.radians(-42)))
    draw.line((cx, cy, end_x, end_y), fill=accent, width=42)
    draw.ellipse((end_x - 26, end_y - 26, end_x + 26, end_y + 26), fill=accent)

    draw.ellipse((cx - 72, cy - 72, cx + 72, cy + 72), fill=accent)
    draw.ellipse((cx - 34, cy - 34, cx + 34, cy + 34), fill="#0c1520")
    return image


def main() -> None:
    image = render()
    sizes = [(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (24, 24), (16, 16)]
    image.save(OUT, format="ICO", sizes=sizes)
    print(f"Icono generado: {OUT}")


if __name__ == "__main__":
    main()
