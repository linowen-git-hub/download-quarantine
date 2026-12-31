"""產生三個圖示方案（SVG、PNG、ICO）和對照圖。需要 Pillow。重跑結果相同。

    python tools/make_icons.py

SVG 和點陣圖用同一份圖形清單畫，所以兩邊一致。座標系是 1024×1024。
"""
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parent.parent / "assets" / "icon"
SIZE = 1024
ICO_SIZES = [16, 24, 32, 48, 64, 128, 256]
NAVY, BLUE, TEAL = "#14304f", "#1f6fd6", "#0f7c74"
YELLOW, ORANGE, WHITE, INK = "#ffc928", "#f08c00", "#ffffff", "#1b1b1b"


# 圖形：("rect", x0, y0, x1, y1, 圓角, 顏色)、("poly", 點, 顏色)、
# ("circle", cx, cy, r, 顏色)、("line", x0, y0, x1, y1, 寬, 顏色)
def zipper(cx, top, teeth, w, h, color):
    """左右交錯的拉鍊齒。"""
    return [("rect", cx - w if i % 2 == 0 else cx, top + i * h,
             cx if i % 2 == 0 else cx + w, top + (i + 1) * h, 0, color) for i in range(teeth)]


def design_a(small):
    """有拉鍊的壓縮包＋放大鏡。"""
    shapes = [("rect", 96, 96, 800, 928, 96, YELLOW)]
    shapes += (zipper(360, 96, 4, 128, 128, NAVY) if small
               else zipper(360, 96, 6, 96, 88, NAVY))
    shapes += [("line", 748, 748, 920, 920, 208, WHITE),     # 白邊：深色底也看得到握把
               ("circle", 624, 624, 288, WHITE),
               ("line", 748, 748, 920, 920, 144, NAVY),
               ("circle", 624, 624, 256, NAVY),
               ("circle", 624, 624, 160 if small else 176, WHITE)]
    if not small:
        shapes += [("circle", 624, 624, 72, BLUE)]
    return shapes


def design_b(small):
    """盾牌＋中間的拉鍊。"""
    shield = [(96, 160), (512, 48), (928, 160), (896, 584), (744, 816), (512, 976),
              (280, 816), (128, 584)]
    shapes = [("poly", shield, BLUE)]
    shapes += (zipper(512, 112, 4, 144, 120, WHITE) if small
               else zipper(512, 112, 6, 112, 80, WHITE))
    shapes += [("rect", 400, 592, 624, 816, 64, YELLOW)]
    if not small:
        shapes += [("circle", 512, 688, 36, NAVY), ("rect", 494, 688, 530, 764, 0, NAVY)]
    return shapes


def design_c(small):
    """箱子＋黃黑檢疫封條。"""
    shapes = [("rect", 144, 208, 880, 944, 64, TEAL),
              ("rect", 80, 80, 944, 288, 40, TEAL),
              ("rect", 144, 288, 880, 336, 0, NAVY),        # 箱蓋下的陰影
              ("rect", 32, 440, 992, 744, 24, YELLOW)]
    step, width = (320, 160) if small else (192, 96)
    x = 112 if small else 80
    while x + width + 152 <= 992:
        shapes.append(("poly", [(x + 152, 440), (x + 152 + width, 440),
                                (x + width, 744), (x, 744)], INK))
        x += step
    return shapes


DESIGNS = {"a": design_a, "b": design_b, "c": design_c}


def render(shapes):
    image = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    for kind, *v in shapes:
        if kind == "rect":
            draw.rounded_rectangle(v[:4], radius=v[4], fill=v[5])
        elif kind == "poly":
            draw.polygon(v[0], fill=v[1])
        elif kind == "circle":
            cx, cy, r, color = v
            draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=color)
        else:
            x0, y0, x1, y1, w, color = v
            draw.line((x0, y0, x1, y1), fill=color, width=w)
            for x, y in ((x0, y0), (x1, y1)):   # 圓頭
                draw.ellipse((x - w / 2, y - w / 2, x + w / 2, y + w / 2), fill=color)
    return image


def svg(shapes):
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {SIZE} {SIZE}">']
    for kind, *v in shapes:
        if kind == "rect":
            x0, y0, x1, y1, r, color = v
            rx = f' rx="{r}"' if r else ""
            out.append(f'  <rect x="{x0}" y="{y0}" width="{x1 - x0}" height="{y1 - y0}"{rx} fill="{color}"/>')
        elif kind == "poly":
            points = " ".join(f"{x},{y}" for x, y in v[0])
            out.append(f'  <polygon points="{points}" fill="{v[1]}"/>')
        elif kind == "circle":
            out.append(f'  <circle cx="{v[0]}" cy="{v[1]}" r="{v[2]}" fill="{v[3]}"/>')
        else:
            x0, y0, x1, y1, w, color = v
            out.append(f'  <line x1="{x0}" y1="{y0}" x2="{x1}" y2="{y1}" stroke="{color}" '
                       f'stroke-width="{w}" stroke-linecap="round"/>')
    return "\n".join(out + ["</svg>", ""])


def icon(key, size):
    """指定大小的點陣圖。32px 以下用簡化版，細節才不會糊掉。"""
    return render(DESIGNS[key](size <= 32)).resize((size, size), Image.LANCZOS)


def font(size, bold=False):
    for name in (["msjhbd.ttc"] if bold else []) + ["msjh.ttc"]:
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            pass
    return ImageFont.load_default(size)


def compare():
    notes = {"a": "拉鍊壓縮包加放大鏡：先看裡面有什麼",
             "b": "盾牌加拉鍊與鎖：保護",
             "c": "箱子貼黃黑封條：檢疫、先別打開"}
    sizes = [16, 32, 48, 256]
    half, row = 540, 340
    sheet = Image.new("RGB", (half * 2, row * 3), "#f5f5f5")
    draw = ImageDraw.Draw(sheet)
    for i, key in enumerate(DESIGNS):
        top = i * row
        for j, (back, fore) in enumerate((("#f5f5f5", "#202020"), ("#202020", "#f0f0f0"))):
            left = j * half
            draw.rectangle((left, top, left + half - 1, top + row - 1), fill=back)
            x = left + 24
            for size in sizes:
                image = icon(key, size)
                y = top + 16 + (256 - size) // 2
                sheet.paste(image, (x, y), image)
                draw.text((x + size / 2, top + 282), str(size), font=font(14), fill=fore, anchor="ma")
                x += size + 40
            draw.text((left + 24, top + 306), f"{key.upper()}　{notes[key]}",
                      font=font(18, True), fill=fore)
    sheet.save(OUT / "compare.png")


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    OUT.mkdir(parents=True, exist_ok=True)
    for key, design in DESIGNS.items():
        (OUT / f"icon-{key}.svg").write_text(svg(design(False)), encoding="utf-8", newline="\n")
        icon(key, 256).save(OUT / f"icon-{key}-256.png")
        frames = [icon(key, s) for s in ICO_SIZES]
        frames[-1].save(OUT / f"icon-{key}.ico", sizes=[(s, s) for s in ICO_SIZES],
                        append_images=frames[:-1])
    compare()
    print(f"已輸出到 {OUT}")


if __name__ == "__main__":
    main()
