# make_icon.py — генерирует kin1.ico (16..256, 32-bit BGRA, multi-size ICO)
# Новогодняя буква K: тёмный ледяной сквиркл, градиент лайм→циан, снежные
# шапки, колпак Санты с помпоном, золотая звезда и снежинки.
# Векторный рендер через PyQt6 (без Pillow и без системных шрифтов).

import math
import os
import random
import struct
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt6.QtCore import QPointF, QRectF, Qt
from PyQt6.QtGui import (QBrush, QColor, QGuiApplication, QImage, QLinearGradient,
                         QPainter, QPainterPath, QPen, QRadialGradient)


def _c(hexcolor, alpha=1.0):
    c = QColor(hexcolor)
    c.setAlphaF(max(0.0, min(1.0, float(alpha))))
    return c


def _blob(p, cx, cy, radius, hexcolor, alpha):
    g = QRadialGradient(QPointF(cx, cy), radius)
    g.setColorAt(0.0, _c(hexcolor, alpha))
    g.setColorAt(0.45, _c(hexcolor, alpha * 0.42))
    g.setColorAt(1.0, _c(hexcolor, 0.0))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QBrush(g))
    p.drawEllipse(QPointF(cx, cy), radius, radius)


def _round_pen(gradient_or_color, width):
    pen = QPen(QBrush(gradient_or_color) if isinstance(gradient_or_color, QLinearGradient)
               else QColor(gradient_or_color), width)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    return pen


def _star_path(cx, cy, r, inner=0.24):
    path = QPainterPath()
    for i in range(8):
        ang = math.radians(-90.0 + i * 45.0)
        rr = r if i % 2 == 0 else r * inner
        pt = QPointF(cx + math.cos(ang) * rr, cy + math.sin(ang) * rr)
        if i == 0:
            path.moveTo(pt)
        else:
            path.lineTo(pt)
    path.closeSubpath()
    return path


def _star(p, cx, cy, r, alpha=1.0):
    if r <= 1.0:
        return
    _blob(p, cx, cy, r * 2.5, "#ffd166", 0.20 * alpha)
    g = QLinearGradient(cx - r, cy - r, cx + r, cy + r)
    g.setColorAt(0.0, _c("#fff8cf", alpha))
    g.setColorAt(0.55, _c("#ffe29a", alpha))
    g.setColorAt(1.0, _c("#ffb347", alpha))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QBrush(g))
    p.drawPath(_star_path(cx, cy, r))


def _snowflake(p, cx, cy, r, alpha, width):
    if r <= 1.0:
        return
    col = _c("#eef8ff", alpha)
    pen = QPen(col, width)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    p.setPen(pen)
    for k in range(6):
        ang = math.radians(k * 60.0)
        dx, dy = math.cos(ang), math.sin(ang)
        p.drawLine(QPointF(cx, cy), QPointF(cx + dx * r, cy + dy * r))
        bx, by = cx + dx * r * 0.62, cy + dy * r * 0.62
        for s in (-1, 1):
            ba = ang + s * math.radians(52.0)
            p.drawLine(QPointF(bx, by), QPointF(bx + math.cos(ba) * r * 0.30,
                                                by + math.sin(ba) * r * 0.30))


def _snow_patch(p, cx, cy, rx, ry, rot):
    """Снежная шапка на конце штриха буквы K."""
    p.save()
    p.translate(cx, cy)
    p.rotate(rot)
    g = QLinearGradient(0, -ry, 0, ry)
    g.setColorAt(0.0, QColor("#ffffff"))
    g.setColorAt(0.55, QColor("#f2fbff"))
    g.setColorAt(1.0, QColor("#c9e4ff"))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QBrush(g))
    p.drawRoundedRect(QRectF(-rx, -ry, rx * 2, ry * 2), ry, ry)
    # маленькие снежные бугорки сверху
    for bx, br in ((-rx * 0.35, ry * 0.62), (rx * 0.05, ry * 0.78), (rx * 0.42, ry * 0.55)):
        p.setBrush(QColor("#ffffff"))
        p.drawEllipse(QPointF(bx, -ry * 0.35), br, br)
    p.restore()


def _santa_hat(p, detail):
    """Красный колпак с белой опушкой и помпоном, надет на верх буквы K."""
    p.save()
    p.translate(332, 262)
    p.rotate(-7.0)

    # мягкая тень под опушкой
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(QColor(2, 8, 20, 70))
    p.drawRoundedRect(QRectF(-146, 16, 300, 88), 44, 44)

    # красный конус колпака (загнут вправо)
    cone = QPainterPath()
    cone.moveTo(-136, 30)
    cone.cubicTo(-132, -72, -30, -156, 92, -150)
    cone.cubicTo(148, -147, 186, -120, 202, -82)
    cone.cubicTo(150, -98, 98, -58, 122, 24)
    cone.closeSubpath()
    cg = QLinearGradient(-120, -150, 150, 60)
    cg.setColorAt(0.0, QColor("#ff6a78"))
    cg.setColorAt(0.42, QColor("#ef2547"))
    cg.setColorAt(1.0, QColor("#a80f2c"))
    p.setBrush(QBrush(cg))
    p.drawPath(cone)
    # складка ткани
    fold = QPainterPath()
    fold.moveTo(-70, -84)
    fold.cubicTo(-10, -112, 55, -112, 118, -122)
    fold.cubicTo(60, -86, 10, -70, -28, -44)
    p.setBrush(_c("#8f0c26", 0.35))
    p.setPen(Qt.PenStyle.NoPen)
    p.drawPath(fold)

    # помпон
    if detail >= 24:
        _blob(p, 212, -84, 74, "#8fb8ff", 0.28)
    pg = QRadialGradient(QPointF(202, -98), 56)
    pg.setColorAt(0.0, QColor("#ffffff"))
    pg.setColorAt(0.6, QColor("#f1f8ff"))
    pg.setColorAt(1.0, QColor("#c3d9f5"))
    p.setBrush(QBrush(pg))
    p.drawEllipse(QPointF(212, -84), 44, 44)

    # белая опушка
    bg = QLinearGradient(0, 0, 0, 82)
    bg.setColorAt(0.0, QColor("#ffffff"))
    bg.setColorAt(0.55, QColor("#f4faff"))
    bg.setColorAt(1.0, QColor("#cfe2fb"))
    p.setBrush(QBrush(bg))
    p.drawRoundedRect(QRectF(-152, 0, 304, 82), 41, 41)
    # лёгкий блик на опушке
    p.setPen(QPen(QColor(255, 255, 255, 210), 5))
    p.drawLine(QPointF(-112, 16), QPointF(80, 16))
    # пушистые бугорки по краю
    for bx2, by2, br2 in ((-134, 60, 21), (-86, 76, 18), (-26, 80, 17),
                          (42, 79, 18), (100, 72, 19), (134, 58, 20)):
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(QColor("#f7fbff"))
        p.drawEllipse(QPointF(bx2, by2), br2, br2)
    p.restore()


def _draw_icon(p, detail):
    """Рисует иконку в координатах 1024×1024. detail — итоговый размер в px."""
    # внешнее свечение
    _blob(p, 512, 520, 640, "#35e0ff", 0.10)
    _blob(p, 430, 560, 560, "#c8ff3d", 0.06)

    tile = QPainterPath()
    tile.addRoundedRect(QRectF(52, 52, 920, 920), 230, 230)
    # тёмный ореол и основа
    p.setPen(QPen(QColor(2, 6, 14, 180), 24))
    p.setBrush(QColor("#050b16"))
    p.drawPath(tile)

    p.save()
    p.setClipPath(tile)
    bg = QLinearGradient(140, 60, 900, 990)
    bg.setColorAt(0.0, QColor("#173662"))
    bg.setColorAt(0.42, QColor("#0a1a36"))
    bg.setColorAt(1.0, QColor("#030812"))
    p.fillRect(QRectF(0, 0, 1024, 1024), QBrush(bg))
    # северное сияние внутри плитки
    _blob(p, 240, 160, 590, "#2f7dff", 0.30)
    _blob(p, 840, 230, 470, "#6a4bff", 0.25)
    _blob(p, 130, 850, 530, "#8dff3d", 0.10)

    # звёздная пыль
    rnd = random.Random(2027)
    p.setPen(Qt.PenStyle.NoPen)
    for _ in range(30):
        x = rnd.uniform(92, 932)
        y = rnd.uniform(92, 740)
        r = rnd.uniform(1.5, 3.8)
        a = rnd.uniform(0.16, 0.52)
        p.setBrush(_c("#eaf6ff", a))
        p.drawEllipse(QPointF(x, y), r, r)

    # дальний сугроб
    drift = QPainterPath()
    drift.moveTo(0, 935)
    drift.cubicTo(240, 872, 430, 962, 650, 918)
    drift.cubicTo(810, 884, 930, 900, 1024, 872)
    drift.lineTo(1024, 1024)
    drift.lineTo(0, 1024)
    drift.closeSubpath()
    dg = QLinearGradient(0, 870, 0, 1024)
    dg.setColorAt(0.0, QColor("#84b6ea"))
    dg.setColorAt(1.0, QColor("#3f76b5"))
    p.setBrush(QBrush(dg))
    p.drawPath(drift)

    # ближний снег
    front = QPainterPath()
    front.moveTo(0, 982)
    front.cubicTo(220, 930, 470, 994, 700, 952)
    front.cubicTo(840, 926, 950, 944, 1024, 920)
    front.lineTo(1024, 1024)
    front.lineTo(0, 1024)
    front.closeSubpath()
    fg = QLinearGradient(0, 920, 0, 1024)
    fg.setColorAt(0.0, QColor("#f4fbff"))
    fg.setColorAt(0.55, QColor("#dcefff"))
    fg.setColorAt(1.0, QColor("#a9d2fb"))
    p.setBrush(QBrush(fg))
    p.drawPath(front)
    p.restore()

    # ---------- буква K ----------
    stem = (QPointF(326, 344), QPointF(326, 792))
    arm_up = (QPointF(408, 560), QPointF(694, 318))
    arm_dn = (QPointF(408, 560), QPointF(716, 790))
    strokes = (stem, arm_up, arm_dn)

    # свечение вокруг буквы
    for gw, ga in ((222, 0.055), (176, 0.085)):
        p.setPen(_round_pen(QColor(190, 255, 92, int(255 * ga)), gw))
        for a, b in strokes:
            p.drawLine(a, b)

    # основной градиентный штрих
    kg = QLinearGradient(250, 300, 770, 820)
    kg.setColorAt(0.0, QColor("#f0ffbf"))
    kg.setColorAt(0.30, QColor("#c8ff3d"))
    kg.setColorAt(0.68, QColor("#6ff2c2"))
    kg.setColorAt(1.0, QColor("#35e0ff"))
    p.setPen(_round_pen(kg, 126))
    for a, b in strokes:
        p.drawLine(a, b)

    # лёдный блик по верхней кромке штрихов
    if detail >= 32:
        hg = QLinearGradient(260, 280, 720, 800)
        hg.setColorAt(0.0, QColor(255, 255, 255, 165))
        hg.setColorAt(0.5, QColor(255, 255, 255, 70))
        hg.setColorAt(1.0, QColor(255, 255, 255, 20))
        p.setPen(_round_pen(hg, 22))
        for a, b in strokes:
            p.drawLine(QPointF(a.x() - 14, a.y() - 16), QPointF(b.x() - 14, b.y() - 16))

    # снежные шапки на концах лучей
    _snow_patch(p, 692, 320, 80, 25, -42.0)
    _snow_patch(p, 714, 788, 86, 26, 37.0)
    # снег на верхушке стойки (под колпаком)
    _snow_patch(p, 326, 350, 72, 23, 0.0)

    # колпак Санты
    _santa_hat(p, detail)

    # золотая звезда и снежинки
    if detail >= 24:
        _star(p, 830, 330, 64)
    if detail >= 48:
        _star(p, 862, 448, 28, 0.95)
        _star(p, 182, 250, 20, 0.85)
    if detail >= 48:
        _snowflake(p, 828, 652, 46, 0.62, 8.0)
        _snowflake(p, 184, 468, 38, 0.50, 7.0)
    elif detail >= 32:
        _snowflake(p, 824, 640, 38, 0.55, 7.0)

    # градиентная рамка по краю плитки
    ring = QLinearGradient(60, 60, 964, 964)
    ring.setColorAt(0.0, QColor("#e6ff9a"))
    ring.setColorAt(0.34, QColor("#c8ff3d"))
    ring.setColorAt(0.68, QColor("#35e0ff"))
    ring.setColorAt(1.0, QColor("#7c7cff"))
    p.setPen(QPen(QBrush(ring), 15))
    p.setBrush(Qt.BrushStyle.NoBrush)
    p.drawRoundedRect(QRectF(61.5, 61.5, 901, 901), 221, 221)
    # внутренняя тонкая подсветка
    p.setPen(QPen(QColor(255, 255, 255, 42), 4))
    p.drawRoundedRect(QRectF(80, 80, 864, 864), 204, 204)


def render(size, ss=None):
    """RGBA top-down буфер size*size*4 (straight alpha)."""
    if ss is None:
        ss = 4 if size <= 64 else (3 if size <= 128 else 2)
    big = size * ss
    img = QImage(big, big, QImage.Format.Format_ARGB32_Premultiplied)
    img.fill(Qt.GlobalColor.transparent)
    p = QPainter(img)
    p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    p.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
    p.scale(big / 1024.0, big / 1024.0)
    _draw_icon(p, size)
    p.end()
    if ss > 1:
        img = img.scaled(size, size, Qt.AspectRatioMode.IgnoreAspectRatio,
                         Qt.TransformationMode.SmoothTransformation)
    out = img.convertToFormat(QImage.Format.Format_RGBA8888)
    bits = out.constBits()
    bits.setsize(out.sizeInBytes())
    raw = bytes(bits)
    bpl = out.bytesPerLine()
    rgba = bytearray()
    for y in range(size):
        rgba += raw[y * bpl:y * bpl + size * 4]
    return bytes(rgba)


def to_bmp_blob(size, rgba):
    """BITMAPINFOHEADER + BGRA bottom-up + AND mask (нули)."""
    bgra = bytearray(size * size * 4)
    for y in range(size):
        src_row = y * size * 4
        dst_row = (size - 1 - y) * size * 4
        for x in range(size):
            si = src_row + x * 4
            di = dst_row + x * 4
            bgra[di] = rgba[si + 2]      # B
            bgra[di + 1] = rgba[si + 1]  # G
            bgra[di + 2] = rgba[si]      # R
            bgra[di + 3] = rgba[si + 3]  # A

    row_bytes = ((size + 31) // 32) * 4
    mask = bytes(row_bytes * size)

    bih = struct.pack(
        "<IiiHHIIiiII",
        40,            # biSize
        size,          # biWidth
        size * 2,      # biHeight (XOR + AND)
        1,             # biPlanes
        32,            # biBitCount
        0,             # biCompression
        len(bgra) + len(mask),
        0, 0, 0, 0,
    )
    return bih + bytes(bgra) + mask


def write_ico(path, sizes=(16, 24, 32, 48, 64, 128, 256)):
    blobs = []
    for s in sizes:
        blobs.append((s, to_bmp_blob(s, render(s))))

    n = len(blobs)
    header = struct.pack("<HHH", 0, 1, n)
    entries = bytearray()
    data = bytearray()
    offset = 6 + 16 * n

    for s, blob in blobs:
        w = 0 if s >= 256 else s
        h = 0 if s >= 256 else s
        entries += struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(blob), offset)
        data += blob
        offset += len(blob)

    with open(path, "wb") as f:
        f.write(header)
        f.write(entries)
        f.write(data)


def main():
    app = QGuiApplication.instance() or QGuiApplication(sys.argv[:1])
    out = "kin1.ico"
    if len(sys.argv) > 1:
        out = sys.argv[1]
    write_ico(out)
    print(f"[kin1] icon generated: {out}")


if __name__ == "__main__":
    main()
