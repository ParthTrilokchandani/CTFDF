"""Minimal PNG writer/reader (stdlib only)."""
import math
import struct
import zlib

MAGIC = b'\x89PNG\r\n\x1a\n'
_BPP = {0: 1, 2: 3, 4: 2, 6: 4}


def chunk(ctype, data):
    return (struct.pack('>I', len(data)) + ctype + data +
            struct.pack('>I', zlib.crc32(ctype + data) & 0xffffffff))


def make_png(width, height, rows, color_type=2, text=None, level=9):
    """rows: list of bytes-like objects, one per scanline (no filter byte)."""
    raw = b''.join(b'\x00' + bytes(r) for r in rows)
    ihdr = struct.pack('>IIBBBBB', width, height, 8, color_type, 0, 0, 0)
    out = MAGIC + chunk(b'IHDR', ihdr)
    for k, v in (text or []):
        out += chunk(b'tEXt', k.encode('latin-1') + b'\x00' + v.encode('latin-1'))
    out += chunk(b'IDAT', zlib.compress(raw, level))
    out += chunk(b'IEND', b'')
    return out


def iter_chunks(data):
    pos = 8
    while pos + 8 <= len(data):
        ln, = struct.unpack('>I', data[pos:pos + 4])
        ctype = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + ln]
        crc, = struct.unpack('>I', data[pos + 8 + ln:pos + 12 + ln])
        yield ctype, body, crc, pos
        pos += 12 + ln
        if ctype == b'IEND':
            break


def decode_png(data, force_size=None):
    """Return (width, height, color_type, rows[list of bytearray])."""
    w = h = ct = None
    idat = b''
    for ctype, body, _crc, _pos in iter_chunks(data):
        if ctype == b'IHDR':
            w, h, bd, ct, _cm, _fm, il = struct.unpack('>IIBBBBB', body)
            if bd != 8 or il != 0:
                raise ValueError('unsupported PNG')
        elif ctype == b'IDAT':
            idat += body
    if force_size:
        w, h = force_size
    bpp = _BPP[ct]
    stride = w * bpp
    raw = zlib.decompressobj().decompress(idat)
    rows = []
    prev = bytearray(stride)
    pos = 0
    for _ in range(h):
        if pos + 1 + stride > len(raw):
            break
        f = raw[pos]
        line = bytearray(raw[pos + 1:pos + 1 + stride])
        pos += 1 + stride
        if f == 1:
            for i in range(bpp, stride):
                line[i] = (line[i] + line[i - bpp]) & 255
        elif f == 2:
            for i in range(stride):
                line[i] = (line[i] + prev[i]) & 255
        elif f == 3:
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                line[i] = (line[i] + ((a + prev[i]) >> 1)) & 255
        elif f == 4:
            for i in range(stride):
                a = line[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                line[i] = (line[i] + pr) & 255
        rows.append(line)
        prev = line
    return w, len(rows), ct, rows


def to_gray_bitmap(w, ct, rows, threshold=128, channel=None):
    """Convert decoded rows to a 0/1 bitmap (bright = 1)."""
    bpp = _BPP[ct]
    out = []
    for r in rows:
        line = []
        for x in range(w):
            px = r[x * bpp:(x + 1) * bpp]
            if channel is not None:
                v = px[channel]
            elif bpp >= 3:
                v = (px[0] + px[1] + px[2]) // 3
            else:
                v = px[0]
            line.append(1 if v >= threshold else 0)
        out.append(line)
    return out


# ---------------------------------------------------------------- helpers
def canvas(w, h, color):
    return [[list(color) for _ in range(w)] for _ in range(h)]


def blit(cv, bitmap, x0, y0, color):
    for y, row in enumerate(bitmap):
        for x, v in enumerate(row):
            if v:
                cv[y0 + y][x0 + x] = list(color)


def canvas_rows(cv):
    return [bytes(c for px in row for c in px) for row in cv]


def plasma(w, h, rng, base=(40, 90, 160)):
    """Smooth, natural-looking procedural RGB image."""
    p = [rng.uniform(0, 6.28) for _ in range(6)]
    f = [rng.uniform(0.008, 0.03) for _ in range(6)]
    cv = []
    for y in range(h):
        row = []
        for x in range(w):
            v1 = math.sin(x * f[0] + p[0]) + math.sin(y * f[1] + p[1])
            v2 = math.sin((x + y) * f[2] + p[2]) + math.sin(math.hypot(x - w / 2, y - h / 2) * f[3] + p[3])
            v3 = math.sin(x * f[4] - y * f[5] + p[4])
            r = int(max(0, min(255, base[0] + 60 * v1 + 30 * v3 + rng.randint(-6, 6))))
            g = int(max(0, min(255, base[1] + 50 * v2 + 20 * v1 + rng.randint(-6, 6))))
            b = int(max(0, min(255, base[2] + 45 * v3 + 35 * v2 + rng.randint(-6, 6))))
            row.append([r, g, b])
        cv.append(row)
    return cv


def text_card(lines, fg=(235, 235, 235), bg=(18, 20, 28), margin=20, gap=12):
    """lines: list of (text, scale). Returns (png_bytes, positions[(x,y,scale)])."""
    from .font import render, text_width
    width = max(text_width(t, s) for t, s in lines) + 2 * margin
    height = sum(7 * s for _, s in lines) + gap * (len(lines) - 1) + 2 * margin
    cv = canvas(width, height, bg)
    pos = []
    y = margin
    for t, s in lines:
        blit(cv, render(t, s), margin, y, fg)
        pos.append((margin, y, s))
        y += 7 * s + gap
    return make_png(width, height, canvas_rows(cv)), pos
