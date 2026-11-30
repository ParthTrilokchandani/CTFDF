"""Build / parse 1.44MB FAT12 floppy images with deleted files and slack space."""
import struct

BPS = 512
TOTAL = 2880
SPF = 9
NFATS = 2
RESERVED = 1
ROOT_ENTRIES = 224
ROOT_START = (RESERVED + NFATS * SPF) * BPS
DATA_START = ROOT_START + ROOT_ENTRIES * 32
NCLUSTERS = TOTAL - DATA_START // BPS


def _dos_dt(dt):
    y, mo, d, h, mi, s = dt
    return (h << 11) | (mi << 5) | (s // 2), ((y - 1980) << 9) | (mo << 5) | d


def _83(name):
    base, _, ext = name.upper().partition('.')
    return base[:8].ljust(8).encode(), ext[:3].ljust(3).encode()


def build_fat12(files, label='EVIDENCE', volid=0x1337C0DE, gap_clusters=None):
    """files: list of dicts {name, data, deleted?, slack?, mtime?(y,m,d,h,mi,s)}."""
    img = bytearray(TOTAL * BPS)
    bs = bytearray(512)
    bs[0:3] = b'\xEB\x3C\x90'
    bs[3:11] = b'MSDOS5.0'
    struct.pack_into('<HBHBHHBHHHII', bs, 11, BPS, 1, RESERVED, NFATS, ROOT_ENTRIES,
                     TOTAL, 0xF0, SPF, 18, 2, 0, 0)
    struct.pack_into('<BBBI11s8s', bs, 36, 0, 0, 0x29, volid,
                     label.upper()[:11].ljust(11).encode(), b'FAT12   ')
    bs[510:512] = b'\x55\xAA'
    img[0:512] = bs

    fat = [0] * (NCLUSTERS + 2)
    fat[0], fat[1] = 0xFF0, 0xFFF
    entries = []
    ln, le = _83(label)
    entries.append(struct.pack('<8s3sBBBHHHHHHHI', ln, le, 0x08, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    nxt = 2
    for i, f in enumerate(files):
        data = f['data']
        n = (len(data) + BPS - 1) // BPS
        start = nxt if n else 0
        for k in range(n):
            c = nxt + k
            fat[c] = 0xFFF if k == n - 1 else c + 1
        blob = bytearray(data)
        if n and f.get('slack'):
            room = n * BPS - len(data)
            blob += f['slack'][:room]
        off = DATA_START + (start - 2) * BPS
        img[off:off + len(blob)] = blob
        if f.get('deleted'):
            for k in range(n):
                fat[nxt + k] = 0
        nxt += n
        if gap_clusters:
            nxt += gap_clusters
        t, d = _dos_dt(f.get('mtime', (2026, 11, 2, 9, 30, 0)))
        nm, ex = _83(f['name'])
        if f.get('deleted'):
            nm = b'\xE5' + nm[1:]
        entries.append(struct.pack('<8s3sBBBHHHHHHHI', nm, ex, 0x20, 0, 0, t, d, d, 0,
                                   t, d, start, len(data)))
    # pack FATs
    fb = bytearray(SPF * BPS)
    for i in range(0, len(fat) - 1, 2):
        a, b = fat[i], fat[i + 1]
        j = i * 3 // 2
        fb[j] = a & 0xFF
        fb[j + 1] = ((a >> 8) & 0x0F) | ((b & 0x0F) << 4)
        fb[j + 2] = (b >> 4) & 0xFF
    for k in range(NFATS):
        o = (RESERVED + k * SPF) * BPS
        img[o:o + len(fb)] = fb
    root = b''.join(entries)
    img[ROOT_START:ROOT_START + len(root)] = root
    return bytes(img)


def list_entries(img):
    out = []
    for i in range(ROOT_ENTRIES):
        e = img[ROOT_START + i * 32:ROOT_START + (i + 1) * 32]
        if e[0] == 0:
            break
        attr = e[11]
        if attr & 0x08:
            continue
        name = e[0:8].rstrip(b' ')
        ext = e[8:11].rstrip(b' ')
        start, size = struct.unpack('<HI', e[26:32])
        deleted = e[0] == 0xE5
        out.append({'name': (b'?' + name[1:] if deleted else name).decode('latin-1') +
                    ('.' + ext.decode() if ext else ''),
                    'deleted': deleted, 'start': start, 'size': size})
    return out


def read_contiguous(img, start, size, slack=False):
    n = (size + BPS - 1) // BPS
    off = DATA_START + (start - 2) * BPS
    if slack:
        return img[off + size:off + n * BPS]
    return img[off:off + size]
