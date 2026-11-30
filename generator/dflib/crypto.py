"""ZipCrypto (traditional PKWARE) zip writer and RC4 (stdlib only)."""
import struct
import zlib

_T = []
for _n in range(256):
    _c = _n
    for _ in range(8):
        _c = (_c >> 1) ^ 0xEDB88320 if _c & 1 else _c >> 1
    _T.append(_c)


def _crc(c, b):
    return _T[(c ^ b) & 0xFF] ^ (c >> 8)


class ZipCrypto:
    def __init__(self, pwd):
        self.k = [0x12345678, 0x23456789, 0x34567890]
        for b in pwd:
            self.update(b)

    def update(self, b):
        k = self.k
        k[0] = _crc(k[0], b)
        k[1] = ((k[1] + (k[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        k[2] = _crc(k[2], (k[1] >> 24) & 0xFF)

    def encrypt(self, data):
        out = bytearray()
        for p in data:
            t = (self.k[2] | 2) & 0xFFFF
            out.append(p ^ (((t * (t ^ 1)) >> 8) & 0xFF))
            self.update(p)
        return bytes(out)


def raw_deflate(data):
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    return co.compress(data) + co.flush()


def build_zip(entries, password=None, rng=None, dt=(2026, 10, 21, 14, 2, 10)):
    """entries: list of (name, data, method) with method 0=stored, 8=deflate."""
    y, mo, d, h, mi, s = dt
    dtime = (h << 11) | (mi << 5) | (s // 2)
    ddate = ((y - 1980) << 9) | (mo << 5) | d
    local, central = b'', b''
    for name, data, method in entries:
        nb = name.encode()
        crc = zlib.crc32(data) & 0xFFFFFFFF
        comp = data if method == 0 else raw_deflate(data)
        flags = 0
        if password:
            flags = 1
            hdr = bytes(rng.getrandbits(8) for _ in range(11)) + bytes([crc >> 24])
            comp = ZipCrypto(password.encode()).encrypt(hdr + comp)
        off = len(local)
        local += struct.pack('<IHHHHHIIIHH', 0x04034b50, 20, flags, method, dtime, ddate,
                             crc, len(comp), len(data), len(nb), 0) + nb + comp
        central += struct.pack('<IHHHHHHIIIHHHHHII', 0x02014b50, 20, 20, flags, method, dtime,
                               ddate, crc, len(comp), len(data), len(nb), 0, 0, 0, 0, 0x20,
                               off) + nb
    eocd = struct.pack('<IHHHHIIH', 0x06054b50, 0, 0, len(entries), len(entries),
                       len(central), len(local), 0)
    return local + central + eocd


def rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 255
        S[i], S[j] = S[j], S[i]
    out = bytearray()
    i = j = 0
    for b in data:
        i = (i + 1) & 255
        j = (j + S[i]) & 255
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 255])
    return bytes(out)
