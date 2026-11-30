import base64
import bz2
import gzip
import io
import lzma
import math
import re
import tarfile
import urllib.parse
import zipfile

from dflib import png
from dflib.core import Challenge, find_flags, flag_regex
from dflib.font import ocr


# =====================================================================  01
class MetaMorph(Challenge):
    num, key, title, level, points = 1, 'meta_morph', 'Meta Morph', 'Easy', 100
    words = 'm3t4d4t4_n3v3r_l13s'
    files = ['sunset.png']
    story = """
    A journalist posted this harmless holiday photo of a sunset. Our
    source says the photographer always "signs" their pictures with a
    secret before sharing them. The pixels look innocent... but a photo
    is more than just pixels.
    """
    tools = [('exiftool', 'dump all PNG metadata (tEXt chunks)'),
             ('strings', 'quickly list printable text inside the file'),
             ('base64 / CyberChef', 'decode the Base64 encoded value')]
    hints = ['Images carry information *about* themselves.',
             'Look at the metadata fields - one of them is not human readable.',
             'The "Comment" field is Base64 encoded.']

    def build(self, ctx):
        rng = ctx.rng
        w, h = 480, 270
        rows = []
        for y in range(h):
            row = bytearray()
            t = y / h
            for x in range(w):
                if y > 185:
                    rip = 12 * math.sin(x * 0.09 + y * 0.7)
                    r, g, b = 30 + 25 * (1 - t) + rip, 45 + 20 * (1 - t) + rip, 95 + 50 * (1 - t) + rip
                else:
                    r, g, b = 250 - 60 * t, 110 + 90 * t, 70 + 120 * t
                d = math.hypot(x - 240, y - 175)
                if d < 38 and y <= 185:
                    r, g, b = 255, 215, 110
                elif d < 70 and y <= 185:
                    k = (70 - d) / 32
                    r, g, b = r + (255 - r) * k * 0.5, g + (200 - g) * k * 0.5, b * (1 - k * 0.5)
                n = rng.randint(-4, 4)
                row += bytes(int(max(0, min(255, v + n))) for v in (r, g, b))
            rows.append(row)
        text = [('Title', 'Sunset over the harbour'),
                ('Author', 'K. Matsuda'),
                ('Software', 'GIMP 2.10.36'),
                ('Creation Time', '2026:08:14 19:42:07'),
                ('Description', 'Holiday album, picture 42 of 57'),
                ('Comment', base64.b64encode(ctx.flag.encode()).decode()),
                ('Copyright', 'CC BY-NC 4.0')]
        ctx.write('sunset.png', png.make_png(w, h, rows, 2, text))

    def solve(self, d, meta, fmt):
        data = (d / 'sunset.png').read_bytes()
        for ctype, body, _c, _p in png.iter_chunks(data):
            if ctype == b'tEXt' and body.startswith(b'Comment\x00'):
                return find_flags(fmt, base64.b64decode(body.split(b'\x00', 1)[1]))[0]

    def walkthrough(self, flag, meta):
        b64 = base64.b64encode(flag.encode()).decode()
        return f"""
        1. Identify the file:
               $ file sunset.png
               sunset.png: PNG image data, 480 x 270, 8-bit/color RGB
        2. Dump the metadata:
               $ exiftool sunset.png
               ...
               Comment     : {b64}
               ...
           (strings sunset.png | head -20 also shows the tEXt chunks.)
        3. The Comment value is Base64. Decode it:
               $ echo '{b64}' | base64 -d
               {flag}
           CyberChef recipe: "From Base64".
        """


# =====================================================================  02
class BrokenHeader(Challenge):
    num, key, title, level, points = 2, 'broken_header', 'Broken Header', 'Easy', 100
    words = 'm4g1c_byt3s_m4tt3r'
    files = ['recovered.bin']
    story = """
    Our data-recovery tool pulled this file off a damaged SD card. The
    tool could not tell what kind of file it is and every image viewer
    refuses to open it. The technician thinks only the very first bytes
    were damaged. Can you repair it?
    """
    tools = [('file', 'identify file type by magic bytes'),
             ('xxd / hexedit / ImHex', 'inspect and patch bytes'),
             ('any image viewer', 'view the repaired image')]
    hints = ['Every file format starts with a "magic" signature.',
             'Look at the ASCII visible near offset 0x0C. Which format uses that chunk name?',
             'A PNG must begin with 89 50 4E 47 0D 0A 1A 0A.']

    def build(self, ctx):
        data, pos = png.text_card([('RECOVERED FRAME #0x1F', 2), (ctx.flag, 3)])
        ctx.meta['pos'] = pos[1]
        ctx.write('recovered.bin', b'\x00' * 8 + data[8:])

    def solve(self, d, meta, fmt):
        data = png.MAGIC + (d / 'recovered.bin').read_bytes()[8:]
        w, h, ct, rows = png.decode_png(data)
        x, y, s = meta['pos']
        return ocr(png.to_gray_bitmap(w, ct, rows), x, y, s)

    def walkthrough(self, flag, meta):
        return f"""
        1. `file recovered.bin` only says "data" - the signature is broken.
        2. Look at the header:
               $ xxd recovered.bin | head -3
               00000000: 0000 0000 0000 0000 0000 000d 4948 4452  ............IHDR
           The "IHDR" chunk at offset 0x0C tells us this is a PNG.
        3. Restore the 8-byte PNG signature 89 50 4E 47 0D 0A 1A 0A:
               $ printf '\\x89PNG\\r\\n\\x1a\\n' | dd of=recovered.bin bs=1 seek=0 conv=notrunc
               $ mv recovered.bin recovered.png
           (or patch the bytes in hexedit / ImHex / GHex)
        4. Open recovered.png - the flag is written in the image.
        """


# =====================================================================  03
class StringsAttached(Challenge):
    num, key, title, level, points = 3, 'strings_attached', 'Strings Attached', 'Easy', 100
    words = 'w1d3_str1ngs_h1d3'
    files = ['firmware.bin']
    story = """
    We dumped the flash of a smart door-lock. The vendor's support team
    says the device activation key is stored inside the firmware. Running
    `strings` gives a couple of things that look like flags, but the lock
    rejects all of them. The firmware was written by a Windows developer.
    """
    tools = [('strings (GNU binutils)', 'extract printable strings, incl. 16-bit encodings'),
             ('grep', 'filter output'),
             ('xxd / ImHex', 'optional: manual inspection')]
    hints = ['The obvious flags are decoys.',
             'Windows software loves UTF-16 little-endian ("wide") strings.',
             'strings has an encoding option: -e l']

    def build(self, ctx):
        rng = ctx.rng
        blob = bytearray(rng.randbytes(65536))
        blob[0:16] = b'LOCKFW\x02\x00' + rng.randbytes(8)
        items = [b'U-Boot 2023.04 (Mar 02 2026 - 11:22:01)', b'Linux version 5.15.92-lock',
                 b'/etc/init.d/rcS', b'BusyBox v1.36.1', b'ble_pair_timeout=30',
                 b'ota.server=https://ota.smartlock.example/fw', b'debug_uart=disabled',
                 ('backup_key=' + ctx.fake('n0t_th3_r34l_k3y')).encode(),
                 ('test_key=' + ctx.fake('str1ngs_1s_n0t_3n0ugh')).encode(),
                 b'Copyright (c) 2026 SmartLock Inc.']
        wide = ('activation_key=' + ctx.flag).encode('utf-16-le')
        slots = sorted(rng.sample(range(1, 60), len(items) + 1))
        for i, s in enumerate(slots):
            off = s * 1024 + rng.randint(0, 200)
            chunk = wide if i == len(slots) // 2 else items.pop(0)
            blob[off - 1] = 0
            blob[off:off + len(chunk)] = chunk
            blob[off + len(chunk)] = 0
            blob[off + len(chunk) + 1] = 0
        ctx.write('firmware.bin', bytes(blob))

    def solve(self, d, meta, fmt):
        data = (d / 'firmware.bin').read_bytes()
        for shift in (0, 1):
            txt = data[shift:].decode('utf-16-le', errors='replace')
            m = re.search('activation_key=(' + flag_regex(fmt) + ')', txt)
            if m:
                return m.group(1)

    def walkthrough(self, flag, meta):
        return f"""
        1. Normal (8-bit) strings show two decoys:
               $ strings firmware.bin | grep -i key
               backup_key=...   test_key=...    <- both rejected (decoys)
        2. The developer used Windows -> try 16-bit little-endian strings:
               $ strings -e l firmware.bin
               activation_key={flag}
        3. Submit the activation key.
        """


# =====================================================================  04
class LogHunter(Challenge):
    num, key, title, level, points = 4, 'log_hunter', 'Log Hunter', 'Easy', 150
    words = 'l0gs_d0nt_f0rg3t'
    files = ['access.log']
    story = """
    The marketing web server of ACME Corp was defaced last night. The
    admins grabbed the Apache access log before restoring the box. Find
    the attacker, figure out how they got code execution, and recover the
    secret they wrote to disk.
    """
    tools = [('grep / awk / sort / uniq', 'filter and count log entries'),
             ('CyberChef / python3', 'URL-decode the payload'),
             ('GoAccess (optional)', 'visual log analysis')]
    hints = ['One IP generates a huge amount of 404 errors.',
             'After the scan, the attacker found an upload folder and a web shell.',
             'The "cmd" parameter is URL-encoded - decode it.']

    def build(self, ctx):
        rng = ctx.rng
        ips = ['%d.%d.%d.%d' % (rng.choice([24, 66, 73, 81, 98, 104, 142, 172, 203]),
                                rng.randint(1, 254), rng.randint(1, 254), rng.randint(1, 254))
               for _ in range(45)]
        uas = ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36',
               'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
               'Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0',
               'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148',
               'Googlebot/2.1 (+http://www.google.com/bot.html)']
        pages = ['/', '/index.html', '/about', '/contact', '/pricing', '/login', '/api/v1/status',
                 '/static/css/main.css', '/static/js/app.js', '/images/logo.png', '/favicon.ico']
        t = 1795996800 + 6 * 3600   # 2026-11-29 06:00 UTC
        events = []

        def add(ip, method, path, status, size, ua, ref='-'):
            events.append((t, ip, method, path, status, size, ref, ua))

        for _ in range(3800):
            t += rng.randint(1, 18)
            p = rng.choice(pages + ['/products?id=%d' % rng.randint(1, 300),
                                    '/blog/post-%d' % rng.randint(1, 80)])
            st = rng.choices([200, 304, 404, 302], [80, 12, 5, 3])[0]
            add(rng.choice(ips), 'GET' if p != '/login' or rng.random() < .7 else 'POST',
                p, st, rng.randint(200, 40000) if st == 200 else 0, rng.choice(uas))
        # WAF-blocked SQLi noise from a different actor
        sq = '45.155.%d.%d' % (rng.randint(1, 254), rng.randint(1, 254))
        for pl in ["1' OR '1'='1", "1 UNION SELECT username,password FROM users--",
                   "1; DROP TABLE users--", "1' AND SLEEP(5)--"]:
            add(sq, 'GET', '/products?id=' + urllib.parse.quote(pl), 403, 199, 'sqlmap/1.8.11#stable')
        # the real attacker
        atk = '185.%d.%d.%d' % (rng.randint(100, 250), rng.randint(1, 254), rng.randint(1, 254))
        words = ['admin', 'backup', 'wp-admin', 'old', 'test', 'dev', '.git', '.env', 'config',
                 'db', 'phpmyadmin', 'private', 'tmp', 'api', 'cgi-bin', 'server-status', 'files',
                 'secret', 'portal', 'staging', 'logs', 'include', 'vendor', 'assets', 'cache']
        ins = rng.randint(len(events) // 3, len(events) // 2)
        atk_events = []
        for wd in words * 4:
            atk_events.append(('/' + wd + rng.choice(['', '/', '.php', '.bak', '.zip']), 404, 0, 'gobuster/3.6'))
        atk_events += [('/uploads/', 200, 512, 'gobuster/3.6'), ('/upload.php', 200, 1290, 'gobuster/3.6')]
        enc = ''.join('%%%02X' % b for b in ctx.flag.encode())
        for c in ['id', 'whoami', 'uname%20-a', 'cat%20%2Fetc%2Fpasswd', 'ls%20-la%20%2Fvar%2Fwww',
                  'echo%20' + enc + '%20%3E%20%2Ftmp%2F.k', 'rm%20-f%20%2Fvar%2Fwww%2Fhtml%2Findex.html']:
            atk_events.append(('/uploads/shell.php?cmd=' + c, 200, rng.randint(20, 900), 'curl/8.4.0'))
        out = events[:ins]
        t0 = out[-1][0]
        for i, (p, st, sz, ua) in enumerate(atk_events):
            t0 += 1 if ua.startswith('gob') else rng.randint(4, 40)
            out.append((t0, atk, 'GET', p, st, sz, '-', ua))
        out += events[ins:]
        out.sort(key=lambda e: e[0])
        import time as _t
        lines = []
        for ts, ip, m, p, st, sz, ref, ua in out:
            stamp = _t.strftime('%d/%b/%Y:%H:%M:%S +0000', _t.gmtime(ts))
            lines.append('%s - - [%s] "%s %s HTTP/1.1" %d %s "%s" "%s"' %
                         (ip, stamp, m, p, st, sz or '-', ref, ua))
        ctx.meta['attacker'] = atk
        ctx.write('access.log', '\n'.join(lines) + '\n')

    def solve(self, d, meta, fmt):
        for line in (d / 'access.log').read_text().splitlines():
            if 'shell.php?cmd=' in line:
                f = find_flags(fmt, urllib.parse.unquote(line))
                if f:
                    return f[0]

    def walkthrough(self, flag, meta):
        atk = meta['attacker']
        return f"""
        1. Find who is generating errors:
               $ awk '$9==404 {{print $1}}' access.log | sort | uniq -c | sort -rn | head
                   100 {atk}
        2. Look at everything that IP did:
               $ grep '^{atk} ' access.log | grep -v ' 404 '
           -> it found /uploads/ and then used /uploads/shell.php?cmd=...
        3. Extract the commands and URL-decode them:
               $ grep 'shell.php' access.log | awk '{{print $7}}' | \\
                 python3 -c "import sys,urllib.parse as u;[print(u.unquote(l)) for l in sys.stdin]"
           One command is:  echo {flag} > /tmp/.k
           (CyberChef: "URL Decode")
        """


# =====================================================================  05
class Matryoshka(Challenge):
    num, key, title, level, points = 5, 'matryoshka', 'Matryoshka', 'Easy', 150
    words = 'd0lls_1n51d3_d0lls'
    files = ['matryoshka.bin']
    story = """
    A suspect was caught sending this single file to a contact. It looks
    like an archive, but every time you open it you just find another one
    inside. Keep digging until you reach the smallest doll.
    """
    tools = [('file', 'identify each layer'),
             ('7-Zip (7z) / tar / gunzip / bunzip2 / unxz', 'extract every layer'),
             ('bash loop', 'automate the 40 layers')]
    hints = ['The extension never tells the truth - ask `file` what each layer is.',
             'Layers are zip, tar, gzip, bzip2 and xz mixed randomly.',
             'Write a small loop: detect type -> extract -> repeat.']

    def build(self, ctx):
        rng = ctx.rng
        data = ('You reached the smallest doll!\n%s\n' % ctx.flag).encode()
        name = 'flag.txt'
        for _ in range(40):
            kind = rng.choice(['zip', 'tar', 'gz', 'bz2', 'xz'])
            if kind == 'zip':
                b = io.BytesIO()
                with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
                    z.writestr(name, data)
                data = b.getvalue()
            elif kind == 'tar':
                b = io.BytesIO()
                with tarfile.open(fileobj=b, mode='w') as tf:
                    ti = tarfile.TarInfo(name)
                    ti.size = len(data)
                    ti.mtime = 1795000000
                    tf.addfile(ti, io.BytesIO(data))
                data = b.getvalue()
            elif kind == 'gz':
                data = gzip.compress(data, mtime=0)
            elif kind == 'bz2':
                data = bz2.compress(data)
            else:
                data = lzma.compress(data)
            name = rng.randbytes(4).hex()
        ctx.write('matryoshka.bin', data)

    def solve(self, d, meta, fmt):
        data = (d / 'matryoshka.bin').read_bytes()
        for _ in range(1000):
            if data[:2] == b'PK':
                z = zipfile.ZipFile(io.BytesIO(data))
                data = z.read(z.namelist()[0])
            elif data[:2] == b'\x1f\x8b':
                data = gzip.decompress(data)
            elif data[:3] == b'BZh':
                data = bz2.decompress(data)
            elif data[:6] == b'\xfd7zXZ\x00':
                data = lzma.decompress(data)
            elif data[257:262] == b'ustar':
                tf = tarfile.open(fileobj=io.BytesIO(data))
                data = tf.extractfile(tf.getmembers()[0]).read()
            else:
                break
        return find_flags(fmt, data)[0]

    def walkthrough(self, flag, meta):
        return f"""
        1. `file matryoshka.bin` reveals an archive. Inside is another archive with a
           random name, and so on (40 layers, random mix of zip/tar/gz/bz2/xz).
        2. Automate it. Save as unwrap.sh and run it in an empty folder:

               #!/usr/bin/env bash
               f=matryoshka.bin
               while true; do
                 t=$(file -b "$f")
                 case "$t" in
                   Zip*)   n=$(unzip -Z1 "$f"); unzip -o -q "$f"; rm "$f"; f=$n ;;
                   POSIX\\ tar*) n=$(tar tf "$f"); tar xf "$f"; rm "$f"; f=$n ;;
                   gzip*)  mv "$f" x.gz;  gunzip -f x.gz;  f=x ;;
                   bzip2*) mv "$f" x.bz2; bunzip2 -f x.bz2; f=x ;;
                   XZ*)    mv "$f" x.xz;  unxz -f x.xz;    f=x ;;
                   *) cat "$f"; break ;;
                 esac
               done

           (7z x can also open every layer type if you prefer to use only 7-Zip.)
        3. The last file says:
               You reached the smallest doll!
               {flag}
        """


CHALLENGES = [MetaMorph(), BrokenHeader(), StringsAttached(), LogHunter(), Matryoshka()]
