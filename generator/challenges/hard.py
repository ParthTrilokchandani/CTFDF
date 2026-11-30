import base64
import io
import os
import shutil
import struct
import subprocess
import tarfile
import tempfile
import zlib
from pathlib import Path

from dflib import png
from dflib.core import Challenge, find_flags, flag_regex
from dflib.fat12 import build_fat12, list_entries, read_contiguous
from dflib.font import ocr, render, text_width
from dflib.pcap import Pcap, read_pcap

START = 1795996800


# =====================================================================  11
class DeletedMemories(Challenge):
    num, key, title, level, points = 11, 'deleted_memories', 'Deleted Memories', 'Hard', 350
    words = 'sl4ck_4nd_d3l3t3d'
    files = ['usb_stick.img']
    story = """
    A USB stick was found next to a suspect's laptop. They swear it only
    contains a shopping list. Our lab made a raw image of the stick.

    The informant says the flag was split in two halves: the first half
    is in a picture the suspect deleted, the second half is hidden in a
    place that the file system does not show - even for files that still
    exist.
    """
    tools = [('The Sleuth Kit (fls, icat, istat, blkcat)', 'list/recover deleted files, read slack'),
             ('Autopsy', 'GUI for The Sleuth Kit'),
             ('PhotoRec / TestDisk', 'alternative file carving / undelete'),
             ('xxd', 'inspect raw clusters')]
    hints = ['It is a FAT12 floppy-sized image. Deleted directory entries start with 0xE5.',
             '`fls usb_stick.img` marks deleted files with a *. `icat` can recover them.',
             'File slack = the unused bytes between the end of a file and the end of its last cluster. Check TODO.TXT.']

    def build(self, ctx):
        f = ctx.flag
        half = len(f) // 2
        a, b = f[:half], f[half:]
        img_a, pos = png.text_card([('PART 1/2', 2), (a, 3)])
        ctx.meta['pos'] = pos[1]
        holiday = png.make_png(320, 200, png.canvas_rows(png.plasma(320, 200, ctx.rng)))
        todo = b'TODO\n- buy milk\n- call mum\n- return library books\n'
        files = [
            {'name': 'README.TXT', 'data': b'Shopping list stick. Nothing else here.\r\n'},
            {'name': 'SHOPPING.TXT', 'data': b'eggs\r\nbread\r\ncoffee\r\nbatteries (AA)\r\n'},
            {'name': 'KEYS.PNG', 'data': img_a, 'deleted': True, 'mtime': (2026, 11, 20, 23, 11, 4)},
            {'name': 'TODO.TXT', 'data': todo, 'slack': b'\x00' * 7 + ('part 2/2: ' + b).encode() + b'\x00'},
            {'name': 'HOLIDAY.PNG', 'data': holiday},
            {'name': 'OLD.TXT', 'data': b'old notes - nothing interesting\r\n', 'deleted': True},
        ]
        ctx.meta['todo_size'] = len(todo)
        ctx.write('usb_stick.img', build_fat12(files, 'SHOPPING'))

    def solve(self, d, meta, fmt):
        img = (d / 'usb_stick.img').read_bytes()
        ents = {e['name']: e for e in list_entries(img)}
        k = ents['?EYS.PNG']
        w, h, ct, rows = png.decode_png(read_contiguous(img, k['start'], k['size']))
        x, y, s = meta['pos']
        a = ocr(png.to_gray_bitmap(w, ct, rows), x, y, s)
        t = ents['TODO.TXT']
        slack = read_contiguous(img, t['start'], t['size'], slack=True)
        b = slack.split(b'part 2/2: ')[1].split(b'\x00')[0].decode()
        return a + b

    def walkthrough(self, flag, meta):
        half = len(flag) // 2
        return f"""
        1. Identify the image and list files (incl. deleted ones):
               $ file usb_stick.img          -> DOS/MBR boot sector, FAT (12 bit)
               $ fls usb_stick.img
               r/r 3:  SHOPPING    (Volume Label Entry)
               r/r 4:  README.TXT
               r/r 5:  SHOPPING.TXT
               r/r * 6:        _EYS.PNG
               r/r 7:  TODO.TXT
               ...
        2. Recover the deleted picture (inode number from fls):
               $ icat usb_stick.img 6 > keys.png
           (Autopsy / PhotoRec work too.) The image shows PART 1/2:  {flag[:half]}
        3. Slack space of TODO.TXT: the file is only {meta['todo_size']} bytes long, but its cluster is 512 bytes.
               $ istat usb_stick.img 7         -> note the sector number (e.g. 'Sectors: 4x')
               $ blkcat usb_stick.img <sector> | xxd
           or:  icat -s usb_stick.img 7 | xxd     (-s also prints slack)
           After the file content you find:  part 2/2: {flag[half:]}
        4. Concatenate both halves:  {flag}
        """


# =====================================================================  12
KEYS = {}
for _i, _c in enumerate('abcdefghijklmnopqrstuvwxyz'):
    KEYS[_c] = (0, 4 + _i)
    KEYS[_c.upper()] = (2, 4 + _i)
for _i, (_c, _s) in enumerate(zip('1234567890', '!@#$%^&*()')):
    KEYS[_c] = (0, 0x1E + _i)
    KEYS[_s] = (2, 0x1E + _i)
for _code, _c, _s in [(0x2C, ' ', None), (0x2D, '-', '_'), (0x2E, '=', '+'), (0x2F, '[', '{'),
                      (0x30, ']', '}'), (0x33, ';', ':'), (0x34, "'", '"'), (0x36, ',', '<'),
                      (0x37, '.', '>'), (0x38, '/', '?'), (0x28, '\n', None)]:
    KEYS[_c] = (0, _code)
    if _s:
        KEYS[_s] = (2, _code)
REV = {(m, c): ch for ch, (m, c) in KEYS.items()}


def usb_hdr(urb, event, ep, ts, length, cap):
    return struct.pack('<QBBBBHBBqiiII8s', urb, ord(event), 1, ep, 3, 1,
                       0x2d, 0 if cap else 0x3c, int(ts), int((ts % 1) * 1e6),
                       0 if event == 'C' else -115, length, cap, b'\x00' * 8)


class Keylogger(Challenge):
    num, key, title, level, points = 12, 'keylogger', 'Ghost Typist', 'Hard', 400
    words = 'k3yb04rd_gh05t'
    files = ['keyboard.pcap']
    story = """
    A hardware implant was found between a sysadmin's keyboard and their
    workstation. It recorded raw USB traffic. Recover what the admin
    typed - mind the typos, the admin is a fast but sloppy typist.
    """
    tools = [('Wireshark / tshark', 'extract USB HID interrupt data (usb.capdata / usbhid.data)'),
             ('python3', 'map HID usage IDs to characters'),
             ('USB HID Usage Tables (doc)', 'keycode reference')]
    hints = ['This is a USB capture (usbmon). Keyboards send 8-byte HID reports.',
             'Byte 0 = modifiers (0x02/0x20 = Shift), byte 2 = key usage ID (0x04 = "a").',
             'Usage ID 0x2A is Backspace - apply it, don\'t ignore it.']

    def build(self, ctx):
        rng = ctx.rng
        text = ('vim notes.txt\ni' + 'reminder for the audit:\n' + 'vpn pass: Tr0ub4dor&3\n' +
                'flag: ' + ctx.flag + '\n' + '\x1b:wq\n')
        p = Pcap(189)
        ts = START + 14 * 3600 + 120.0
        urb = 0xffff8880a1b2c000

        def report(mod, code):
            nonlocal ts, urb
            data = bytes([mod, 0, code, 0, 0, 0, 0, 0])
            p.add(ts, usb_hdr(urb, 'S', 0x81, ts, 8, 0))
            ts += rng.uniform(0.004, 0.012)
            p.add(ts, usb_hdr(urb, 'C', 0x81, ts, 8, 8) + data)
            urb += 0x40

        def press(mod, code):
            nonlocal ts
            report(mod, code)
            ts += rng.uniform(0.03, 0.09)
            report(0, 0)
            ts += rng.uniform(0.05, 0.25)

        for i, ch in enumerate(text):
            if ch.isalnum() and rng.random() < 0.12:
                wrong = rng.choice('qwertyuiopasdfghjklzxcvbnm')
                press(*KEYS[wrong])
                if rng.random() < 0.3:
                    press(*KEYS[rng.choice('asdfjkl')])
                    press(0, 0x2A)
                press(0, 0x2A)
            if ch == '\x1b':
                press(0, 0x29)
            else:
                press(*KEYS[ch])
            if ch == '\n':
                ts += rng.uniform(1, 3)
        ctx.write('keyboard.pcap', p.to_bytes())

    def solve(self, d, meta, fmt):
        _lt, pkts = read_pcap((d / 'keyboard.pcap').read_bytes())
        out = []
        prev = set()
        for _ts, raw in pkts:
            if raw[8:9] != b'C' or len(raw) < 56:
                continue
            data = raw[48:56]
            mod = 2 if data[0] & 0x22 else 0
            cur = set(x for x in data[2:] if x)
            for k in cur - prev:
                if k == 0x2A:
                    out and out.pop()
                elif k == 0x29:
                    out.append('<ESC>')
                elif (mod, k) in REV:
                    out.append(REV[(mod, k)])
            prev = cur
        return find_flags(fmt, ''.join(out))[0]

    def walkthrough(self, flag, meta):
        return f"""
        1. The capture is LINKTYPE_USB_LINUX (usbmon). Filter the keyboard IN endpoint:
               $ tshark -r keyboard.pcap -Y 'usb.transfer_type==1 && usb.urb_type==67' \\
                   -T fields -e usb.capdata > keys.txt
           (on newer Wireshark versions the field may be called usbhid.data)
        2. Decode the 8-byte reports with a small script (keys.py):

               import sys
               norm = {{i+4: c for i, c in enumerate('abcdefghijklmnopqrstuvwxyz')}}
               norm.update({{0x1e+i: c for i, c in enumerate('1234567890')}})
               norm.update({{0x28:'\\n',0x2c:' ',0x2d:'-',0x2e:'=',0x2f:'[',0x30:']',0x33:';',0x37:'.',0x38:'/'}})
               shift = {{k: v.upper() for k, v in norm.items() if v.isalpha()}}
               shift.update({{0x1e+i: c for i, c in enumerate('!@#$%^&*()')}})
               shift.update({{0x2d:'_',0x2e:'+',0x2f:'{{',0x30:'}}',0x33:':',0x37:'>',0x38:'?'}})
               out = []
               for line in open('keys.txt'):
                   b = bytes.fromhex(line.strip().replace(':', ''))
                   if len(b) != 8 or b[2] == 0: continue
                   if b[2] == 0x2a: out and out.pop(); continue      # backspace
                   tbl = shift if b[0] & 0x22 else norm
                   out.append(tbl.get(b[2], '?'))
               print(''.join(out))

        3. Output (after applying backspaces):
               vim notes.txt
               ireminder for the audit:
               vpn pass: Tr0ub4dor&3
               flag: {flag}
        """


# =====================================================================  13
class Cropped(Challenge):
    num, key, title, level, points = 13, 'cropped', 'Cropped Out', 'Hard', 350
    words = 'crc_d0nt_l13'
    files = ['screenshot.png']
    story = """
    An insider shared a screenshot of their terminal to prove that "there
    is nothing to see here". The image looks perfectly fine, yet the file
    is suspiciously large for what it shows, and one PNG validator
    complains about it.
    """
    tools = [('pngcheck', 'validate PNG chunks and CRCs'),
             ('python3 (zlib)', 'brute force the original dimensions via CRC32'),
             ('ImHex / hexedit', 'patch the IHDR chunk')]
    hints = ['pngcheck reports a CRC error in IHDR - the header was edited after the CRC was computed.',
             'The CRC was calculated over the ORIGINAL width/height.',
             'Brute force height (and width) until crc32(b"IHDR"+data) matches, then patch it.']

    def build(self, ctx):
        lines = [('user@ws01:~$ cat secret.txt', 2), ('nothing to see here.', 2),
                 ('user@ws01:~$ history -c', 2), ('', 2), ('', 2), (ctx.flag, 3)]
        w = max(text_width(t or ' ', s) for t, s in lines) + 40
        y, cv, pos = 20, None, []
        h = 20 + sum(7 * s + 12 for _, s in lines) + 8
        cv = png.canvas(w, h, (12, 12, 12))
        for t, s in lines:
            if t:
                png.blit(cv, render(t, s), 20, y, (60, 230, 90))
            pos.append((20, y, s))
            y += 7 * s + 12
        data = bytearray(png.make_png(w, h, png.canvas_rows(cv)))
        fake_h = 20 + 3 * (14 + 12) + 4
        struct.pack_into('>I', data, 20, fake_h)   # IHDR height, keep the old CRC
        ctx.meta['pos'] = pos[-1]
        ctx.meta['size'] = [w, h, fake_h]
        ctx.write('screenshot.png', bytes(data))

    def solve(self, d, meta, fmt):
        data = (d / 'screenshot.png').read_bytes()
        ihdr = data[16:29]
        crc, = struct.unpack('>I', data[29:33])
        w = struct.unpack('>I', ihdr[:4])[0]
        for h in range(1, 5000):
            if zlib.crc32(b'IHDR' + ihdr[:4] + struct.pack('>I', h) + ihdr[8:]) & 0xffffffff == crc:
                break
        w, h, ct, rows = png.decode_png(data, force_size=(w, h))
        x, y, s = meta['pos']
        return ocr(png.to_gray_bitmap(w, ct, rows, threshold=80), x, y, s)

    def walkthrough(self, flag, meta):
        w, h, fh = meta['size']
        return f"""
        1. pngcheck shows the tampering:
               $ pngcheck -v screenshot.png
               chunk IHDR at offset 0x0000c, length 13
               CRC error in chunk IHDR (computed xxxxxxxx, expected yyyyyyyy)
        2. The IHDR says {w} x {fh}, but the CRC was calculated for the original size.
           Brute force it (crack_ihdr.py):

               import zlib, struct
               d = open('screenshot.png', 'rb').read()
               crc = struct.unpack('>I', d[29:33])[0]
               for w in range(1, 3000):
                   for h in range(1, 3000):
                       ihdr = b'IHDR' + struct.pack('>II', w, h) + d[24:29]
                       if zlib.crc32(ihdr) == crc:
                           print('original size', w, h)
                           open('fixed.png', 'wb').write(d[:16] + struct.pack('>II', w, h) + d[24:])
                           raise SystemExit

           -> original size {w} x {h}
        3. Open fixed.png - the bottom part that was "cropped" shows:
               {flag}
        """


# =====================================================================  14
class GitGud(Challenge):
    num, key, title, level, points = 14, 'git_gud', 'Git Gud', 'Hard', 400
    words = 'd4ngl1ng_c0mm1ts'
    files = ['weather-api.tar.gz']
    story = """
    A developer accidentally committed the production API token, panicked
    and rewrote history with `git reset --hard`. They even cleaned the
    reflog. "It's gone forever", they said. Prove them wrong. (Beware:
    a token you see in `git log -p` was revoked long ago.)
    """
    tools = [('git', 'git fsck / cat-file / show on unreachable objects'),
             ('tar', 'extract the repository'),
             ('base64', 'decode the token')]
    hints = ['Resetting a branch does not delete objects; they just become unreachable.',
             'git fsck --lost-found (or --unreachable --no-reflogs) lists dangling commits/blobs.',
             'Look at a dangling .env file - the token is Base64 encoded.']

    def build(self, ctx):
        rng = ctx.rng
        tmp = Path(tempfile.mkdtemp())
        repo = tmp / 'weather-api'
        repo.mkdir()
        env = dict(os.environ, GIT_AUTHOR_NAME='Sam Dev', GIT_AUTHOR_EMAIL='sam@weather.example',
                   GIT_COMMITTER_NAME='Sam Dev', GIT_COMMITTER_EMAIL='sam@weather.example',
                   GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, HOME=str(tmp))
        day = [0]

        def git(*a):
            return subprocess.run(['git', '-c', 'core.autocrlf=false', '-c', 'init.defaultBranch=main',
                                   '-c', 'commit.gpgsign=false', *a],
                                  cwd=repo, env=env, check=True, capture_output=True).stdout.decode()

        def commit(msg, files):
            for name, content in files.items():
                p = repo / name
                p.parent.mkdir(parents=True, exist_ok=True)
                if content is None:
                    p.unlink()
                else:
                    p.write_bytes(content.encode())
            git('add', '-A')
            day[0] += 1
            date = '2026-10-%02dT%02d:%02d:00+0000' % (day[0] + 3, rng.randint(9, 18), rng.randint(0, 59))
            env['GIT_AUTHOR_DATE'] = env['GIT_COMMITTER_DATE'] = date
            git('commit', '-q', '-m', msg)

        git('init', '-q')
        commit('Initial commit', {'README.md': '# weather-api\nTiny weather API.\n',
                                  'app.py': 'from flask import Flask\napp = Flask(__name__)\n\n@app.route("/")\ndef index():\n    return {"status": "ok"}\n'})
        commit('Add requirements', {'requirements.txt': 'flask==3.0.3\nrequests==2.32.3\n'})
        commit('Add debug key', {'debug.py': 'DEBUG_TOKEN = "%s"\n' % ctx.fake('r3v0k3d_l0ng_4g0')})
        commit('Remove debug key', {'debug.py': None})
        commit('Add config loader', {'config.py': 'import os\nAPI_TOKEN = os.environ.get("API_TOKEN")\n',
                                     '.env.example': 'API_TOKEN=changeme\n'})
        commit('WIP production config', {'.env': 'API_TOKEN=%s\nREGION=eu-west-1\n' %
                                         base64.b64encode(ctx.flag.encode()).decode()})
        git('reset', '-q', '--hard', 'HEAD~1')
        commit('Add .gitignore', {'.gitignore': '.env\n__pycache__/\n'})
        commit('Add forecast endpoint', {'app.py': 'from flask import Flask\napp = Flask(__name__)\n\n@app.route("/")\ndef index():\n    return {"status": "ok"}\n\n@app.route("/forecast/<city>")\ndef forecast(city):\n    return {"city": city, "temp": 21}\n'})
        git('reflog', 'expire', '--expire=now', '--expire-unreachable=now', '--all')
        for junk in ('ORIG_HEAD', 'COMMIT_EDITMSG'):
            (repo / '.git' / junk).unlink(missing_ok=True)
        shutil.rmtree(repo / '.git' / 'hooks', ignore_errors=True)
        (repo / '.git' / 'hooks').mkdir()
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode='w:gz') as tf:
            tf.add(str(repo), arcname='weather-api')
        shutil.rmtree(tmp, ignore_errors=True)
        ctx.write('weather-api.tar.gz', b.getvalue())

    def solve(self, d, meta, fmt):
        tf = tarfile.open(d / 'weather-api.tar.gz')
        for m in tf.getmembers():
            if '/.git/objects/' in m.name and m.isfile() and '/pack/' not in m.name and '/info/' not in m.name:
                raw = zlib.decompress(tf.extractfile(m).read())
                if raw.startswith(b'blob') and b'API_TOKEN=' in raw:
                    val = raw.split(b'API_TOKEN=')[1].split(b'\n')[0]
                    try:
                        f = find_flags(fmt, base64.b64decode(val))
                    except Exception:
                        continue
                    if f:
                        return f[0]

    def walkthrough(self, flag, meta):
        b64 = base64.b64encode(flag.encode()).decode()
        return f"""
        1. Extract and inspect:
               $ tar xzf weather-api.tar.gz && cd weather-api
               $ git log --oneline --all
           `git log -p` shows a DEBUG_TOKEN in "Add debug key" - that is the revoked decoy.
        2. The reset commit is not reachable from any ref and the reflog is empty, but
           the objects still exist:
               $ git fsck --lost-found
               dangling commit 3f1c...
        3. Show it:
               $ git show <dangling-commit-id>
               +API_TOKEN={b64}
           (or: git cat-file -p on the dangling blob in .git/lost-found/other/)
        4. Decode the token:
               $ echo '{b64}' | base64 -d
               {flag}
        """


# =====================================================================  15
class XorTwins(Challenge):
    num, key, title, level, points = 15, 'xor_twins', 'Twin Noise', 'Hard', 350
    words = 'x0r_th3_tw1ns'
    files = ['frame_a.png', 'frame_b.png']
    story = """
    A satellite downlink delivered two frames a few milliseconds apart.
    Each frame on its own is pure static. The ground station engineer
    remembers that the protocol "mixes" the image with a one-time pad and
    sends the pad separately.
    """
    tools = [('python3 + Pillow + numpy', 'XOR the two images pixel by pixel'),
             ('file / exiftool', 'confirm both frames share size and format')]
    hints = ['A one-time pad is applied with a very simple bitwise operation.',
             'Combine the two frames pixel by pixel with XOR.',
             'Pillow: ImageChops.logical_xor needs mode "1"; use numpy np.bitwise_xor on mode "L" arrays.']

    def build(self, ctx):
        rng = ctx.rng
        bmp = render(ctx.flag, 3)
        m = 24
        w, h = len(bmp[0]) + 2 * m, len(bmp) + 2 * m
        a_rows, b_rows = [], []
        for y in range(h):
            ra = rng.randbytes(w)
            rb = bytearray(w)
            for x in range(w):
                on = m <= y < m + len(bmp) and m <= x < m + len(bmp[0]) and bmp[y - m][x - m]
                key = rng.randint(0xD0, 0xFF) if on else rng.randint(0, 0x2F)
                rb[x] = ra[x] ^ key
            a_rows.append(ra)
            b_rows.append(bytes(rb))
        ctx.meta['pos'] = [m, m, 3]
        ctx.write('frame_a.png', png.make_png(w, h, a_rows, 0))
        ctx.write('frame_b.png', png.make_png(w, h, b_rows, 0))

    def solve(self, d, meta, fmt):
        w, h, ct, ra = png.decode_png((d / 'frame_a.png').read_bytes())
        _w, _h, _ct, rb = png.decode_png((d / 'frame_b.png').read_bytes())
        bmp = [[1 if (a ^ b) > 0x80 else 0 for a, b in zip(x, y)] for x, y in zip(ra, rb)]
        x, y, s = meta['pos']
        return ocr(bmp, x, y, s)

    def walkthrough(self, flag, meta):
        return f"""
        1. Both PNGs are 8-bit grayscale noise. Same dimensions -> they belong together.
        2. XOR them (xor.py):

               from PIL import Image
               import numpy as np
               a = np.array(Image.open('frame_a.png').convert('L'))
               b = np.array(Image.open('frame_b.png').convert('L'))
               Image.fromarray(np.bitwise_xor(a, b)).save('xor.png')

        3. xor.png shows white text on black:
               {flag}
        """


CHALLENGES = [DeletedMemories(), Keylogger(), Cropped(), GitGud(), XorTwins()]
