import io
import string
import zipfile

from dflib import png
from dflib.core import Challenge, find_flags
from dflib.crypto import build_zip
from dflib.fat12 import (BPS, DATA_START, NCLUSTERS, RESERVED, ROOT_ENTRIES, ROOT_START, SPF,
                         build_fat12, list_entries, read_contiguous)
from dflib.font import ocr, render, text_width
from dflib.pcap import Net, Pcap, parse_frame, read_pcap, tcp_streams
from challenges.hard import usb_hdr

START = 1795996800
PNG_HEAD = bytes.fromhex('89504E470D0A1A0A0000000D49484452')


# =====================================================================  16
class KnownPlaintext(Challenge):
    num, key, title, level, points = 16, 'known_plaintext', 'Locked Vault', 'Insane', 500
    words = 'kn0wn_pl41nt3xt_w1ns'
    files = ['secure_backup.zip']
    story = """
    The IT department protects backups with a 24 character random
    password from a password manager. Nobody remembers it and brute force
    is hopeless. Luckily the backup tool always stores the company logo
    inside every archive, uncompressed, as a watermark. Recover flag.txt.
    """
    tools = [('bkcrack', 'known-plaintext attack on ZipCrypto (Biham & Kocher)'),
             ('7-Zip / unzip / zipinfo', 'inspect entries (encryption + compression method)'),
             ('xxd', 'create the known plaintext file')]
    hints = ['The archive uses legacy ZipCrypto encryption, which is cryptographically broken.',
             'company_logo.png is STORED (not compressed): its first 16 bytes are the standard PNG header.',
             'bkcrack -C secure_backup.zip -c company_logo.png -p png_header.bin   (header = 89504E470D0A1A0A0000000D49484452)']

    def build(self, ctx):
        rng = ctx.rng
        alpha = string.ascii_letters + string.digits + '!#%&*+-=?@^_'
        pwd = ''.join(rng.choice(alpha) for _ in range(24))
        ctx.meta['password'] = pwd
        cv = png.plasma(256, 160, rng, base=(20, 60, 140))
        png.blit(cv, render('ACME', 6), 60, 55, (255, 255, 255))
        logo = png.make_png(256, 160, png.canvas_rows(cv))
        txt = ('Backup integrity token\n======================\n%s\n' % ctx.flag).encode()
        z = build_zip([('company_logo.png', logo, 0), ('flag.txt', txt, 8)], pwd, rng)
        ctx.write('secure_backup.zip', z)

    def solve(self, d, meta, fmt):
        z = zipfile.ZipFile(d / 'secure_backup.zip')
        return find_flags(fmt, z.read('flag.txt', pwd=meta['password'].encode()))[0]

    def walkthrough(self, flag, meta):
        return f"""
        1. Inspect the archive:
               $ bkcrack -L secure_backup.zip
               Index Encryption Compression CRC32    Uncompressed  Packed size Name
                   0 ZipCrypto  Store       ...      ...           ...         company_logo.png
                   1 ZipCrypto  Deflate     ...      ...           ...         flag.txt
           ZipCrypto + a STORED PNG = known-plaintext attack.
        2. Create the known plaintext (PNG signature + IHDR length + "IHDR"):
               $ echo -n 89504E470D0A1A0A0000000D49484452 | xxd -r -p > png_header.bin
        3. Recover the internal keys (takes a minute or two):
               $ bkcrack -C secure_backup.zip -c company_logo.png -p png_header.bin
               Keys: xxxxxxxx yyyyyyyy zzzzzzzz
           (Optional speed-up: add the likely IHDR tail  -x 24 0802000000)
        4. Use the keys to write a copy of the archive with a password you choose:
               $ bkcrack -C secure_backup.zip -k xxxxxxxx yyyyyyyy zzzzzzzz -U unlocked.zip pass
               $ unzip -P pass unlocked.zip flag.txt && cat flag.txt
               {flag}
           (For reference only, the real password was: {meta['password']})
        """


# =====================================================================  17
class MouseArtist(Challenge):
    num, key, title, level, points = 17, 'mouse_artist', 'Invisible Ink', 'Insane', 500
    words = 'm0us3_d00dl3s'
    files = ['mouse.pcap']
    story = """
    During a remote-support session the attacker "drew" something in a
    paint program to show the password to an accomplice watching the
    screen. All we have is the USB capture from the mouse. Redraw the
    picture. The accomplice was told to ignore everything drawn with the
    right mouse button.
    """
    tools = [('Wireshark / tshark', 'extract USB HID mouse reports'),
             ('python3 + matplotlib', 'plot the reconstructed cursor path'),
             ('gnuplot (alternative)', 'plot x/y points')]
    hints = ['Mouse HID reports: byte0 = buttons, byte1 = dX, byte2 = dY (signed 8-bit, relative!).',
             'Accumulate dX/dY to get absolute positions; only plot points where the LEFT button (bit 0) is down.',
             'Screen Y grows downwards - invert the Y axis when plotting.']

    STEP = 6

    def build(self, ctx):
        rng = ctx.rng
        bmp = render(ctx.flag)
        p = Pcap(189)
        st = {'ts': START + 16 * 3600 + 5.0, 'urb': 0xffff8881c0de0000, 'x': 0, 'y': 0}

        def rep(btn, dx, dy):
            st['ts'] += rng.uniform(0.006, 0.012)
            data = bytes([btn, dx & 255, dy & 255, 0])
            p.add(st['ts'], usb_hdr(st['urb'], 'S', 0x81, st['ts'], 4, 0))
            p.add(st['ts'] + 0.0005, usb_hdr(st['urb'], 'C', 0x81, st['ts'] + 0.0005, 4, 4) + data)
            st['urb'] += 0x40
            st['x'] += dx
            st['y'] += dy

        def move(tx, ty, btn=0):
            while (st['x'], st['y']) != (tx, ty):
                dx = max(-25, min(25, tx - st['x']))
                dy = max(-25, min(25, ty - st['y']))
                rep(btn, dx, dy)

        # right button decoy scribbles, above the real drawing
        for _ in range(6):
            move(rng.randint(0, len(bmp[0]) * self.STEP), -rng.randint(60, 200))
            for _ in range(rng.randint(20, 50)):
                rep(2, rng.randint(-8, 8), rng.randint(-8, 8))
        for r in range(7):
            cols = range(len(bmp[0])) if r % 2 == 0 else range(len(bmp[0]) - 1, -1, -1)
            for c in cols:
                if bmp[r][c]:
                    if rng.random() < 0.08:
                        move(st['x'] + rng.randint(-40, 40), st['y'] + rng.randint(-40, 40))
                    move(c * self.STEP, r * self.STEP)
                    rep(1, 0, 0)
                    rep(0, 0, 0)
        move(0, 0)
        ctx.write('mouse.pcap', p.to_bytes())

    def solve(self, d, meta, fmt):
        _lt, pkts = read_pcap((d / 'mouse.pcap').read_bytes())
        x = y = 0
        pts = set()
        for _ts, raw in pkts:
            if raw[8:9] != b'C' or len(raw) < 52:
                continue
            b, dx, dy = raw[48], raw[49], raw[50]
            x += dx - 256 if dx > 127 else dx
            y += dy - 256 if dy > 127 else dy
            if b & 1:
                pts.add((x // self.STEP, y // self.STEP))
        w = max(px for px, _ in pts) + 1
        bmp = [[1 if (c, r) in pts else 0 for c in range(w)] for r in range(7)]
        return ocr(bmp, 0, 0, 1)

    def walkthrough(self, flag, meta):
        return f"""
        1. The capture is usbmon (LINKTYPE_USB_LINUX). Extract the 4-byte HID reports:
               $ tshark -r mouse.pcap -Y 'usb.urb_type==67 && usb.data_len==4' \\
                   -T fields -e usb.capdata > mouse.txt
           (newer Wireshark: -e usbhid.data)
        2. Rebuild the drawing (draw.py):

               import matplotlib.pyplot as plt
               x = y = 0; xs = []; ys = []
               for line in open('mouse.txt'):
                   b = bytes.fromhex(line.strip().replace(':', ''))
                   if len(b) < 3: continue
                   dx = b[1] - 256 if b[1] > 127 else b[1]
                   dy = b[2] - 256 if b[2] > 127 else b[2]
                   x += dx; y += dy
                   if b[0] & 1:                 # LEFT button only
                       xs.append(x); ys.append(-y)  # invert Y
               plt.figure(figsize=(20, 2)); plt.scatter(xs, ys, s=8); plt.axis('equal')
               plt.savefig('drawing.png')

        3. The right-button scribbles are decoys (ignored by the script). drawing.png reads:
               {flag}
        """


# =====================================================================  18
class IcmpSmuggler(Challenge):
    num, key, title, level, points = 18, 'icmp_smuggler', 'Ping of Secrets', 'Insane', 500
    words = '1cmp_t0ld_m3'
    files = ['network.pcap']
    story = """
    Only ICMP is allowed out of the R&D segment. The IDS flagged one
    workstation that "pings" an unknown host with unusually random
    payloads. The insider was smart: the data is encrypted, sent out of
    order and some packets were re-sent. Rebuild what was stolen.
    """
    tools = [('Wireshark / tshark', 'filter ICMP and extract seq + data'),
             ('python3', 'order, de-duplicate, XOR and rebuild the file'),
             ('CyberChef', 'alternative: "XOR" with a hex key')]
    hints = ['Compare the payload of normal Linux pings with the ones going to 198.51.100.77.',
             'Use only echo REQUESTS, sort them by ICMP sequence number and remove duplicates.',
             'The file is a PNG XORed with a repeating 4-byte key: known plaintext 89 50 4E 47 gives the key.']

    EXFIL_SRC, EXFIL_DST = '172.16.4.20', '198.51.100.77'

    def build(self, ctx):
        rng = ctx.rng
        net = Net(rng, START + 11 * 3600 + 99)
        data, pos = png.text_card([('stolen design doc', 2), (ctx.flag, 3)])
        ctx.meta['pos'] = pos[1]
        key = rng.randbytes(4)
        ctx.meta['key'] = key.hex()
        data += b'\x00' * (-len(data) % 48)
        enc = bytes(b ^ key[i % 4] for i, b in enumerate(data))
        chunks = [enc[i:i + 48] for i in range(0, len(enc), 48)]
        order = list(range(len(chunks)))
        for i in range(len(order) - 1):          # local shuffling
            if rng.random() < 0.4:
                j = min(len(order) - 1, i + rng.randint(1, 4))
                order[i], order[j] = order[j], order[i]
        plan = []
        for i in order:
            plan.append(i)
            if rng.random() < 0.15:
                plan.append(i)
        hosts = ['172.16.4.%d' % h for h in (11, 15, 31, 44)] + [self.EXFIL_SRC]
        normal_ids = {h: rng.getrandbits(16) for h in hosts}
        normal_seq = {h: 1 for h in hosts}
        ident = rng.getrandbits(16)

        def normal_ping():
            h = rng.choice(hosts)
            dst = rng.choice(['8.8.8.8', '1.1.1.1', '172.16.0.1'])
            pl = struct_ts(net.ts) + bytes(range(0x10, 0x38))
            net.icmp(h, dst, 8, normal_ids[h], normal_seq[h], pl, dt=rng.uniform(0.05, 0.6))
            net.icmp(dst, h, 0, normal_ids[h], normal_seq[h], pl, ttl=117, dt=rng.uniform(0.005, 0.03))
            normal_seq[h] += 1

        for _ in range(30):
            normal_ping()
        for i in plan:
            if rng.random() < 0.6:
                normal_ping()
            net.icmp(self.EXFIL_SRC, self.EXFIL_DST, 8, ident, i + 1, chunks[i], dt=rng.uniform(0.2, 1.0))
            net.icmp(self.EXFIL_DST, self.EXFIL_SRC, 0, ident, i + 1, chunks[i], ttl=52,
                     dt=rng.uniform(0.02, 0.08))
        for _ in range(20):
            normal_ping()
        ctx.write('network.pcap', net.to_bytes())

    def solve(self, d, meta, fmt):
        _lt, pkts = read_pcap((d / 'network.pcap').read_bytes())
        parts = {}
        for _ts, raw in pkts:
            p = parse_frame(raw)
            if p and p['proto'] == 1 and p['itype'] == 8 and p['dst'] == self.EXFIL_DST:
                parts[p['iseq']] = p['payload']
        enc = b''.join(parts[k] for k in sorted(parts))
        key = bytes(a ^ b for a, b in zip(enc[:4], PNG_HEAD[:4]))
        data = bytes(b ^ key[i % 4] for i, b in enumerate(enc))
        w, h, ct, rows = png.decode_png(data)
        x, y, s = meta['pos']
        return ocr(png.to_gray_bitmap(w, ct, rows), x, y, s)

    def walkthrough(self, flag, meta):
        return f"""
        1. Statistics -> Conversations -> IPv4: {self.EXFIL_SRC} talks a lot to {self.EXFIL_DST}
           with ICMP only. Normal pings carry the usual timestamp + 0x10..0x37 pattern, these
           carry 48 random looking bytes.
        2. Extract only the echo requests (replies mirror the data):
               $ tshark -r network.pcap -Y 'icmp.type==8 && ip.dst=={self.EXFIL_DST}' \\
                   -T fields -e icmp.seq -e data.data > chunks.txt
        3. Sort by sequence number, drop duplicates, join, then XOR (rebuild.py):

               rows = {{}}
               for line in open('chunks.txt'):
                   seq, data = line.split()
                   rows[int(seq)] = bytes.fromhex(data.replace(':', ''))
               enc = b''.join(rows[k] for k in sorted(rows))
               key = bytes(a ^ b for a, b in zip(enc, bytes.fromhex('89504E47')))
               print('key =', key.hex())            # -> {meta['key']}
               open('out.png', 'wb').write(bytes(c ^ key[i % 4] for i, c in enumerate(enc)))

           (The zero padding at the end of the last chunk also reveals the key.)
        4. out.png shows:  {flag}
        """


def struct_ts(ts):
    import struct
    return struct.pack('<II', int(ts), int((ts % 1) * 1e6))


# =====================================================================  19
class ChainReaction(Challenge):
    num, key, title, level, points = 19, 'chain_reaction', 'Chain Reaction', 'Insane', 500
    words = 'thr33_st4g3s_d33p'
    files = ['evidence.img']
    story = """
    An insider's USB drive. Analysts already found a network capture on
    it, but called it "useless FTP noise". Trust nothing, recover
    everything, and follow the chain all the way to the end. Every stage
    gives you what you need for the next one.
    """
    tools = [('The Sleuth Kit (fls/icat) / Autopsy', 'list and recover (deleted) files'),
             ('Wireshark / tshark', 'read the FTP credentials'),
             ('unzip / 7-Zip', 'open the encrypted archive'),
             ('zsteg / StegOnline / python3 + Pillow', 'inspect image bit planes')]
    hints = ['Stage 1: one file on the image was deleted - recover it.',
             'Stage 2: FTP sends passwords in clear text. Insiders reuse passwords.',
             'Stage 3: "only the blue bits know" - look at bit plane 0 of the blue channel as an image.']

    def build(self, ctx):
        rng = ctx.rng
        pwd = '%s-%04x-%s' % (rng.choice(['Nebula', 'Falcon', 'Quartz', 'Ember']), rng.getrandbits(16),
                              rng.choice(['Vault', 'Gate', 'Key', 'Lock']))
        ctx.meta['password'] = pwd
        # final stage image: text in blue LSB plane
        bmp = render(ctx.flag, 3)
        w, h = len(bmp[0]) + 60, 140
        cv = png.plasma(w, h, rng, base=(70, 120, 200))
        x0, y0 = 30, 60
        for y in range(h):
            for x in range(w):
                on = y0 <= y < y0 + len(bmp) and x0 <= x < x0 + len(bmp[0]) and bmp[y - y0][x - x0]
                cv[y][x][2] = (cv[y][x][2] & 0xFE) | (1 if on else 0)
        ctx.meta['pos'] = [x0, y0, 3]
        final = png.make_png(w, h, png.canvas_rows(cv))
        vault = build_zip([('final.png', final, 8),
                           ('note.txt', b'Last step. Only the blue bits know.\n', 8)], pwd, rng)
        # FTP capture
        net = Net(rng, START + 20 * 3600)
        cli, srv = '10.0.0.23', '10.0.0.5'
        c = net.tcp_session(cli, srv, 21).open()
        conv = [(False, '220 (vsFTPd 3.0.5)'), (True, 'USER mallory'),
                (False, '331 Please specify the password.'), (True, 'PASS ' + pwd),
                (False, '230 Login successful.'), (True, 'SYST'), (False, '215 UNIX Type: L8'),
                (True, 'TYPE I'), (False, '200 Switching to Binary mode.'), (True, 'PASV'),
                (False, '227 Entering Passive Mode (10,0,0,5,195,80).'), (True, 'RETR shopping.txt'),
                (False, '150 Opening BINARY mode data connection for shopping.txt (38 bytes).')]
        for frm, line in conv:
            c.send(frm, (line + '\r\n').encode())
            net.tick(0.02, 0.4)
        dconn = net.tcp_session(cli, srv, 50000).open()
        dconn.send(False, b'milk\neggs\nbread\nusb sticks (2x)\ncoffee\n')
        dconn.close()
        for frm, line in [(False, '226 Transfer complete.'), (True, 'QUIT'), (False, '221 Goodbye.')]:
            c.send(frm, (line + '\r\n').encode())
            net.tick(0.02, 0.4)
        c.close()
        files = [
            {'name': 'NOTES.TXT', 'data': b'moved the vault off the stick.\r\nsame creds as the ftp box. - M\r\n'},
            {'name': 'CAPTURE.CAP', 'data': net.to_bytes()},
            {'name': 'VAULT.ZIP', 'data': vault, 'deleted': True, 'mtime': (2026, 11, 27, 22, 41, 0)},
            {'name': 'WALLPAPR.PNG', 'data': png.make_png(200, 120, png.canvas_rows(png.plasma(200, 120, rng)))},
        ]
        ctx.write('evidence.img', build_fat12(files, 'INSIDER'))

    def solve(self, d, meta, fmt):
        img = (d / 'evidence.img').read_bytes()
        ents = {e['name']: e for e in list_entries(img)}
        cap = read_contiguous(img, ents['CAPTURE.CAP']['start'], ents['CAPTURE.CAP']['size'])
        _lt, pkts = read_pcap(cap)
        pwd = None
        for blob in tcp_streams(pkts).values():
            for line in blob.split(b'\r\n'):
                if line.startswith(b'PASS '):
                    pwd = line[5:]
        v = ents['?AULT.ZIP']
        z = zipfile.ZipFile(io.BytesIO(read_contiguous(img, v['start'], v['size'])))
        w, h, ct, rows = png.decode_png(z.read('final.png', pwd=pwd))
        bmp = [[r[x * 3 + 2] & 1 for x in range(w)] for r in rows]
        x, y, s = meta['pos']
        return ocr(bmp, x, y, s)

    def walkthrough(self, flag, meta):
        return f"""
        STAGE 1 - the disk
               $ fls evidence.img
               r/r 4:  NOTES.TXT
               r/r 5:  CAPTURE.CAP
               r/r * 6:        _AULT.ZIP        <- deleted
               r/r 7:  WALLPAPR.PNG
               $ icat evidence.img 4            -> "same creds as the ftp box"
               $ icat evidence.img 5 > capture.pcap
               $ icat evidence.img 6 > vault.zip

        STAGE 2 - the capture
               $ tshark -r capture.pcap -Y ftp.request.command -T fields \\
                   -e ftp.request.command -e ftp.request.arg
               USER mallory
               PASS {meta['password']}
               $ unzip -P '{meta['password']}' vault.zip   -> final.png, note.txt
               note.txt: "Only the blue bits know."

        STAGE 3 - the image
           Extract bit plane 0 of the blue channel and view it as an image:
               from PIL import Image
               im = Image.open('final.png').convert('RGB')
               im.point(lambda v: 255 if v & 1 else 0).split()[2].save('blue0.png')
           (StegOnline: "Browse Bit Planes" -> Blue 0;  zsteg -E b1,b,lsb,xy also exposes it)
           blue0.png shows:  {flag}
        """


# =====================================================================  20
def fat_get(fb, n):
    o = n * 3 // 2
    v = fb[o] | (fb[o + 1] << 8)
    return (v >> 4) if n & 1 else (v & 0xFFF)


def fat_set(fb, n, val):
    o = n * 3 // 2
    if n & 1:
        fb[o] = (fb[o] & 0x0F) | ((val & 0x0F) << 4)
        fb[o + 1] = (val >> 4) & 0xFF
    else:
        fb[o] = val & 0xFF
        fb[o + 1] = (fb[o + 1] & 0xF0) | ((val >> 8) & 0x0F)


FAT1 = RESERVED * BPS
FAT2 = (RESERVED + SPF) * BPS


class BackupFat(Challenge):
    num, key, title, level, points = 20, 'shattered', 'Shattered', 'Insane', 500
    words = 'f4t_c0py_s4v3s'
    files = ['shattered.img']
    story = """
    The suspect deleted a single picture from this floppy image and then
    kept copying files around. Our carving tools only produce broken
    garbage, and undelete tools give a corrupted image. The file system
    keeps more than one copy of some things... maybe the deletion was not
    as thorough as the suspect thought.
    """
    tools = [('The Sleuth Kit (fls, istat, fsstat)', 'file system metadata'),
             ('xxd / cmp / ImHex', 'compare both FAT copies'),
             ('python3', 'follow the cluster chain and rebuild the file')]
    hints = ['The deleted picture is FRAGMENTED, so "assume contiguous" recovery (icat/photorec) fails.',
             'FAT12 stores two File Allocation Tables. Compare sectors 1-9 with sectors 10-18.',
             'Take the start cluster from the deleted directory entry, then follow the chain in FAT #2.']

    def build(self, ctx):
        rng = ctx.rng
        pic, pos = png.text_card([('the one i deleted', 2), (ctx.flag, 3)])
        ctx.meta['pos'] = pos[1]
        files = [{'name': 'LETTER.TXT', 'data': b'Dear Sir,\r\nplease find the invoice attached.\r\n'},
                 {'name': 'INVOICE.TXT', 'data': ('Invoice 2026-%04d\r\nTotal: 1,200 EUR\r\n' % rng.randint(1, 9999)).encode()},
                 {'name': 'BEACH.PNG', 'data': png.make_png(240, 160, png.canvas_rows(png.plasma(240, 160, rng)))}]
        img = bytearray(build_fat12(files, 'FLOPPY'))
        fb1 = bytearray(img[FAT1:FAT1 + SPF * BPS])
        used = [n for n in range(2, NCLUSTERS) if fat_get(fb1, n)]
        free = [n for n in range(max(used) + 5, NCLUSTERS - 2)]
        need = (len(pic) + BPS - 1) // BPS
        clusters = rng.sample(free[:600], need)        # scattered, non-ascending
        fb2 = bytearray(fb1)
        for i, c in enumerate(clusters):
            fat_set(fb2, c, clusters[i + 1] if i + 1 < len(clusters) else 0xFFF)
            chunk = pic[i * BPS:(i + 1) * BPS]
            off = DATA_START + (c - 2) * BPS
            img[off:off + len(chunk)] = chunk
        for c in free[:600]:                           # noise in the other free clusters
            if c not in clusters and rng.random() < 0.7:
                off = DATA_START + (c - 2) * BPS
                img[off:off + BPS] = rng.randbytes(BPS)
        img[FAT1:FAT1 + len(fb1)] = fb1                # FAT #1: chain wiped (deleted)
        img[FAT2:FAT2 + len(fb2)] = fb2                # FAT #2: chain still present
        # deleted directory entry
        slot = len(files) + 1
        ent = bytearray(img[ROOT_START + 32:ROOT_START + 64])
        ent[0:11] = b'\xE5ECRET  PNG'
        ent[26:28] = clusters[0].to_bytes(2, 'little')
        ent[28:32] = len(pic).to_bytes(4, 'little')
        img[ROOT_START + slot * 32:ROOT_START + slot * 32 + 32] = ent
        ctx.meta['clusters'] = clusters
        ctx.write('shattered.img', bytes(img))

    def solve(self, d, meta, fmt):
        img = (d / 'shattered.img').read_bytes()
        e = [x for x in list_entries(img) if x['deleted']][0]
        fb2 = img[FAT2:FAT2 + SPF * BPS]
        c, data = e['start'], b''
        while c < 0xFF8:
            off = DATA_START + (c - 2) * BPS
            data += img[off:off + BPS]
            c = fat_get(fb2, c)
        w, h, ct, rows = png.decode_png(data[:e['size']])
        x, y, s = meta['pos']
        return ocr(png.to_gray_bitmap(w, ct, rows), x, y, s)

    def walkthrough(self, flag, meta):
        cl = meta['clusters']
        return f"""
        1. List files:
               $ fls shattered.img
               r/r * 7:        _ECRET.PNG       <- deleted, start cluster {cl[0]}
           `icat shattered.img 7 > s.png` gives a broken image: the file was fragmented.
        2. FAT12 keeps two copies of the FAT (sectors 1-9 and 10-18). Compare them:
               $ dd if=shattered.img bs=512 skip=1  count=9 2>/dev/null > fat1.bin
               $ dd if=shattered.img bs=512 skip=10 count=9 2>/dev/null > fat2.bin
               $ cmp -l fat1.bin fat2.bin | head
           FAT #1 was wiped on delete, FAT #2 still holds the cluster chain.
        3. Follow the chain in FAT #2 (rebuild.py):

               img = open('shattered.img', 'rb').read()
               fat = img[10*512:19*512]
               def nxt(n):
                   o = n * 3 // 2; v = fat[o] | fat[o+1] << 8
                   return v >> 4 if n & 1 else v & 0xFFF
               c, out = {cl[0]}, b''
               while c < 0xFF8:
                   out += img[33*512 + (c-2)*512:][:512]
                   c = nxt(c)
               open('secret.png', 'wb').write(out)

           Chain: {' -> '.join(map(str, cl))}
        4. secret.png shows:  {flag}
        """


CHALLENGES = [KnownPlaintext(), MouseArtist(), IcmpSmuggler(), ChainReaction(), BackupFat()]
