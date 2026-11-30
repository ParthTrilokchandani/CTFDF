import base64
import codecs
import io
import math
import sqlite3
import struct
import urllib.parse
import wave
import zipfile

from dflib import png
from dflib.core import Challenge, find_flags
from dflib.crypto import build_zip
from dflib.font import ocr, render
from dflib.pcap import (Net, dns_lookup, dns_qname, http_exchange, http_req, http_resp,
                        parse_frame, read_pcap, split_http, tcp_streams)

START = 1795996800  # 2026-11-29 00:00:00 UTC

COMMON = ['www.google.com', 'github.com', 'outlook.office365.com', 'slack.com', 'www.wikipedia.org',
          'cdn.jsdelivr.net', 'login.microsoftonline.com', 'api.spotify.com', 'www.youtube.com',
          'ubuntu.com', 'fonts.gstatic.com', 'update.googleapis.com', 'teams.microsoft.com']


def rand_ip(rng):
    return '%d.%d.%d.%d' % (rng.choice([13, 20, 34, 52, 104, 140, 142, 151, 172]),
                            rng.randint(1, 254), rng.randint(1, 254), rng.randint(1, 254))


# =====================================================================  06
class HttpExport(Challenge):
    num, key, title, level, points = 6, 'http_export', 'Leaky Download', 'Medium', 200
    words = 'h77p_0bj3cts_l34k'
    files = ['traffic.pcap']
    story = """
    An employee at ACME downloaded a confidential board document from the
    internal file portal. The network team captured the session. The
    document itself was protected with a password - but users are lazy
    and reuse passwords everywhere. Recover the board notes.
    """
    tools = [('Wireshark / tshark', 'inspect HTTP and export transferred objects'),
             ('unzip / 7-Zip', 'extract the password protected archive')]
    hints = ['HTTP is clear-text: files sent over it can be exported directly from the capture.',
             'Wireshark: File -> Export Objects -> HTTP.',
             'The archive password is the same as the one the user typed into the portal login (POST).']

    def build(self, ctx):
        rng = ctx.rng
        net = Net(rng, START + 9 * 3600 + 1234)
        cli, srv, dns = '192.168.1.23', '10.20.0.15', '192.168.1.1'
        host = 'files.acme-portal.local'
        user = 'j.carter'
        pwd = 'Carter#%04d!' % rng.randint(0, 9999)
        ctx.meta['password'] = pwd
        for n in rng.sample(COMMON, 4):
            dns_lookup(net, cli, dns, n, [rand_ip(rng)])
        dns_lookup(net, cli, dns, host, [srv])
        page = ('<html><head><title>ACME File Portal</title><link rel="stylesheet" href="/static/site.css">'
                '</head><body><img src="/static/logo.png"><h1>ACME File Portal</h1><form method="POST" '
                'action="/login"><input name="username"><input type="password" name="password">'
                '<button>Sign in</button></form></body></html>')
        http_exchange(net, cli, srv, http_req('GET', host, '/'), http_resp(page))
        http_exchange(net, cli, srv, http_req('GET', host, '/static/site.css'),
                      http_resp('body{font-family:sans-serif;background:#f4f4f4}h1{color:#003366}', 'text/css'))
        logo, _ = png.text_card([('ACME', 4)], fg=(255, 255, 255), bg=(0, 51, 102))
        http_exchange(net, cli, srv, http_req('GET', host, '/static/logo.png'), http_resp(logo, 'image/png'))
        net.tick(2, 6)
        body = 'username=%s&password=%s' % (user, urllib.parse.quote(pwd))
        http_exchange(net, cli, srv, http_req('POST', host, '/login', body),
                      http_resp('', status='302 Found', extra='Location: /files\r\nSet-Cookie: sid=%s\r\n' % rng.randbytes(16).hex()))
        listing = ('<html><body><h2>Shared files</h2><ul><li><a href="/download?f=Q3_board_pack.zip">'
                   'Q3_board_pack.zip</a></li><li><a href="/download?f=team_photo.png">team_photo.png'
                   '</a></li><li><a href="/download?f=holiday_rota.txt">holiday_rota.txt</a></li></ul></body></html>')
        http_exchange(net, cli, srv, http_req('GET', host, '/files'), http_resp(listing))
        net.tick(1, 4)
        csv = 'quarter,revenue,ebitda\nQ1,4.1M,0.9M\nQ2,4.6M,1.1M\nQ3,5.2M,1.4M\n'
        notes = ('BOARD NOTES - STRICTLY CONFIDENTIAL\n\n- Acquisition of Globex approved\n'
                 '- Layoffs postponed to Q2\n- Audit reference: %s\n' % ctx.flag)
        z = build_zip([('Q3_summary.csv', csv.encode(), 8),
                       ('confidential/board_notes.txt', notes.encode(), 8)], pwd, rng)
        http_exchange(net, cli, srv, http_req('GET', host, '/download?f=Q3_board_pack.zip'),
                      http_resp(z, 'application/zip', extra='Content-Disposition: attachment; filename="Q3_board_pack.zip"\r\n'))
        photo, _ = png.text_card([('TEAM OUTING 2026', 3), ('nothing to see here', 2)])
        http_exchange(net, cli, srv, http_req('GET', host, '/download?f=team_photo.png'), http_resp(photo, 'image/png'))
        http_exchange(net, cli, srv, http_req('GET', host, '/download?f=holiday_rota.txt'),
                      http_resp('Dec 24: Bob\nDec 25: Alice\nDec 31: Carol\n', 'text/plain'))
        for n in rng.sample(COMMON, 3):
            dns_lookup(net, cli, dns, n, [rand_ip(rng)])
        ctx.write('traffic.pcap', net.to_bytes())

    def solve(self, d, meta, fmt):
        _lt, pkts = read_pcap((d / 'traffic.pcap').read_bytes())
        streams = tcp_streams(pkts)
        pwd = None
        for blob in streams.values():
            if blob.startswith(b'POST /login'):
                _h, body = split_http(blob)
                pwd = urllib.parse.parse_qs(body.decode())['password'][0]
        for blob in streams.values():
            head, body = split_http(blob)
            if 'application/zip' in head:
                z = zipfile.ZipFile(io.BytesIO(body))
                for n in z.namelist():
                    f = find_flags(fmt, z.read(n, pwd=pwd.encode()))
                    if f:
                        return f[0]

    def walkthrough(self, flag, meta):
        return f"""
        1. Open traffic.pcap in Wireshark, filter `http`. You see the user browsing the
           portal, logging in and downloading three files.
        2. Export the files:  File -> Export Objects -> HTTP -> Save All
           or:  tshark -r traffic.pcap --export-objects http,out/
        3. `unzip out/download%3ff=Q3_board_pack.zip` asks for a password.
        4. Find the login: filter `http.request.method == "POST"` and look at the form data
           (or: tshark -r traffic.pcap -Y 'http.request.method=="POST"' -T fields -e urlencoded-form.value)
               username=j.carter  password={meta['password']}
        5. Re-use it:
               $ unzip -P '{meta['password']}' Q3_board_pack.zip
               $ cat confidential/board_notes.txt
               - Audit reference: {flag}
        """


# =====================================================================  07
class DnsTunnel(Challenge):
    num, key, title, level, points = 7, 'dns_tunnel', 'Tunnel Vision', 'Medium', 250
    words = 'dn5_3xf1l_15_r34l'
    files = ['dns.pcap']
    story = """
    The firewall of a small company blocks all outbound traffic except
    DNS. Still, the SOC is convinced that data left the file server
    FS01 last night. Here is a capture of the DNS traffic. Find out what
    was stolen.
    """
    tools = [('Wireshark / tshark', 'filter and export DNS query names'),
             ('sort / cut / tr', 'order and join the chunks'),
             ('base32 (coreutils) / CyberChef', 'decode the exfiltrated data')]
    hints = ['Normal DNS lookups do not have long random looking sub-domains.',
             'Each suspicious query carries a sequence number and a data chunk. Some chunks were sent twice.',
             'The chunk alphabet is a-z and 2-7: that is Base32 (uppercase it and add "=" padding).']

    DOMAIN = 't.cl0udsync-cdn.net'

    def build(self, ctx):
        rng = ctx.rng
        net = Net(rng, START + 2 * 3600 + 777)
        victim, res = '10.10.5.17', '10.10.0.53'
        others = ['10.10.5.%d' % i for i in (21, 33, 48, 102)]
        secret = 'BEGIN|host=FS01|user=svc_backup|file=keys.txt|data=%s|END' % ctx.flag
        b32 = base64.b32encode(secret.encode()).decode().rstrip('=').lower()
        chunks = [b32[i:i + 30] for i in range(0, len(b32), 30)]
        plan = []
        for i, c in enumerate(chunks):
            plan.append((i, c))
            if rng.random() < 0.35:
                plan.append((i, c))
        for i, c in plan:
            for _ in range(rng.randint(1, 4)):
                net.tick(0.05, 1.5)
                dns_lookup(net, rng.choice(others + [victim]), res, rng.choice(COMMON), [rand_ip(rng)])
            net.tick(0.5, 3)
            dns_lookup(net, victim, res, '%03d.%s.%s' % (i, c, self.DOMAIN), [], rcode=3, qtype=16)
        for _ in range(10):
            net.tick(0.1, 2)
            dns_lookup(net, rng.choice(others), res, rng.choice(COMMON), [rand_ip(rng)])
        ctx.write('dns.pcap', net.to_bytes())

    def solve(self, d, meta, fmt):
        _lt, pkts = read_pcap((d / 'dns.pcap').read_bytes())
        parts = {}
        for _ts, raw in pkts:
            p = parse_frame(raw)
            if p and p['proto'] == 17 and p['dport'] == 53:
                q = dns_qname(p['payload'])
                if q.endswith(self.DOMAIN):
                    idx, chunk = q.split('.')[:2]
                    parts[int(idx)] = chunk
        b32 = ''.join(parts[k] for k in sorted(parts)).upper()
        b32 += '=' * (-len(b32) % 8)
        return find_flags(fmt, base64.b32decode(b32))[0]

    def walkthrough(self, flag, meta):
        return f"""
        1. Open dns.pcap and look at the query names (Statistics -> DNS, or):
               $ tshark -r dns.pcap -Y 'dns.flags.response==0' -T fields -e ip.src -e dns.qry.name
           Among normal lookups, 10.10.5.17 queries names like
               000.<30 chars of a-z2-7>.{self.DOMAIN}
               001.<30 chars of a-z2-7>.{self.DOMAIN}  ...
        2. Extract, de-duplicate and order the chunks by their sequence number:
               $ tshark -r dns.pcap -Y 'dns.flags.response==0 && dns.qry.name contains "{self.DOMAIN}"' \\
                   -T fields -e dns.qry.name | sort -u | cut -d. -f2 | tr -d '\\n' > b32.txt
        3. The alphabet [a-z2-7] means Base32. Uppercase and decode (pad with '='):
               $ python3 -c "import base64;s=open('b32.txt').read().strip().upper();print(base64.b32decode(s+'='*(-len(s)%8)))"
               BEGIN|host=FS01|user=svc_backup|file=keys.txt|data={flag}|END
           (CyberChef: "To Upper case" -> "From Base32")
        """


# =====================================================================  08
class LeastSignificant(Challenge):
    num, key, title, level, points = 8, 'least_significant', 'Least Significant', 'Medium', 250
    words = 'l5b_st3g0_m4st3r'
    files = ['aurora.png']
    story = """
    A spy forum shares only pretty wallpapers. Our analysts believe the
    members hide short messages inside the pictures, in a way that does
    not visibly change a single pixel. Extract the hidden message from
    this aurora wallpaper.
    """
    tools = [('zsteg', 'detect LSB steganography in PNG/BMP'),
             ('StegOnline / CyberChef "Extract LSB"', 'browser based bit-plane extraction'),
             ('python3 + Pillow', 'manual extraction')]
    hints = ['The message is in the least significant bits of the pixels.',
             'Channels R, G, B - bit 0 - row by row (xy order), MSB first.',
             'Try: zsteg aurora.png']

    def build(self, ctx):
        rng = ctx.rng
        w, h = 400, 300
        cv = png.plasma(w, h, rng, base=(30, 140, 110))
        msg = b'Meet at dock 7 at midnight. Passphrase: ' + ctx.flag.encode() + b'\x00'
        bits = [(b >> (7 - i)) & 1 for b in msg for i in range(8)]
        k = 0
        for row in cv:
            for px in row:
                for c in range(3):
                    if k < len(bits):
                        px[c] = (px[c] & 0xFE) | bits[k]
                        k += 1
        ctx.write('aurora.png', png.make_png(w, h, png.canvas_rows(cv)))

    def solve(self, d, meta, fmt):
        w, h, ct, rows = png.decode_png((d / 'aurora.png').read_bytes())
        vals = b''.join(rows[:4])
        out = bytearray()
        for i in range(0, len(vals) - 7, 8):
            out.append(int(''.join(str(v & 1) for v in vals[i:i + 8]), 2))
        return find_flags(fmt, bytes(out))[0]

    def walkthrough(self, flag, meta):
        return f"""
        1. Visual inspection, exiftool and strings show nothing.
        2. Run zsteg (gem install zsteg):
               $ zsteg aurora.png
               b1,rgb,lsb,xy  .. text: "Meet at dock 7 at midnight. Passphrase: {flag}"
        3. Alternative (pure python + Pillow):
               from PIL import Image
               im = Image.open('aurora.png').convert('RGB')
               bits = ''.join(str(c & 1) for px in im.getdata() for c in px)
               print(bytes(int(bits[i:i+8], 2) for i in range(0, 8*200, 8)))
        """


# =====================================================================  09
class BrowserHistory(Challenge):
    num, key, title, level, points = 9, 'history_lesson', 'History Lesson', 'Medium', 200
    words = 'br0ws3r_n3v3r_f0rg3ts'
    files = ['History']
    story = """
    We seized the laptop of D. Morgan, suspected of leaking source code.
    Morgan cleared the screen but not the browser profile. This is the
    Chrome "History" database. Our informant says Morgan assembled a key
    in THREE parts: one was pasted online, one was searched for, and one
    is hidden in a download. Rebuild the key (part1 + part2 + part3).
    """
    tools = [('DB Browser for SQLite / sqlite3', 'browse the Chrome History database'),
             ('Hindsight (optional)', 'Chrome forensics parser'),
             ('CyberChef', 'decode Base64 / Hex / ROT13')]
    hints = ['It is an SQLite database. Interesting tables: urls, keyword_search_terms, downloads.',
             'Part 1 is Base64 in a paste URL, part 2 is Hex in a search term.',
             'Part 3 is ROT13 inside a download file name.']

    def build(self, ctx):
        rng = ctx.rng
        f = ctx.flag
        a, b = len(f) // 3, 2 * len(f) // 3
        p1, p2, p3 = f[:a], f[a:b], f[b:]
        path = ctx.out / 'History'
        if path.exists():
            path.unlink()
        db = sqlite3.connect(str(path))
        db.executescript("""
        CREATE TABLE meta(key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);
        CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,title LONGVARCHAR,
          visit_count INTEGER DEFAULT 0 NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,
          last_visit_time INTEGER NOT NULL,hidden INTEGER DEFAULT 0 NOT NULL);
        CREATE TABLE visits(id INTEGER PRIMARY KEY,url INTEGER NOT NULL,visit_time INTEGER NOT NULL,
          from_visit INTEGER,transition INTEGER DEFAULT 0 NOT NULL,segment_id INTEGER,
          visit_duration INTEGER DEFAULT 0 NOT NULL);
        CREATE TABLE keyword_search_terms(keyword_id INTEGER NOT NULL,url_id INTEGER NOT NULL,
          term LONGVARCHAR NOT NULL,normalized_term LONGVARCHAR NOT NULL);
        CREATE TABLE downloads(id INTEGER PRIMARY KEY,guid VARCHAR NOT NULL,current_path LONGVARCHAR NOT NULL,
          target_path LONGVARCHAR NOT NULL,start_time INTEGER NOT NULL,received_bytes INTEGER NOT NULL,
          total_bytes INTEGER NOT NULL,state INTEGER NOT NULL,danger_type INTEGER NOT NULL,
          interrupt_reason INTEGER NOT NULL,end_time INTEGER NOT NULL,opened INTEGER NOT NULL,
          referrer VARCHAR NOT NULL,tab_url VARCHAR NOT NULL,mime_type VARCHAR(255) NOT NULL);
        CREATE TABLE downloads_url_chains(id INTEGER NOT NULL,chain_index INTEGER NOT NULL,
          url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index));
        """)
        db.execute("INSERT INTO meta VALUES('version','66'),('last_compatible_version','16')")
        chrome = lambda t: int((t + 11644473600) * 1e6)
        t = START + 8 * 3600
        sites = [('https://mail.google.com/mail/u/0/#inbox', 'Inbox (3) - Gmail'),
                 ('https://github.com/', 'GitHub'), ('https://stackoverflow.com/questions', 'Questions - Stack Overflow'),
                 ('https://www.reddit.com/r/programming/', 'r/programming'),
                 ('https://news.ycombinator.com/', 'Hacker News'), ('https://www.youtube.com/', 'YouTube'),
                 ('https://docs.python.org/3/library/zipfile.html', 'zipfile - Python docs'),
                 ('https://www.linkedin.com/jobs/', 'Jobs | LinkedIn'),
                 ('https://protonmail.com/login', 'Proton Mail - Login'),
                 ('https://www.amazon.com/', 'Amazon.com'), ('https://weather.com/', 'Weather Forecast')]
        rows = []
        for _ in range(140):
            t += rng.randint(20, 600)
            u, ti = rng.choice(sites)
            rows.append((u, ti, t))
        for q in ['how to delete git history', 'best vpn no logs', 'pastebin alternative anonymous',
                  'can employer see incognito', 'competitor salary software engineer']:
            t += rng.randint(30, 900)
            rows.append(('https://www.google.com/search?q=' + urllib.parse.quote_plus(q),
                         q + ' - Google Search', t, q))
        t += 300
        rows.append(('https://paste.anonbin.example/raw/' + base64.b64encode(p1.encode()).decode(),
                     'Paste 1/3 - AnonBin', t))
        t += 420
        q = 'part 2 of 3 ' + p2.encode().hex()
        rows.append(('https://www.google.com/search?q=' + urllib.parse.quote_plus(q), q + ' - Google Search', t, q))
        for _ in range(30):
            t += rng.randint(20, 600)
            u, ti = rng.choice(sites)
            rows.append((u, ti, t))
        rng.shuffle(rows)
        rows.sort(key=lambda r: r[2])
        for r in rows:
            cur = db.execute('INSERT INTO urls(url,title,visit_count,typed_count,last_visit_time,hidden) '
                             'VALUES(?,?,?,?,?,0)', (r[0], r[1], 1, 0, chrome(r[2])))
            uid = cur.lastrowid
            db.execute('INSERT INTO visits(url,visit_time,from_visit,transition,segment_id,visit_duration) '
                       'VALUES(?,?,0,805306368,0,?)', (uid, chrome(r[2]), rng.randint(1, 9) * 10 ** 6))
            if len(r) == 4:
                db.execute('INSERT INTO keyword_search_terms VALUES(2,?,?,?)', (uid, r[3], r[3].lower()))
        dls = [('C:\\Users\\dmorgan\\Downloads\\vpn_setup_x64.exe', 'https://vpn.example/dl/setup.exe', 'application/octet-stream'),
               ('C:\\Users\\dmorgan\\Downloads\\part3_' + codecs.encode(p3, 'rot13') + '.txt',
                'https://files.anonbin.example/get/a81fe2', 'text/plain'),
               ('C:\\Users\\dmorgan\\Downloads\\resume_2026.pdf', 'https://drive.example/u/resume', 'application/pdf')]
        for i, (tp, url, mime) in enumerate(dls, 1):
            st = chrome(START + 9 * 3600 + i * 777)
            db.execute('INSERT INTO downloads VALUES(?,?,?,?,?,?,?,1,0,0,?,0,?,?,?)',
                       (i, rng.randbytes(16).hex(), tp, tp, st, 4096 * i, 4096 * i, st + 900000,
                        url, url, mime))
            db.execute('INSERT INTO downloads_url_chains VALUES(?,0,?)', (i, url))
        db.commit()
        db.close()
        ctx.meta['parts'] = [p1, p2, p3]

    def solve(self, d, meta, fmt):
        db = sqlite3.connect(str(d / 'History'))
        u = db.execute("SELECT url FROM urls WHERE title LIKE 'Paste 1/3%'").fetchone()[0]
        p1 = base64.b64decode(u.rsplit('/', 1)[1]).decode()
        t = db.execute("SELECT term FROM keyword_search_terms WHERE term LIKE 'part 2 of 3%'").fetchone()[0]
        p2 = bytes.fromhex(t.split()[-1]).decode()
        tp = db.execute("SELECT target_path FROM downloads WHERE target_path LIKE '%part3_%'").fetchone()[0]
        p3 = codecs.decode(tp.rsplit('part3_', 1)[1][:-4], 'rot13')
        db.close()
        return find_flags(fmt, p1 + p2 + p3)[0]

    def walkthrough(self, flag, meta):
        p1, p2, p3 = meta['parts']
        return f"""
        1. `file History` -> SQLite 3.x database. Open it with DB Browser for SQLite or sqlite3.
        2. Part 1 - the paste:
               sqlite> SELECT url,title FROM urls WHERE url LIKE '%paste%';
               https://paste.anonbin.example/raw/{base64.b64encode(p1.encode()).decode()} | Paste 1/3
           Base64 decode the last path element -> {p1}
        3. Part 2 - the search:
               sqlite> SELECT term FROM keyword_search_terms;
               part 2 of 3 {p2.encode().hex()}
           Hex decode -> {p2}
        4. Part 3 - the download:
               sqlite> SELECT target_path FROM downloads;
               C:\\Users\\dmorgan\\Downloads\\part3_{codecs.encode(p3, 'rot13')}.txt
           ROT13 decode -> {p3}
        5. Join the three parts:  {flag}
        """


# =====================================================================  10
class Spectrogram(Challenge):
    num, key, title, level, points = 10, 'sound_of_flag', 'The Sound of Secrets', 'Medium', 300
    words = 's33_th3_s0und'
    files = ['transmission.wav']
    story = """
    A pirate radio station interrupted its music for ten seconds and
    broadcast this weird screeching noise. Ham radio operators say it
    "looks" much better than it sounds.
    """
    tools = [('Sonic Visualiser', 'Layer -> Add Spectrogram'),
             ('Audacity', 'track menu -> Spectrogram view'),
             ('sox', 'sox transmission.wav -n spectrogram -o spec.png')]
    hints = ['Don\'t listen to it - look at it.',
             'Plot frequency against time.',
             'Spectrogram view, frequency range ~5-9.5 kHz.']

    SR, COL, LEAD, TOP, STEP = 22050, 0.04, 0.5, 9000, 600

    def build(self, ctx):
        rng = ctx.rng
        bmp = render(ctx.flag)
        ncol = len(bmp[0])
        spc = int(self.SR * self.COL)
        lead = int(self.SR * self.LEAD)
        total = lead * 2 + ncol * spc
        tw = 2 * math.pi / self.SR
        samples = [0.0] * total
        for n in range(total):
            samples[n] = 0.15 * math.sin(tw * 440 * n) * (0.5 + 0.5 * math.sin(tw * 3 * n)) + rng.uniform(-0.08, 0.08)
        for c in range(ncol):
            base = lead + c * spc
            for r in range(7):
                if not bmp[r][c]:
                    continue
                f0 = self.TOP - r * self.STEP
                for df in (-200, -100, 0, 100, 200):
                    w = tw * (f0 + df)
                    for n in range(base, base + spc):
                        samples[n] += 0.12 * math.sin(w * n)
        peak = max(abs(s) for s in samples)
        frames = struct.pack('<%dh' % total, *(int(s / peak * 30000) for s in samples))
        b = io.BytesIO()
        with wave.open(b, 'wb') as wv:
            wv.setnchannels(1)
            wv.setsampwidth(2)
            wv.setframerate(self.SR)
            wv.writeframes(frames)
        ctx.write('transmission.wav', b.getvalue())

    def solve(self, d, meta, fmt):
        with wave.open(str(d / 'transmission.wav'), 'rb') as wv:
            raw = wv.readframes(wv.getnframes())
        s = struct.unpack('<%dh' % (len(raw) // 2), raw)
        spc = int(self.SR * self.COL)
        lead = int(self.SR * self.LEAD)
        ncol = (len(s) - 2 * lead) // spc
        pw = []
        for c in range(ncol):
            seg = s[lead + c * spc + 150: lead + c * spc + 150 + 512]
            row = []
            for r in range(7):
                k = 2 * math.cos(2 * math.pi * (self.TOP - r * self.STEP) / self.SR)
                s1 = s2 = 0.0
                for x in seg:
                    s1, s2 = x + k * s1 - s2, s1
                row.append(s1 * s1 + s2 * s2 - k * s1 * s2)
            pw.append(row)
        thr = max(max(r) for r in pw) * 0.1
        bmp = [[1 if pw[c][r] > thr else 0 for c in range(ncol)] for r in range(7)]
        return ocr(bmp, 0, 0, 1)

    def walkthrough(self, flag, meta):
        return f"""
        1. Listening gives only a beep and screeching.
        2. Open the file in Sonic Visualiser: Layer -> Add Spectrogram
           (or Audacity: click the track name -> Spectrogram; set max frequency ~10 kHz)
           or render it from the command line:
               $ sox transmission.wav -n spectrogram -x 2000 -y 513 -o spec.png
        3. Between ~5 kHz and ~9.2 kHz the text is drawn in time/frequency:
               {flag}
        """


CHALLENGES = [HttpExport(), DnsTunnel(), LeastSignificant(), BrowserHistory(), Spectrogram()]
