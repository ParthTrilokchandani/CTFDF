"""Packet crafting + pcap read/write (stdlib only)."""
import hashlib
import struct

FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16


def csum(data):
    if len(data) % 2:
        data += b'\x00'
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff


def ip2b(ip):
    return bytes(int(x) for x in ip.split('.'))


def b2ip(b):
    return '.'.join(str(x) for x in b)


def mac_for(ip):
    h = hashlib.md5(ip.encode()).digest()
    return b'\x02' + h[:5]


def eth(src_mac, dst_mac, payload, etype=0x0800):
    return dst_mac + src_mac + struct.pack('!H', etype) + payload


def ipv4(src, dst, proto, payload, ttl=64, ident=0):
    hdr = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), ident & 0xffff, 0x4000,
                      ttl, proto, 0, ip2b(src), ip2b(dst))
    hdr = hdr[:10] + struct.pack('!H', csum(hdr)) + hdr[12:]
    return hdr + payload


def udp(src, dst, sport, dport, payload):
    ln = 8 + len(payload)
    ph = ip2b(src) + ip2b(dst) + struct.pack('!BBH', 0, 17, ln)
    c = csum(ph + struct.pack('!HHHH', sport, dport, ln, 0) + payload) or 0xffff
    return struct.pack('!HHHH', sport, dport, ln, c) + payload


def tcp(src, dst, sport, dport, seq, ack, flags, payload=b'', win=64240):
    h = struct.pack('!HHIIBBHHH', sport, dport, seq & 0xffffffff, ack & 0xffffffff,
                    5 << 4, flags, win, 0, 0)
    ph = ip2b(src) + ip2b(dst) + struct.pack('!BBH', 0, 6, len(h) + len(payload))
    c = csum(ph + h + payload)
    return h[:16] + struct.pack('!H', c) + h[18:] + payload


def icmp(itype, code, ident, seq, payload):
    h = struct.pack('!BBHHH', itype, code, 0, ident, seq)
    c = csum(h + payload)
    return struct.pack('!BBHHH', itype, code, c, ident, seq) + payload


class Pcap:
    def __init__(self, linktype=1):
        self.linktype = linktype
        self.pkts = []

    def add(self, ts, data):
        self.pkts.append((ts, data))

    def to_bytes(self):
        out = [struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 262144, self.linktype)]
        for ts, d in sorted(self.pkts, key=lambda p: p[0]):
            sec = int(ts)
            usec = int(round((ts - sec) * 1e6))
            if usec >= 1000000:
                sec, usec = sec + 1, usec - 1000000
            out.append(struct.pack('<IIII', sec, usec, len(d), len(d)) + d)
        return b''.join(out)


class Net:
    """Ethernet/IPv4 world with a running clock."""

    def __init__(self, rng, start_ts):
        self.rng = rng
        self.ts = start_ts
        self.pcap = Pcap(1)
        self.ident = rng.randint(1000, 60000)

    def tick(self, lo=0.0003, hi=0.03):
        self.ts += self.rng.uniform(lo, hi)
        return self.ts

    def emit(self, src, dst, proto, l4, ttl=64, dt=None):
        if dt is None:
            self.tick()
        else:
            self.ts += dt
        self.ident += 1
        frame = eth(mac_for(src), mac_for(dst), ipv4(src, dst, proto, l4, ttl, self.ident))
        self.pcap.add(self.ts, frame)

    def udp(self, src, dst, sport, dport, payload, ttl=64, dt=None):
        self.emit(src, dst, 17, udp(src, dst, sport, dport, payload), ttl, dt)

    def icmp(self, src, dst, itype, ident, seq, payload, ttl=64, dt=None):
        self.emit(src, dst, 1, icmp(itype, 0, ident, seq, payload), ttl, dt)

    def tcp_session(self, cip, sip, sport, cport=None):
        return TcpSession(self, cip, cport or self.rng.randint(40000, 65000), sip, sport)

    def to_bytes(self):
        return self.pcap.to_bytes()


class TcpSession:
    def __init__(self, net, cip, cport, sip, sport):
        self.n = net
        self.c = (cip, cport)
        self.s = (sip, sport)
        self.cseq = net.rng.getrandbits(31)
        self.sseq = net.rng.getrandbits(31)

    def _pkt(self, from_client, flags, payload=b''):
        if from_client:
            (a, ap), (b, bp), seq, ack = self.c, self.s, self.cseq, self.sseq
        else:
            (a, ap), (b, bp), seq, ack = self.s, self.c, self.sseq, self.cseq
        self.n.emit(a, b, 6, tcp(a, b, ap, bp, seq, ack if flags & ACK else 0, flags, payload))

    def open(self):
        self._pkt(True, SYN)
        self.cseq += 1
        self._pkt(False, SYN | ACK)
        self.sseq += 1
        self._pkt(True, ACK)
        return self

    def send(self, from_client, data, mss=1400):
        for i in range(0, len(data), mss):
            seg = data[i:i + mss]
            self._pkt(from_client, PSH | ACK, seg)
            if from_client:
                self.cseq += len(seg)
            else:
                self.sseq += len(seg)
            self._pkt(not from_client, ACK)
        return self

    def close(self):
        self._pkt(True, FIN | ACK)
        self.cseq += 1
        self._pkt(False, FIN | ACK)
        self.sseq += 1
        self._pkt(True, ACK)


# ------------------------------------------------------------------ reading
def read_pcap(data):
    magic, = struct.unpack('<I', data[:4])
    if magic != 0xa1b2c3d4:
        raise ValueError('unsupported pcap')
    linktype, = struct.unpack('<I', data[20:24])
    pos = 24
    pkts = []
    while pos + 16 <= len(data):
        sec, usec, incl, _orig = struct.unpack('<IIII', data[pos:pos + 16])
        pkts.append((sec + usec / 1e6, data[pos + 16:pos + 16 + incl]))
        pos += 16 + incl
    return linktype, pkts


def parse_frame(raw):
    if len(raw) < 34 or struct.unpack('!H', raw[12:14])[0] != 0x0800:
        return None
    ip = raw[14:]
    ihl = (ip[0] & 15) * 4
    tot, = struct.unpack('!H', ip[2:4])
    p = {'ttl': ip[8], 'proto': ip[9], 'src': b2ip(ip[12:16]), 'dst': b2ip(ip[16:20])}
    l4 = ip[ihl:tot]
    if p['proto'] == 6:
        sp, dp, seq, ack, off, fl = struct.unpack('!HHIIBB', l4[:14])
        p.update(sport=sp, dport=dp, seq=seq, ack=ack, flags=fl, payload=l4[(off >> 4) * 4:])
    elif p['proto'] == 17:
        sp, dp = struct.unpack('!HH', l4[:4])
        p.update(sport=sp, dport=dp, payload=l4[8:])
    elif p['proto'] == 1:
        t, c, _ck, ident, seq = struct.unpack('!BBHHH', l4[:8])
        p.update(itype=t, code=c, ident=ident, iseq=seq, payload=l4[8:])
    return p


def tcp_streams(pkts):
    """Return {(src,sport,dst,dport): bytes} reassembled by sequence number."""
    segs = {}
    for _ts, raw in pkts:
        p = parse_frame(raw)
        if not p or p['proto'] != 6 or not p['payload']:
            continue
        key = (p['src'], p['sport'], p['dst'], p['dport'])
        segs.setdefault(key, {})[p['seq']] = p['payload']
    return {k: b''.join(v[s] for s in sorted(v)) for k, v in segs.items()}


def split_http(blob):
    """Split one direction of a Connection: close HTTP stream into (headers, body)."""
    head, _, body = blob.partition(b'\r\n\r\n')
    return head.decode('latin-1'), body


# --------------------------------------------------------------------- DNS
def dns_name(name):
    return b''.join(bytes([len(p)]) + p.encode() for p in name.strip('.').split('.')) + b'\x00'


def dns_query(qid, name, qtype=1):
    return struct.pack('!HHHHHH', qid, 0x0100, 1, 0, 0, 0) + dns_name(name) + struct.pack('!HH', qtype, 1)


def dns_response(qid, name, qtype=1, ips=(), rcode=0, ttl=300):
    ans = b''
    for ip in ips:
        ans += struct.pack('!HHHIH', 0xC00C, 1, 1, ttl, 4) + ip2b(ip)
    return (struct.pack('!HHHHHH', qid, 0x8180 | rcode, 1, len(ips), 0, 0) + dns_name(name) +
            struct.pack('!HH', qtype, 1) + ans)


def dns_qname(payload):
    pos, labels = 12, []
    while payload[pos]:
        ln = payload[pos]
        labels.append(payload[pos + 1:pos + 1 + ln].decode('latin-1'))
        pos += 1 + ln
    return '.'.join(labels)


def dns_lookup(net, client, resolver, name, ips, rcode=0, qtype=1):
    qid = net.rng.getrandbits(16)
    sport = net.rng.randint(30000, 65000)
    net.udp(client, resolver, sport, 53, dns_query(qid, name, qtype))
    net.udp(resolver, client, 53, sport, dns_response(qid, name, qtype, ips, rcode), dt=net.rng.uniform(0.004, 0.04))


def http_exchange(net, cip, sip, request, response, sport=80):
    s = net.tcp_session(cip, sip, sport).open()
    s.send(True, request)
    net.tick(0.01, 0.12)
    s.send(False, response)
    s.close()


def http_resp(body, ctype='text/html', status='200 OK', extra=''):
    if isinstance(body, str):
        body = body.encode()
    return ('HTTP/1.1 %s\r\nServer: nginx/1.24.0\r\nDate: Sat, 28 Nov 2026 10:00:00 GMT\r\n'
            'Content-Type: %s\r\nContent-Length: %d\r\n%sConnection: close\r\n\r\n'
            % (status, ctype, len(body), extra)).encode() + body


def http_req(method, host, path, body=b'', ctype=None, ua='Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0'):
    if isinstance(body, str):
        body = body.encode()
    h = '%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\n' % (method, path, host, ua)
    if body:
        h += 'Content-Type: %s\r\nContent-Length: %d\r\n' % (ctype or 'application/x-www-form-urlencoded', len(body))
    return (h + 'Connection: close\r\n\r\n').encode() + body
