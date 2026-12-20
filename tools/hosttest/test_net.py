"""Host-side protocol test for webprobe web_net.c (TCP/HTTP routes, backup
streaming, uploads, multipart strip, stray-SYN guard, retransmit)."""
import ctypes as C
import os
import struct
import sys

DLL = C.CDLL(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'test_net.dll'))

DEV_MAC = bytes.fromhex('002947000032')
PC_MAC = bytes.fromhex('020000000002')
DEV_IP = bytes([192, 168, 0, 250])
PC_IP = bytes([192, 168, 0, 205])

SYN, FIN, RST, PSH, ACK = 0x02, 0x01, 0x04, 0x08, 0x10


class RT(C.Structure):
    _fields_ = [
        ('boot_base', C.c_uint64),
        ('server_mac', C.c_uint8 * 6),
        ('server_ip', C.c_uint8 * 4),
        ('client_ip', C.c_uint8 * 4),
        ('netmask', C.c_uint8 * 4),
        ('upload_buf', C.c_void_p),
        ('upload_cap', C.c_uint32),
        ('upload_len', C.c_uint32),
        ('upload_mtd', C.c_uint32),
        ('dry_run', C.c_uint32),
        ('pending_action', C.c_int),
        ('status_msg', C.c_char * 256),
        ('last_result', C.c_int),
    ]


DLL.test_sizeof_rt.restype = C.c_int
DLL.test_tx_count.restype = C.c_int
DLL.test_tx_len.argtypes = [C.c_int]
DLL.test_tx_len.restype = C.c_uint32
DLL.test_tx_ptr.argtypes = [C.c_int]
DLL.test_tx_ptr.restype = C.POINTER(C.c_uint8)
DLL.web_net_rx.argtypes = [C.POINTER(RT), C.c_void_p, C.c_uint32, C.c_uint32]
DLL.web_net_tick.argtypes = [C.POINTER(RT), C.c_uint32]
DLL.web_net_active.restype = C.c_int


def csum(data):
    if len(data) % 2:
        data += b'\0'
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff


def tcp_frame(sport, seq, ack, flags, payload=b'', src_ip=PC_IP, dst_ip=DEV_IP,
              src_mac=PC_MAC, dst_mac=DEV_MAC):
    tcp = struct.pack('!HHIIBBHHH', sport, 80, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
    pseudo = src_ip + dst_ip + struct.pack('!BBH', 0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack('!H', csum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, src_ip, dst_ip)
    ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]
    return dst_mac + src_mac + b'\x08\x00' + ip + tcp


def parse(frame):
    if len(frame) < 34 or frame[12:14] != b'\x08\x00' or frame[23] != 6:
        return None
    ihl = (frame[14] & 0xf) * 4
    tot = struct.unpack('!H', frame[16:18])[0]
    t = frame[14 + ihl:14 + tot]
    if len(t) < 20:
        return None
    sp, dp, seq, ack, off, flags, wnd, cs, urg = struct.unpack('!HHIIBBHHH', t[:20])
    doff = (off >> 4) * 4
    return dict(sport=sp, dport=dp, seq=seq, ack=ack, flags=flags, data=t[doff:], wnd=wnd)


class Session:
    def __init__(self, rt, now=1000, port=40000):
        self.rt = rt
        self.port = port
        self.now = now
        DLL.test_reset()
        DLL.test_set_now(now)
        self.cseq = 5000
        self.snext = None
        self.got = {}
        self.fin_seq = None
        self.max_ack = 0
        self.frames_in = 0
        self.early = []

    def feed(self, frame):
        buf = C.create_string_buffer(frame, len(frame))
        DLL.web_net_rx(C.byref(self.rt), buf, len(frame), self.now)
        DLL.web_net_tick(C.byref(self.rt), self.now)
        self.frames_in += 1

    def take_tx(self):
        out = []
        n = DLL.test_tx_count()
        for i in range(n):
            out.append(ctypes_string(DLL.test_tx_ptr(i), DLL.test_tx_len(i)))
        DLL.test_clear_tx()
        return out

    def drain_frames(self):
        frames = self.early + self.take_tx()
        self.early = []
        return frames

    def handshake(self):
        self.feed(tcp_frame(self.port, self.cseq, 0, SYN))
        synack = None
        for f in self.drain_frames():
            p = parse(f)
            if p and (p['flags'] & (SYN | ACK)) == (SYN | ACK):
                synack = p
        assert synack is not None, 'no SYN-ACK'
        self.cseq += 1
        self.snext = synack['seq'] + 1
        self.feed(tcp_frame(self.port, self.cseq, self.snext, ACK))
        leftover = self.drain_frames()
        assert not leftover, 'unexpected tx after handshake ack'

    def send_raw(self, data, segment=1200):
        for i in range(0, len(data), segment):
            chunk = data[i:i + segment]
            self.feed(tcp_frame(self.port, self.cseq, self.snext, ACK | PSH, chunk))
            self.cseq += len(chunk)
            for f in self.take_tx():
                p = parse(f)
                if p and (p['data'] or (p['flags'] & (FIN | RST))):
                    self.early.append(f)

    def pump_once(self, skip_ack_seq=None):
        frames = self.drain_frames()
        saw = False
        ack_to_send = None
        for f in frames:
            p = parse(f)
            if not p:
                continue
            saw = True
            fl = p['flags']
            if fl & RST:
                self.fin_seq = 'rst'
                continue
            if fl & SYN:
                continue
            dlen = len(p['data'])
            end = p['seq'] + dlen
            if dlen:
                self.got.setdefault(p['seq'], p['data'])
                if end > self.max_ack:
                    self.max_ack = end
            if fl & FIN:
                self.fin_seq = end
                if end + 1 > self.max_ack:
                    self.max_ack = end + 1
        if saw and self.max_ack > self.snext:
            if skip_ack_seq is not None and self.max_ack == skip_ack_seq:
                return True  # deliberately drop this ACK
            self.snext = self.max_ack
            self.feed(tcp_frame(self.port, self.cseq, self.snext, ACK))
        return saw

    def finish(self, max_iter=2000, drop_first_ack=False):
        dropped = False
        for _ in range(max_iter):
            if not DLL.web_net_active() and self.fin_seq is not None:
                break
            skip = None
            if drop_first_ack and not dropped and self.got:
                # drop the first ACK of the response data, wait for retransmit timer
                skip = self.max_ack
                dropped = True
                self.pump_once(skip_ack_seq=skip)
                self.now += 700
                DLL.test_set_now(self.now)
                DLL.web_net_tick(C.byref(self.rt), self.now)
                continue
            if not self.pump_once():
                # timer retransmission path
                self.now += 700
                DLL.test_set_now(self.now)
                DLL.web_net_tick(C.byref(self.rt), self.now)
                if not self.got:
                    break
        return self.response()

    def response(self):
        if not self.got:
            return b''
        keys = sorted(self.got.keys())
        pos = keys[0]
        out = bytearray()
        while pos in self.got:
            out += self.got[pos]
            pos += len(self.got[pos])
        return bytes(out)


def ctypes_string(ptr, n):
    return bytes(bytearray(ptr[i] for i in range(n)))


def split_http(resp):
    hdr, _, body = resp.partition(b'\r\n\r\n')
    lines = hdr.split(b'\r\n')
    status = lines[0].decode()
    hdrs = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(b':')
        hdrs[k.decode().lower()] = v.strip().decode()
    return status, hdrs, body


def make_rt():
    rt = RT()
    buf = C.create_string_buffer(6 * 1024 * 1024)
    rt.upload_buf = C.cast(buf, C.c_void_p)
    rt.upload_cap = 4 * 1024 * 1024
    rt.server_mac = (C.c_uint8 * 6)(*DEV_MAC)
    rt.server_ip = (C.c_uint8 * 4)(*DEV_IP)
    rt.client_ip = (C.c_uint8 * 4)(*PC_IP)
    rt.netmask = (C.c_uint8 * 4)(255, 255, 255, 0)
    DLL.web_net_init(C.byref(rt))
    return rt, buf


fails = []


def check(cond, what):
    if cond:
        print('ok:', what)
    else:
        print('FAIL:', what)
        fails.append(what)


def request(rt, method_path, body=b'', headers=b'', now=1000, port=40000, **kw):
    s = Session(rt, now=now, port=port)
    s.handshake()
    if method_path.startswith('GET'):
        req = method_path.encode() + b' HTTP/1.1\r\nHost: 192.168.0.250\r\n' + headers + b'\r\n'
    elif body or headers:
        req = (method_path.encode() + b' HTTP/1.1\r\nHost: 192.168.0.250\r\n' +
               b'Content-Type: application/octet-stream\r\n' +
               b'Content-Length: ' + str(len(body)).encode() + b'\r\n' + headers + b'\r\n')
    else:
        req = method_path.encode() + b' HTTP/1.1\r\nHost: 192.168.0.250\r\nContent-Length: 0\r\n\r\n'
    if body:
        s.send_raw(req, 1200)
        # send body in segments too
        s.send_raw(body, 1200)
    else:
        s.send_raw(req, 1200)
    resp = s.finish(**kw)
    return s, split_http(resp)


# ---- 0. struct sanity ----
try:
    rt, ubuf = make_rt()
    check(C.sizeof(RT) == DLL.test_sizeof_rt(), 'web_runtime layout matches (%d)' % C.sizeof(RT))
except Exception as e:
    print('FATAL', e)
    sys.exit(1)

# ---- 1. GET / page ----
rt, ubuf = make_rt()
s, (status, hdrs, body) = request(rt, 'GET /')
check(status == 'HTTP/1.1 200 OK', 'GET / -> 200')
check('text/html' in hdrs.get('content-type', ''), 'GET / content-type html')
check(int(hdrs.get('content-length', 0)) == len(body), 'GET / content-length matches body')
check('F7615MV30 BootWeb 恢复台'.encode() in body, 'GET / full console page served')
check(b'/api/backup?mtd=' in body and b'/api/restore_mtd' in body and b'/api/update_bootweb' in body,
      'page includes backup/restore/bootweb endpoints')
check(DLL.web_net_active() == 0, 'conn closed after response')

# ---- 2. GET /api/info ----
rt, ubuf = make_rt()
DLL.test_set_info(b'{"model":"F7615MV30","version":"v2.3","parts":[{"idx":0}]}')
s, (status, hdrs, body) = request(rt, 'GET /api/info')
check(status == 'HTTP/1.1 200 OK' and hdrs.get('content-type') == 'application/json', 'info 200 json')
check(b'"model":"F7615MV30"' in body and b'"parts":[{"idx":0}]' in body and b'"last":""' in body, 'info body passthrough')

# ---- 3. backup streaming (multi-window) ----
rt, ubuf = make_rt()
DLL.test_set_backup_size(200000)
s, (status, hdrs, body) = request(rt, 'GET /api/backup?mtd=4')
expect = bytes(((o * 7 + 4 * 13 + 3) & 0xff) for o in range(200000))
check(status == 'HTTP/1.1 200 OK', 'backup 200')
check(hdrs.get('content-type') == 'application/octet-stream', 'backup content-type')
check(hdrs.get('content-disposition') == 'attachment; filename="mtd4_ubi.bin"', 'backup disposition filename')
check(int(hdrs.get('content-length', -1)) == 200000, 'backup content-length')
check(body == expect, 'backup body streamed intact (200000 B, windowed)')
check(DLL.test_get_susp() == 1 and DLL.test_get_res() == 1,
      'wdt suspend/resume around backup (susp=%d res=%d)' % (DLL.test_get_susp(), DLL.test_get_res()))

# ---- 3b. backup with one dropped ACK -> retransmit timer ----
rt, ubuf = make_rt()
DLL.test_set_backup_size(6000)
s, (status, hdrs, body) = request(rt, 'GET /api/backup?mtd=3', drop_first_ack=True)
expect = bytes(((o * 7 + 3 * 13 + 3) & 0xff) for o in range(6000))
check(status == 'HTTP/1.1 200 OK' and body == expect, 'backup survives one dropped ACK (tick retransmit)')

# ---- 4. backup errors ----
rt, ubuf = make_rt()
s, (status, hdrs, body) = request(rt, 'GET /api/backup?mtd=0')  # stub: mtd0 prepare fails
check(status == 'HTTP/1.1 404 Not Found', 'backup mtd0 unavailable -> 404')
s, (status, hdrs, body) = request(rt, 'GET /api/backup?mtd=9')
check(status == 'HTTP/1.1 404 Not Found', 'backup invalid mtd -> 404')
s, (status, hdrs, body) = request(rt, 'GET /api/backup?mtd=abc')
check(status == 'HTTP/1.1 404 Not Found', 'backup bad mtd param -> 404')

# ---- 5. POST /api/reboot ----
rt, ubuf = make_rt()
s, (status, hdrs, body) = request(rt, 'POST /api/reboot')
check(status == 'HTTP/1.1 200 OK' and rt.pending_action == 3, 'reboot sets WEB_ACT_REBOOT after flush')
check(DLL.web_net_active() == 0, 'reboot response flushed before net_loop exit signal')
check('恢复台' in body.decode('utf-8', 'ignore'), 'reboot reply text')

# ---- 6. POST /api/update_bootweb raw ----
rt, ubuf = make_rt()
DLL.test_set_bw(0, b'bw ok')
uimg = b'\x27\x05\x19\x56' + bytes(range(256)) * 4
s, (status, hdrs, body) = request(rt, 'POST /api/update_bootweb', body=uimg)
check(status == 'HTTP/1.1 200 OK' and rt.pending_action == 6, 'update_bootweb sets action 6')
check(rt.upload_len == len(uimg), 'update_bootweb upload_len')
check(C.string_at(rt.upload_buf, len(uimg)) == uimg, 'update_bootweb upload bytes intact')

# ---- 6b. multipart update_bootweb ----
rt, ubuf = make_rt()
DLL.test_set_bw(0, b'bw ok')
mp = (b'------WebKitFormBoundaryABC\r\nContent-Disposition: form-data; name="bwfw"; filename="x.uImage"\r\n'
      b'Content-Type: application/octet-stream\r\n\r\n' + uimg + b'\r\n------WebKitFormBoundaryABC--\r\n')
s, (status, hdrs, body) = request(rt, 'POST /api/update_bootweb', body=mp)
check(status == 'HTTP/1.1 200 OK' and rt.pending_action == 6 and rt.upload_len == len(uimg) and
      C.string_at(rt.upload_buf, len(uimg)) == uimg, 'multipart update_bootweb stripped correctly')

# ---- 6c. update_bootweb validation failure ----
rt, ubuf = make_rt()
DLL.test_set_bw(-1, 'uImage 数据 CRC32 校验失败'.encode())
s, (status, hdrs, body) = request(rt, 'POST /api/update_bootweb', body=uimg)
check(status == 'HTTP/1.1 400 Bad Request' and rt.pending_action == 0 and
      b'CRC32' in body and rt.last_result == -1, 'update_bootweb bad image -> 400')

# ---- 6d. update_bootweb oversized -> 413 ----
rt, ubuf = make_rt()
big = b'A' * (0x40000 + 2049)
s, (status, hdrs, body) = request(rt, 'POST /api/update_bootweb', body=big)
check(status.startswith('HTTP/1.1 413'), 'update_bootweb oversize -> 413')
check(rt.pending_action == 0, 'oversize rejected without action')

# ---- 7. POST /api/flash raw body ----
rt, ubuf = make_rt()
DLL.test_set_validate(0, b'ok')
fw = bytes((i * 3) & 0xff for i in range(30000))
s, (status, hdrs, body) = request(rt, 'POST /api/flash', body=fw)
check(status == 'HTTP/1.1 200 OK' and rt.pending_action == 1, 'flash sets action 1')
check(rt.upload_len == len(fw) and C.string_at(rt.upload_buf, len(fw)) == fw, 'flash upload bytes intact')

# ---- 7b. legacy /upload alias ----
rt, ubuf = make_rt()
DLL.test_set_validate(0, b'ok')
s, (status, hdrs, body) = request(rt, 'POST /upload', body=fw)
check(status == 'HTTP/1.1 200 OK' and rt.pending_action == 1 and rt.upload_len == len(fw), '/upload alias works')

# ---- 7c. flash validation failure ----
rt, ubuf = make_rt()
DLL.test_set_validate(-1, '不支持的文件：未找到 sysupgrade tar 头'.encode())
s, (status, hdrs, body) = request(rt, 'POST /api/flash', body=b'junk' * 100)
check(status == 'HTTP/1.1 400 Bad Request' and rt.pending_action == 0 and rt.last_result == -1 and
      'sysupgrade'.encode() in body, 'flash bad image -> 400 with message')
check('sysupgrade'.encode() in bytes(rt.status_msg), 'flash failure saved to status_msg')

# ---- 8. POST /api/restore_mtd ----
rt, ubuf = make_rt()
DLL.test_set_rst(0, b'rst ok')
rdata = bytes((i * 5) & 0xff for i in range(9000))
s, (status, hdrs, body) = request(rt, 'POST /api/restore_mtd?mtd=2', body=rdata)
check(status == 'HTTP/1.1 200 OK' and rt.pending_action == 7 and rt.upload_mtd == 2, 'restore_mtd sets action 7 / mtd 2')
check(rt.upload_len == len(rdata) and C.string_at(rt.upload_buf, len(rdata)) == rdata, 'restore_mtd bytes intact')

rt, ubuf = make_rt()
s, (status, hdrs, body) = request(rt, 'POST /api/restore_mtd?mtd=0', body=rdata)
check(status == 'HTTP/1.1 400 Bad Request' and rt.pending_action == 0, 'restore_mtd mtd0 refused')
s, (status, hdrs, body) = request(rt, 'POST /api/restore_mtd?mtd=77', body=rdata)
check(status == 'HTTP/1.1 404 Not Found', 'restore_mtd invalid mtd -> 404')

# ---- 9. stray SYN must not hijack an upload in progress ----
rt, ubuf = make_rt()
DLL.test_set_validate(0, b'ok')
s = Session(rt)
s.handshake()
body_all = bytes((i & 0xff) for i in range(20000))
req = (b'POST /api/flash HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n' % len(body_all))
s.send_raw(req + body_all[:8000], 1200)
# stray SYN from another port (browser favicon/preconnect)
stray_syn = tcp_frame(40123, 7777, 0, SYN)
s.feed(stray_syn)
stray_tx = s.take_tx()
check(not any((parse(f) or {}).get('flags', 0) & SYN for f in stray_tx), 'stray SYN ignored during upload')
s.send_raw(body_all[8000:], 1200)
resp = s.finish()
status2, hdrs2, body2 = split_http(resp)
check(status2 == 'HTTP/1.1 200 OK' and rt.pending_action == 1 and rt.upload_len == len(body_all),
      'upload completes despite stray SYN')
check(C.string_at(rt.upload_buf, len(body_all)) == body_all, 'upload body intact after stray SYN')

# ---- 10. 404 ----
rt, ubuf = make_rt()
s, (status, hdrs, body) = request(rt, 'POST /api/unknown', body=b'x' * 10)
check(status == 'HTTP/1.1 404 Not Found', 'unknown POST -> 404')

# ---- 11. TCP flow control: window <= 2720 in flight ----
# quick sanity: verify server does not send more than 2 MSS before ACK
rt, ubuf = make_rt()
DLL.test_set_backup_size(20000)
s = Session(rt); s.handshake()
s.send_raw(b'GET /api/backup?mtd=3 HTTP/1.1\r\nHost: x\r\n\r\n')
inflight = 0; chunks = 0
frames = s.drain_frames()
s.early = frames  # keep for finish
for f in frames:
    p = parse(f)
    if p and len(p['data']):
        inflight += len(p['data']); chunks += 1
check(chunks <= 2 and inflight <= 2720, 'initial TX limited to 2-segment window (%d seg, %d B)' % (chunks, inflight))
resp = s.finish()
st, _, _ = split_http(resp)
check(st == 'HTTP/1.1 200 OK', 'windowed backup completes after inspecting initial TX')

print('\nRESULT:', 'ALL PASSED' if not fails else '%d FAILURE(S): %s' % (len(fails), fails))
sys.exit(1 if fails else 0)


