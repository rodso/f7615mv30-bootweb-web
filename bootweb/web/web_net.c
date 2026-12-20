/* SPDX-License-Identifier: GPL-2.0
 * F7615MV30 BootWeb: pure-C ARP/ICMP/TCP/HTTP stack on U-Boot's RX hook.
 *
 * Endpoints (aligned with ZTE-BootWeb):
 *   GET  /                        full console page (web_html.h)
 *   GET  /api/info                JSON: model, version, firmware/UBI state, partitions
 *   GET  /api/backup?mtd=N        streaming raw partition backup (mtd0..mtd7)
 *   POST /api/flash | /upload     OpenWrt sysupgrade.bin -> kernel + ubi
 *   POST /api/update_bootweb      webprobe.uImage -> NAND 0x200000
 *   POST /api/restore_mtd?mtd=N   raw backup -> mtd1..mtd6 (kernel included)
 *   POST /api/reboot | /reboot    leave recovery console, boot firmware
 */
#include "web_recovery.h"
#include "web_html.h"

static void n_cp(uint8_t *d, const uint8_t *s, uint32_t n) { while (n--) *d++ = *s++; }
static void n_zero(uint8_t *d, uint32_t n) { while (n--) *d++ = 0; }
static int n_eq(const uint8_t *a, const uint8_t *b, uint32_t n) { while (n--) if (*a++ != *b++) return 0; return 1; }
static uint32_t n_strlen(const char *s) { uint32_t n = 0; while (s[n]) n++; return n; }

static uint16_t be16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }
static uint32_t be32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v & 0xff); }
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }

static uint32_t sum16(const uint8_t *p, uint32_t n) {
    uint32_t s = 0;
    while (n >= 2) { s += be16(p); p += 2; n -= 2; }
    if (n) s += (uint32_t)*p << 8;
    return s;
}
static uint16_t finish_sum(uint32_t s) {
    while (s >> 16) s = (s & 65535u) + (s >> 16);
    return (uint16_t)~s;
}

/* TCP flags */
#define TCP_FIN 0x01u
#define TCP_SYN 0x02u
#define TCP_RST 0x04u
#define TCP_PSH 0x08u
#define TCP_ACK 0x10u

/* TX window: 2 segments in flight (2720 B < 4 KiB NIC RX ring advert window). */
#define TX_CHUNK 1360u
#define TX_WIN   2720u

enum tcp_st {
    TCP_CLOSED = 0,
    TCP_SYN_RCVD,
    TCP_ESTAB,
    TCP_SENDING,
    TCP_FIN_WAIT,
};

enum http_route {
    HR_404 = 0,
    HR_INDEX,
    HR_INFO,
    HR_BACKUP,
    HR_FLASH,
    HR_UPDATE_BOOTWEB,
    HR_RESTORE_MTD,
    HR_REBOOT,
};

struct tcp_conn {
    enum tcp_st st;
    uint8_t  peer_mac[6];
    uint8_t  peer_ip[4];
    uint16_t peer_port;
    uint32_t rcv_nxt;
    uint32_t snd_nxt;
    uint32_t snd_una;
    uint32_t dup_acks;
    uint32_t last_rx_ms;
    uint32_t last_tx_ms;

    /* HTTP request parsing */
    uint8_t  hdr_buf[1536];
    uint32_t hdr_len;
    int      hdr_done;
    int      route;          /* enum http_route */
    int      req_mtd;
    int      upload_route;   /* POST body lands in rt->upload_buf */
    uint32_t upload_cap;
    uint32_t content_len;
    uint32_t body_rcvd;

    /* HTTP response streaming */
    uint32_t resp_hdr_len;
    uint32_t resp_base_seq;
    const uint8_t *resp_body;
    uint32_t resp_body_len;
    int      resp_bkp_mtd;   /* >= 0: body streamed from NAND backup */
    char     dyn_hdr[352];
    char     dyn_body[320];
};

static struct tcp_conn conn;
static uint16_t ip_id_seq = 1;
static uint32_t iss_seq = 0x51740001u;

void web_net_init(struct web_runtime *rt) {
    (void)rt;
    n_zero((uint8_t *)&conn, (uint32_t)sizeof(conn));
    conn.resp_bkp_mtd = -1;
}

int web_net_active(void) {
    return conn.st != TCP_CLOSED;
}

static void conn_release(void) {
    if (conn.resp_bkp_mtd >= 0) {
        conn.resp_bkp_mtd = -1;
        web_wdt_resume();
    }
    conn.st = TCP_CLOSED;
}

/* ---- ARP ---- */
static void send_arp_reply(struct web_runtime *rt, const uint8_t *f) {
    uint8_t r[60];
    n_zero(r, sizeof(r));
    n_cp(r, f + 6, 6); n_cp(r + 6, rt->server_mac, 6); put16(r + 12, 0x0806);
    put16(r + 14, 1); put16(r + 16, 0x0800); r[18] = 6; r[19] = 4; put16(r + 20, 2);
    n_cp(r + 22, rt->server_mac, 6); n_cp(r + 28, rt->server_ip, 4);
    n_cp(r + 32, f + 22, 6); n_cp(r + 38, f + 28, 4);
    web_eth_tx(r, sizeof(r));
}

/* ---- ICMP Echo Reply (so pinging the recovery console IP works) ---- */
static void handle_icmp(struct web_runtime *rt, const uint8_t *f, uint32_t len, uint32_t ihl) {
    if (len < 14 + ihl + 8) return;
    const uint8_t *ic = f + 14 + ihl;
    if (ic[0] != 8 || ic[1] != 0) return; /* Echo Request */
    uint16_t tot = be16(f + 16);
    if (14u + tot > len || 14u + tot > 1514u) return;
    static uint8_t r[1514];
    n_cp(r, f, 14u + tot);
    n_cp(r, f + 6, 6); n_cp(r + 6, rt->server_mac, 6);
    n_cp(r + 26, rt->server_ip, 4); n_cp(r + 30, f + 26, 4);
    put16(r + 24, 0);
    put16(r + 24, finish_sum(sum16(r + 14, ihl)));
    r[14 + ihl] = 0; /* Echo Reply */
    put16(r + 14 + ihl + 2, 0);
    put16(r + 14 + ihl + 2, finish_sum(sum16(r + 14 + ihl, tot - ihl)));
    web_eth_tx(r, (14u + tot) < 60u ? 60u : (14u + tot));
}

/* ---- DHCP Server (OFFER/ACK rt->client_ip on rt->server_ip/24) ----
 * Enabled by default (WEB_ENABLE_DHCP_SERVER) so a PC connected to the
 * router LAN gets an address automatically in recovery mode without
 * needing a static IP in a hard-coded bench subnet. */
#ifdef WEB_ENABLE_DHCP_SERVER
static void dhcp_puts_ip(const uint8_t ip[4]) {
    char b[20]; uint32_t n = 0;
    for (int i = 0; i < 4; i++) {
        uint8_t v = ip[i];
        char t[4]; int k = 0;
        if (v >= 100) t[k++] = (char)('0' + v / 100);
        if (v >= 10) t[k++] = (char)('0' + (v / 10) % 10);
        t[k++] = (char)('0' + v % 10);
        { int j; for (j = 0; j < k; j++) b[n++] = t[j]; }
        if (i < 3) b[n++] = '.';
    }
    b[n] = 0; web_puts(b);
}
static void send_udp(struct web_runtime *rt, const uint8_t *dmac, const uint8_t *dip,
                     uint16_t sp, uint16_t dp, const uint8_t *p, uint32_t n) {
    uint8_t f[600];
    if (n + 42u > sizeof(f)) return;
    n_zero(f, 42);
    n_cp(f, dmac, 6); n_cp(f + 6, rt->server_mac, 6); put16(f + 12, 0x0800);
    f[14] = 0x45; put16(f + 16, (uint16_t)(n + 28)); put16(f + 18, ip_id_seq++);
    f[22] = 64; f[23] = 17;
    n_cp(f + 26, rt->server_ip, 4); n_cp(f + 30, dip, 4);
    put16(f + 24, finish_sum(sum16(f + 14, 20)));
    put16(f + 34, sp); put16(f + 36, dp); put16(f + 38, (uint16_t)(n + 8));
    n_cp(f + 42, p, n);
    uint32_t flen = n + 42u;
    if (flen < 60u) { n_zero(f + flen, 60u - flen); flen = 60u; }
    web_eth_tx(f, flen);
}

static void handle_dhcp(struct web_runtime *rt, const uint8_t *p, uint32_t n) {
    if (n < 241 || p[0] != 1 || be32(p + 236) != 0x63825363u) return;
    uint8_t msg_type = 0;
    uint32_t req_ip = 0;
    uint32_t i = 240;
    while (i < n) {
        uint8_t code = p[i++];
        if (code == 0) continue;
        if (code == 255) break;
        if (i >= n) return;
        uint8_t olen = p[i++];
        if (i + olen > n) return;
        if (code == 53 && olen == 1) msg_type = p[i];
        if (code == 50 && olen == 4) req_ip = be32(p + i); /* requested IP */
        i += olen;
    }
    if (msg_type != 1 && msg_type != 3) return; /* DISCOVER or REQUEST */
    uint8_t rtype = (msg_type == 1) ? 2 : 5;    /* OFFER or ACK */
    if (msg_type == 3) {
        /* REQUEST: only ack the lease we actually offer, NAK anything else */
        uint32_t want = req_ip ? req_ip : be32(p + 12); /* option 50 or ciaddr */
        if (want != 0 && want != be32(rt->client_ip)) {
            uint8_t r[300];
            static const uint8_t bmac[6] = {255,255,255,255,255,255};
            static const uint8_t bip[4]  = {255,255,255,255};
            n_zero(r, sizeof(r));
            r[0] = 2; r[1] = 1; r[2] = 6;
            n_cp(r + 4, p + 4, 4); put16(r + 10, 0x8000);
            n_cp(r + 28, p + 28, 16);
            put32(r + 236, 0x63825363u);
            uint32_t k = 240;
            r[k++] = 53; r[k++] = 1; r[k++] = 6; /* DHCPNAK */
            r[k++] = 54; r[k++] = 4; n_cp(r + k, rt->server_ip, 4); k += 4;
            r[k++] = 255;
            send_udp(rt, bmac, bip, 67, 68, r, 300);
            web_puts("[WEB] DHCP NAK (requested ");
            {
                uint8_t wip[4] = { (uint8_t)(want >> 24), (uint8_t)(want >> 16),
                                   (uint8_t)(want >> 8), (uint8_t)want };
                dhcp_puts_ip(wip);
            }
            web_puts(")\n");
            return;
        }
    }
    uint8_t r[300];
    static const uint8_t bmac[6] = {255,255,255,255,255,255};
    static const uint8_t bip[4]  = {255,255,255,255};
    n_zero(r, sizeof(r));
    r[0] = 2; r[1] = 1; r[2] = 6;
    n_cp(r + 4, p + 4, 4); put16(r + 10, 0x8000);
    n_cp(r + 16, rt->client_ip, 4);
    n_cp(r + 20, rt->server_ip, 4);
    n_cp(r + 28, p + 28, 16);
    put32(r + 236, 0x63825363u);
    uint32_t k = 240;
    r[k++] = 53; r[k++] = 1; r[k++] = rtype;
    r[k++] = 54; r[k++] = 4; n_cp(r + k, rt->server_ip, 4); k += 4;
    r[k++] = 1;  r[k++] = 4; n_cp(r + k, rt->netmask, 4);   k += 4;
    r[k++] = 3;  r[k++] = 4; n_cp(r + k, rt->server_ip, 4); k += 4; /* router */
    r[k++] = 6;  r[k++] = 4; n_cp(r + k, rt->server_ip, 4); k += 4; /* DNS */
    r[k++] = 51; r[k++] = 4; put32(r + k, 3600u);           k += 4;
    r[k++] = 28; r[k++] = 4; r[k] = 255; r[k+1] = 255; r[k+2] = 255; r[k+3] = 255; k += 4;
    r[k++] = 255;
    send_udp(rt, bmac, bip, 67, 68, r, sizeof(r));
    if (rtype == 5) {
        web_puts("[WEB] DHCP ACK -> ");
        dhcp_puts_ip(rt->client_ip);
        web_puts(" (3600s)\n");
    }
}
#endif /* WEB_ENABLE_DHCP_SERVER */

/* ---- TCP Send Helper ---- */
static void send_tcp(struct web_runtime *rt, uint8_t flags, uint32_t seq, uint32_t ack,
                     const uint8_t *payload, uint32_t plen) {
    static uint8_t f[1514];
    uint32_t opt_len = (flags & TCP_SYN) ? 4u : 0u;
    uint32_t tcplen = 20u + opt_len + plen;
    if (14u + 20u + tcplen > sizeof(f)) return;
    n_zero(f, 54u + opt_len);
    n_cp(f, conn.peer_mac, 6); n_cp(f + 6, rt->server_mac, 6); put16(f + 12, 0x0800);
    f[14] = 0x45; put16(f + 16, (uint16_t)(20u + tcplen)); put16(f + 18, ip_id_seq++);
    f[20] = 0x40; f[22] = 64; f[23] = 6;
    n_cp(f + 26, rt->server_ip, 4); n_cp(f + 30, conn.peer_ip, 4);
    put16(f + 24, finish_sum(sum16(f + 14, 20)));

    uint8_t *t = f + 34;
    put16(t + 0, 80); put16(t + 2, conn.peer_port);
    put32(t + 4, seq); put32(t + 8, ack);
    t[12] = (uint8_t)(((20u + opt_len) / 4u) << 4);
    t[13] = flags;
    put16(t + 14, 4096u); /* 4 KiB window: prevents overflowing U-Boot NIC RX ring */
    if (opt_len) { t[20] = 2; t[21] = 4; put16(t + 22, 1400u); } /* MSS=1400 */
    if (plen) n_cp(t + 20u + opt_len, payload, plen);

    /* TCP pseudo-header checksum */
    uint32_t s = sum16(rt->server_ip, 4) + sum16(conn.peer_ip, 4) + 6u + tcplen + sum16(t, tcplen);
    put16(t + 16, finish_sum(s));

    uint32_t flen = 34u + tcplen;
    if (flen < 60u) { n_zero(f + flen, 60u - flen); flen = 60u; }
    web_eth_tx(f, flen);
    conn.last_tx_ms = web_now_ms();
}

/* ---- HTTP response header builder ---- */
static void hdr_append(char *dst, uint32_t cap, uint32_t *pos, const char *s) {
    while (*s && *pos + 1 < cap) dst[(*pos)++] = *s++;
    dst[*pos] = 0;
}

static void hdr_u32(char *dst, uint32_t cap, uint32_t *pos, uint32_t v) {
    char t[12];
    int n = 0;
    if (!v) t[n++] = '0';
    else { while (v) { t[n++] = (char)('0' + (v % 10u)); v /= 10u; } }
    while (n > 0) { char c = t[--n]; char one[2] = { c, 0 }; hdr_append(dst, cap, pos, one); }
}

static uint32_t build_http_hdr(char *dst, uint32_t cap, const char *status, const char *ctype,
                               const char *extra, uint32_t body_len) {
    uint32_t pos = 0;
    hdr_append(dst, cap, &pos, "HTTP/1.1 ");
    hdr_append(dst, cap, &pos, status);
    hdr_append(dst, cap, &pos, "\r\nContent-Type: ");
    hdr_append(dst, cap, &pos, ctype);
    hdr_append(dst, cap, &pos, "\r\nContent-Length: ");
    hdr_u32(dst, cap, &pos, body_len);
    hdr_append(dst, cap, &pos, "\r\n");
    if (extra) hdr_append(dst, cap, &pos, extra);
    hdr_append(dst, cap, &pos, "Connection: close\r\nCache-Control: no-store\r\n\r\n");
    return pos;
}

static void fill_resp_seg(uint8_t *seg, uint32_t off, uint32_t n) {
    uint32_t i = 0;
    if (off < conn.resp_hdr_len) {
        uint32_t h = conn.resp_hdr_len - off;
        if (h > n) h = n;
        for (i = 0; i < h; i++) seg[i] = (uint8_t)conn.dyn_hdr[off + i];
    }
    if (i < n) {
        uint32_t boff = off + i - conn.resp_hdr_len;
        uint32_t bl = n - i;
        if (conn.resp_bkp_mtd >= 0) {
            web_backup_read(conn.resp_bkp_mtd, boff, seg + i, bl);
        } else {
            n_cp(seg + i, conn.resp_body + boff, bl);
        }
    }
}

/* Send response segments while the TX window allows. */
static void http_tx_pump(struct web_runtime *rt) {
    while (conn.st == TCP_SENDING) {
        uint32_t total = conn.resp_hdr_len + conn.resp_body_len;
        uint32_t sent = conn.snd_nxt - conn.resp_base_seq;
        uint32_t rem, chunk;
        uint8_t seg[TX_CHUNK];
        uint8_t fl;

        if (sent >= total) break;
        if ((uint32_t)(conn.snd_nxt - conn.snd_una) >= TX_WIN) break;
        rem = total - sent;
        chunk = rem > TX_CHUNK ? TX_CHUNK : rem;
        fill_resp_seg(seg, sent, chunk);
        fl = TCP_ACK | TCP_PSH;
        if (sent + chunk >= total) fl |= TCP_FIN;
        send_tcp(rt, fl, conn.snd_nxt, conn.rcv_nxt, seg, chunk);
        conn.snd_nxt += chunk;
        if (fl & TCP_FIN) {
            conn.snd_nxt += 1u;
            conn.st = TCP_FIN_WAIT;
            break;
        }
    }
}

static void start_http_response(struct web_runtime *rt, const char *status, const char *ctype,
                                const char *extra, const uint8_t *body, uint32_t blen, int bkp_mtd) {
    conn.resp_hdr_len = build_http_hdr(conn.dyn_hdr, sizeof(conn.dyn_hdr),
                                       status, ctype, extra, blen);
    conn.resp_body = body;
    conn.resp_body_len = blen;
    conn.resp_bkp_mtd = bkp_mtd;
    conn.resp_base_seq = conn.snd_nxt;
    conn.snd_una = conn.snd_nxt;
    conn.dup_acks = 0;
    conn.st = TCP_SENDING;
    http_tx_pump(rt);
}

static void respond_text(struct web_runtime *rt, const char *status, const char *msg) {
    start_http_response(rt, status, "text/plain; charset=utf-8", NULL,
                        (const uint8_t *)msg, n_strlen(msg), -1);
}

/* ---- HTTP request routing ---- */
static int pa_streq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

static int pa_starts(const char *s, const char *p) {
    while (*p) { if (*s++ != *p++) return 0; }
    return 1;
}

static int pa_parse_u32(const char *s, uint32_t *out) {
    uint32_t v = 0;
    int digits = 0;
    while (*s >= '0' && *s <= '9') {
        v = v * 10u + (uint32_t)(*s - '0');
        s++;
        digits++;
        if (v > 100000u) return -1;
    }
    if (!digits || (*s != '\0' && *s != '&')) return -1;
    *out = v;
    return 0;
}

static uint32_t parse_content_length(const uint8_t *h, uint32_t n) {
    for (uint32_t i = 0; i + 16 < n; i++) {
        if ((h[i] == 'C' || h[i] == 'c') && (h[i+1] == 'o' || h[i+1] == 'O') &&
            (h[i+7] == '-') && (h[i+8] == 'L' || h[i+8] == 'l') && (h[i+14] == ':')) {
            uint32_t p = i + 15, v = 0;
            while (p < n && (h[p] == ' ' || h[p] == '\t')) p++;
            while (p < n && h[p] >= '0' && h[p] <= '9') { v = v * 10u + (uint32_t)(h[p] - '0'); p++; }
            return v;
        }
    }
    return 0;
}

static void classify_request(struct web_runtime *rt) {
    const char *h = (const char *)conn.hdr_buf;
    uint32_t i = 0, pl = 0, mtd = 0;
    int is_get = 0, is_post = 0;
    char path[80];

    conn.route = HR_404;
    conn.req_mtd = -1;
    conn.upload_route = 0;
    conn.upload_cap = 0;

    if (h[0] == 'G' && h[1] == 'E' && h[2] == 'T' && h[3] == ' ') { is_get = 1; i = 4; }
    else if (h[0] == 'P' && h[1] == 'O' && h[2] == 'S' && h[3] == 'T' && h[4] == ' ') { is_post = 1; i = 5; }
    else return;
    while (i < conn.hdr_len && h[i] != ' ' && h[i] != '\r' && h[i] != '\n' && pl + 1 < sizeof(path))
        path[pl++] = h[i++];
    path[pl] = '\0';

    if (is_get) {
        if (pa_streq(path, "/") || pa_streq(path, "/index.html")) {
            conn.route = HR_INDEX;
        } else if (pa_streq(path, "/api/info")) {
            conn.route = HR_INFO;
        } else if (pa_starts(path, "/api/backup?mtd=")) {
            if (pa_parse_u32(path + 16, &mtd) == 0 && mtd < WEB_MTD_COUNT) {
                conn.route = HR_BACKUP;
                conn.req_mtd = (int)mtd;
            }
        }
    } else if (is_post) {
        if (pa_streq(path, "/api/flash") || pa_streq(path, "/upload")) {
            conn.route = HR_FLASH;
            conn.upload_route = 1;
            conn.upload_cap = rt->upload_cap;
        } else if (pa_streq(path, "/api/update_bootweb")) {
            conn.route = HR_UPDATE_BOOTWEB;
            conn.upload_route = 1;
            conn.upload_cap = WEB_BOOTWEB_MAX_UIMAGE_SIZE + 2048u;
        } else if (pa_starts(path, "/api/restore_mtd?mtd=")) {
            if (pa_parse_u32(path + 21, &mtd) == 0 && mtd < WEB_MTD_COUNT) {
                uint32_t psz = web_mtd_part_size((int)mtd);
                conn.route = HR_RESTORE_MTD;
                conn.req_mtd = (int)mtd;
                conn.upload_route = 1;
                conn.upload_cap = psz + 2048u;
                if (conn.upload_cap > rt->upload_cap) conn.upload_cap = rt->upload_cap;
                if (conn.upload_cap < 2048u) conn.upload_cap = 2048u;
            }
        } else if (pa_streq(path, "/api/reboot") || pa_streq(path, "/reboot")) {
            conn.route = HR_REBOOT;
        }
    }
}

/* Strip a browser multipart/form-data wrapper if present (leading boundary +
 * part headers before "\r\n\r\n", trailing "\r\n--boundary--").  The new UI
 * posts raw file bodies, this is for curl -F / form submissions. */
static const uint8_t *strip_multipart(const uint8_t *buf, uint32_t len, uint32_t *out_len) {
    uint32_t i, start = 0, end = len;

    *out_len = len;
    if (len < 64u || buf[0] != '-' || buf[1] != '-')
        return buf;
    for (i = 0; i + 4 <= len && i < 1024u; i++) {
        if (buf[i] == '\r' && buf[i+1] == '\n' && buf[i+2] == '\r' && buf[i+3] == '\n') {
            start = i + 4u;
            break;
        }
    }
    if (start == 0 || start >= len)
        return buf;
    for (i = len - 4u; i > start; i--) {
        if (buf[i] == '\r' && buf[i+1] == '\n' && buf[i+2] == '-' && buf[i+3] == '-') {
            end = i;
            break;
        }
    }
    if (end <= start)
        return buf;
    *out_len = end - start;
    return buf + start;
}

static void copy_status_msg(struct web_runtime *rt, const char *s) {
    uint32_t k = 0;
    while (s[k] && k + 1 < sizeof(rt->status_msg)) {
        rt->status_msg[k] = s[k];
        k++;
    }
    rt->status_msg[k] = 0;
}

static void finish_http_request(struct web_runtime *rt) {
    switch (conn.route) {
    case HR_INDEX: {
        web_puts("[WEB] HTTP GET / -> 200 OK\n");
        start_http_response(rt, "200 OK", "text/html; charset=utf-8", NULL,
                            (const uint8_t *)WEB_INDEX_HTML,
                            (uint32_t)(sizeof(WEB_INDEX_HTML) - 1u), -1);
        break;
    }
    case HR_INFO: {
        static char jbuf[1280];
        if (web_info_json(rt->status_msg, rt->last_result, jbuf, sizeof(jbuf)) != 0) {
            respond_text(rt, "500 Internal Server Error", "info build failed");
            break;
        }
        start_http_response(rt, "200 OK", "application/json", NULL,
                            (const uint8_t *)jbuf, n_strlen(jbuf), -1);
        break;
    }
    case HR_BACKUP: {
        uint32_t bsz = 0;
        char extra[112];
        uint32_t ep = 0;

        web_puts("[WEB] HTTP GET /api/backup\n");
        if (conn.req_mtd < 0 || conn.req_mtd >= WEB_MTD_COUNT ||
            web_backup_prepare(conn.req_mtd, &bsz) != 0 || bsz == 0u) {
            respond_text(rt, "404 Not Found", "分区不存在或没有可用好块");
            break;
        }
        hdr_append(extra, sizeof(extra), &ep, "Content-Disposition: attachment; filename=\"mtd");
        hdr_u32(extra, sizeof(extra), &ep, (uint32_t)conn.req_mtd);
        hdr_append(extra, sizeof(extra), &ep, "_");
        hdr_append(extra, sizeof(extra), &ep, web_mtd_name(conn.req_mtd));
        hdr_append(extra, sizeof(extra), &ep, ".bin\"\r\n");
        web_wdt_suspend();
        start_http_response(rt, "200 OK", "application/octet-stream", extra,
                            NULL, bsz, conn.req_mtd);
        break;
    }
    case HR_FLASH: {
        int rc;
        web_puts("[WEB] HTTP POST /api/flash received, validating...\n");
        rt->upload_len = conn.body_rcvd;
        rc = web_validate_pkg(rt->upload_buf, rt->upload_len, 0,
                              conn.dyn_body, sizeof(conn.dyn_body));
        if (rc == 0) {
            rt->pending_action = WEB_ACT_FLASH_B;
            rt->last_result = 0;
            rt->status_msg[0] = 0;
            respond_text(rt, "200 OK",
                "校验通过，正在刷写 kernel + ubi 分区（约 1~2 分钟），请勿断电；完成后刷新本页查看结果。");
        } else {
            copy_status_msg(rt, conn.dyn_body);
            rt->last_result = -1;
            start_http_response(rt, "400 Bad Request", "text/plain; charset=utf-8", NULL,
                                (const uint8_t *)conn.dyn_body, n_strlen(conn.dyn_body), -1);
        }
        break;
    }
    case HR_UPDATE_BOOTWEB: {
        int rc;
        uint32_t plen = 0;
        const uint8_t *img = strip_multipart(rt->upload_buf, conn.body_rcvd, &plen);

        if (img != rt->upload_buf) {
            uint32_t k;
            for (k = 0; k < plen; k++) rt->upload_buf[k] = img[k];
        }
        rt->upload_len = plen;
        web_puts("[WEB] HTTP POST /api/update_bootweb received, validating...\n");
        rc = web_bootweb_check(rt->upload_buf, plen, conn.dyn_body, sizeof(conn.dyn_body));
        if (rc == 0) {
            rt->pending_action = WEB_ACT_BOOTWEB_UPDATE;
            rt->last_result = 0;
            rt->status_msg[0] = 0;
            respond_text(rt, "200 OK",
                "BootWeb 镜像校验通过，正在写入闪存 0x200000 并回读校验（约 3~5 秒），请勿断电；完成后刷新本页查看结果。");
        } else {
            copy_status_msg(rt, conn.dyn_body);
            rt->last_result = -1;
            start_http_response(rt, "400 Bad Request", "text/plain; charset=utf-8", NULL,
                                (const uint8_t *)conn.dyn_body, n_strlen(conn.dyn_body), -1);
        }
        break;
    }
    case HR_RESTORE_MTD: {
        int rc;
        uint32_t plen = 0;
        const uint8_t *img = strip_multipart(rt->upload_buf, conn.body_rcvd, &plen);

        if (img != rt->upload_buf) {
            uint32_t k;
            for (k = 0; k < plen; k++) rt->upload_buf[k] = img[k];
        }
        rt->upload_len = plen;
        rt->upload_mtd = (uint32_t)conn.req_mtd;
        web_puts("[WEB] HTTP POST /api/restore_mtd received, validating...\n");
        rc = web_restore_check(conn.req_mtd, plen, conn.dyn_body, sizeof(conn.dyn_body));
        if (rc == 0) {
            rt->pending_action = WEB_ACT_RESTORE_MTD;
            rt->last_result = 0;
            rt->status_msg[0] = 0;
            respond_text(rt, "200 OK",
                "校验通过，正在擦除并写入分区（约 5~30 秒），请勿断电；完成后刷新本页查看结果。");
        } else {
            copy_status_msg(rt, conn.dyn_body);
            rt->last_result = -1;
            start_http_response(rt, "400 Bad Request", "text/plain; charset=utf-8", NULL,
                                (const uint8_t *)conn.dyn_body, n_strlen(conn.dyn_body), -1);
        }
        break;
    }
    case HR_REBOOT:
        rt->pending_action = WEB_ACT_REBOOT;
        respond_text(rt, "200 OK", "正在退出恢复台，回到 U-Boot 启动流程...");
        break;
    default: {
        const char *m = "404 Not Found";
        respond_text(rt, "404 Not Found", m);
        break;
    }
    }
}

static void feed_http_bytes(struct web_runtime *rt, const uint8_t *data, uint32_t dlen) {
    if (!conn.hdr_done) {
        for (uint32_t i = 0; i < dlen; i++) {
            if (conn.hdr_len < sizeof(conn.hdr_buf) - 1) conn.hdr_buf[conn.hdr_len++] = data[i];
            if (conn.hdr_len >= 4 &&
                conn.hdr_buf[conn.hdr_len-4] == '\r' && conn.hdr_buf[conn.hdr_len-3] == '\n' &&
                conn.hdr_buf[conn.hdr_len-2] == '\r' && conn.hdr_buf[conn.hdr_len-1] == '\n') {
                conn.hdr_done = 1;
                conn.hdr_buf[conn.hdr_len] = 0;
                classify_request(rt);
                conn.content_len = parse_content_length(conn.hdr_buf, conn.hdr_len);
                conn.body_rcvd = 0;
                if (conn.upload_route &&
                    (conn.content_len == 0 || conn.content_len > conn.upload_cap)) {
                    conn.upload_route = 0;
                    conn.route = HR_404;
                    respond_text(rt, "413 Payload Too Large",
                                 "上传大小无效或超出该接口限制");
                    return;
                }
                /* Feed any remaining bytes in this segment as body */
                uint32_t rem = dlen - (i + 1);
                if (rem > 0 && conn.upload_route) {
                    uint32_t take = rem;
                    if (take > conn.upload_cap) take = conn.upload_cap;
                    n_cp(rt->upload_buf, data + i + 1, take);
                    conn.body_rcvd = take;
                }
                break;
            }
        }
    } else if (conn.upload_route) {
        uint32_t room = 0;
        if (conn.body_rcvd < conn.upload_cap) room = conn.upload_cap - conn.body_rcvd;
        if (dlen <= room) {
            n_cp(rt->upload_buf + conn.body_rcvd, data, dlen);
            conn.body_rcvd += dlen;
        } else {
            n_cp(rt->upload_buf + conn.body_rcvd, data, room);
            conn.body_rcvd += dlen; /* mark overflowed; finish will reject by length */
        }
    }

    if (conn.hdr_done && conn.st == TCP_ESTAB) {
        if (!conn.upload_route || conn.body_rcvd >= conn.content_len)
            finish_http_request(rt);
    }
}

static void handle_tcp(struct web_runtime *rt, const uint8_t *f, uint32_t len, uint32_t ihl, uint32_t now_ms) {
    if (len < 14 + ihl + 20) return;
    const uint8_t *t = f + 14 + ihl;
    uint16_t sport = be16(t + 0);
    uint16_t dport = be16(t + 2);
    if (dport != 80) return;
    uint32_t seq = be32(t + 4);
    uint32_t ack = be32(t + 8);
    uint32_t doff = ((uint32_t)(t[12] >> 4)) * 4u;
    uint8_t flags = t[13];
    uint16_t ip_tot = be16(f + 16);
    if (doff < 20 || ip_tot < ihl + doff || 14u + ip_tot > len) return;
    uint32_t dlen = ip_tot - ihl - doff;
    const uint8_t *data = t + doff;

    if (flags & TCP_RST) {
        if (conn.st != TCP_CLOSED && conn.peer_port == sport && n_eq(conn.peer_ip, f + 26, 4))
            conn_release();
        return;
    }

    if (flags & TCP_SYN) {
        /* Never let a stray SYN (favicon/preconnect) hijack an active upload
         * or a running partition backup download. */
        if (conn.st != TCP_CLOSED && conn.st != TCP_SYN_RCVD &&
            (conn.upload_route || conn.resp_bkp_mtd >= 0 || conn.route == HR_FLASH ||
             conn.route == HR_UPDATE_BOOTWEB || conn.route == HR_RESTORE_MTD) &&
            (uint32_t)(now_ms - conn.last_rx_ms) < 15000u &&
            (conn.peer_port != sport || !n_eq(conn.peer_ip, f + 26, 4))) {
            return;
        }
        if (conn.st != TCP_CLOSED)
            conn_release();
        web_puts("[WEB] TCP SYN\n");
        n_zero((uint8_t *)&conn, (uint32_t)sizeof(conn));
        conn.resp_bkp_mtd = -1;
        n_cp(conn.peer_mac, f + 6, 6);
        n_cp(conn.peer_ip, f + 26, 4);
        conn.peer_port = sport;
        conn.rcv_nxt = seq + 1u;
        conn.snd_nxt = iss_seq; iss_seq += 64000u;
        conn.snd_una = conn.snd_nxt;
        conn.st = TCP_SYN_RCVD;
        conn.last_rx_ms = now_ms;
        send_tcp(rt, TCP_SYN | TCP_ACK, conn.snd_nxt, conn.rcv_nxt, 0, 0);
        conn.snd_nxt += 1u;
        return;
    }

    if (conn.st == TCP_CLOSED || conn.peer_port != sport || !n_eq(conn.peer_ip, f + 26, 4)) return;
    conn.last_rx_ms = now_ms;

    if (conn.st == TCP_SYN_RCVD && (flags & TCP_ACK) && ack == conn.snd_nxt) {
        conn.st = TCP_ESTAB;
        conn.snd_una = ack;
        web_puts("[WEB] ESTAB\n");
    }

    if (conn.st == TCP_ESTAB) {
        if (dlen > 0) {
            if (seq == conn.rcv_nxt) {
                conn.rcv_nxt += dlen;
                feed_http_bytes(rt, data, dlen);
                /* If still receiving upload body, ACK promptly */
                if (conn.st == TCP_ESTAB) {
                    send_tcp(rt, TCP_ACK, conn.snd_nxt, conn.rcv_nxt, 0, 0);
                }
            } else {
                /* Out-of-order: send dup ACK for rcv_nxt */
                send_tcp(rt, TCP_ACK, conn.snd_nxt, conn.rcv_nxt, 0, 0);
            }
        }
        if ((flags & TCP_FIN) && conn.st == TCP_ESTAB) {
            conn.rcv_nxt += 1u;
            send_tcp(rt, TCP_ACK | TCP_FIN, conn.snd_nxt, conn.rcv_nxt, 0, 0);
            conn_release();
        }
        return;
    }

    if (conn.st == TCP_SENDING || conn.st == TCP_FIN_WAIT) {
        if (flags & TCP_ACK) {
            if ((int32_t)(ack - conn.snd_una) > 0 && (int32_t)(ack - conn.snd_nxt) <= 0) {
                conn.snd_una = ack;
                conn.dup_acks = 0;
            } else if (ack == conn.snd_una && conn.snd_nxt != conn.snd_una) {
                conn.dup_acks++;
            }
            if (conn.st == TCP_FIN_WAIT) {
                if (ack == conn.snd_nxt) {
                    conn_release();
                } else if (conn.dup_acks >= 3u) {
                    conn.dup_acks = 0;
                    conn.snd_nxt = conn.snd_una;
                    conn.st = TCP_SENDING;
                    http_tx_pump(rt);
                }
            } else {
                if (conn.dup_acks >= 3u) {
                    conn.dup_acks = 0;
                    conn.snd_nxt = conn.snd_una;
                }
                http_tx_pump(rt);
            }
        }
        if ((flags & TCP_FIN) && conn.st != TCP_CLOSED) {
            conn.rcv_nxt += 1u;
            send_tcp(rt, TCP_ACK, conn.snd_nxt, conn.rcv_nxt, 0, 0);
        }
    }
}

void web_net_rx(struct web_runtime *rt, const uint8_t *frame, uint32_t len, uint32_t now_ms) {
    if (len < 42) return;
    uint16_t etype = be16(frame + 12);
    if (etype == 0x0806) {
        if (be16(frame + 14) == 1 && be16(frame + 16) == 0x0800 &&
            be16(frame + 20) == 1 && n_eq(frame + 38, rt->server_ip, 4))
            send_arp_reply(rt, frame);
        return;
    }
    if (etype != 0x0800) return;
    if ((frame[14] >> 4) != 4) return;
    uint32_t ihl = (uint32_t)(frame[14] & 0x0fu) * 4u;
    if (ihl < 20 || len < 14 + ihl) return;
    uint8_t proto = frame[23];
    if (proto == 17) { /* UDP: DHCP server */
#ifdef WEB_ENABLE_DHCP_SERVER
        if (len < 14 + ihl + 8) return;
        uint16_t dport = be16(frame + 14 + ihl + 2);
        if (dport == 67) handle_dhcp(rt, frame + 14 + ihl + 8, len - (14 + ihl + 8));
#endif
        return;
    }
    if (!n_eq(frame + 30, rt->server_ip, 4)) return;
    if (proto == 1) { handle_icmp(rt, frame, len, ihl); return; }
    if (proto == 6) { handle_tcp(rt, frame, len, ihl, now_ms); return; }
}

void web_net_tick(struct web_runtime *rt, uint32_t now_ms) {
    if (conn.st == TCP_SENDING || conn.st == TCP_FIN_WAIT) {
        if ((uint32_t)(now_ms - conn.last_tx_ms) > 600u && conn.snd_nxt != conn.snd_una) {
            conn.snd_nxt = conn.snd_una;
            conn.dup_acks = 0;
            if (conn.st == TCP_FIN_WAIT) conn.st = TCP_SENDING;
            http_tx_pump(rt);
        }
    }
    if (conn.st != TCP_CLOSED && (uint32_t)(now_ms - conn.last_rx_ms) > 120000u) {
        web_puts("[WEB] TCP idle timeout\n");
        conn_release();
    }
}