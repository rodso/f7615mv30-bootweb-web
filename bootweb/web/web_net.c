#include "web_recovery.h"
#include "web_html.h"

static void n_cp(uint8_t *d, const uint8_t *s, uint32_t n) { while (n--) *d++ = *s++; }
static void n_zero(uint8_t *d, uint32_t n) { while (n--) *d++ = 0; }
static int n_eq(const uint8_t *a, const uint8_t *b, uint32_t n) { while (n--) if (*a++ != *b++) return 0; return 1; }
static uint32_t n_strlen(const char *s) { uint32_t n = 0; while (s[n]) n++; return n; }

static uint16_t be16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }
static uint32_t be32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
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

enum tcp_st {
    TCP_CLOSED = 0,
    TCP_SYN_RCVD,
    TCP_ESTAB,
    TCP_SENDING,
    TCP_FIN_WAIT,
};

struct tcp_conn {
    enum tcp_st st;
    uint8_t  peer_mac[6];
    uint8_t  peer_ip[4];
    uint16_t peer_port;
    uint32_t rcv_nxt;
    uint32_t snd_nxt;
    uint32_t snd_una;
    uint32_t last_rx_ms;
    uint32_t last_tx_ms;

    /* HTTP request parsing */
    uint8_t  hdr_buf[1536];
    uint32_t hdr_len;
    int      hdr_done;
    int      method; /* 1=GET /, 2=POST /upload, 3=POST /restore, 4=POST /reboot, 9=404 */
    uint32_t content_len;
    uint32_t body_rcvd;

    /* HTTP response streaming */
    const uint8_t *resp_hdr;
    uint32_t resp_hdr_len;
    const uint8_t *resp_body;
    uint32_t resp_body_len;
    uint32_t resp_sent;
    char     dyn_hdr[256];
    char     dyn_body[320];
};

static struct tcp_conn conn;
static uint16_t ip_id_seq = 1;
static uint32_t iss_seq = 0x51740001u;

void web_net_init(struct web_runtime *rt) {
    (void)rt;
    n_zero((uint8_t *)&conn, (uint32_t)sizeof(conn));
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

/* ---- ICMP Echo Reply (so ping 192.168.5.1 works!) ---- */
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

/* ---- Minimal DHCP Server (leases 192.168.0.205 to any PC) ----
 * OFF by default: a stray DHCP server on a live LAN pollutes the local
 * network (e.g. the bench subnet 192.168.0.0/24 shared with the dev PC).
 * Only compile it in on request: -DWEB_ENABLE_DHCP_SERVER. */
#ifdef WEB_ENABLE_DHCP_SERVER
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
    uint32_t i = 240;
    while (i < n) {
        uint8_t code = p[i++];
        if (code == 0) continue;
        if (code == 255) break;
        if (i >= n) return;
        uint8_t olen = p[i++];
        if (i + olen > n) return;
        if (code == 53 && olen == 1) msg_type = p[i];
        i += olen;
    }
    if (msg_type != 1 && msg_type != 3) return; /* DISCOVER or REQUEST */
    uint8_t rtype = (msg_type == 1) ? 2 : 5;    /* OFFER or ACK */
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
    r[k++] = 3;  r[k++] = 4; n_cp(r + k, rt->server_ip, 4); k += 4;
    r[k++] = 51; r[k++] = 4; put32(r + k, 3600u);           k += 4;
    r[k++] = 255;
    send_udp(rt, bmac, bip, 67, 68, r, sizeof(r));
    if (rtype == 5) web_puts("[WEB] DHCP ACK -> 192.168.0.205 (3600s)\n");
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

static uint32_t build_http_hdr(char *dst, const char *status, const char *ctype, uint32_t body_len) {
    char num[16];
    uint32_t v = body_len, ni = 0;
    if (!v) num[ni++] = '0';
    else {
        char tmp[16]; uint32_t ti = 0;
        while (v) { tmp[ti++] = (char)('0' + (v % 10)); v /= 10; }
        while (ti) num[ni++] = tmp[--ti];
    }
    num[ni] = 0;
    const char *parts[7] = {
        "HTTP/1.1 ", status, "\r\nContent-Type: ", ctype,
        "\r\nContent-Length: ", num, "\r\nConnection: close\r\n\r\n"
    };
    uint32_t pos = 0;
    for (int p = 0; p < 7; p++) {
        const char *s = parts[p];
        while (*s && pos < 250) dst[pos++] = *s++;
    }
    dst[pos] = 0;
    return pos;
}

static void start_http_response(struct web_runtime *rt, const char *status, const char *ctype,
                                const uint8_t *body, uint32_t blen) {
    conn.resp_hdr_len = build_http_hdr(conn.dyn_hdr, status, ctype, blen);
    conn.resp_hdr = (const uint8_t *)conn.dyn_hdr;
    conn.resp_body = body;
    conn.resp_body_len = blen;
    conn.resp_sent = 0;
    conn.snd_una = conn.snd_nxt;
    conn.st = TCP_SENDING;

    /* Send first chunk immediately */
    uint32_t total = conn.resp_hdr_len + conn.resp_body_len;
    uint32_t chunk = total > 1360u ? 1360u : total;
    uint8_t seg[1360];
    for (uint32_t i = 0; i < chunk; i++) {
        seg[i] = (i < conn.resp_hdr_len) ? conn.resp_hdr[i] : conn.resp_body[i - conn.resp_hdr_len];
    }
    uint8_t fl = TCP_ACK | TCP_PSH;
    if (chunk == total) { fl |= TCP_FIN; conn.st = TCP_FIN_WAIT; }
    send_tcp(rt, fl, conn.snd_nxt, conn.rcv_nxt, seg, chunk);
    conn.snd_nxt += chunk + ((fl & TCP_FIN) ? 1u : 0u);
    conn.resp_sent = chunk;
}

static void send_next_http_chunk(struct web_runtime *rt) {
    uint32_t total = conn.resp_hdr_len + conn.resp_body_len;
    if (conn.resp_sent >= total) return;
    uint32_t rem = total - conn.resp_sent;
    uint32_t chunk = rem > 1360u ? 1360u : rem;
    uint8_t seg[1360];
    for (uint32_t i = 0; i < chunk; i++) {
        uint32_t idx = conn.resp_sent + i;
        seg[i] = (idx < conn.resp_hdr_len) ? conn.resp_hdr[idx] : conn.resp_body[idx - conn.resp_hdr_len];
    }
    uint8_t fl = TCP_ACK | TCP_PSH;
    if (conn.resp_sent + chunk >= total) { fl |= TCP_FIN; conn.st = TCP_FIN_WAIT; }
    send_tcp(rt, fl, conn.snd_nxt, conn.rcv_nxt, seg, chunk);
    conn.snd_nxt += chunk + ((fl & TCP_FIN) ? 1u : 0u);
    conn.resp_sent += chunk;
}

static int starts_with(const uint8_t *buf, uint32_t len, const char *pfx) {
    uint32_t i = 0;
    while (pfx[i]) {
        if (i >= len || buf[i] != (uint8_t)pfx[i]) return 0;
        i++;
    }
    return 1;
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

static void finish_http_request(struct web_runtime *rt) {
    if (conn.method == 1) {
        web_puts("[WEB] HTTP GET / -> 200 OK\n");
        start_http_response(rt, "200 OK", "text/html; charset=utf-8",
                            (const uint8_t *)WEB_INDEX_HTML, (uint32_t)(sizeof(WEB_INDEX_HTML) - 1));
    } else if (conn.method == 2) {
        web_puts("[WEB] HTTP POST /upload received, validating...\n");
        rt->upload_len = conn.body_rcvd;
        const struct sr74_slot_geom *g = web_geom_6b3();
        int rc = web_validate_pkg(rt->upload_buf, rt->upload_len, g, conn.dyn_body, sizeof(conn.dyn_body));
        if (rc == 0) {
            rt->pending_action = WEB_ACT_FLASH_B;
            const char *ok_msg = rt->dry_run
                ? "DRY-RUN 校验 100% 通过！(当前为只读验收模式，未写入闪存)"
                : "固件 SHA256/CRC32 全量校验通过！正在写入 B 槽闪存，请勿断电，约 20 秒后自动重启...";
            start_http_response(rt, "200 OK", "text/plain; charset=utf-8",
                                (const uint8_t *)ok_msg, n_strlen(ok_msg));
        } else {
            start_http_response(rt, "400 Bad Request", "text/plain; charset=utf-8",
                                (const uint8_t *)conn.dyn_body, n_strlen(conn.dyn_body));
        }
    } else if (conn.method == 3) {
        rt->pending_action = WEB_ACT_RESTORE_STOCK;
        const char *m = rt->dry_run
            ? "DRY-RUN: 已收到彻底卸载恢复原厂请求 (只读模式未擦除闪存)"
            : "正在清除环境变量、擦除 B 槽校验头并重启回纯原厂 A 槽，请等待 30 秒...";
        start_http_response(rt, "200 OK", "text/plain; charset=utf-8", (const uint8_t *)m, n_strlen(m));
    } else if (conn.method == 4) {
        rt->pending_action = WEB_ACT_REBOOT;
        const char *m = "正在重启路由器...";
        start_http_response(rt, "200 OK", "text/plain; charset=utf-8", (const uint8_t *)m, n_strlen(m));
    } else if (conn.method == 5) {
        rt->pending_action = WEB_ACT_BOOT_STOCK_KEEP;
        const char *m = rt->dry_run
            ? "DRY-RUN: 已收到切换启动原厂 A 槽请求 (保留 Web U-Boot)"
            : "已设置为启动原厂 A 槽（保留不死 Web U-Boot），正在保存并重启... 以后随时断电按住 Reset 上电仍可回到本页！";
        start_http_response(rt, "200 OK", "text/plain; charset=utf-8", (const uint8_t *)m, n_strlen(m));
    } else if (conn.method == 6) {
        rt->pending_action = WEB_ACT_BOOT_OPENWRT;
        const char *m = rt->dry_run
            ? "DRY-RUN: 已收到切换启动 B 槽 ImmortalWrt 请求"
            : "已设置为启动 B 槽 ImmortalWrt，正在保存并重启...";
        start_http_response(rt, "200 OK", "text/plain; charset=utf-8", (const uint8_t *)m, n_strlen(m));
    } else {
        const char *m = "404 Not Found";
        start_http_response(rt, "404 Not Found", "text/plain", (const uint8_t *)m, n_strlen(m));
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
                if (starts_with(conn.hdr_buf, conn.hdr_len, "GET / ")) conn.method = 1;
                else if (starts_with(conn.hdr_buf, conn.hdr_len, "POST /upload ")) conn.method = 2;
                else if (starts_with(conn.hdr_buf, conn.hdr_len, "POST /restore ")) conn.method = 3;
                else if (starts_with(conn.hdr_buf, conn.hdr_len, "POST /reboot ")) conn.method = 4;
                else if (starts_with(conn.hdr_buf, conn.hdr_len, "POST /boot-stock ")) conn.method = 5;
                else if (starts_with(conn.hdr_buf, conn.hdr_len, "POST /boot-openwrt ")) conn.method = 6;
                else conn.method = 9;
                conn.content_len = parse_content_length(conn.hdr_buf, conn.hdr_len);
                conn.body_rcvd = 0;
                /* Feed any remaining bytes in this segment as body */
                uint32_t rem = dlen - (i + 1);
                if (rem > 0 && conn.method == 2) {
                    if (conn.body_rcvd + rem <= rt->upload_cap) {
                        n_cp(rt->upload_buf + conn.body_rcvd, data + i + 1, rem);
                    }
                    conn.body_rcvd += rem;
                }
                break;
            }
        }
    } else if (conn.method == 2) {
        if (conn.body_rcvd + dlen <= rt->upload_cap) {
            n_cp(rt->upload_buf + conn.body_rcvd, data, dlen);
        }
        conn.body_rcvd += dlen;
    }

    if (conn.hdr_done) {
        if (conn.method != 2 || conn.body_rcvd >= conn.content_len) {
            finish_http_request(rt);
        }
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
            conn.st = TCP_CLOSED;
        return;
    }

    if (flags & TCP_SYN) {
        /* Never let a stray SYN (e.g. favicon/preconnect) hijack an active firmware upload! */
        if (conn.st == TCP_ESTAB && conn.method == 2 && (now_ms - conn.last_rx_ms) < 5000u &&
            (conn.peer_port != sport || !n_eq(conn.peer_ip, f + 26, 4))) {
            return;
        }
        web_puts("[WEB] TCP SYN\n");
        n_zero((uint8_t *)&conn, (uint32_t)sizeof(conn));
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
                web_puts("[WEB] DATA\n");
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
        if (flags & TCP_FIN) {
            conn.rcv_nxt += 1u;
            send_tcp(rt, TCP_ACK | TCP_FIN, conn.snd_nxt, conn.rcv_nxt, 0, 0);
            conn.st = TCP_CLOSED;
        }
        return;
    }

    if (conn.st == TCP_SENDING && (flags & TCP_ACK)) {
        if (ack == conn.snd_nxt) {
            conn.snd_una = ack;
            send_next_http_chunk(rt);
        }
        return;
    }

    if (conn.st == TCP_FIN_WAIT) {
        if (flags & TCP_FIN) {
            conn.rcv_nxt += 1u;
            send_tcp(rt, TCP_ACK, conn.snd_nxt, conn.rcv_nxt, 0, 0);
            conn.st = TCP_CLOSED;
        } else if ((flags & TCP_ACK) && ack == conn.snd_nxt) {
            conn.st = TCP_CLOSED;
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
    if (proto == 17) { /* UDP: DHCP server is compiled out unless WEB_ENABLE_DHCP_SERVER */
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
    (void)rt;
    if (conn.st != TCP_CLOSED && (now_ms - conn.last_rx_ms) > 15000u) {
        conn.st = TCP_CLOSED;
    }
}
