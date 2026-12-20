/* SPDX-License-Identifier: GPL-2.0
 * F7615MV30 Web Recovery console, hosted on U-Boot's own network stack.
 *
 * Strategy (proven on SR7410, ported here):
 *   - Call U-Boot do_ping() once to bring eth0 up (RTL8226 outerphy init).
 *   - Patch U-Boot NetReceive() entry with `ldr x16,#8; br x16; <hook addr>`
 *     so every received ethernet frame is diverted into web_net_rx().
 *   - Send frames via U-Boot eth_send() (dev->send indirect call).
 *   - Run the SR7410 pure-C TCP/IP + HTTP stack (web_net.c) unmodified.
 *
 * All offsets are relative to the relocated U-Boot base read from gd+0x70.
 * Verified against the 1.375 MiB runtime dump (see project memory 2026-12-11).
 */
#include <stdint.h>
#include <stddef.h>
#include "../hw.h"
#include "web_recovery.h"

/* ---- U-Boot native offsets (F7615MV30, U-Boot 2021.01, from runtime dump) ---- */
#define UB_PUTS             0x0fde4u   /* puts(const char *) - verified from runtime dump */
#define UB_DO_PING          0x09c24u   /* do_ping(cmd_tbl_t*,int,int,char**) - verified */
#define UB_PING_TBL         0xab3a0u   /* ping cmd_tbl_t */
#define UB_ETH_SEND         0x6c0ecu   /* eth_send(buf,len): mov x4,x0; ldr dev; ldr send[+0x38]; br */
#define UB_ETH_HALT         0x6c0b4u   /* eth_halt(): dev->halt [dev+0x48]; dev->state = 1 (PASSIVE) */
#define UB_ETH_INIT         0x6c030u   /* eth_init(): dev->init [dev+0x30](dev,bd); state=2 (ACTIVE) */
#define UB_ETH_RX           0x6c114u   /* eth_rx(): ldr dev; br dev->recv [dev+0x40] */
#define UB_NET_RECEIVE      0x6c790u   /* net_process_received_packet(pkt,len) - main dispatcher */
#define UB_NET_LOOP         0x6d09cu   /* net_loop(proto): calls net_init/eth_init then loops eth_rx() */
/* net_state global: net_loop accesses [x21,#0xb2c] with x21 = 0x9f76d000 -> 0x9f76db2c;
 * dump base 0x9f6a6000 -> offset 0xc7b2c (old 0xcb2c was wrong: wrote into unrelated data). */
#define UB_NET_STATE_OFF    0xc7b2cu
/* enum net_loop_state in this U-Boot build, read from net_loop state switch @0x6d21c:
 * 0=CONTINUE (poll again), 1=RESTART (goto restart), 2=SUCCESS (return), 3=FAIL (return -ENONET). */
#define NETLOOP_SUCCESS     2u

/* ---- ZX279133 WDT0 self-healing -------------------------------------------
 * Hardware-verified sequence reused from ZTE-BootWeb/bootweb/hw.c:soc_reset()
 * (the same WDT0 path that powers the proven WPS->recovery flow) and from the
 * kernel zx279133_wdt.c. No new/top-register experiments.
 *
 * Idea: arm WDT0 with a 20s timeout and feed it from the RX callback. While
 * the console is healthy the PC keeps sending ARP (measured ~1 frame / 0.2s),
 * so the dog is fed constantly. If the CPU wedges inside net_loop/eth_rx or
 * runs off, the callback stops, feeding stops, and WDT0 resets the SoC --
 * the board reboots into U-Boot, bootcmd re-enters this recovery console.
 * This removes the need for a human to power-cycle a hung device.
 */
#define ZX_WDT_BASE         0x14f09000UL
#define ZX_WDT_KEY          0x12340000U
#define ZX_TOPCRM_BASE      0x10e10000UL
#define ZX_TOPCRM_WDT_ROUTE 0x208U      /* 0x10e10208, bit4 = WDT0 drives SoC reset */
#define ZX_LSP1CRPM_BASE    0x14f00000UL
/* 30s: eth_init() inside net_loop() alone takes ~10-15s before the first RX
 * callback feeds the dog, so 20s left too little margin. */
#define WDT_TIMEOUT_S       30u
#define WDT_LOAD_COUNT      (1024u * WDT_TIMEOUT_S - 1u) /* 32768/32=1024Hz, 30719=0x77FF */

typedef void        (*puts_fn)(const char *);
typedef int         (*cmd_fn)(void *, int, int, char *const []);
typedef int         (*send_fn)(const void *, int);
typedef int         (*rx_fn)(void);
typedef int         (*init_fn)(void);
typedef void        (*vfn)(void);
typedef void        (*nr_fn)(uint8_t *, uint32_t);
typedef int         (*loop_fn)(int);

static uint64_t g_base;
static struct web_runtime g_rt;
static uint8_t  g_tx_frame[1516] __attribute__((aligned(64)));
static uint8_t  g_saved_hook[16];
static int      g_hooked;
static volatile uint32_t g_hook_frames;  /* debug: frames delivered via NetReceive hook */
static volatile uint32_t g_arp_frames;   /* debug: ARP frames seen */
static volatile uint32_t *g_net_state;   /* U-Boot net_state; set SUCCESS to leave net_loop */
static volatile int g_quiet;             /* silence puts inside net_loop RX callback (not reentrant) */
static volatile int g_wdt_on;            /* 1 = WDT0 armed, feed on RX */
static volatile uint32_t g_loop_returns;  /* diag: how many times net_loop() returned */

/* ---- small libc ---- */
static void cp(uint8_t *d, const uint8_t *s, uint32_t n) { while (n--) *d++ = *s++; }
/* U-Boot ABI has gd in x18. zig cc ignores -ffixed-x18 and clobbers x18 in
 * normal C code, so x18 is only valid at the _start boundary (saved in
 * _uboot_ctx[12]) and is re-loaded by the asm wrappers below whenever we
 * call into U-Boot. */
extern uint64_t _uboot_ctx[14];
extern uint64_t ub_call1(uint64_t fn, uint64_t a0);
extern uint64_t ub_call2(uint64_t fn, uint64_t a0, uint64_t a1);
extern void ub_rx_hook_trampoline(void);
static uint64_t get_gd(void) { return _uboot_ctx[12]; }

/* ---- WDT0 self-healing ---- */
static void wdt_feed(void)
{
    /* Feed toggles the low bits: read, XOR 0x3c, write back with KEY. */
    mmio_w32(ZX_WDT_BASE + 0x18U,
             ZX_WDT_KEY | (mmio_r32(ZX_WDT_BASE + 0x18U) ^ 0x3cU));
}

static void wdt_arm_s(uint32_t secs)
{
    uint32_t load = 1024u * secs - 1u;
    /* Route WDT0 reset output to the SoC reset (verified: WPS recovery path). */
    mmio_w32(ZX_TOPCRM_BASE + ZX_TOPCRM_WDT_ROUTE,
             mmio_r32(ZX_TOPCRM_BASE + ZX_TOPCRM_WDT_ROUTE) | 0x10U);
    /* Ungate WDT0 pclk/wclk (LSP1+0x34 bit0=bit1=1); writes drop otherwise. */
    mmio_w32(ZX_LSP1CRPM_BASE + 0x34U,
             mmio_r32(ZX_LSP1CRPM_BASE + 0x34U) | 0x3U);
    /* Unlock -> config -> load -> feed -> lock (start). */
    mmio_w32(ZX_WDT_BASE + 0x1cU, ZX_WDT_KEY);
    mmio_w32(ZX_WDT_BASE + 0x04U, ZX_WDT_KEY | 0x1f00U);
    mmio_w32(ZX_WDT_BASE + 0x08U, ZX_WDT_KEY | load);
    wdt_feed();
    mmio_w32(ZX_WDT_BASE + 0x1cU, ZX_WDT_KEY | 0x1U);
    g_wdt_on = 1;
}

static void wdt_arm(void)
{
    wdt_arm_s(WDT_TIMEOUT_S);
}

/* Long partition backup: a browser "save as" dialog can pause the download
 * for a while, so stretch the WDT timeout while a backup stream is active.
 * No-op when the WDT is already stopped (e.g. after a flash). */
void web_wdt_suspend(void)
{
    if (g_wdt_on)
        wdt_arm_s(60u);
}

void web_wdt_resume(void)
{
    if (g_wdt_on)
        wdt_arm_s(WDT_TIMEOUT_S);
}

static void wdt_stop(void)
{
    /* Writing KEY to LOCK disables the watchdog (kernel zx279133_wdt_stop). */
    mmio_w32(ZX_WDT_BASE + 0x1cU, ZX_WDT_KEY);
    g_wdt_on = 0;
}

static void dbg_arp(const uint8_t *pkt, uint32_t len) {
    char b[24]; uint32_t i = 0;
    uint16_t et = len >= 14 ? (uint16_t)((pkt[12] << 8) | pkt[13]) : 0;
    b[i++] = 'F';
    b[i++] = '=';
    static const char hx[] = "0123456789abcdef";
    b[i++] = hx[(et >> 12) & 15]; b[i++] = hx[(et >> 8) & 15];
    b[i++] = hx[(et >> 4) & 15]; b[i++] = hx[et & 15];
    if (et == 0x0806 && len >= 22) {
        uint16_t op = (uint16_t)((pkt[20] << 8) | pkt[21]);
        b[i++] = ' '; b[i++] = 'A'; b[i++] = 'O'; b[i++] = 'P'; b[i++] = '=';
        b[i++] = (char)('0' + (op & 15));
        b[i++] = ' '; b[i++] = 'T'; b[i++] = '=';
        b[i++] = (char)('0' + (pkt[41] / 100));
        b[i++] = (char)('0' + ((pkt[41] / 10) % 10));
        b[i++] = (char)('0' + (pkt[41] % 10));
    }
    b[i] = 0;
    web_puts("[WEB] "); web_puts(b); web_puts("\n");
}

static void dbg_hex(const char *tag, const uint8_t *p, uint32_t n) {
    char buf[128]; uint32_t i = 0, j;
    static const char hx[] = "0123456789abcdef";
    for (j = 0; tag[j] && i + 1 < sizeof(buf); j++) buf[i++] = tag[j];
    for (j = 0; j < n && i + 2 < sizeof(buf); j++) {
        buf[i++] = hx[p[j] >> 4]; buf[i++] = hx[p[j] & 15];
    }
    buf[i] = 0;
    web_puts(buf);
}

static void icache_sync(uint64_t a, uint64_t n) {
    uint64_t ctr, line, p, end = a + n;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    line = 4ull << ((ctr >> 16) & 15);
    for (p = a & ~(line - 1); p < end; p += line)
        __asm__ volatile("dc cvac, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb sy" ::: "memory");
    line = 4ull << (ctr & 15);
    for (p = a & ~(line - 1); p < end; p += line)
        __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb sy; isb" ::: "memory");
}

/* ---- web_main.c dependencies ---- */
void web_puts(const char *s) {
    /* Quiet mode was tried as a fix for the post-ready "hang" (18:10 test):
     * it did NOT help, so keep console output enabled for diagnostics.
     * g_quiet stays 0; the flag only exists so g_quiet=1 can silence quickly
     * if prints ever prove harmful. */
    if (g_quiet) return;
    ub_call1(g_base + UB_PUTS, (uint64_t)(uintptr_t)s);
}

uint32_t web_now_ms(void) {
    uint64_t freq, cnt;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(cnt));
    if (!freq) return 0;
    return (uint32_t)((cnt * 1000ull) / freq);
}

int web_eth_tx(const uint8_t *frame, uint32_t len) {
    uint64_t ctr, line, p, end;
    if (len > sizeof(g_tx_frame)) return -1;
    cp(g_tx_frame, frame, len);
    /* clean data cache over the WHOLE frame, not just the first line:
     * previously only one `dc cvac` (64 B) was done, so any frame >64 B
     * (HTTP responses 1.4 KB, padded ICMP) could leave dirty/stale lines. */
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    line = 4ull << ((ctr >> 16) & 15);
    end = (uint64_t)(uintptr_t)g_tx_frame + len;
    for (p = (uint64_t)(uintptr_t)g_tx_frame & ~(line - 1); p < end; p += line)
        __asm__ volatile("dc cvac, %0" :: "r"(p) : "memory");
    __asm__ volatile("dsb sy" ::: "memory");
    return (int)ub_call2(g_base + UB_ETH_SEND, (uint64_t)(uintptr_t)g_tx_frame, (uint64_t)len);
}

/* Validate an OpenWrt sysupgrade.bin (tar: FIT kernel + SquashFS root).
 * Multipart/form-data uploads are unwrapped by web_flash_f7615.c. */
int web_validate_pkg(const uint8_t *buf, uint32_t len, const struct sr74_slot_geom *g,
                     char *msg, uint32_t msg_cap) {
    (void)g;
    return web_fw_check(buf, (size_t)len, msg, (size_t)msg_cap);
}

/* Full web console HTML now lives in web_html.h and is served by web_net.c. */

/* ---- hook NetReceive ---- */
void web_packet_hook(uint8_t *pkt, uint32_t len) {   /* non-static: called from start.S trampoline */
    uint32_t now = web_now_ms();
    /* Self-healing: every received frame proves the RX path is alive. Feed
     * WDT0 here. If the CPU wedges (no callback), the dog fires and reboots
     * the SoC back into this recovery console -- no human power-cycle. */
    if (g_wdt_on) wdt_feed();
    g_hook_frames++;
    if ((g_hook_frames & 0x3ffu) == 0u) web_puts("[WEB] hb\n"); /* ~every 1024 frames: RX path alive */
    if (len >= 14 && ((uint16_t)((pkt[12] << 8) | pkt[13])) == 0x0806)
        g_arp_frames++;
    web_net_rx(&g_rt, pkt, len, now);
    /* TCP retransmit / idle timers run from every received frame (we are
     * inside net_loop, so there is no external main-loop tick). */
    web_net_tick(&g_rt, now);
    /* Leave net_loop only once the pending action's HTTP response has been
     * flushed and the connection is closed, so the browser gets a clean
     * "已受理" reply before flashing / rebooting starts. */
    if (g_rt.pending_action != WEB_ACT_NONE && !web_net_active() && g_net_state)
        *g_net_state = NETLOOP_SUCCESS; /* make net_loop() return */
}

static void hook_packet_rx(void) {
    uint8_t *p = (uint8_t *)(uintptr_t)(g_base + UB_NET_RECEIVE);
    cp(g_saved_hook, p, 16);
    *(volatile uint32_t *)(p + 0) = 0x58000050u; /* ldr x16, #8 */
    *(volatile uint32_t *)(p + 4) = 0xd61f0200u; /* br x16 */
    *(volatile uint64_t *)(p + 8) = (uint64_t)(uintptr_t)ub_rx_hook_trampoline;
    icache_sync((uint64_t)(uintptr_t)p, 16);
    g_hooked = 1;
}

static void unhook_packet_rx(void) {
    if (!g_hooked) return;
    uint8_t *p = (uint8_t *)(uintptr_t)(g_base + UB_NET_RECEIVE);
    cp(p, g_saved_hook, 16);
    icache_sync((uint64_t)(uintptr_t)p, 16);
    g_hooked = 0;
}

/* ---- entry helpers ---- */
static void web_puts_ip(const uint8_t ip[4])
{
    char b[24];
    int n = 0, i;

    for (i = 0; i < 4; i++) {
        uint8_t v = ip[i];
        char t[4];
        int k = 0;
        if (v >= 100) t[k++] = (char)('0' + v / 100);
        if (v >= 10) t[k++] = (char)('0' + (v / 10) % 10);
        t[k++] = (char)('0' + v % 10);
        { int j; for (j = 0; j < k; j++) b[n++] = t[j]; }
        if (i < 3) b[n++] = '.';
    }
    b[n] = 0;
    web_puts(b);
}

/* Recovery entry is opt-in: normal power-on waits WEB_KEY_WINDOW_MS for a
 * held Reset (gpio0.0) or WPS (gpio1.14) button and otherwise returns so
 * U-Boot bootcmd continues straight to the kernel.  U-Boot reaches this
 * image ~4-5 s after power-on, so keep watching for a few seconds instead
 * of sampling only one instant (a short press right at power-on used to be
 * missed).  Entering recovery needs the button low continuously for 30 ms. */
#define WEB_KEY_WINDOW_MS 3000u
static int btn_mask_low(void)
{
    int m = 0;
    if (gpio_get(GPIO_BTN_RESET) == 0) m |= 1;
    if (gpio_get(GPIO_BTN_WLAN) == 0) m |= 2;
    return m;
}

static int recovery_button_held(void)
{
    uint32_t t0;
    int low_cnt = 0, mask;

    timer_init();
    gpio_init();

    mask = btn_mask_low();
    web_puts("[WEB] btn check: Reset(gpio0.0)=");
    web_puts((mask & 1) ? "LOW" : "high");
    web_puts(" WPS(gpio1.14)=");
    web_puts((mask & 2) ? "LOW" : "high");
    web_puts("; 3s key window...\n");

    t0 = web_now_ms();
    for (;;) {
        mask = btn_mask_low();
        if (mask) {
            if (++low_cnt >= 3) {
                web_puts("[WEB] recovery key: ");
                web_puts((mask & 1) ? "Reset" : "WPS");
                web_puts(" held\n");
                return 1;
            }
        } else {
            low_cnt = 0;
        }
        if ((uint32_t)(web_now_ms() - t0) >= WEB_KEY_WINDOW_MS)
            break;
        mdelay(10);
    }
    return 0;
}

/* ---- entry point ---- */
int f7615_web_recovery_entry(void)
{
    uint64_t g = get_gd();
    static const uint8_t def_mac[6] = WEB_DEFAULT_SERVER_MAC;
    static const uint8_t def_ip[4] = WEB_DEFAULT_SERVER_IP;
    static const uint8_t def_cli[4] = WEB_DEFAULT_CLIENT_IP;
    static const uint8_t def_mask[4] = WEB_DEFAULT_NETMASK;
    int i;

    if (g < 0x80000000ull || g >= 0xc0000000ull) return -1;
    g_base = *(volatile uint64_t *)(uintptr_t)(g + 0x70);
    if (g_base < 0x80000000ull || g_base >= 0xc0000000ull) return -1;

    if (!recovery_button_held()) {
        web_puts("[WEB] normal boot (hold Reset/WPS at power-on for recovery)\n");
        return 0;
    }

    for (i = 0; i < 6; i++) g_rt.server_mac[i] = def_mac[i];
    for (i = 0; i < 4; i++) {
        g_rt.server_ip[i] = def_ip[i];
        g_rt.client_ip[i] = def_cli[i];
        g_rt.netmask[i] = def_mask[i];
    }

    web_puts("\n========================================\n");
    web_puts(" F7615MV30 Web Recovery (U-Boot net stack)\n");
    web_puts(" http://");
    web_puts_ip(g_rt.server_ip);
    web_puts("/\n DHCP server: ");
#ifdef WEB_ENABLE_DHCP_SERVER
    web_puts("ON (PC gets ");
    web_puts_ip(g_rt.client_ip);
    web_puts(")\n");
#else
    web_puts("OFF (set PC to ");
    web_puts_ip(g_rt.server_ip);
    web_puts(" subnet)\n");
#endif
    web_puts("========================================\n");

    g_rt.boot_base   = g_base;
    g_rt.upload_buf = (uint8_t *)(uintptr_t)0x90000000ull;
    g_rt.upload_cap = 80u*1024u*1024u;
    g_rt.upload_len = 0;
    g_rt.upload_mtd = 0;
    g_rt.pending_action = WEB_ACT_NONE;
    g_rt.dry_run = 0;
    g_rt.last_result = 0;
    g_rt.status_msg[0] = 0;
    web_net_init(&g_rt);

    /* Enter U-Boot's own net_loop() with an invalid protocol value. Per
     * U-Boot net.c, net_loop() calls net_init()+eth_init() then runs an
     * infinite eth_rx() loop; with no protocol start function the state
     * stays NETLOOP_CONTINUE, so every frame is fed through our NetReceive
     * hook into web_net_rx(). This is the only receive path that works on
     * this board (polling eth_rx() outside net_loop() delivers nothing). */
    g_net_state = (volatile uint32_t *)(uintptr_t)(g_base + UB_NET_STATE_OFF);
    hook_packet_rx();
    /* Arm the 30s hardware watchdog. RX callback feeds it; a hang self-reboots.
     * RX-event prints stay ENABLED (quiet mode did not fix the hang). */
    wdt_arm();
    #ifdef WEB_ENABLE_DHCP_SERVER
    web_puts("[WEB] HTTP/ARP/ICMP/DHCP ready (WDT self-heal armed, prints on). Waiting...\n");
#else
    web_puts("[WEB] HTTP/ARP/ICMP ready, DHCP off (WDT self-heal armed, prints on). Waiting...\n");
#endif

    /* net_loop() is NOT an infinite loop on this U-Boot: disassembly of
     * 0x6d09c shows that when eth_rx() reports no frame / netdev state error
     * it calls eth_init() and then RETURNS (0x6d10c -> 0x6d110 -> 0x6d2c8).
     * If we let it return, this standalone program ends and U-Boot resumes
     * bootcmd -> boots Linux -> the recovery console vanishes. Keep
     * re-entering net_loop() so we never hand control back. */
    for (;;) {
        ub_call1(g_base + UB_NET_LOOP, 99); /* invalid proto -> RX pump (x18=gd for U-Boot) */

        g_loop_returns++;
        web_puts("[WEB] net_loop returned #");
        {
            char d[12]; uint32_t v = g_loop_returns, i = 0;
            if (!v) d[i++] = '0';
            else { char t[10]; uint32_t j=0; while (v){ t[j++]=(char)('0'+v%10); v/=10; } while(j) d[i++]=t[--j]; }
            d[i] = 0; web_puts(d);
        }
        web_puts(" - re-entering\n");

        /* If reboot was requested, the hook set net_state=SUCCESS;
         * leave for real so U-Boot bootcmd can continue to the kernel. */
        if (g_rt.pending_action == WEB_ACT_REBOOT) break;

        /* Mutating actions are executed outside net_loop, after the HTTP
         * reply was flushed. Disable the WDT for the whole erase/write and
         * keep it stopped afterwards so the result page stays reachable
         * until the user clicks Reboot (no 30s reset can wipe the status). */
        if (g_rt.pending_action == WEB_ACT_FLASH_B ||
            g_rt.pending_action == WEB_ACT_BOOTWEB_UPDATE ||
            g_rt.pending_action == WEB_ACT_RESTORE_MTD) {
            char fmsg[240];
            int rc;

            fmsg[0] = 0;
            wdt_stop();
            if (g_rt.pending_action == WEB_ACT_FLASH_B) {
                web_puts("[WEB] firmware upload validated -> flashing NAND...\n");
                rc = web_fw_flash(g_rt.upload_buf, g_rt.upload_len, fmsg, sizeof(fmsg));
                web_puts(rc == 0 ? "[WEB] flash OK\n" : "[WEB] flash FAILED\n");
            } else if (g_rt.pending_action == WEB_ACT_BOOTWEB_UPDATE) {
                web_puts("[WEB] updating BootWeb image @0x200000...\n");
                rc = web_bootweb_update(g_rt.upload_buf, g_rt.upload_len, fmsg, sizeof(fmsg));
                web_puts(rc == 0 ? "[WEB] bootweb update OK\n" : "[WEB] bootweb update FAILED\n");
            } else {
                web_puts("[WEB] restoring raw MTD partition...\n");
                rc = web_restore_mtd((int)g_rt.upload_mtd, g_rt.upload_buf,
                                     g_rt.upload_len, fmsg, sizeof(fmsg));
                web_puts(rc == 0 ? "[WEB] mtd restore OK\n" : "[WEB] mtd restore FAILED\n");
            }
            g_rt.last_result = (rc == 0) ? 1 : -1;
            {
                uint32_t i = 0;
                while (fmsg[i] && i + 1 < sizeof(g_rt.status_msg)) {
                    g_rt.status_msg[i] = fmsg[i];
                    i++;
                }
                g_rt.status_msg[i] = 0;
            }
            g_rt.upload_len = 0;
            g_rt.upload_mtd = 0;
            g_rt.pending_action = WEB_ACT_NONE;
            /* Loop continues: re-enter net_loop() to serve the status page. */
        }
    }

    g_quiet = 0;
    unhook_packet_rx();
    /* We are handing control back to U-Boot for the actual NAND write/reboot.
     * Stop the watchdog so it cannot reset the board mid-flash. */
    wdt_stop();
    web_puts("[WEB] net_loop exited for reboot\n");
    return 0;
}
