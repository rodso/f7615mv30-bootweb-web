#ifndef SR7410_WEB_RECOVERY_H
#define SR7410_WEB_RECOVERY_H

#include <stdint.h>
#include <stddef.h>

/* Unified Web Recovery Firmware Package Header (64 bytes, little-endian)
 * Layout in file:
 *   [0x0000..0x0040)  struct sr74_web_pkg_hdr (64 B)
 *   [kernel_off ..)   B-kernel (0x520000 for 6B3, 0x560000 for 7B4)
 *   [root_off   ..)   B-root   (<= 0x3540000 for 6B3, <= 0x3840000 for 7B4, 128KiB aligned)
 *   [header_off ..)   B-header (0x20000 = 128 KiB)
 */
#define SR74_WEB_MAGIC_0  0x34375253u /* "SR74" */
#define SR74_WEB_MAGIC_1  0x31424557u /* "WEB1" */

struct sr74_web_pkg_hdr {
    uint32_t magic0;
    uint32_t magic1;
    uint32_t profile_crc32;  /* 0xc605f32e (6B3) or 0xa8c44231 (7B4) */
    uint32_t total_size;     /* total package bytes including this 64B header */
    uint32_t kernel_off;
    uint32_t kernel_len;
    uint32_t root_off;
    uint32_t root_len;
    uint32_t header_off;
    uint32_t header_len;
    uint32_t flags;          /* bit0: keep_overlay (0 = erase overlay) */
    uint32_t reserved;
    uint8_t  payload_sha256[32]; /* SHA256 of bytes [64 .. total_size) */
};

/* Target slot profile geometry (hard-fenced to B-slot ONLY: >= 0x5980000) */
struct sr74_slot_geom {
    const char *name;
    uint32_t prefix_crc32;
    uint32_t nand_kernel_off;
    uint32_t nand_kernel_len;
    uint32_t nand_root_off;
    uint32_t nand_root_max;
    uint32_t nand_header_off;
    uint32_t nand_header_len;
    uint32_t nand_overlay_off;
    uint32_t nand_overlay_len;
};

/* ZX279133 GPIO MMIO */
#define ZX_GPIO0_BASE         0x10d10000ull /* Reset button = pin 0, active low */
#define ZX_GPIO1_BASE         0x10d10040ull /* White LED = pin 1, Red LED = pin 11, active low */
#define ZX_GPIO_DIR_OFF       0x00u /* 1 = output, 0 = input */
#define ZX_GPIO_DI_OFF        0x14u /* input readback (GPIO0 bit0 = Reset active-low) */
#define ZX_GPIO_DO_OFF        0x20u /* output value (GPIO1 bit11 = RED, bit1 = WHITE, active-low) */

/* Upload RAM buffer (512 MiB DDR: 0x80000000..0x9fffffff; U-Boot relocated ~0xbf500000 on 1G) */
#define WEB_UPLOAD_BUF_ADDR   0x90000000ull
#define WEB_UPLOAD_BUF_CAP    (80u * 1024u * 1024u) /* 80 MiB */

/* F7615MV30 flash layout (ZWRT standard, 8 partitions, matches /proc/mtd) */
#define WEB_MTD_UBOOT   0
#define WEB_MTD_OTHERS  1
#define WEB_MTD_PTAG    2
#define WEB_MTD_WLAN    3
#define WEB_MTD_USERCFG 4
#define WEB_MTD_MIDDLE  5
#define WEB_MTD_KERNEL  6
#define WEB_MTD_UBI     7
#define WEB_MTD_COUNT   8
#define WEB_BOOTWEB_MAX_UIMAGE_SIZE 0x40000u /* 256 KiB, matches U-Boot nand read */

/* Recovery console network defaults (dedicated /24, DHCP server enabled).
 * The console runs only in recovery mode, so this does not affect the
 * firmware's own LAN configuration. */
#define WEB_DEFAULT_SERVER_MAC { 0x00, 0x29, 0x47, 0x00, 0x00, 0x32 }
#define WEB_DEFAULT_SERVER_IP  { 192, 168, 66, 1 }
#define WEB_DEFAULT_CLIENT_IP  { 192, 168, 66, 100 }
#define WEB_DEFAULT_NETMASK    { 255, 255, 255, 0 }

/* DHCP server is ON by default in the recovery console (pass
 * NO_DHCP_SERVER to build without it, or -DhcpServer is harmless). */
#if !defined(WEB_ENABLE_DHCP_SERVER) && !defined(NO_DHCP_SERVER)
#define WEB_ENABLE_DHCP_SERVER 1
#endif

/* Action requested by HTTP handler, executed after HTTP response is flushed */
enum web_pending_action {
    WEB_ACT_NONE = 0,
    WEB_ACT_FLASH_B = 1,
    WEB_ACT_RESTORE_STOCK = 2,
    WEB_ACT_REBOOT = 3,
    WEB_ACT_BOOT_STOCK_KEEP = 4,
    WEB_ACT_BOOT_OPENWRT = 5,
    WEB_ACT_BOOTWEB_UPDATE = 6,
    WEB_ACT_RESTORE_MTD = 7,
};

struct web_runtime {
    uint64_t boot_base;
    uint8_t  server_mac[6];
    uint8_t  server_ip[4];
    uint8_t  client_ip[4];
    uint8_t  netmask[4];
    uint8_t *upload_buf;
    uint32_t upload_cap;
    uint32_t upload_len;
    uint32_t upload_mtd;     /* target partition for WEB_ACT_RESTORE_MTD */
    uint32_t dry_run;        /* 1 = validate only, do not erase/write NAND */
    enum web_pending_action pending_action;
    char     status_msg[256];
    int      last_result;    /* 0=idle, 1=ok, -1=err */
};

/* Helpers in web_main.c */
void web_puts(const char *s);
uint32_t web_now_ms(void);
int web_eth_tx(const uint8_t *frame, uint32_t len);
int web_nand_cmd(int argc, char *const argv[]);
int web_set_boot_target(const char *val);
void web_do_reset(void);
void web_led_set(int red_on, int white_on);
int web_reset_pressed(void);

/* Helpers in web_f7615_main.c */
int web_validate_pkg(const uint8_t *buf, uint32_t len, const struct sr74_slot_geom *g, char *msg, uint32_t msg_cap);
void web_wdt_suspend(void);
void web_wdt_resume(void);

/* Helpers in web_flash_f7615.c */
int web_fw_check(const uint8_t *img, size_t len, char *msg, size_t msg_cap);
int web_fw_flash(const uint8_t *img, size_t len, char *msg, size_t msg_cap);
/* MTD partition metadata / raw backup streaming */
const char *web_mtd_name(int mtd_idx);
uint32_t web_mtd_part_size(int mtd_idx);
int web_backup_prepare(int mtd_idx, uint32_t *size_out);
void web_backup_read(int mtd_idx, uint32_t off, uint8_t *dst, uint32_t len);
/* /api/info JSON (model, version, kernel/ubi status, bad blocks, parts,
 * plus last operation result passed from the web runtime) */
int web_info_json(const char *last_msg, int last_result, char *buf, size_t cap);
/* BootWeb self-update (uImage -> NAND 0x200000) */
int web_bootweb_check(const uint8_t *img, size_t len, char *msg, size_t cap); /* validate only */
int web_bootweb_update(const uint8_t *img, size_t len, char *msg, size_t cap);
/* Raw partition restore (mtd1..mtd5 + mtd6 kernel) */
int web_restore_check(int mtd_idx, size_t len, char *msg, size_t cap); /* validate target only */
int web_restore_mtd(int mtd_idx, const uint8_t *img, size_t len, char *msg, size_t cap);

/* Helpers in web_net.c */
void web_net_init(struct web_runtime *rt);
void web_net_rx(struct web_runtime *rt, const uint8_t *frame, uint32_t len, uint32_t now_ms);
void web_net_tick(struct web_runtime *rt, uint32_t now_ms);
int  web_net_active(void); /* 1 while a connection is still open */

#endif