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

/* U-Boot native symbol offsets (relative to relocated boot_base) */
#ifdef TARGET_7B4
#define UB_PROFILE_LABEL    "V1.0.0.7B4.8000"
#define UB_PKG_HINT         "SR7410-WEB-7B4-*.bin"
#define UB6B3_NET_INIT        0x6dd5cu
#define UB6B3_ETH_INIT        0x6d860u
#define UB6B3_ETH_HALT        0x6d8e4u
#define UB6B3_ETH_SEND        0x6d91cu
#define UB6B3_ETH_RX          0x6d944u
#define UB6B3_PACKET_PROCESS  0x6dfc0u
#define UB6B3_CTRL_C          0x0fd98u
#define UB6B3_GET_TIMER       0x6af54u
#define UB6B3_PUTS            0x0fc44u
#define UB6B3_CMD_NAND_TBL    0xcf480u
#define UB6B3_CMD_NAND_FN     0x08ad4u
#define UB6B3_CMD_RESET_TBL   0xcf800u
#define UB6B3_CMD_RESET_FN    0x41538u
#define UB6B3_CMD_SAVEENV_TBL 0xcf870u
#define UB6B3_CMD_SAVEENV_FN  0x0aea4u
#define UB6B3_CMD_SETENV_TBL  0xcf8a8u
#define UB6B3_CMD_SETENV_FN   0x0b35cu
#define UB6B3_GETENV          0x0b5b8u
#define UB6B3_PDT_RET_PATCH   0x334bcu
#define UB6B3_NETDEBUG_SLOT   0xcf508u
#define UB6B3_DEVICE_SLOT     0x2eb788u
#else
#define UB_PROFILE_LABEL    "V1.0.0.6B3.8000"
#define UB_PKG_HINT         "SR7410-WEB-6B3-*.bin"
#define UB6B3_NET_INIT        0x6dd94u
#define UB6B3_ETH_INIT        0x6d898u
#define UB6B3_ETH_HALT        0x6d91cu
#define UB6B3_ETH_SEND        0x6d954u
#define UB6B3_ETH_RX          0x6d97cu
#define UB6B3_PACKET_PROCESS  0x6dff8u
#define UB6B3_CTRL_C          0x0fd98u
#define UB6B3_GET_TIMER       0x6af88u
#define UB6B3_PUTS            0x0fc44u
#define UB6B3_CMD_NAND_TBL    0xcc600u
#define UB6B3_CMD_NAND_FN     0x08ad4u
#define UB6B3_CMD_RESET_TBL   0xcc980u
#define UB6B3_CMD_RESET_FN    0x41728u
#define UB6B3_CMD_SAVEENV_TBL 0xcc9f0u
#define UB6B3_CMD_SAVEENV_FN  0x0aea4u
#define UB6B3_CMD_SETENV_TBL  0xcca28u
#define UB6B3_CMD_SETENV_FN   0x0b35cu
#define UB6B3_GETENV          0x0b5b8u
#define UB6B3_PDT_RET_PATCH   0x33218u
#define UB6B3_NETDEBUG_SLOT   0xcc688u
#define UB6B3_DEVICE_SLOT     0x2e8758u
#endif

/* ZX279133 GPIO MMIO */
#define ZX_GPIO0_BASE         0x10d10000ull /* Reset button = pin 0, active low */
#define ZX_GPIO1_BASE         0x10d10040ull /* White LED = pin 1, Red LED = pin 11, active low */
#define ZX_GPIO_DIR_OFF       0x00u /* 1 = output, 0 = input */
#define ZX_GPIO_DI_OFF        0x14u /* input readback (GPIO0 bit0 = Reset active-low) */
#define ZX_GPIO_DO_OFF        0x20u /* output value (GPIO1 bit11 = RED, bit1 = WHITE, active-low) */

/* Upload RAM buffer (DDR4 1024 MiB: 0x80000000..0xbfffffff; U-Boot relocated ~0xbf500000) */
#define WEB_UPLOAD_BUF_ADDR   0x90000000ull
#define WEB_UPLOAD_BUF_CAP    (80u * 1024u * 1024u) /* 80 MiB */

/* Action requested by HTTP handler, executed after HTTP response is flushed */
enum web_pending_action {
    WEB_ACT_NONE = 0,
    WEB_ACT_FLASH_B = 1,
    WEB_ACT_RESTORE_STOCK = 2,
    WEB_ACT_REBOOT = 3,
    WEB_ACT_BOOT_STOCK_KEEP = 4,
    WEB_ACT_BOOT_OPENWRT = 5,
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

/* Helpers in web_flash.c */
uint32_t web_crc32(const uint8_t *data, uint32_t len);
uint32_t web_crc32_update(uint32_t crc, const uint8_t *data, uint32_t len);
const struct sr74_slot_geom *web_geom_6b3(void);
int web_validate_pkg(const uint8_t *buf, uint32_t len, const struct sr74_slot_geom *g, char *msg, uint32_t msg_cap);
int web_flash_b_slot(const uint8_t *buf, uint32_t len, const struct sr74_slot_geom *g, int dry_run, char *msg, uint32_t msg_cap);
int web_restore_stock_a(const struct sr74_slot_geom *g, int dry_run, char *msg, uint32_t msg_cap);

/* Helpers in web_net.c */
void web_net_init(struct web_runtime *rt);
void web_net_rx(struct web_runtime *rt, const uint8_t *frame, uint32_t len, uint32_t now_ms);
void web_net_tick(struct web_runtime *rt, uint32_t now_ms);

#endif
