/* SPDX-License-Identifier: GPL-2.0 */
#ifndef BOOTWEB_HW_H
#define BOOTWEB_HW_H

#include <stdint.h>
#include <stddef.h>

/* Memory map */
#define FIT_LOAD_ADDR		0x8c000000UL
#define FIT_MAX_SIZE		0x01f00000UL /* 31 MiB */
#define FORCE_WEB_MAGIC_ADDR	0x8df00000UL
#define FORCE_WEB_MAGIC		0x5742585aU  /* "ZXBW" LE */

#define UPLOAD_BUF_ADDR		0x90000000UL
#define UPLOAD_MAX_SIZE		(96UL * 1024 * 1024)
#define RESTORE_MAX_SIZE	(100UL * 1024 * 1024)
#define SYNTH_UBI_ADDR		0x96000000UL
#define SYNTH_UBI_MAX_SIZE	(108UL * 1024 * 1024)

/* SoC MMIO bases */
#define LSP0CRPM_BASE		0x10d00000UL
#define UART0_BASE		0x10d0d000UL
#define SPIFC_BASE		0x10d0f000UL
#define GPIO_BASE		0x10d10000UL
#define TOPCRM_BASE		0x10e10000UL
#define LSP1CRPM_BASE		0x14f00000UL
#define MDIO_BASE		0x14f01000UL
#define EFUSE_BASE		0x14f0d000UL
#define PON_BASE		0x17000000UL
#define PP_BASE			0x18000000UL
#define SW_BASE			0x1a000000UL

/* F7615MV30 GPIOs - MEASURED 2026-12-10 (all active-low unless noted)
 * GPIO numbering here is (bank<<4 | pin) to match hw.c gpio_get()/gpio_set_output(). */
#define GPIO_BTN_RESET		0x00	/* gpio0.0  = global GPIO 512, RESET (measured) */
#define GPIO_BTN_WLAN		0x1e	/* gpio1.14 = global GPIO 542, WPS (measured) */
#define GPIO_BTN_LED		0x1e	/* same as WPS on this board */
/* LED shift-register pins (16-bit serial LEDs, active-low) - based on G7615AV5
 * ZX279133 pattern, TO BE VERIFIED on F7615MV30 hardware */
#define GPIO_LED_SR_DATA	0x17	/* gpio1.7  = global GPIO 535 */
#define GPIO_LED_SR_CLK		0x1a	/* gpio1.10 = global GPIO 538 */
#define GPIO_LED_SR_LATCH	0x1b	/* gpio1.11 = global GPIO 539 */
/* Unverified shift-register LEDs: do NOT drive as plain GPIO (would corrupt SR).
 * Map all LED aliases to the RESET button pin as a safe no-op placeholder. */
#define GPIO_LED_POWER		GPIO_BTN_RESET
#define GPIO_LED_PON		GPIO_BTN_RESET
#define GPIO_LED_FAULT		GPIO_BTN_RESET
#define GPIO_LED_WAN		GPIO_BTN_RESET
#define GPIO_LED_WLAN		GPIO_BTN_RESET

/* SPI-NAND geometry (256 MiB, 2K page, 64 pages/block = 128 KiB) */
#define NAND_PAGE_SIZE		2048U
#define NAND_OOB_SIZE		64U
#define NAND_PAGES_PER_BLK	64U
#define NAND_BLOCK_SIZE		(NAND_PAGE_SIZE * NAND_PAGES_PER_BLK)
#define NAND_TOTAL_BLOCKS	2048U

/* F7615MV30 / ZWRT standard partition boundaries (128 KiB block indices)
 * mtd0 u-boot:         0x00000000-0x00300000 (blocks 0..23)
 * mtd1 others:         0x00300000-0x00500000 (blocks 24..39)
 * mtd2 parameter-tags: 0x00500000-0x00700000 (blocks 40..55)
 * mtd3 wlan:           0x00700000-0x00900000 (blocks 56..71)
 * mtd4 usercfg:        0x00900000-0x01100000 (blocks 72..135)
 * mtd5 middle:         0x01100000-0x01700000 (blocks 136..183)
 * mtd6 kernel:         0x01700000-0x02700000 (blocks 184..311)
 * mtd7 ubi:            0x02700000-0x10000000 (blocks 312..2047) - 217 MiB
 */
#define MTD0_UBOOT_START_BLK	0U
#define MTD0_UBOOT_NR_BLKS	24U		/* 3 MiB */
/* Env block at u-boot + 0x280000 (block 20), 128 KiB, CRC32 LE */
#define ENV_START_BLK		20U		/* 0x280000 */
#define ENV_NR_BLKS		1U

#define MTD1_OTHERS_START_BLK	24U
#define MTD1_OTHERS_NR_BLKS	16U		/* 2 MiB */

#define MTD2_PTAG_START_BLK	40U
#define MTD2_PTAG_NR_BLKS	16U		/* 2 MiB */

#define MTD3_WLAN_START_BLK	56U
#define MTD3_WLAN_NR_BLKS	16U		/* 2 MiB */

#define MTD4_USERCFG_START_BLK	72U
#define MTD4_USERCFG_NR_BLKS	64U		/* 8 MiB */

#define MTD5_MIDDLE_START_BLK	136U
#define MTD5_MIDDLE_NR_BLKS	48U		/* 6 MiB */

#define MTD6_KERNEL_START_BLK	184U		/* 0x1700000 */
#define MTD6_KERNEL_NR_BLKS	128U		/* 16 MiB */

#define MTD7_UBI_START_BLK	312U		/* 0x2700000 */
#define MTD7_UBI_NR_BLKS	1736U		/* 217 MiB = 0xd900000, blocks 312..2047 */

/* Legacy names kept for the non-webprobe standalone path (ubi_flash.c) */
#define MTD3_KERNEL_START_BLK	MTD6_KERNEL_START_BLK
#define MTD3_KERNEL_NR_BLKS	MTD6_KERNEL_NR_BLKS
#define MTD4_UBI_START_BLK	MTD7_UBI_START_BLK
#define MTD4_UBI_NR_BLKS	MTD7_UBI_NR_BLKS

/* Historical (unused by the web recovery path; BootWeb now lives at
 * 0x200000 in the u-boot partition, loaded by U-Boot bootcmd). */
#define MTD5_BOOTWEB_START_BLK	2032U	/* 0x0ff00000 */
#define MTD5_BOOTWEB_NR_BLKS	16U		/* 1 MiB = 0x100000 */

#define KERNEL_MTD_IDX		6U
#define UBI_MTD_IDX		7U
#define BOOTWEB_MTD_IDX		1U

#define UBI_DEFAULT_SEQ		0x5a584257U

#define BOOTWEB_VERSION		"v2.3-f7615mv30-web"
#define BOOTWEB_MAX_UIMAGE_SIZE	0x40000U /* 256 KiB (matches U-Boot nand read 0x40000) */

/* Boot state in mtd6 */
#define ZXBW_STATE_MAGIC	0x5742585aU /* "ZXBW" LE */
#define ZXBW_STATE_VERSION	1U
#define ZXBW_MODE_OWRT		0U
#define ZXBW_MODE_OEM_ONCE	1U
#define ZXBW_MODE_BOOTWEB	2U
#define ZXBW_FLAG_UBI_REBUILT	0x01U
#define ZXBW_BOARD_MASK		0x30U
#define ZXBW_BOARD_F7610U	0x10U
#define ZXBW_BOARD_F7610M0	0x20U
#define ZXBW_BOARD_F7615MV30	0x30U

struct zxbw_state {
	uint32_t magic;
	uint32_t version;
	uint32_t mode;
	uint8_t  mac[6];
	uint8_t  mac_valid;
	uint8_t  reserved0;
	char     sn[32];
	uint32_t crc32; /* standard IEEE 802.3 CRC32 over bytes [0..51] */
};

struct mtd_info_entry {
	const char *name;
	uint32_t offset;
	uint32_t size;
};

/* Assembly helpers (start.S) */
void dcache_clean_range(const void *addr, size_t len);
void dcache_inval_range(void *addr, size_t len);
void dcache_clean_inval_range(void *addr, size_t len);
void icache_inval_all(void);
uint64_t read_cntfrq(void);
uint64_t read_cntpct(void);

/* MMIO helpers */
static inline uint32_t mmio_r32(uintptr_t addr)
{
	return *(volatile uint32_t *)addr;
}

static inline void mmio_w32(uintptr_t addr, uint32_t val)
{
	*(volatile uint32_t *)addr = val;
}

static inline uint16_t be16_r(const void *p)
{
	const uint8_t *b = (const uint8_t *)p;
	return ((uint16_t)b[0] << 8) | b[1];
}

static inline uint32_t be32_r(const void *p)
{
	const uint8_t *b = (const uint8_t *)p;
	return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
	       ((uint32_t)b[2] << 8) | b[3];
}

static inline void be32_w(void *p, uint32_t v)
{
	uint8_t *b = (uint8_t *)p;
	b[0] = (uint8_t)(v >> 24);
	b[1] = (uint8_t)(v >> 16);
	b[2] = (uint8_t)(v >> 8);
	b[3] = (uint8_t)v;
}

static inline uint16_t le16_r(const void *p)
{
	const uint8_t *b = (const uint8_t *)p;
	return (uint16_t)b[0] | ((uint16_t)b[1] << 8);
}

static inline uint32_t le32_r(const void *p)
{
	const uint8_t *b = (const uint8_t *)p;
	return (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
	       ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

static inline void le32_w(void *p, uint32_t v)
{
	uint8_t *b = (uint8_t *)p;
	b[0] = (uint8_t)v;
	b[1] = (uint8_t)(v >> 8);
	b[2] = (uint8_t)(v >> 16);
	b[3] = (uint8_t)(v >> 24);
}

/* libc-free utility functions (hw.c) */
void *bw_memcpy(void *dst, const void *src, size_t n);
void *bw_memset(void *s, int c, size_t n);
int bw_memcmp(const void *a, const void *b, size_t n);
size_t bw_strlen(const char *s);
int bw_strcmp(const char *a, const char *b);
int bw_strncmp(const char *a, const char *b, size_t n);
void bw_strlcpy(char *dst, const char *src, size_t dstsz);

/* Timer / UART / GPIO / Reset (hw.c) */
void timer_init(void);
void udelay(uint32_t us);
void mdelay(uint32_t ms);
uint64_t get_time_ms(void);

void uart_putc(char c);
void uart_puts(const char *s);
void uart_flush(void);
void bprintf(const char *fmt, ...);
int bsnprintf(char *buf, size_t sz, const char *fmt, ...);

void gpio_init(void);
int gpio_get(uint32_t pin);
int recovery_button_pressed(void);
void gpio_set_output(uint32_t pin, int high);
void led_set(uint32_t pin, int on);
void soc_reset(void);

/* CRC32 & SHA1 (hw.c) */
uint32_t crc32_ieee(const void *data, size_t len);
uint32_t crc32_ubi_raw(uint32_t init, const void *data, size_t len);
void sha1_sum(const void *data, size_t len, uint8_t out[20]);

/* SPI-NAND (hw.c) */
void nand_set_restore_unlock(int allow);
int nand_init(uint8_t id_out[4]);
int nand_block_is_bad(uint32_t block);
int nand_read_page(uint32_t block, uint32_t page, uint8_t *buf);
int nand_erase_block(uint32_t block);
int nand_write_page(uint32_t block, uint32_t page, const uint8_t *buf);
int nand_read_mtd_range(uint32_t mtd_idx, uint32_t offset, uint8_t *out, uint32_t len);
const struct mtd_info_entry *get_mtd_table(uint32_t *count);
int hw_is_f7615mv30(void);
const char *hw_get_model_name(void);

/* UBI & Flash manager (ubi_flash.c) */
int uboot_env_ensure_order(void);
int zxbw_load_state(struct zxbw_state *st);
int zxbw_save_state(const struct zxbw_state *st);
void zxbw_get_identity(uint8_t mac[6], char sn[32]);
void ubi_invalidate_cache(void);
void ubi_get_status(int *ubi_ready, int *fw_ok, uint32_t *bad_cnt,
		    uint32_t *kernel_bytes, uint32_t *avg_ec);
int ubi_rebuild_partition(char *msg_buf, size_t msg_sz);
int mtd8_check_ubi(uint32_t *bad_cnt, uint32_t *kernel_bytes, uint32_t *avg_ec);
int mtd8_load_fit_to_ram(uintptr_t dst_addr, uint32_t *out_size);
int mtd8_flash_image(const uint8_t *img, size_t img_len, char *msg_buf, size_t msg_sz);
int bootweb_self_update(const uint8_t *img, size_t img_len, char *msg_buf, size_t msg_sz);
int mtd_restore_partition(uint32_t mtd_idx, const uint8_t *img, size_t img_len,
			  char *msg_buf, size_t msg_sz);
int oem_k1_is_valid(void);
int bootweb_boot_oem_once(char *msg_buf, size_t msg_sz);
int bootweb_restore_oem_boot(char *msg_buf, size_t msg_sz);

/* Ethernet & HTTP recovery server (eth_httpd.c) */
void bootweb_server_run(const uint8_t mac[6], const char *sn);

#endif
