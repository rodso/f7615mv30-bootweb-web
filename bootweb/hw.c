/* SPDX-License-Identifier: GPL-2.0 */
#include "hw.h"
#include <stdarg.h>

#ifdef BW_WEB_PROBE
/* U-Boot traps FP/SIMD and zig ignores -mgeneral-regs-only: a C variadic
 * definition spills q0-q7 in its prologue, so the webprobe build must not
 * pull any bprintf/bsnprintf implementation into the image. */
#define bprintf(...) ((void)0)
#define bsnprintf(...) (0)
#endif

void *bw_memcpy(void *dst, const void *src, size_t n)
{
	uint8_t *d = (uint8_t *)dst;
	const uint8_t *s = (const uint8_t *)src;
	while (n--)
		*d++ = *s++;
	return dst;
}

void *bw_memset(void *s, int c, size_t n)
{
	uint8_t *p = (uint8_t *)s;
	while (n--)
		*p++ = (uint8_t)c;
	return s;
}

int bw_memcmp(const void *a, const void *b, size_t n)
{
	const uint8_t *x = (const uint8_t *)a;
	const uint8_t *y = (const uint8_t *)b;
	while (n--) {
		if (*x != *y)
			return (int)*x - (int)*y;
		x++;
		y++;
	}
	return 0;
}

size_t bw_strlen(const char *s)
{
	size_t n = 0;
	while (s[n])
		n++;
	return n;
}

int bw_strcmp(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

int bw_strncmp(const char *a, const char *b, size_t n)
{
	while (n && *a && *a == *b) {
		a++;
		b++;
		n--;
	}
	if (!n)
		return 0;
	return (int)(uint8_t)*a - (int)(uint8_t)*b;
}

void bw_strlcpy(char *dst, const char *src, size_t dstsz)
{
	size_t i = 0;
	if (!dstsz)
		return;
	while (i + 1 < dstsz && src[i]) {
		dst[i] = src[i];
		i++;
	}
	dst[i] = '\0';
}

/* ---------- Timer ---------- */
static uint64_t g_cntfrq = 25000000ULL;

void timer_init(void)
{
	uint64_t f = read_cntfrq();
	if (f > 1000000ULL && f < 1000000000ULL)
		g_cntfrq = f;
}

void udelay(uint32_t us)
{
	uint64_t start = read_cntpct();
	uint64_t ticks = ((uint64_t)us * g_cntfrq) / 1000000ULL;
	if (!ticks)
		ticks = 1;
	while ((read_cntpct() - start) < ticks)
		;
}

void mdelay(uint32_t ms)
{
	while (ms--)
		udelay(1000);
}

uint64_t get_time_ms(void)
{
	return (read_cntpct() * 1000ULL) / g_cntfrq;
}

/* ---------- UART0 (ZTE PL011 offsets) ---------- */
#define UART_DR		0x04
#define UART_FR		0x14
#define UART_FR_TXFF	(1U << 5)
#define UART_FR_BUSY	(1U << 3)

void uart_putc(char c)
{
	if (c == '\n')
		uart_putc('\r');
	while (mmio_r32(UART0_BASE + UART_FR) & UART_FR_TXFF)
		;
	mmio_w32(UART0_BASE + UART_DR, (uint8_t)c);
}

void uart_puts(const char *s)
{
	while (*s)
		uart_putc(*s++);
}

void uart_flush(void)
{
	uint32_t i;
	for (i = 0; i < 100000; i++) {
		if (!(mmio_r32(UART0_BASE + UART_FR) & UART_FR_BUSY))
			break;
	}
}

struct out_ctx {
	char *buf;
	size_t cap;
	size_t len;
};

static void out_ch(struct out_ctx *ctx, char c)
{
	if (!ctx->buf) {
		uart_putc(c);
		ctx->len++;
	} else {
		if (ctx->len + 1 < ctx->cap)
			ctx->buf[ctx->len] = c;
		ctx->len++;
	}
}

static void fmt_uint(struct out_ctx *ctx, uint64_t val, unsigned base,
		     int width, char pad, int upper)
{
	char tmp[24];
	int i = 0;
	const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";

	if (val == 0) {
		tmp[i++] = '0';
	} else {
		while (val) {
			tmp[i++] = digits[val % base];
			val /= base;
		}
	}
	while (i < width)
		tmp[i++] = pad;
	while (i > 0)
		out_ch(ctx, tmp[--i]);
}

static void bvformat(struct out_ctx *ctx, const char *fmt, va_list ap)
{
	while (*fmt) {
		char pad = ' ';
		int width = 0;
		int lcnt = 0;

		if (*fmt != '%') {
			out_ch(ctx, *fmt++);
			continue;
		}
		fmt++;
		if (*fmt == '0') {
			pad = '0';
			fmt++;
		}
		while (*fmt >= '0' && *fmt <= '9') {
			width = width * 10 + (*fmt - '0');
			fmt++;
		}
		while (*fmt == 'l') {
			lcnt++;
			fmt++;
		}
		switch (*fmt) {
		case '\0':
			return;
		case '%':
			out_ch(ctx, '%');
			break;
		case 'c':
			out_ch(ctx, (char)va_arg(ap, int));
			break;
		case 's': {
			const char *s = va_arg(ap, const char *);
			size_t slen, k;
			if (!s)
				s = "(null)";
			slen = bw_strlen(s);
			for (k = slen; (int)k < width; k++)
				out_ch(ctx, ' ');
			while (*s)
				out_ch(ctx, *s++);
			break;
		}
		case 'd': {
			int64_t v = (lcnt >= 1) ? va_arg(ap, int64_t)
						: (int64_t)va_arg(ap, int);
			if (v < 0) {
				out_ch(ctx, '-');
				v = -v;
				if (width > 0)
					width--;
			}
			fmt_uint(ctx, (uint64_t)v, 10, width, pad, 0);
			break;
		}
		case 'u': {
			uint64_t v = (lcnt >= 1) ? va_arg(ap, uint64_t)
						 : (uint64_t)va_arg(ap, unsigned int);
			fmt_uint(ctx, v, 10, width, pad, 0);
			break;
		}
		case 'x':
		case 'X': {
			uint64_t v = (lcnt >= 1) ? va_arg(ap, uint64_t)
						 : (uint64_t)va_arg(ap, unsigned int);
			fmt_uint(ctx, v, 16, width, pad, *fmt == 'X');
			break;
		}
		case 'p': {
			uint64_t v = (uint64_t)(uintptr_t)va_arg(ap, void *);
			out_ch(ctx, '0');
			out_ch(ctx, 'x');
			fmt_uint(ctx, v, 16, 8, '0', 0);
			break;
		}
		default:
			out_ch(ctx, '%');
			out_ch(ctx, *fmt);
			break;
		}
		fmt++;
	}
}

#ifndef BW_WEB_PROBE
void bprintf(const char *fmt, ...)
{
	struct out_ctx ctx = { NULL, 0, 0 };
	va_list ap;
	va_start(ap, fmt);
	bvformat(&ctx, fmt, ap);
	va_end(ap);
}

int bsnprintf(char *buf, size_t sz, const char *fmt, ...)
{
	struct out_ctx ctx = { buf, sz, 0 };
	va_list ap;
	va_start(ap, fmt);
	bvformat(&ctx, fmt, ap);
	va_end(ap);
	if (sz > 0) {
		size_t nul = (ctx.len < sz) ? ctx.len : (sz - 1);
		buf[nul] = '\0';
	}
	return (int)ctx.len;
}
#endif /* !BW_WEB_PROBE */

/* ---------- GPIO & LEDs ---------- */
#define GPIO_DIR(b)		(GPIO_BASE + ((b) * 0x40U) + 0x00U)
#define GPIO_IN_VAL(b)		(GPIO_BASE + ((b) * 0x40U) + 0x14U)
#define GPIO_OUT_SET(b)		(GPIO_BASE + ((b) * 0x40U) + 0x18U)
#define GPIO_OUT_CLR(b)		(GPIO_BASE + ((b) * 0x40U) + 0x1cU)

void gpio_init(void)
{
	static const uint32_t btns[3] = {
		GPIO_BTN_RESET, GPIO_BTN_WLAN, GPIO_BTN_LED
	};
	size_t i;

	mmio_w32(LSP0CRPM_BASE + 0x40U, mmio_r32(LSP0CRPM_BASE + 0x40U) | 0x1U);
	for (i = 0; i < sizeof(btns) / sizeof(btns[0]); i++) {
		uint32_t b = btns[i] >> 4;
		uint32_t m = 1U << (btns[i] & 15U);
		mmio_w32(GPIO_DIR(b), mmio_r32(GPIO_DIR(b)) & ~m);
	}
}

int gpio_get(uint32_t pin)
{
	uint32_t b = pin >> 4;
	uint32_t m = 1U << (pin & 15U);
	return (mmio_r32(GPIO_IN_VAL(b)) & m) ? 1 : 0;
}

int recovery_button_pressed(void)
{
	/* GPIO_BTN_RESET is 0x00, so return non-zero global pin numbers
	 * (512 / 542) instead of the raw bank<<4|pin encoding; otherwise
	 * Reset is indistinguishable from "no button pressed". */
	if (gpio_get(GPIO_BTN_RESET) == 0)
		return 512;
	if (gpio_get(GPIO_BTN_WLAN) == 0)
		return 542;
	return 0;
}

void gpio_set_output(uint32_t pin, int high)
{
	uint32_t b = pin >> 4;
	uint32_t m = 1U << (pin & 15U);
	mmio_w32(GPIO_DIR(b), mmio_r32(GPIO_DIR(b)) | m);
	if (high)
		mmio_w32(GPIO_OUT_SET(b), m);
	else
		mmio_w32(GPIO_OUT_CLR(b), m);
}

void led_set(uint32_t pin, int on)
{
	/* F7615MV30 front-panel LEDs are driven by a 16-bit serial shift register
	 * (gpio1.7/1.10/1.11) which is NOT yet implemented. Driving those pins as
	 * plain GPIO would corrupt the shift register, so LED output is a no-op
	 * until the SR driver is ported. Buttons (gpio0.0/gpio1.14) are unaffected. */
	(void)pin;
	(void)on;
}

void soc_reset(void)
{
	bprintf("[BootWeb] Rebooting SoC...\n");
	uart_flush();
	mdelay(20);
	mmio_w32(TOPCRM_BASE + 0x04U, 0x103U);
	mmio_w32(TOPCRM_BASE + 0x48U, 0x1U);
	for (;;)
		mdelay(100);
}

/* ---------- CRC32 ---------- */
uint32_t crc32_ubi_raw(uint32_t init, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	uint32_t crc = init;
	size_t i;
	int b;

	for (i = 0; i < len; i++) {
		crc ^= p[i];
		for (b = 0; b < 8; b++)
			crc = (crc & 1U) ? ((crc >> 1) ^ 0xedb88320U) : (crc >> 1);
	}
	return crc;
}

uint32_t crc32_ieee(const void *data, size_t len)
{
	return crc32_ubi_raw(0xffffffffU, data, len) ^ 0xffffffffU;
}

static inline uint32_t sha1_rol32(uint32_t v, unsigned n)
{
	return (v << n) | (v >> (32U - n));
}

static void sha1_transform(uint32_t state[5], const uint8_t block[64])
{
	uint32_t w[80];
	uint32_t a, b, c, d, e;
	unsigned i;

	for (i = 0; i < 16U; i++)
		w[i] = be32_r(block + i * 4U);
	for (i = 16U; i < 80U; i++)
		w[i] = sha1_rol32(w[i - 3U] ^ w[i - 8U] ^ w[i - 14U] ^ w[i - 16U], 1U);

	a = state[0];
	b = state[1];
	c = state[2];
	d = state[3];
	e = state[4];

	for (i = 0; i < 80U; i++) {
		uint32_t f, k, tmp;
		if (i < 20U) {
			f = (b & c) | ((~b) & d);
			k = 0x5a827999U;
		} else if (i < 40U) {
			f = b ^ c ^ d;
			k = 0x6ed9eba1U;
		} else if (i < 60U) {
			f = (b & c) | (b & d) | (c & d);
			k = 0x8f1bbcdcU;
		} else {
			f = b ^ c ^ d;
			k = 0xca62c1d6U;
		}
		tmp = sha1_rol32(a, 5U) + f + e + k + w[i];
		e = d;
		d = c;
		c = sha1_rol32(b, 30U);
		b = a;
		a = tmp;
	}

	state[0] += a;
	state[1] += b;
	state[2] += c;
	state[3] += d;
	state[4] += e;
}

void sha1_sum(const void *data, size_t len, uint8_t out[20])
{
	const uint8_t *p = (const uint8_t *)data;
	uint32_t state[5] = {
		0x67452301U, 0xefcdab89U, 0x98badcfeU, 0x10325476U, 0xc3d2e1f0U
	};
	uint8_t blk[64];
	size_t rem = len;
	uint64_t bitlen = (uint64_t)len * 8ULL;
	unsigned i;

	while (rem >= 64U) {
		sha1_transform(state, p);
		p += 64U;
		rem -= 64U;
	}

	bw_memset(blk, 0, sizeof(blk));
	if (rem)
		bw_memcpy(blk, p, rem);
	blk[rem] = 0x80U;
	if (rem >= 56U) {
		sha1_transform(state, blk);
		bw_memset(blk, 0, sizeof(blk));
	}
	for (i = 0; i < 8U; i++)
		blk[56U + i] = (uint8_t)(bitlen >> (56U - i * 8U));
	sha1_transform(state, blk);

	for (i = 0; i < 5U; i++)
		be32_w(out + i * 4U, state[i]);
}

/* ---------- SPIFC + SPI-NAND ---------- */
#define SPIFC_START		(SPIFC_BASE + 0x04U)
#define SPIFC_ENABLE		(SPIFC_BASE + 0x08U)
#define SPIFC_FIFO_CTRL		(SPIFC_BASE + 0x0cU)
#define SPIFC_CMD_CFG		(SPIFC_BASE + 0x10U)
#define SPIFC_CMD_ATTR		(SPIFC_BASE + 0x14U)
#define SPIFC_XFER_LEN		(SPIFC_BASE + 0x18U)
#define SPIFC_ADDR		(SPIFC_BASE + 0x1cU)
#define SPIFC_OPCODE		(SPIFC_BASE + 0x20U)
#define SPIFC_INT_RAW		(SPIFC_BASE + 0x2cU)
#define SPIFC_INT_CLR		(SPIFC_BASE + 0x30U)
#define SPIFC_FIFO_STAT		(SPIFC_BASE + 0x34U)
#define SPIFC_FIFO_DATA		(SPIFC_BASE + 0x38U)

#define SPIFC_FIFO_CLR		0x1c440U
#define SPIFC_RX_CNT_MASK	(0x1fU << 8)
#define SPIFC_TX_FREE_MASK	(0x1fU << 16)

static int spifc_exec(uint8_t opcode, uint8_t addr_nbytes, uint32_t addr,
		      uint8_t dummy_nbytes, int dir_tx, const uint8_t *tx_buf,
		      uint8_t *rx_buf, uint32_t len)
{
	uint32_t cfg = 0, attr = 0, stat, i;

	if (!(mmio_r32(SPIFC_ENABLE) & 0x2U))
		mmio_w32(SPIFC_ENABLE, mmio_r32(SPIFC_ENABLE) | 0x1U);

	if (addr_nbytes) {
		cfg |= (1U << 4);
		attr |= ((uint32_t)(addr_nbytes - 1U) & 0x3U) << 5;
	}
	if (dummy_nbytes) {
		cfg |= (1U << 2);
		attr |= ((uint32_t)dummy_nbytes & 0x3fU) << 12;
	}
	if (len)
		cfg |= dir_tx ? (1U << 0) : (1U << 1);

	mmio_w32(SPIFC_CMD_ATTR, attr);
	mmio_w32(SPIFC_XFER_LEN, len ? (len - 1U) : 0U);
	mmio_w32(SPIFC_ADDR, addr);
	mmio_w32(SPIFC_OPCODE, opcode);
	mmio_w32(SPIFC_CMD_CFG, cfg);

	mmio_w32(SPIFC_FIFO_CTRL, mmio_r32(SPIFC_FIFO_CTRL) | SPIFC_FIFO_CLR);
	mmio_w32(SPIFC_INT_CLR, 0x3fU);
	mmio_w32(SPIFC_START, mmio_r32(SPIFC_START) | 0x1U);

	if (len) {
		uint32_t words = len >> 2;
		uint32_t rem = len & 3U;
		if (!dir_tx) {
			for (i = 0; i < words; i++) {
				uint32_t t = 500000U;
				while (!(mmio_r32(SPIFC_FIFO_STAT) & SPIFC_RX_CNT_MASK)) {
					if (!--t)
						return -1;
				}
				le32_w(rx_buf + (i << 2), mmio_r32(SPIFC_FIFO_DATA));
			}
			if (rem) {
				uint32_t t = 500000U;
				uint32_t w;
				while (!(mmio_r32(SPIFC_FIFO_STAT) & SPIFC_RX_CNT_MASK)) {
					if (!--t)
						return -1;
				}
				w = mmio_r32(SPIFC_FIFO_DATA);
				bw_memcpy(rx_buf + (words << 2), &w, rem);
			}
		} else {
			for (i = 0; i < words; i++) {
				uint32_t t = 500000U;
				while (!(mmio_r32(SPIFC_FIFO_STAT) & SPIFC_TX_FREE_MASK)) {
					if (!--t)
						return -1;
				}
				mmio_w32(SPIFC_FIFO_DATA, le32_r(tx_buf + (i << 2)));
			}
			if (rem) {
				uint32_t t = 500000U;
				uint32_t w = 0xffffffffU;
				while (!(mmio_r32(SPIFC_FIFO_STAT) & SPIFC_TX_FREE_MASK)) {
					if (!--t)
						return -1;
				}
				bw_memcpy(&w, tx_buf + (words << 2), rem);
				mmio_w32(SPIFC_FIFO_DATA, w);
			}
		}
	}

	for (i = 0; i < 1000000U; i++) {
		stat = mmio_r32(SPIFC_INT_RAW);
		if (stat & 0x1U)
			return 0;
	}
	return -1;
}

static int spinand_get_feature(uint8_t reg, uint8_t *val)
{
	return spifc_exec(0x0f, 1, reg, 0, 0, NULL, val, 1);
}

static int spinand_set_feature(uint8_t reg, uint8_t val)
{
	return spifc_exec(0x1f, 1, reg, 0, 1, &val, NULL, 1);
}

static int spinand_write_enable(void)
{
	return spifc_exec(0x06, 0, 0, 0, 0, NULL, NULL, 0);
}

static int spinand_wait_ready(uint8_t *status_out)
{
	uint8_t st = 0;
	uint32_t i;
	for (i = 0; i < 200000U; i++) {
		if (spinand_get_feature(0xc0, &st) != 0)
			return -1;
		if (!(st & 0x01U)) {
			if (status_out)
				*status_out = st;
			return 0;
		}
		udelay(5);
	}
	return -1;
}

static int spinand_load_page_to_cache(uint32_t page_idx, uint8_t *status_out)
{
	if (spifc_exec(0x13, 3, page_idx, 0, 0, NULL, NULL, 0) != 0)
		return -1;
	return spinand_wait_ready(status_out);
}

static int g_allow_mtd_restore_write;

void nand_set_restore_unlock(int allow)
{
	g_allow_mtd_restore_write = allow ? 1 : 0;
}

/* BootWeb self-update region inside the u-boot partition:
 * blocks 16..18 = 0x200000..0x260000 (uImage at 0x200000, U-Boot reads 256 KiB).
 * Blocks 0..15 (U-Boot proper, 2 MiB) and block 19 (gap/state) stay read-only. */
#define BOOTWEB_NAND_START_BLK	16U
#define BOOTWEB_NAND_NR_BLKS	3U

static int is_writable_block(uint32_t block)
{
	if (block >= NAND_TOTAL_BLOCKS)
		return 0;
	/* BootWeb self-update region (blocks 16..18, 0x200000..0x260000) */
	if (block >= BOOTWEB_NAND_START_BLK &&
	    block < BOOTWEB_NAND_START_BLK + BOOTWEB_NAND_NR_BLKS)
		return 1;
	/* U-Boot env (block 20) - writable for bootcmd management */
	if (block >= ENV_START_BLK && block < ENV_START_BLK + ENV_NR_BLKS)
		return 1;
	/* mtd1 others / mtd2 parameter-tags / mtd3 wlan / mtd4 usercfg /
	 * mtd5 middle (blocks 24..183): only when an explicit raw-partition
	 * restore is in progress. */
	if (g_allow_mtd_restore_write &&
	    block >= MTD1_OTHERS_START_BLK &&
	    block < MTD6_KERNEL_START_BLK)
		return 1;
	/* kernel partition (blocks 184..311, 16 MiB @ 0x1700000) - OTA */
	if (block >= MTD6_KERNEL_START_BLK &&
	    block < MTD6_KERNEL_START_BLK + MTD6_KERNEL_NR_BLKS)
		return 1;
	/* UBI partition (blocks 312..2047, 217 MiB @ 0x2700000) - OTA */
	if (block >= MTD7_UBI_START_BLK &&
	    block < MTD7_UBI_START_BLK + MTD7_UBI_NR_BLKS)
		return 1;
	return 0;
}

int nand_init(uint8_t id_out[4])
{
	uint8_t cfg = 0;
	uint8_t need = 0x10U;

	/* Enable SPIFC wclk & pclk */
	mmio_w32(LSP0CRPM_BASE + 0x3cU, mmio_r32(LSP0CRPM_BASE + 0x3cU) | 0xc0U);
	udelay(10);

	bw_memset(id_out, 0, 4);
	if (spifc_exec(0x9f, 1, 0x00, 0, 0, NULL, id_out, 3) != 0)
		return -1;
	if (id_out[0] == 0x00U || id_out[0] == 0xffU) {
		if (spifc_exec(0x9f, 0, 0, 1, 0, NULL, id_out, 3) != 0)
			return -1;
	}

	/* Unlock all blocks & ensure internal ECC (and Winbond BUF=1) is enabled */
	if (spinand_set_feature(0xa0, 0x00) != 0)
		return -1;
	if (spinand_get_feature(0xb0, &cfg) != 0)
		return -1;
	if (id_out[0] == 0xefU)
		need = 0x18U;
	if ((cfg & need) != need)
		spinand_set_feature(0xb0, cfg | need);

	return 0;
}

int nand_block_is_bad(uint32_t block)
{
	uint8_t oob[4];
	uint32_t p;

	if (block >= NAND_TOTAL_BLOCKS)
		return 1;

	/* Check first 2 pages of the block for factory bad block marker */
	for (p = 0; p < 2; p++) {
		uint32_t page_idx = block * NAND_PAGES_PER_BLK + p;
		if (spinand_load_page_to_cache(page_idx, NULL) != 0)
			return 1;
		if (spifc_exec(0x03, 2, NAND_PAGE_SIZE, 1, 0, NULL, oob, 2) != 0)
			return 1;
		if (oob[0] != 0xffU)
			return 1;
	}
	return 0;
}

int nand_read_page(uint32_t block, uint32_t page, uint8_t *buf)
{
	uint8_t st = 0;
	uint32_t page_idx;

	if (block >= NAND_TOTAL_BLOCKS || page >= NAND_PAGES_PER_BLK)
		return -1;

	page_idx = block * NAND_PAGES_PER_BLK + page;
	if (spinand_load_page_to_cache(page_idx, &st) != 0)
		return -1;
	/* ECC status bits[5:4] == 2 indicates uncorrectable ECC on HYF2GQ4 */
	if ((st & 0x30U) == 0x20U)
		bprintf("[NAND] warn: uncorrectable ECC blk=%u pg=%u st=0x%02x\n",
			block, page, st);

	return spifc_exec(0x03, 2, 0, 1, 0, NULL, buf, NAND_PAGE_SIZE);
}

int nand_erase_block(uint32_t block)
{
	uint8_t st = 0;
	uint32_t row_addr;

	if (!is_writable_block(block)) {
		bprintf("[NAND] REFUSE erase on protected blk=%u!\n", block);
		return -1;
	}

	row_addr = block * NAND_PAGES_PER_BLK;
	if (spinand_write_enable() != 0)
		return -1;
	if (spifc_exec(0xd8, 3, row_addr, 0, 0, NULL, NULL, 0) != 0)
		return -1;
	if (spinand_wait_ready(&st) != 0)
		return -1;
	if (st & 0x04U) {
		bprintf("[NAND] E_FAIL blk=%u st=0x%02x\n", block, st);
		return -1;
	}
	return 0;
}

int nand_write_page(uint32_t block, uint32_t page, const uint8_t *buf)
{
	uint8_t st = 0;
	uint32_t row_addr;

	if (!is_writable_block(block) || page >= NAND_PAGES_PER_BLK) {
		bprintf("[NAND] REFUSE write on protected blk=%u pg=%u!\n", block, page);
		return -1;
	}

	row_addr = block * NAND_PAGES_PER_BLK + page;
	if (spinand_write_enable() != 0)
		return -1;
	if (spifc_exec(0x02, 2, 0, 0, 1, buf, NULL, NAND_PAGE_SIZE) != 0)
		return -1;
	if (spifc_exec(0x10, 3, row_addr, 0, 0, NULL, NULL, 0) != 0)
		return -1;
	if (spinand_wait_ready(&st) != 0)
		return -1;
	if (st & 0x08U) {
		bprintf("[NAND] P_FAIL blk=%u pg=%u st=0x%02x\n", block, page, st);
		return -1;
	}
	return 0;
}

/* F7615MV30 ZWRT partition table (8 partitions, matches /proc/mtd) */
static const struct mtd_info_entry g_mtd_table_f7615mv30[8] = {
	{ "u-boot",         0x0000000U, 0x0300000U },  /* 3 MiB */
	{ "others",         0x0300000U, 0x0200000U },  /* 2 MiB */
	{ "parameter-tags", 0x0500000U, 0x0200000U },  /* 2 MiB */
	{ "wlan",           0x0700000U, 0x0200000U },  /* 2 MiB */
	{ "usercfg",        0x0900000U, 0x0800000U },  /* 8 MiB */
	{ "middle",         0x1100000U, 0x0600000U },  /* 6 MiB */
	{ "kernel",         0x1700000U, 0x1000000U },  /* 16 MiB */
	{ "ubi",            0x2700000U, 0x0d900000U }, /* 217 MiB */
};

int hw_is_f7615mv30(void)
{
	/* F7615MV30 is the only target of this fork */
	return 1;
}

const char *hw_get_model_name(void)
{
	return "F7615MV30 (ZX279133, 256MB)";
}

const struct mtd_info_entry *get_mtd_table(uint32_t *count)
{
	if (count)
		*count = 8U;
	return g_mtd_table_f7615mv30;
}

int nand_read_mtd_range(uint32_t mtd_idx, uint32_t offset, uint8_t *out, uint32_t len)
{
	static uint8_t page_buf[NAND_PAGE_SIZE];
	uint32_t cnt = 0;
	const struct mtd_info_entry *tbl = get_mtd_table(&cnt);
	uint32_t start_blk, end_blk, cur_blk;
	uint32_t logical_off = 0, copied = 0;

	if (mtd_idx >= cnt)
		return -1;
	if (offset + len > tbl[mtd_idx].size)
		return -1;

	start_blk = tbl[mtd_idx].offset / NAND_BLOCK_SIZE;
	end_blk = (tbl[mtd_idx].offset + tbl[mtd_idx].size) / NAND_BLOCK_SIZE;

	for (cur_blk = start_blk; cur_blk < end_blk && copied < len; cur_blk++) {
		uint32_t pg;
		if (nand_block_is_bad(cur_blk))
			continue;
		if (logical_off + NAND_BLOCK_SIZE <= offset) {
			logical_off += NAND_BLOCK_SIZE;
			continue;
		}
		for (pg = 0; pg < NAND_PAGES_PER_BLK && copied < len; pg++) {
			uint32_t pg_off = logical_off + pg * NAND_PAGE_SIZE;
			uint32_t in_pg_start = 0, take;
			if (pg_off + NAND_PAGE_SIZE <= offset)
				continue;
			if (nand_read_page(cur_blk, pg, page_buf) != 0)
				return -1;
			if (offset > pg_off)
				in_pg_start = offset - pg_off;
			take = NAND_PAGE_SIZE - in_pg_start;
			if (take > len - copied)
				take = len - copied;
			bw_memcpy(out + copied, page_buf + in_pg_start, take);
			copied += take;
		}
		logical_off += NAND_BLOCK_SIZE;
	}

	return (copied == len) ? 0 : -1;
}
