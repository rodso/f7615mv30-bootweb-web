/* Host-side functional test for webprobe F7615MV30 flash/backup/restore engine.
 * Compiles web_flash_f7615.c against a virtual 256 MiB SPI-NAND. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "hw.h"
#include "web_recovery.h"

#define TOTAL_BYTES (NAND_TOTAL_BLOCKS * NAND_BLOCK_SIZE)
static uint8_t *g_flash;
static int g_unlock;
static int g_fail;

static const uint32_t g_bad[] = { 300, 500, 1000 };

#define CHECK(cond, what) do { \
	if (!(cond)) { printf("FAIL: %s (line %d)\n", what, __LINE__); g_fail++; } \
	else { printf("ok: %s\n", what); } \
} while (0)

void web_puts(const char *s) { (void)s; }
void *bw_memcpy(void *d, const void *s, size_t n) { return memcpy(d, s, n); }
void *bw_memset(void *d, int c, size_t n) { return memset(d, c, n); }
int bw_memcmp(const void *a, const void *b, size_t n) { return memcmp(a, b, n); }
size_t bw_strlen(const char *s) { return strlen(s); }
int bw_strcmp(const char *a, const char *b) { return strcmp(a, b); }
int bw_strncmp(const char *a, const char *b, size_t n) { return strncmp(a, b, n); }

uint32_t crc32_ubi_raw(uint32_t init, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	uint32_t crc = init;
	for (size_t i = 0; i < len; i++) {
		crc ^= p[i];
		for (int b = 0; b < 8; b++)
			crc = (crc & 1u) ? ((crc >> 1) ^ 0xedb88320u) : (crc >> 1);
	}
	return crc;
}
uint32_t crc32_ieee(const void *data, size_t len)
{
	return crc32_ubi_raw(0xffffffffu, data, len) ^ 0xffffffffu;
}
void timer_init(void) {}
int nand_init(uint8_t id_out[4]) { id_out[0] = 0xef; id_out[1] = 0xaa; id_out[2] = 0x21; id_out[3] = 0; return 0; }

int nand_block_is_bad(uint32_t block)
{
	if (block >= NAND_TOTAL_BLOCKS) return 1;
	for (size_t i = 0; i < sizeof(g_bad) / sizeof(g_bad[0]); i++)
		if (g_bad[i] == block) return 1;
	return 0;
}

static int fake_writable(uint32_t block)
{
	if (block >= NAND_TOTAL_BLOCKS) return 0;
	if (block >= 16u && block < 19u) return 1;                 /* BootWeb self-update */
	if (block >= ENV_START_BLK && block < ENV_START_BLK + ENV_NR_BLKS) return 1;
	if (g_unlock && block >= MTD1_OTHERS_START_BLK &&
	    block < MTD6_KERNEL_START_BLK) return 1;
	if (block >= MTD3_KERNEL_START_BLK && block < MTD3_KERNEL_START_BLK + MTD3_KERNEL_NR_BLKS) return 1;
	if (block >= MTD4_UBI_START_BLK && block < MTD4_UBI_START_BLK + MTD4_UBI_NR_BLKS) return 1;
	return 0;
}

void nand_set_restore_unlock(int allow) { g_unlock = allow ? 1 : 0; }

int nand_read_page(uint32_t block, uint32_t page, uint8_t *buf)
{
	if (block >= NAND_TOTAL_BLOCKS || page >= NAND_PAGES_PER_BLK || nand_block_is_bad(block))
		return -1;
	memcpy(buf, g_flash + (size_t)block * NAND_BLOCK_SIZE + (size_t)page * NAND_PAGE_SIZE,
	       NAND_PAGE_SIZE);
	return 0;
}

int nand_erase_block(uint32_t block)
{
	if (!fake_writable(block) || nand_block_is_bad(block))
		return -1;
	memset(g_flash + (size_t)block * NAND_BLOCK_SIZE, 0xff, NAND_BLOCK_SIZE);
	return 0;
}

int nand_write_page(uint32_t block, uint32_t page, const uint8_t *buf)
{
	if (!fake_writable(block) || nand_block_is_bad(block) || page >= NAND_PAGES_PER_BLK)
		return -1;
	memcpy(g_flash + (size_t)block * NAND_BLOCK_SIZE + (size_t)page * NAND_PAGE_SIZE,
	       buf, NAND_PAGE_SIZE);
	return 0;
}

const char *hw_get_model_name(void) { return "F7615MV30"; }

static uint8_t pattern_byte(uint32_t blk, uint32_t page, uint32_t i)
{
	return (uint8_t)(blk * 31u + page * 7u + i * 3u + 1u);
}

static void fill_pattern(void)
{
	for (uint32_t b = 0; b < NAND_TOTAL_BLOCKS; b++) {
		uint8_t *blk = g_flash + (size_t)b * NAND_BLOCK_SIZE;
		for (uint32_t p = 0; p < NAND_PAGES_PER_BLK; p++)
			for (uint32_t i = 0; i < NAND_PAGE_SIZE; i++)
				blk[p * NAND_PAGE_SIZE + i] = pattern_byte(b, p, i);
	}
}

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static size_t build_uimage(uint8_t *img, size_t payload_len, const uint8_t *payload)
{
	uint8_t *h = img;
	memset(h, 0, 64);
	put_be32(h + 0, 0x27051956u);
	put_be32(h + 8, 0);
	put_be32(h + 12, (uint32_t)payload_len);
	put_be32(h + 16, 0x8f000000u);
	put_be32(h + 20, 0x8f000000u);
	put_be32(h + 24, crc32_ieee(payload, payload_len));
	h[28] = 17; h[29] = 22; h[30] = 1; h[31] = 0;
	memcpy(h + 32, "F7615MV30 BootWeb", 17);
	put_be32(h + 4, crc32_ieee(h, 64));
	memcpy(img + 64, payload, payload_len);
	return 64 + payload_len;
}

int main(int argc, char **argv)
{
	char msg[256];
	uint32_t sz = 0;

	g_flash = (uint8_t *)malloc(TOTAL_BYTES);
	if (!g_flash) return 2;
	fill_pattern();

	/* --- info on untouched pattern flash --- */
	char json[1024];
	CHECK(web_info_json("", 0, json, sizeof(json)) == 0, "info json builds");
	CHECK(strstr(json, "\"model\":\"F7615MV30\"") != NULL, "info has model");
	CHECK(strstr(json, "\"kernel_ok\":false") != NULL, "kernel_ok false on blank");
	CHECK(strstr(json, "\"ubi_ok\":false") != NULL, "ubi_ok false on blank");
	CHECK(strstr(json, "\"bad_blocks\":3") != NULL, "bad_blocks == 3");
	CHECK(strstr(json, "\"name\":\"parameter-tags\"") != NULL, "parts list includes parameter-tags");

	/* --- backup map skips bad blocks --- */
	CHECK(web_backup_prepare(WEB_MTD_UBI, &sz) == 0, "backup prepare ubi");
	CHECK(sz == (MTD7_UBI_NR_BLKS - 2u) * NAND_BLOCK_SIZE, "ubi backup size skips bad blocks in ubi");
	{
		uint8_t buf[300];
		/* logical block after physical block 500 (first bad inside ubi) must map to 501 */
		uint32_t lidx = 500u - MTD7_UBI_START_BLK; /* physical 500 is first bad in ubi */
		uint32_t off = lidx * NAND_BLOCK_SIZE + 100u;
		web_backup_read(WEB_MTD_UBI, off, buf, sizeof(buf));
		int found = 0;
		uint32_t phys = MTD7_UBI_START_BLK + lidx + 1u; /* skip bad block 500 */
		for (uint32_t i = 0; i < sizeof(buf); i++) {
			uint32_t pg = (100u + i) / NAND_PAGE_SIZE;
			uint32_t in = (100u + i) % NAND_PAGE_SIZE;
			if (buf[i] != pattern_byte(phys, pg, in)) { found = 1; break; }
		}
		CHECK(found == 0, "backup read maps around bad block");
		/* cross-block boundary read */
		uint32_t off2 = (uint64_t)NAND_BLOCK_SIZE - 50u;
		uint8_t buf2[100];
		web_backup_read(WEB_MTD_UBI, off2, buf2, sizeof(buf2));
		CHECK(buf2[0] == pattern_byte(MTD4_UBI_START_BLK, 63, NAND_PAGE_SIZE - 50u) &&
		      buf2[50] == pattern_byte(MTD4_UBI_START_BLK + 1u, 0, 0),
		      "backup read crosses block boundary");
	}

	/* --- detect kernel FIT + UBI --- */
	{
		uint8_t pg[NAND_PAGE_SIZE];
		memset(pg, 0, sizeof(pg));
		put_be32(pg, 0xd00dfeedu);
		put_be32(pg + 4, 0x1234u);
		nand_write_page(MTD3_KERNEL_START_BLK, 0, pg);
		memset(pg, 0xff, sizeof(pg));
		uint8_t ec[NAND_PAGE_SIZE];
		memset(ec, 0xff, sizeof(ec));
		put_be32(ec, 0x55424923u);
		nand_write_page(MTD4_UBI_START_BLK, 0, ec);
		put_be32(pg, 0x55424921u);
		nand_write_page(MTD4_UBI_START_BLK, 1, pg);
		CHECK(web_info_json("", 0, json, sizeof(json)) == 0, "info json rebuild");
		CHECK(strstr(json, "\"kernel_ok\":true") != NULL, "kernel_ok true after FIT magic");
		CHECK(strstr(json, "\"fw_bytes\":4660") != NULL, "fw_bytes parsed from FIT header");
		CHECK(strstr(json, "\"ubi_ok\":true") != NULL, "ubi_ok true after UBI headers");
	}

	/* --- NAND write protection --- */
	CHECK(nand_erase_block(5) == -1, "block 5 protected");
	CHECK(nand_erase_block(19) == -1, "block 19 protected");
	CHECK(nand_erase_block(24) == -1, "block 24 locked without restore unlock");
	nand_set_restore_unlock(1);
	CHECK(nand_erase_block(24) == 0, "block 24 writable when restore unlocked");
	nand_set_restore_unlock(0);

	/* --- bootweb update --- */
	{
		static uint8_t img[64 + 6000];
		uint8_t pay[6000];
		for (uint32_t i = 0; i < sizeof(pay); i++) pay[i] = (uint8_t)(i * 13u + 5u);
		size_t len = build_uimage(img, sizeof(pay), pay);

		CHECK(web_bootweb_check(img, len, msg, sizeof(msg)) == 0, "valid uImage accepted");
		uint8_t bad[64 + 6000];
		memcpy(bad, img, len);
		bad[len - 1] ^= 1;
		CHECK(web_bootweb_check(bad, len, msg, sizeof(msg)) != 0, "corrupt payload CRC rejected");
		memcpy(bad, img, len);
		bad[4] ^= 1;
		CHECK(web_bootweb_check(bad, len, msg, sizeof(msg)) != 0, "corrupt header CRC rejected");
		CHECK(web_bootweb_check(img, len - 1, msg, sizeof(msg)) != 0, "truncated uImage rejected");
		bad[0] = 0;
		CHECK(web_bootweb_check(bad, len, msg, sizeof(msg)) != 0, "bad magic rejected");

		uint8_t blk19_before[NAND_PAGE_SIZE], blk15_before[NAND_PAGE_SIZE];
		nand_read_page(19, 0, blk19_before);
		nand_read_page(15, 0, blk15_before);

		CHECK(web_bootweb_update(img, len, msg, sizeof(msg)) == 0, "bootweb update succeeds");
		printf("   msg: %s\n", msg);
		CHECK(memcmp(g_flash + 16u * NAND_BLOCK_SIZE, img, len) == 0, "uImage written at 0x200000");
		{
			uint8_t *b17 = g_flash + 17u * NAND_BLOCK_SIZE;
			int allff = 1;
			for (uint32_t i = 0; i < NAND_BLOCK_SIZE; i++) if (b17[i] != 0xff) { allff = 0; break; }
			CHECK(allff, "block 17 erased after update");
		}
		{
			uint8_t now[NAND_PAGE_SIZE];
			nand_read_page(19, 0, now);
			CHECK(memcmp(now, blk19_before, NAND_PAGE_SIZE) == 0, "block 19 untouched");
			nand_read_page(15, 0, now);
			CHECK(memcmp(now, blk15_before, NAND_PAGE_SIZE) == 0, "block 15 (U-Boot) untouched");
		}
	}

	/* --- restore mtd1 (others, 2 MiB) --- */
	{
		static uint8_t data[2 * 1024 * 1024];
		for (size_t i = 0; i < sizeof(data); i++) data[i] = (uint8_t)(i * 29u + 3u);
		CHECK(web_restore_check(WEB_MTD_OTHERS, sizeof(data), msg, sizeof(msg)) == 0, "restore check mtd1 ok");
		CHECK(web_restore_mtd(WEB_MTD_OTHERS, data, sizeof(data), msg, sizeof(msg)) == 0, "restore mtd1 succeeds");
		printf("   msg: %s\n", msg);
		CHECK(nand_erase_block(24) == -1, "mtd1 relocked after restore");
		uint8_t buf[64];
		web_backup_read(WEB_MTD_OTHERS, 12345, buf, sizeof(buf));
		CHECK(memcmp(buf, data + 12345, sizeof(buf)) == 0, "mtd1 backup matches restored data");
		web_backup_read(WEB_MTD_OTHERS, sizeof(data) - 32, buf, 32);
		CHECK(memcmp(buf, data + sizeof(data) - 32, 32) == 0, "mtd1 tail matches");
	}

	/* --- restore mtd2 partial (remainder erased) --- */
	{
		static uint8_t data[300000];
		for (size_t i = 0; i < sizeof(data); i++) data[i] = (uint8_t)(i * 7u + 9u);
		g_unlock = 0;
		CHECK(web_restore_mtd(WEB_MTD_PTAG, data, sizeof(data), msg, sizeof(msg)) == 0, "restore mtd2 partial succeeds");
		uint8_t buf[64];
		web_backup_read(WEB_MTD_PTAG, 299968, buf, 32);
		CHECK(memcmp(buf, data + 299968, 32) == 0, "mtd2 data matches");
		web_backup_read(WEB_MTD_PTAG, 300032, buf, sizeof(buf));
		int allff = 1;
		for (size_t i = 0; i < sizeof(buf); i++) if (buf[i] != 0xff) allff = 0;
		CHECK(allff, "mtd2 remainder erased to 0xff");
	}

	/* --- restore guard rails --- */
	{
		static uint8_t data[1024];
		CHECK(web_restore_check(WEB_MTD_UBOOT, sizeof(data), msg, sizeof(msg)) != 0, "mtd0 restore refused");
		CHECK(web_restore_check(WEB_MTD_UBI, sizeof(data), msg, sizeof(msg)) != 0, "mtd7 restore refused");
		CHECK(web_restore_check(WEB_MTD_OTHERS, 0, msg, sizeof(msg)) != 0, "zero length refused");
		CHECK(web_restore_check(WEB_MTD_OTHERS, 2 * 1024 * 1024 + 1, msg, sizeof(msg)) != 0, "oversize refused");
		CHECK(web_fw_check(data, sizeof(data), msg, sizeof(msg)) != 0, "garbage sysupgrade rejected");
		printf("   fw_check msg: %s\n", msg);
	}

	/* --- restore mtd6 kernel partial --- */
	{
		static uint8_t data[1024 * 1024];
		for (size_t i = 0; i < sizeof(data); i++) data[i] = (uint8_t)(i * 11u + 7u);
		CHECK(web_restore_mtd(WEB_MTD_KERNEL, data, sizeof(data), msg, sizeof(msg)) == 0, "restore mtd6 kernel partial succeeds");
		uint8_t buf[32];
		web_backup_read(WEB_MTD_KERNEL, 1024 * 1024 - 16, buf, 32);
		CHECK(memcmp(buf, data + 1024 * 1024 - 16, 16) == 0 &&
		      buf[16] == 0xff && buf[17] == 0xff, "mtd3 data + erase remainder");
	}

	/* --- optional: validate a real sysupgrade.bin passed on the command line --- */
	if (argc > 1) {
		FILE *f = fopen(argv[1], "rb");
		if (!f) {
			printf("FAIL: cannot open %s\n", argv[1]);
			g_fail++;
		} else {
			fseek(f, 0, SEEK_END);
			long n = ftell(f);
			fseek(f, 0, SEEK_SET);
			uint8_t *buf = (uint8_t *)malloc((size_t)n);
			if (!buf || fread(buf, 1, (size_t)n, f) != (size_t)n) {
				printf("FAIL: read %s\n", argv[1]);
				g_fail++;
			} else {
				msg[0] = 0;
				CHECK(web_fw_check(buf, (size_t)n, msg, sizeof(msg)) == 0,
				      "real sysupgrade.bin accepted");
				printf("   fw_check: %s\n", msg);
			}
			free(buf);
			fclose(f);
		}
	}

	printf(g_fail ? "\nRESULT: %d FAILURE(S)\n" : "\nRESULT: ALL PASSED\n", g_fail);
	free(g_flash);
	return g_fail ? 1 : 0;
}
