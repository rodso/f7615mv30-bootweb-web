/* SPDX-License-Identifier: GPL-2.0
 *
 * F7615MV30 Web Recovery: sysupgrade.bin flash engine.
 *
 * Accepts an OpenWrt sysupgrade tar (CONTROL + kernel FIT + root SquashFS,
 * wrapped in HTTP multipart/form-data or raw POST body) and writes the ZWRT
 * standard layout (8 partitions, 16M kernel + 217M UBI):
 *   1. raw FIT  -> kernel partition  (blocks 184..311, 16 MiB @ 0x1700000)
 *   2. synthesized minimal UBI (layout + rootfs + empty autoresize
 *      rootfs_data) -> ubi partition (blocks 312..2047, 217 MiB @ 0x2700000)
 *
 * The UBI image format matches what OpenWrt's nand_upgrade_tar produces:
 * EC header (page 0) + VID header (page 1) + LEB data (pages 2..).
 */
#include "../hw.h"
#include "web_recovery.h"

#define UBI_EC_MAGIC		0x55424923U /* "UBI#" */
#define UBI_VID_MAGIC		0x55424921U /* "UBI!" */
#define UBI_LAYOUT_VOL_ID	0x7fffefffU
#define UBI_LEB_SIZE		(NAND_BLOCK_SIZE - 2U * NAND_PAGE_SIZE) /* 126976 */
#define UBI_VTBL_RECS		128U
#define UBI_VTBL_REC_SZ		172U
#define UBI_VID_DYNAMIC		1U
#define UBI_VTBL_AUTORESIZE	0x01U

#define FDT_MAGIC		0xd00dfeedU
#define UIMAGE_MAGIC		0x27051956U
#define BOOTWEB_IMG_START_BLK	16U	/* 0x200000, matches U-Boot bootcmd */
#define BOOTWEB_IMG_NR_BLKS	3U	/* blocks 16..18 = 0x200000..0x260000 */

static int g_nand_ready;

/* NAND/clock init once for every web feature (HTTP entry paths never ran
 * timer_init(), and hw.c udelay()/spifc timing needs cntfrq). */
static int web_nand_ensure(void)
{
	uint8_t id[4];

	if (g_nand_ready)
		return 0;
	timer_init();
	if (nand_init(id) != 0)
		return -1;
	g_nand_ready = 1;
	return 0;
}

struct fw_parts {
	const uint8_t *kern;
	size_t kern_len;
	const uint8_t *root;
	size_t root_len;
};

static int oct_parse(const uint8_t *p, size_t n, uint64_t *out)
{
	size_t i = 0;
	uint64_t v = 0;

	while (i < n && (p[i] == ' ' || p[i] == '\0'))
		i++;
	while (i < n && p[i] >= '0' && p[i] <= '7') {
		v = (v << 3) | (uint64_t)(p[i] - '0');
		i++;
	}
	if (i < n && p[i] != ' ' && p[i] != '\0')
		return -1;
	*out = v;
	return 0;
}

static size_t str_len(const char *s)
{
	size_t n = 0;
	while (s[n])
		n++;
	return n;
}

static int str_ends_with(const char *name, const char *suffix)
{
	size_t nl = str_len(name);
	size_t sl = str_len(suffix);

	if (nl < sl)
		return 0;
	return bw_memcmp(name + nl - sl, suffix, sl) == 0;
}

static int tar_hdr_ok(const uint8_t *h)
{
	uint32_t sum = 0;
	uint64_t want = 0;
	uint32_t i;

	if (bw_memcmp(h + 257, "ustar", 5) != 0)
		return 0;
	for (i = 0; i < 512U; i++)
		sum += (i >= 148U && i < 156U) ? 0x20U : h[i];
	if (oct_parse(h + 148, 8, &want) != 0)
		return 0;
	return sum == (uint32_t)want;
}

/* Find the first tar header inside the HTTP request body.  Browser
 * multipart/form-data prepends ~200 bytes of part headers, raw POST bodies
 * (curl --data-binary) start at offset 0. */
static int fw_find_tar(const uint8_t *buf, size_t len, size_t *off_out)
{
	size_t limit, i;

	if (len < 1024U)
		return -1;
	limit = len - 1024U;
	if (limit > 8192U)
		limit = 8192U;
	for (i = 0; i <= limit; i++) {
		if (buf[i + 257] == 'u' && buf[i + 258] == 's' &&
		    buf[i + 259] == 't' && buf[i + 260] == 'a' &&
		    buf[i + 261] == 'r' && tar_hdr_ok(buf + i)) {
			*off_out = i;
			return 0;
		}
	}
	return -1;
}

static void put_msg(char *msg, size_t cap, const char *s)
{
	size_t i = 0;

	if (!msg || cap == 0)
		return;
	while (s[i] && i + 1 < cap) {
		msg[i] = s[i];
		i++;
	}
	msg[i] = '\0';
}

static void buf_append(char *buf, size_t cap, size_t *pos, const char *s)
{
	while (*s && *pos + 1 < cap) {
		buf[*pos] = *s++;
		(*pos)++;
	}
	if (cap > 0)
		buf[*pos < cap ? *pos : cap - 1] = '\0';
}

static void buf_u32(char *buf, size_t cap, size_t *pos, uint32_t v)
{
	char t[12];
	int n = 0;

	if (v == 0) {
		t[n++] = '0';
	} else {
		while (v) {
			t[n++] = (char)('0' + (v % 10U));
			v /= 10U;
		}
	}
	while (n > 0) {
		char c = t[--n];
		buf_append(buf, cap, pos, (const char[]){ c, 0 });
	}
}

/* put_msg + decimal number + tail: e.g. "擦除块 " 123 " 失败" */
static void put_msg_num(char *msg, size_t cap, const char *pre, uint32_t v, const char *tail)
{
	size_t pos = 0;

	if (!msg || cap == 0)
		return;
	buf_append(msg, cap, &pos, pre);
	buf_u32(msg, cap, &pos, v);
	buf_append(msg, cap, &pos, tail);
}

static int fw_parse(const uint8_t *img, size_t len, struct fw_parts *out,
		    char *msg, size_t msg_cap)
{
	size_t off = 0, pos;
	uint32_t i;
	const uint8_t *kern = NULL, *root = NULL;
	size_t kern_len = 0, root_len = 0;

	bw_memset(out, 0, sizeof(*out));
	if (fw_find_tar(img, len, &off) != 0) {
		put_msg(msg, msg_cap,
			"不支持的文件：未找到 sysupgrade tar 头（请上传 OpenWrt sysupgrade.bin）");
		return -1;
	}

	pos = off;
	while (pos + 512U <= len) {
		const uint8_t *hdr = img + pos;
		uint64_t fsz = 0;
		size_t adv;
		int all_zero = 1;

		for (i = 0; i < 512U; i++) {
			if (hdr[i] != 0) {
				all_zero = 0;
				break;
			}
		}
		if (all_zero)
			break;
		if (!tar_hdr_ok(hdr)) {
			put_msg(msg, msg_cap, "sysupgrade tar 格式无效");
			return -1;
		}
		if (oct_parse(hdr + 124, 12, &fsz) != 0) {
			put_msg(msg, msg_cap, "sysupgrade tar 长度字段无效");
			return -1;
		}
		pos += 512U;
		if (fsz > (uint64_t)(len - pos)) {
			put_msg(msg, msg_cap, "sysupgrade 固件包不完整（上传被截断）");
			return -1;
		}
		if (hdr[156] == '0' || hdr[156] == '\0') {
			char name[101];
			bw_memcpy(name, hdr, 100);
			name[100] = '\0';
			if (str_ends_with(name, "/kernel")) {
				kern = img + pos;
				kern_len = (size_t)fsz;
			} else if (str_ends_with(name, "/root")) {
				root = img + pos;
				root_len = (size_t)fsz;
			}
		}
		adv = ((size_t)fsz + 511U) & ~(size_t)511U;
		pos += adv;
	}

	if (!kern || !root || kern_len < 64U || root_len < 4096U) {
		put_msg(msg, msg_cap, "固件包缺少 kernel 或 root 内容");
		return -1;
	}
	if (be32_r(kern) != FDT_MAGIC) {
		put_msg(msg, msg_cap, "内核不是 FIT 镜像（FDT magic 无效）");
		return -1;
	}
	{
		uint32_t fit_total = be32_r(kern + 4);
		if (fit_total < 64U || fit_total > kern_len) {
			put_msg(msg, msg_cap, "FIT 内核头长度超出文件范围");
			return -1;
		}
	}
	if (bw_memcmp(root, "hsqs", 4) != 0) {
		put_msg(msg, msg_cap, "rootfs 不是 SquashFS 镜像（hsqs 无效）");
		return -1;
	}
	if ((kern_len + NAND_BLOCK_SIZE - 1U) / NAND_BLOCK_SIZE > MTD6_KERNEL_NR_BLKS) {
		put_msg(msg, msg_cap, "内核超过 16 MiB kernel 分区容量");
		return -1;
	}
	{
		uint32_t r_pebs = (uint32_t)((root_len + UBI_LEB_SIZE - 1U) / UBI_LEB_SIZE);
		if (r_pebs + 2U + 9U > MTD7_UBI_NR_BLKS) {
			put_msg(msg, msg_cap, "rootfs 超过 217 MiB ubi 分区容量");
			return -1;
		}
	}

	out->kern = kern;
	out->kern_len = kern_len;
	out->root = root;
	out->root_len = root_len;
	return 0;
}

int web_fw_check(const uint8_t *img, size_t len, char *msg, size_t msg_cap)
{
	struct fw_parts p;
	size_t pos = 0;

	if (fw_parse(img, len, &p, msg, msg_cap) != 0)
		return -1;
	if (!msg || msg_cap == 0)
		return 0;
	buf_append(msg, msg_cap, &pos, "sysupgrade 校验通过：kernel FIT ");
	buf_u32(msg, msg_cap, &pos, (uint32_t)p.kern_len);
	buf_append(msg, msg_cap, &pos, " B，rootfs SquashFS ");
	buf_u32(msg, msg_cap, &pos, (uint32_t)p.root_len);
	buf_append(msg, msg_cap, &pos, " B");
	return 0;
}

/* ---------- UBI header synthesis (same layout as OpenWrt/ubinize) ---------- */
static void build_clean_ec_page(uint8_t *pg, uint64_t ec, uint32_t img_seq)
{
	uint32_t crc;

	bw_memset(pg, 0xff, NAND_PAGE_SIZE);
	bw_memset(pg, 0, 64);
	be32_w(pg + 0, UBI_EC_MAGIC);
	pg[4] = 1;
	be32_w(pg + 8, (uint32_t)(ec >> 32));
	be32_w(pg + 12, (uint32_t)ec);
	be32_w(pg + 16, NAND_PAGE_SIZE);
	be32_w(pg + 20, 2U * NAND_PAGE_SIZE);
	be32_w(pg + 24, img_seq);
	crc = crc32_ubi_raw(0xffffffffU, pg, 60);
	be32_w(pg + 60, crc);
}

static void build_vid_page(uint8_t *pg, uint32_t vol_id, uint32_t lnum)
{
	uint32_t crc;

	bw_memset(pg, 0xff, NAND_PAGE_SIZE);
	bw_memset(pg, 0, 64);
	be32_w(pg + 0, UBI_VID_MAGIC);
	pg[4] = 1;
	pg[5] = UBI_VID_DYNAMIC;
	pg[7] = (vol_id == UBI_LAYOUT_VOL_ID) ? 5U : 0U;
	be32_w(pg + 8, vol_id);
	be32_w(pg + 12, lnum);
	crc = crc32_ubi_raw(0xffffffffU, pg, 60);
	be32_w(pg + 60, crc);
}

static void build_vtbl_rec(uint8_t *rec, uint32_t res_pebs, const char *name, uint8_t flags)
{
	uint32_t nlen = name ? (uint32_t)bw_strlen(name) : 0;
	uint32_t crc;

	bw_memset(rec, 0, UBI_VTBL_REC_SZ);
	if (nlen > 0) {
		be32_w(rec + 0, res_pebs);
		be32_w(rec + 4, 1);
		rec[12] = UBI_VID_DYNAMIC;
		rec[14] = (uint8_t)(nlen >> 8);
		rec[15] = (uint8_t)nlen;
		bw_memcpy(rec + 16, name, nlen);
		rec[144] = flags;
	}
	crc = crc32_ubi_raw(0xffffffffU, rec, 168);
	be32_w(rec + 168, crc);
}

static int is_page_all_ff(const uint8_t *pg)
{
	uint32_t i;

	for (i = 0; i < NAND_PAGE_SIZE; i++) {
		if (pg[i] != 0xffU)
			return 0;
	}
	return 1;
}

static int fw_write_raw(const uint8_t *data, size_t len,
			uint32_t start_blk, uint32_t nr_blks, int ubi_ec,
			char *msg, size_t msg_cap)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t need = (uint32_t)((len + NAND_BLOCK_SIZE - 1U) / NAND_BLOCK_SIZE);
	uint32_t i, wrote = 0;

	if (need == 0U || need > nr_blks) {
		put_msg(msg, msg_cap, "镜像超过目标分区容量");
		return -1;
	}
	if (need + ((ubi_ec) ? 2U : 0U) > nr_blks) {
		put_msg(msg, msg_cap, "镜像超过目标分区容量");
		return -1;
	}

	for (i = 0U; i < nr_blks && wrote < need; i++) {
		uint32_t blk = start_blk + i;
		const uint8_t *peb = data + (size_t)wrote * NAND_BLOCK_SIZE;
		size_t avail = len - (size_t)wrote * NAND_BLOCK_SIZE;
		size_t take = avail < NAND_BLOCK_SIZE ? avail : (size_t)NAND_BLOCK_SIZE;
		uint32_t np = (uint32_t)((take + NAND_PAGE_SIZE - 1U) / NAND_PAGE_SIZE);
		uint32_t first_p = 0U, p;

		if (nand_block_is_bad(blk)) {
			web_puts("[WebFlash] skip bad block\n");
			continue;
		}
		if (nand_erase_block(blk) != 0) {
			put_msg_num(msg, msg_cap, "擦除块 ", blk, " 失败");
			return -1;
		}
		if (ubi_ec) {
			build_clean_ec_page(pg, 1U, UBI_DEFAULT_SEQ);
			if (nand_write_page(blk, 0, pg) != 0) {
				put_msg_num(msg, msg_cap, "写 EC 头失败 (blk ", blk, ")");
				return -1;
			}
			first_p = 1U;
		}
		for (p = first_p; p < np; p++) {
			size_t off = (size_t)p * NAND_PAGE_SIZE;
			size_t cp;

			bw_memset(pg, 0xff, NAND_PAGE_SIZE);
			if (off < take) {
				cp = take - off;
				if (cp > NAND_PAGE_SIZE)
					cp = NAND_PAGE_SIZE;
				bw_memcpy(pg, peb + off, cp);
			}
			if (is_page_all_ff(pg))
				continue;
			if (nand_write_page(blk, p, pg) != 0) {
				put_msg_num(msg, msg_cap, "写数据失败 (blk ", blk, ")");
				return -1;
			}
		}
		wrote++;
	}

	if (wrote < need) {
		put_msg_num(msg, msg_cap, "可用好块不足 (need ", need, ")");
		return -1;
	}

	/* Erase remaining good blocks so UBI sees clean empty PEBs. */
	for (; i < nr_blks; i++) {
		uint32_t blk = start_blk + i;

		if (nand_block_is_bad(blk))
			continue;
		if (nand_erase_block(blk) != 0)
			continue;
		if (ubi_ec) {
			build_clean_ec_page(pg, 1U, UBI_DEFAULT_SEQ);
			(void)nand_write_page(blk, 0, pg);
		}
	}
	return 0;
}

/* Locate the n-th good block (mirrors the skipping order of fw_write_raw). */
static int fw_nth_good_blk(uint32_t start_blk, uint32_t nr_blks, uint32_t nth,
			   uint32_t *blk_out)
{
	uint32_t i, seen = 0;

	for (i = 0; i < nr_blks; i++) {
		uint32_t blk = start_blk + i;

		if (nand_block_is_bad(blk))
			continue;
		if (seen == nth) {
			*blk_out = blk;
			return 0;
		}
		seen++;
	}
	return -1;
}

int web_fw_flash(const uint8_t *img, size_t len, char *msg, size_t msg_cap)
{
	struct fw_parts p;
	static uint8_t vtbl[UBI_VTBL_RECS * UBI_VTBL_REC_SZ];
	uint8_t *out_ubi = (uint8_t *)SYNTH_UBI_ADDR;
	uint32_t r_pebs, total_pebs, i, peb_idx = 0;
	uint32_t img_seq = UBI_DEFAULT_SEQ;
	size_t synth_len;
	uint8_t chk[2 * NAND_PAGE_SIZE];
	uint32_t vblk;

	if (fw_parse(img, len, &p, msg, msg_cap) != 0)
		return -1;

	if (web_nand_ensure() != 0) {
		put_msg(msg, msg_cap, "SPI-NAND 初始化失败");
		return -1;
	}

	/* 1. raw FIT -> kernel partition */
	web_puts("[WebFlash] writing kernel FIT...\n");
	if (fw_write_raw(p.kern, p.kern_len, MTD6_KERNEL_START_BLK,
			 MTD6_KERNEL_NR_BLKS, 0, msg, msg_cap) != 0)
		return -1;

	/* 2. synthesize minimal UBI (rootfs + rootfs_data) */
	r_pebs = (uint32_t)((p.root_len + UBI_LEB_SIZE - 1U) / UBI_LEB_SIZE);
	total_pebs = 2U + r_pebs;
	if ((size_t)total_pebs * NAND_BLOCK_SIZE > SYNTH_UBI_MAX_SIZE) {
		put_msg(msg, msg_cap, "合成 UBI 体积超出内存限制");
		return -1;
	}
	for (i = 0; i < UBI_VTBL_RECS; i++)
		build_vtbl_rec(vtbl + i * UBI_VTBL_REC_SZ, 0, NULL, 0);
	build_vtbl_rec(vtbl + 0 * UBI_VTBL_REC_SZ, r_pebs, "rootfs", 0x00);
	build_vtbl_rec(vtbl + 1 * UBI_VTBL_REC_SZ, 9U, "rootfs_data",
		       UBI_VTBL_AUTORESIZE);

	/* PEB 0..1: layout volume (two copies of the volume table) */
	for (i = 0; i < 2U; i++) {
		uint8_t *peb = out_ubi + (size_t)peb_idx * NAND_BLOCK_SIZE;

		bw_memset(peb, 0xff, NAND_BLOCK_SIZE);
		build_clean_ec_page(peb, 0, img_seq);
		build_vid_page(peb + NAND_PAGE_SIZE, UBI_LAYOUT_VOL_ID, i);
		bw_memcpy(peb + 2U * NAND_PAGE_SIZE, vtbl, sizeof(vtbl));
		peb_idx++;
	}
	/* PEB 2..: rootfs volume (vol_id 0), data starts at page 2 */
	for (i = 0; i < r_pebs; i++) {
		uint8_t *peb = out_ubi + (size_t)peb_idx * NAND_BLOCK_SIZE;
		size_t off = (size_t)i * UBI_LEB_SIZE;
		size_t cp = p.root_len - off;

		if (cp > UBI_LEB_SIZE)
			cp = UBI_LEB_SIZE;
		bw_memset(peb, 0xff, NAND_BLOCK_SIZE);
		build_clean_ec_page(peb, 0, img_seq);
		build_vid_page(peb + NAND_PAGE_SIZE, 0U, i);
		bw_memcpy(peb + 2U * NAND_PAGE_SIZE, p.root + off, cp);
		peb_idx++;
	}
	synth_len = (size_t)total_pebs * NAND_BLOCK_SIZE;
	web_puts("[WebFlash] writing synthesized UBI...\n");

	if (fw_write_raw(out_ubi, synth_len, MTD7_UBI_START_BLK,
			 MTD7_UBI_NR_BLKS, 1, msg, msg_cap) != 0)
		return -1;

	/* 3. light read-back verification */
	if (fw_nth_good_blk(MTD6_KERNEL_START_BLK, MTD6_KERNEL_NR_BLKS, 0, &vblk) != 0 ||
	    nand_read_page(vblk, 0, chk) != 0 || be32_r(chk) != FDT_MAGIC) {
		put_msg(msg, msg_cap, "kernel 写入后回读校验失败");
		return -1;
	}
	if (fw_nth_good_blk(MTD7_UBI_START_BLK, MTD7_UBI_NR_BLKS, 0, &vblk) != 0 ||
	    nand_read_page(vblk, 0, chk) != 0 || be32_r(chk) != UBI_EC_MAGIC) {
		put_msg(msg, msg_cap, "UBI 擦写块 0 回读校验失败");
		return -1;
	}
	if (nand_read_page(vblk, 1, chk) != 0 || be32_r(chk) != UBI_VID_MAGIC) {
		put_msg(msg, msg_cap, "UBI 卷标识页回读校验失败");
		return -1;
	}
	if (fw_nth_good_blk(MTD7_UBI_START_BLK, MTD7_UBI_NR_BLKS, 2, &vblk) != 0 ||
	    nand_read_page(vblk, 2, chk) != 0 || bw_memcmp(chk, p.root, 4) != 0) {
		put_msg(msg, msg_cap, "UBI rootfs 首块数据回读校验失败");
		return -1;
	}

	{
		size_t mpos = 0;

		buf_append(msg, msg_cap, &mpos, "刷写成功：kernel ");
		buf_u32(msg, msg_cap, &mpos, (uint32_t)p.kern_len);
		buf_append(msg, msg_cap, &mpos, " B + rootfs ");
		buf_u32(msg, msg_cap, &mpos, (uint32_t)p.root_len);
		buf_append(msg, msg_cap, &mpos, " B（");
		buf_u32(msg, msg_cap, &mpos, (uint32_t)r_pebs);
		buf_append(msg, msg_cap, &mpos, " PEB），已回读校验。请点击 Reboot 启动新固件。");
	}
	return 0;
}

/* ==================== MTD partitions: info / backup / restore ==================== */

struct web_part_info {
	const char *name;
	uint32_t start_blk;
	uint32_t nr_blks;
};

static const struct web_part_info g_parts[WEB_MTD_COUNT] = {
	{ "u-boot",         MTD0_UBOOT_START_BLK,  MTD0_UBOOT_NR_BLKS },
	{ "others",         MTD1_OTHERS_START_BLK, MTD1_OTHERS_NR_BLKS },
	{ "parameter-tags", MTD2_PTAG_START_BLK,   MTD2_PTAG_NR_BLKS },
	{ "wlan",           MTD3_WLAN_START_BLK,   MTD3_WLAN_NR_BLKS },
	{ "usercfg",        MTD4_USERCFG_START_BLK, MTD4_USERCFG_NR_BLKS },
	{ "middle",         MTD5_MIDDLE_START_BLK, MTD5_MIDDLE_NR_BLKS },
	{ "kernel",         MTD6_KERNEL_START_BLK, MTD6_KERNEL_NR_BLKS },
	{ "ubi",            MTD7_UBI_START_BLK,    MTD7_UBI_NR_BLKS },
};

const char *web_mtd_name(int mtd_idx)
{
	if (mtd_idx < 0 || mtd_idx >= WEB_MTD_COUNT)
		return "";
	return g_parts[mtd_idx].name;
}

uint32_t web_mtd_part_size(int mtd_idx)
{
	if (mtd_idx < 0 || mtd_idx >= WEB_MTD_COUNT)
		return 0;
	return g_parts[mtd_idx].nr_blks * NAND_BLOCK_SIZE;
}

/* Good-block map per MTD (logical backup order skips factory bad blocks,
 * same semantics as ZTE-BootWeb / U-Boot nand_read_skip_bad).  Good block
 * indices for partition i are stored at g_good_blk[start_blk + k]. */
static uint16_t g_good_blk[NAND_TOTAL_BLOCKS];
static uint16_t g_good_cnt[WEB_MTD_COUNT];
static uint8_t  g_good_ready[WEB_MTD_COUNT];

/* 128 KiB cache for streaming MTD backup to HTTP */
static uint8_t  g_bkp_blk_buf[NAND_BLOCK_SIZE];
static int      g_bkp_cached_mtd = -1;
static uint32_t g_bkp_cached_lidx = 0xffffffffU;

static void backup_drop_cache(void)
{
	g_bkp_cached_mtd = -1;
	g_bkp_cached_lidx = 0xffffffffU;
}

static int fw_readback_crc(uint32_t start_blk, uint32_t nr_blks,
			   uint32_t byte_off, uint32_t len, uint32_t *crc_out)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t crc = 0xffffffffU, remaining = len, skip = byte_off;
	uint32_t i, p;

	for (i = 0; i < nr_blks && remaining > 0; i++) {
		uint32_t blk = start_blk + i;
		if (nand_block_is_bad(blk))
			continue;
		for (p = 0; p < NAND_PAGES_PER_BLK && remaining > 0; p++) {
			uint32_t s, take;
			if (nand_read_page(blk, p, pg) != 0)
				return -1;
			if (skip >= NAND_PAGE_SIZE) {
				skip -= NAND_PAGE_SIZE;
				continue;
			}
			s = skip;
			skip = 0;
			take = NAND_PAGE_SIZE - s;
			if (take > remaining)
				take = remaining;
			crc = crc32_ubi_raw(crc, pg + s, take);
			remaining -= take;
		}
	}
	if (remaining)
		return -1;
	*crc_out = crc ^ 0xffffffffU;
	return 0;
}

int web_backup_prepare(int mtd_idx, uint32_t *size_out)
{
	uint32_t start, nr, i, good = 0;
	const struct web_part_info *pi;

	if (mtd_idx < 0 || mtd_idx >= WEB_MTD_COUNT)
		return -1;
	if (web_nand_ensure() != 0)
		return -1;
	pi = &g_parts[mtd_idx];
	start = pi->start_blk;
	nr = pi->nr_blks;
	if (!g_good_ready[mtd_idx]) {
		for (i = 0; i < nr; i++) {
			if (!nand_block_is_bad(start + i))
				g_good_blk[start + good++] = (uint16_t)(start + i);
		}
		g_good_cnt[mtd_idx] = (uint16_t)good;
		g_good_ready[mtd_idx] = 1U;
	}
	if (size_out)
		*size_out = (uint32_t)g_good_cnt[mtd_idx] * NAND_BLOCK_SIZE;
	return g_good_cnt[mtd_idx] ? 0 : -1;
}

void web_backup_read(int mtd_idx, uint32_t off, uint8_t *dst, uint32_t len)
{
	uint32_t start = 0, done = 0;

	if (mtd_idx < 0 || mtd_idx >= WEB_MTD_COUNT || !g_good_ready[mtd_idx]) {
		bw_memset(dst, 0xff, len);
		return;
	}
	start = g_parts[mtd_idx].start_blk;
	while (done < len) {
		uint32_t lidx = (off + done) / NAND_BLOCK_SIZE;
		uint32_t in_blk = (off + done) % NAND_BLOCK_SIZE;
		uint32_t take = NAND_BLOCK_SIZE - in_blk;

		if (take > len - done)
			take = len - done;
		if (lidx >= g_good_cnt[mtd_idx]) {
			bw_memset(dst + done, 0xff, take);
			done += take;
			continue;
		}
		if (g_bkp_cached_mtd != mtd_idx || g_bkp_cached_lidx != lidx) {
			uint32_t phys = g_good_blk[start + lidx];
			uint32_t p;

			for (p = 0; p < NAND_PAGES_PER_BLK; p++) {
				if (nand_read_page(phys, p,
						   g_bkp_blk_buf + p * NAND_PAGE_SIZE) != 0)
					bw_memset(g_bkp_blk_buf + p * NAND_PAGE_SIZE,
						  0xff, NAND_PAGE_SIZE);
			}
			g_bkp_cached_mtd = mtd_idx;
			g_bkp_cached_lidx = lidx;
		}
		bw_memcpy(dst + done, g_bkp_blk_buf + in_blk, take);
		done += take;
	}
}

int web_info_json(const char *last_msg, int last_result, char *buf, size_t cap)
{
	size_t pos = 0;
	int i, kernel_ok = 0, ubi_ok = 0, nand_ok;
	uint32_t bad_total = 0, fw_bytes = 0;
	uint8_t pg[2 * NAND_PAGE_SIZE];

	if (!buf || cap < 128)
		return -1;
	buf[0] = '\0';
	nand_ok = (web_nand_ensure() == 0);
	if (nand_ok) {
		for (i = 0; i < WEB_MTD_COUNT; i++) {
			uint32_t sz = 0;
			if (web_backup_prepare(i, &sz) == 0)
				bad_total += g_parts[i].nr_blks - g_good_cnt[i];
		}
		if (g_good_ready[WEB_MTD_KERNEL] && g_good_cnt[WEB_MTD_KERNEL] > 0U) {
			uint32_t b0 = g_good_blk[g_parts[WEB_MTD_KERNEL].start_blk];
			if (nand_read_page(b0, 0, pg) == 0 && be32_r(pg) == FDT_MAGIC) {
				uint32_t tot = be32_r(pg + 4);
				kernel_ok = 1;
				if (tot > 64U && tot <= MTD6_KERNEL_NR_BLKS * NAND_BLOCK_SIZE)
					fw_bytes = tot;
			}
		}
		if (g_good_ready[WEB_MTD_UBI] && g_good_cnt[WEB_MTD_UBI] > 0U) {
			uint32_t b0 = g_good_blk[g_parts[WEB_MTD_UBI].start_blk];
			if (nand_read_page(b0, 0, pg) == 0 && be32_r(pg) == UBI_EC_MAGIC &&
			    nand_read_page(b0, 1, pg + NAND_PAGE_SIZE) == 0 &&
			    be32_r(pg + NAND_PAGE_SIZE) == UBI_VID_MAGIC)
				ubi_ok = 1;
		}
	}
	buf_append(buf, cap, &pos, "{\"model\":\"");
	buf_append(buf, cap, &pos, hw_get_model_name());
	buf_append(buf, cap, &pos, "\",\"version\":\"");
	buf_append(buf, cap, &pos, BOOTWEB_VERSION);
	buf_append(buf, cap, &pos, "\",\"result\":");
	if (last_result > 0)
		buf_append(buf, cap, &pos, "1");
	else if (last_result < 0)
		buf_append(buf, cap, &pos, "-1");
	else
		buf_append(buf, cap, &pos, "0");
	buf_append(buf, cap, &pos, ",\"status\":\"");
	if (last_msg)
		buf_append(buf, cap, &pos, last_msg);
	buf_append(buf, cap, &pos, "\",\"kernel_ok\":");
	buf_append(buf, cap, &pos, kernel_ok ? "true" : "false");
	buf_append(buf, cap, &pos, ",\"ubi_ok\":");
	buf_append(buf, cap, &pos, ubi_ok ? "true" : "false");
	buf_append(buf, cap, &pos, ",\"fw_bytes\":");
	buf_u32(buf, cap, &pos, fw_bytes);
	buf_append(buf, cap, &pos, ",\"bad_blocks\":");
	buf_u32(buf, cap, &pos, bad_total);
	buf_append(buf, cap, &pos, ",\"parts\":[");
	for (i = 0; i < WEB_MTD_COUNT; i++) {
		if (i)
			buf_append(buf, cap, &pos, ",");
		buf_append(buf, cap, &pos, "{\"idx\":");
		buf_u32(buf, cap, &pos, (uint32_t)i);
		buf_append(buf, cap, &pos, ",\"name\":\"");
		buf_append(buf, cap, &pos, g_parts[i].name);
		buf_append(buf, cap, &pos, "\",\"offset\":");
		buf_u32(buf, cap, &pos, g_parts[i].start_blk * NAND_BLOCK_SIZE);
		buf_append(buf, cap, &pos, ",\"size\":");
		buf_u32(buf, cap, &pos, g_parts[i].nr_blks * NAND_BLOCK_SIZE);
		buf_append(buf, cap, &pos, ",\"good\":");
		buf_u32(buf, cap, &pos,
			g_good_ready[i] ? (uint32_t)g_good_cnt[i] : 0U);
		buf_append(buf, cap, &pos, ",\"bkp_size\":");
		buf_u32(buf, cap, &pos,
			g_good_ready[i] ? (uint32_t)g_good_cnt[i] * NAND_BLOCK_SIZE : 0U);
		buf_append(buf, cap, &pos, "}");
	}
	buf_append(buf, cap, &pos, "]}");
	return 0;
}

/* ==================== BootWeb self-update (uImage -> 0x200000) ==================== */

int web_bootweb_check(const uint8_t *img, size_t len, char *msg, size_t cap)
{
	uint8_t hdr[64];
	uint32_t hcrc, size, dcrc;

	if (!img || len < 64U) {
		put_msg(msg, cap, "文件过小：不是有效的 U-Boot uImage");
		return -1;
	}
	if (be32_r(img) != UIMAGE_MAGIC) {
		put_msg(msg, cap, "不是 uImage（魔数 0x27051956 无效，请上传 webprobe.uImage）");
		return -1;
	}
	hcrc = be32_r(img + 4);
	size = be32_r(img + 12);
	dcrc = be32_r(img + 24);
	if (img[29] != 22U || img[30] != 1U || img[31] != 0U) {
		put_msg(msg, cap, "uImage 类型不支持（需要 ARM64 standalone 未压缩镜像）");
		return -1;
	}
	if (size < 1024U || size > BOOTWEB_MAX_UIMAGE_SIZE - 64U) {
		put_msg(msg, cap, "BootWeb 镜像大小无效（需 ≤ 256 KiB）");
		return -1;
	}
	if ((uint64_t)len < 64ULL + (uint64_t)size) {
		put_msg(msg, cap, "uImage 文件不完整（上传被截断）");
		return -1;
	}
	bw_memcpy(hdr, img, 64);
	be32_w(hdr + 4, 0U);
	if (crc32_ieee(hdr, 64) != hcrc) {
		put_msg(msg, cap, "uImage 头 CRC32 校验失败");
		return -1;
	}
	if (crc32_ieee(img + 64, size) != dcrc) {
		put_msg(msg, cap, "uImage 数据 CRC32 校验失败");
		return -1;
	}
	return 0;
}

int web_bootweb_update(const uint8_t *img, size_t len, char *msg, size_t cap)
{
	uint32_t size, dcrc, got_crc = 0, total;
	size_t pos = 0;

	if (web_bootweb_check(img, len, msg, cap) != 0)
		return -1;
	if (web_nand_ensure() != 0) {
		put_msg(msg, cap, "SPI-NAND 初始化失败");
		return -1;
	}
	size = be32_r(img + 12);
	dcrc = be32_r(img + 24);
	total = 64U + size;
	backup_drop_cache();
	web_puts("[WebFlash] writing BootWeb uImage to 0x200000...\n");
	if (fw_write_raw(img, total, BOOTWEB_IMG_START_BLK, BOOTWEB_IMG_NR_BLKS,
			 0, msg, cap) != 0)
		return -1;
	/* Read back payload bytes and compare against uImage data CRC */
	if (fw_readback_crc(BOOTWEB_IMG_START_BLK, BOOTWEB_IMG_NR_BLKS,
			    64U, size, &got_crc) != 0 || got_crc != dcrc) {
		put_msg(msg, cap, "BootWeb 写入后回读 CRC 校验失败");
		return -1;
	}
	buf_append(msg, cap, &pos, "BootWeb 更新成功：");
	buf_u32(msg, cap, &pos, total);
	buf_append(msg, cap, &pos, " B 已写入 0x200000 并回读校验（CRC32 通过），重启后生效。");
	return 0;
}

/* ==================== Raw partition restore (mtd1..mtd6) ==================== */

int web_restore_check(int mtd_idx, size_t len, char *msg, size_t cap)
{
	uint32_t part_sz;

	if (mtd_idx == WEB_MTD_UBOOT) {
		put_msg(msg, cap,
			"u-boot 分区（mtd0）受保护不可整分区还原；更新恢复台请用「更新 BootWeb」");
		return -1;
	}
	if (mtd_idx == WEB_MTD_UBI) {
		put_msg(msg, cap,
			"ubi 分区（mtd7，217 MiB）超出上传缓冲上限，请用「刷入固件」上传 sysupgrade.bin 恢复");
		return -1;
	}
	if (mtd_idx < 0 || mtd_idx >= WEB_MTD_COUNT) {
		put_msg(msg, cap, "无效的分区编号");
		return -1;
	}
	part_sz = web_mtd_part_size(mtd_idx);
	if (len == 0 || len > (size_t)part_sz) {
		put_msg(msg, cap, "文件大小无效或超过目标分区容量");
		return -1;
	}
	return 0;
}

int web_restore_mtd(int mtd_idx, const uint8_t *img, size_t len, char *msg, size_t cap)
{
	uint32_t start, nr, part_sz, want_crc, got_crc = 0;
	size_t pos = 0;
	int rc, unlock;

	if (web_restore_check(mtd_idx, len, msg, cap) != 0)
		return -1;
	if (web_nand_ensure() != 0) {
		put_msg(msg, cap, "SPI-NAND 初始化失败");
		return -1;
	}
	start = g_parts[mtd_idx].start_blk;
	nr = g_parts[mtd_idx].nr_blks;
	part_sz = nr * NAND_BLOCK_SIZE;
	/* mtd1..mtd5 (others/parameter-tags/wlan/usercfg/middle) are locked by
	 * hw.c normally; unlock them only for an explicit raw-partition restore. */
	unlock = (mtd_idx >= WEB_MTD_OTHERS && mtd_idx <= WEB_MTD_MIDDLE);
	if (unlock)
		nand_set_restore_unlock(1);
	backup_drop_cache();
	web_puts("[WebFlash] restoring raw MTD partition...\n");
	rc = fw_write_raw(img, len, start, nr, 0, msg, cap);
	if (unlock)
		nand_set_restore_unlock(0);
	if (rc != 0)
		return rc;
	want_crc = crc32_ieee(img, len);
	if (fw_readback_crc(start, nr, 0U, (uint32_t)len, &got_crc) != 0 ||
	    got_crc != want_crc) {
		put_msg(msg, cap, "还原写入后回读 CRC 校验失败");
		return -1;
	}
	buf_append(msg, cap, &pos, "还原成功：mtd");
	buf_u32(msg, cap, &pos, (uint32_t)mtd_idx);
	buf_append(msg, cap, &pos, " ");
	buf_append(msg, cap, &pos, g_parts[mtd_idx].name);
	buf_append(msg, cap, &pos, " 已写入 ");
	buf_u32(msg, cap, &pos, (uint32_t)len);
	buf_append(msg, cap, &pos, " B（分区 ");
	buf_u32(msg, cap, &pos, part_sz);
	buf_append(msg, cap, &pos, " B）并回读 CRC32 校验通过。");
	return 0;
}