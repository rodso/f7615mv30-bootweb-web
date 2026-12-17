/* SPDX-License-Identifier: GPL-2.0
 *
 * F7615MV30 Web Recovery: sysupgrade.bin flash engine.
 *
 * Accepts an OpenWrt sysupgrade tar (CONTROL + kernel FIT + root SquashFS,
 * wrapped in HTTP multipart/form-data or raw POST body) and writes:
 *   1. raw FIT  -> kernel partition  (blocks 56..183, 16 MiB @ 0x700000)
 *   2. synthesized minimal UBI (layout + rootfs + empty autoresize
 *      rootfs_data) -> ubi partition (blocks 184..2047, 233 MiB @ 0x1700000)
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
	if ((kern_len + NAND_BLOCK_SIZE - 1U) / NAND_BLOCK_SIZE > MTD3_KERNEL_NR_BLKS) {
		put_msg(msg, msg_cap, "内核超过 16 MiB kernel 分区容量");
		return -1;
	}
	{
		uint32_t r_pebs = (uint32_t)((root_len + UBI_LEB_SIZE - 1U) / UBI_LEB_SIZE);
		if (r_pebs + 2U + 9U > MTD4_UBI_NR_BLKS) {
			put_msg(msg, msg_cap, "rootfs 超过 233 MiB ubi 分区容量");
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
	uint8_t nand_id[4];
	static uint8_t vtbl[UBI_VTBL_RECS * UBI_VTBL_REC_SZ];
	uint8_t *out_ubi = (uint8_t *)SYNTH_UBI_ADDR;
	uint32_t r_pebs, total_pebs, i, peb_idx = 0;
	uint32_t img_seq = UBI_DEFAULT_SEQ;
	size_t synth_len;
	uint8_t chk[2 * NAND_PAGE_SIZE];
	uint32_t vblk;

	if (fw_parse(img, len, &p, msg, msg_cap) != 0)
		return -1;

	/* hw.c udelay()/spifc timing reads cntfrq; webprobe entry returned
	 * before timer_init() (it is never needed for the HTTP path). */
	timer_init();
	if (nand_init(nand_id) != 0) {
		put_msg(msg, msg_cap, "SPI-NAND 初始化失败");
		return -1;
	}

	/* 1. raw FIT -> kernel partition */
	web_puts("[WebFlash] writing kernel FIT...\n");
	if (fw_write_raw(p.kern, p.kern_len, MTD3_KERNEL_START_BLK,
			 MTD3_KERNEL_NR_BLKS, 0, msg, msg_cap) != 0)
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

	if (fw_write_raw(out_ubi, synth_len, MTD4_UBI_START_BLK,
			 MTD4_UBI_NR_BLKS, 1, msg, msg_cap) != 0)
		return -1;

	/* 3. light read-back verification */
	if (fw_nth_good_blk(MTD3_KERNEL_START_BLK, MTD3_KERNEL_NR_BLKS, 0, &vblk) != 0 ||
	    nand_read_page(vblk, 0, chk) != 0 || be32_r(chk) != FDT_MAGIC) {
		put_msg(msg, msg_cap, "kernel 写入后回读校验失败");
		return -1;
	}
	if (fw_nth_good_blk(MTD4_UBI_START_BLK, MTD4_UBI_NR_BLKS, 0, &vblk) != 0 ||
	    nand_read_page(vblk, 0, chk) != 0 || be32_r(chk) != UBI_EC_MAGIC) {
		put_msg(msg, msg_cap, "UBI 擦写块 0 回读校验失败");
		return -1;
	}
	if (nand_read_page(vblk, 1, chk) != 0 || be32_r(chk) != UBI_VID_MAGIC) {
		put_msg(msg, msg_cap, "UBI 卷标识页回读校验失败");
		return -1;
	}
	if (fw_nth_good_blk(MTD4_UBI_START_BLK, MTD4_UBI_NR_BLKS, 2, &vblk) != 0 ||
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