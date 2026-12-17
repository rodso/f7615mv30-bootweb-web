/* SPDX-License-Identifier: GPL-2.0 */
#include "hw.h"

#define UBI_EC_MAGIC		0x55424923U /* "UBI#" */
#define UBI_VID_MAGIC		0x55424921U /* "UBI!" */
#define UBI_LAYOUT_VOL_ID	0x7fffefffU
#define UBI_LEB_SIZE		(NAND_BLOCK_SIZE - 2U * NAND_PAGE_SIZE) /* 126976 */
#define UBI_VTBL_RECS		128U
#define UBI_VTBL_REC_SZ		172U
#define UBI_VID_DYNAMIC		1U
#define UBI_VTBL_AUTORESIZE	0x01U

#define FDT_MAGIC		0xd00dfeedU
#define FDT_BEGIN_NODE		1U
#define FDT_END_NODE		2U
#define FDT_PROP		3U
#define FDT_NOP			4U
#define FDT_END			9U

#define UBI_PART_FRONT_BLKS	(MTD4_UBI_NR_BLKS / 2U) /* split UBI in half for EC candidate detection */
#define UBI_PART_MIN_GOOD	1700U /* 1848 total blocks, allow some bad */

static int find_state_block(uint32_t *blk_out)
{
	int b;
	/* Use the last good block of mtd6 (normally block 51 @ 0x660000) */
	for (b = (int)(MTD5_BOOTWEB_START_BLK + MTD5_BOOTWEB_NR_BLKS - 1);
	     b >= (int)MTD5_BOOTWEB_START_BLK + 4; b--) {
		if (!nand_block_is_bad((uint32_t)b)) {
			*blk_out = (uint32_t)b;
			return 0;
		}
	}
	return -1;
}

int zxbw_load_state(struct zxbw_state *st)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t blk = 0;

	bw_memset(st, 0, sizeof(*st));
	st->magic = ZXBW_STATE_MAGIC;
	st->version = ZXBW_STATE_VERSION;
	st->mode = ZXBW_MODE_OWRT;

	if (find_state_block(&blk) != 0)
		return -1;
	if (nand_read_page(blk, 0, pg) != 0)
		return -1;

	{
		const struct zxbw_state *disk = (const struct zxbw_state *)pg;
		uint32_t calc;
		if (disk->magic != ZXBW_STATE_MAGIC || disk->version != ZXBW_STATE_VERSION)
			return -1;
		calc = crc32_ieee(disk, offsetof(struct zxbw_state, crc32));
		if (calc != disk->crc32)
			return -1;
		bw_memcpy(st, disk, sizeof(*st));
		if (st->mode > ZXBW_MODE_BOOTWEB)
			st->mode = ZXBW_MODE_OWRT;
	}
	return 0;
}

int zxbw_save_state(const struct zxbw_state *st_in)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	struct zxbw_state st;
	uint32_t blk = 0;

	if (find_state_block(&blk) != 0)
		return -1;

	bw_memcpy(&st, st_in, sizeof(st));
	st.magic = ZXBW_STATE_MAGIC;
	st.version = ZXBW_STATE_VERSION;
	st.crc32 = crc32_ieee(&st, offsetof(struct zxbw_state, crc32));

	bw_memset(pg, 0xff, sizeof(pg));
	bw_memcpy(pg, &st, sizeof(st));

	if (nand_erase_block(blk) != 0)
		return -1;
	if (nand_write_page(blk, 0, pg) != 0)
		return -1;

	/* Read back verify */
	bw_memset(pg, 0, sizeof(pg));
	if (nand_read_page(blk, 0, pg) != 0)
		return -1;
	if (bw_memcmp(pg, &st, sizeof(st)) != 0)
		return -1;
	return 0;
}

static int parse_hex_byte(const char *s, uint8_t *out)
{
	int i;
	uint8_t v = 0;
	for (i = 0; i < 2; i++) {
		char c = s[i];
		v <<= 4;
		if (c >= '0' && c <= '9')
			v |= (uint8_t)(c - '0');
		else if (c >= 'a' && c <= 'f')
			v |= (uint8_t)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F')
			v |= (uint8_t)(c - 'A' + 10);
		else
			return -1;
	}
	*out = v;
	return 0;
}

static int read_uboot_ethaddr(uint8_t mac[6])
{
	static uint8_t env_pg[NAND_PAGE_SIZE];
	uint32_t env_blk = ENV_START_BLK; /* F7615MV30: u-boot + 0x280000 */
	uint32_t pg;
	int i;

	/* Scan first 4 pages of U-Boot env block for "ethaddr=xx:xx:xx:xx:xx:xx" */
	for (pg = 0; pg < 4; pg++) {
		if (nand_read_page(env_blk, pg, env_pg) != 0)
			break;
		for (i = 0; i + 25 < (int)NAND_PAGE_SIZE; i++) {
			if ((i == 0 || env_pg[i - 1] == 0) &&
			    bw_memcmp(&env_pg[i], "ethaddr=", 8) == 0) {
				const char *m = (const char *)&env_pg[i + 8];
				int k, ok = 1;
				for (k = 0; k < 6; k++) {
					if (parse_hex_byte(m + k * 3, &mac[k]) != 0) {
						ok = 0;
						break;
					}
					if (k < 5 && m[k * 3 + 2] != ':') {
						ok = 0;
						break;
					}
				}
				if (ok && (mac[0] & 1U) == 0)
					return 0;
			}
		}
	}
	return -1;
}

void zxbw_get_identity(uint8_t mac[6], char sn[32])
{
	struct zxbw_state st;
	int have_state = (zxbw_load_state(&st) == 0);
	int have_mac = 0;

	/* Prefer U-Boot env ethaddr (authoritative), then state cache, then fallback */
	if (read_uboot_ethaddr(mac) == 0) {
		have_mac = 1;
	} else if (have_state && st.mac_valid && (st.mac[0] & 1U) == 0) {
		int nonzero = 0, k;
		for (k = 0; k < 6; k++) nonzero |= st.mac[k];
		if (nonzero) { bw_memcpy(mac, st.mac, 6); have_mac = 1; }
	}
	if (!have_mac) {
		mac[0] = 0x02; mac[1] = 0x76; mac[2] = 0x10;
		mac[3] = 0x00; mac[4] = 0x00; mac[5] = 0x01;
	}

	if (have_state && st.sn[0]) {
		bw_strlcpy(sn, st.sn, 32);
	} else {
		bw_strlcpy(sn, "ZTE-F7615MV30", 32);
	}
	bprintf("[BootWeb] MAC=%02x:%02x:%02x:%02x:%02x:%02x\n",
		mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static int parse_ec_hdr(const uint8_t *ec, uint64_t *ec_out, uint32_t *seq_out)
{
	uint32_t magic = be32_r(ec + 0);
	uint8_t ver = ec[4];
	uint32_t vid_off = be32_r(ec + 16);
	uint32_t data_off = be32_r(ec + 20);
	uint32_t crc = be32_r(ec + 60);

	if (magic != UBI_EC_MAGIC || ver != 1)
		return -1;
	if (vid_off != NAND_PAGE_SIZE || data_off != 2U * NAND_PAGE_SIZE)
		return -1;
	if (crc32_ubi_raw(0xffffffffU, ec, 60) != crc)
		return -1;

	if (ec_out)
		*ec_out = ((uint64_t)be32_r(ec + 8) << 32) | be32_r(ec + 12);
	if (seq_out)
		*seq_out = be32_r(ec + 24);
	return 0;
}

static int parse_vid_hdr(const uint8_t *vid, uint32_t *vol_id, uint32_t *lnum,
			 uint8_t *vol_type, uint8_t *copy_flag,
			 uint32_t *data_size, uint32_t *data_crc, uint64_t *sqnum)
{
	uint32_t magic = be32_r(vid + 0);
	uint8_t ver = vid[4];
	uint32_t crc = be32_r(vid + 60);

	if (magic != UBI_VID_MAGIC || ver != 1)
		return -1;
	if (crc32_ubi_raw(0xffffffffU, vid, 60) != crc)
		return -1;

	*vol_type = vid[5];
	*copy_flag = vid[6];
	*vol_id = be32_r(vid + 8);
	*lnum = be32_r(vid + 12);
	*data_size = be32_r(vid + 20);
	*data_crc = be32_r(vid + 32);
	*sqnum = ((uint64_t)be32_r(vid + 48) << 32) | be32_r(vid + 52);
	return 0;
}

static int find_kernel_vol_from_vtbl(const uint8_t *vtbl, uint32_t *vol_id_out)
{
	uint32_t i;
	for (i = 0; i < UBI_VTBL_RECS; i++) {
		const uint8_t *rec = vtbl + i * UBI_VTBL_REC_SZ;
		uint32_t crc = be32_r(rec + 168);
		uint32_t res_pebs = be32_r(rec + 0);
		uint16_t nlen = be16_r(rec + 14);
		if (crc32_ubi_raw(0xffffffffU, rec, 168) != crc)
			continue;
		if (res_pebs == 0 || nlen == 0 || nlen > 127)
			continue;
		if (nlen == 6 && bw_memcmp(rec + 16, "kernel", 6) == 0) {
			*vol_id_out = i;
			return 0;
		}
	}
	return -1;
}

/* ---------- Bad-block cache & 1612-block UBI scanner ---------- */
static uint8_t s_bad_inited;
static uint8_t s_bad_blk[MTD4_UBI_NR_BLKS];

static uint16_t g_k_peb[MTD4_UBI_NR_BLKS];
static uint64_t g_k_sq[MTD4_UBI_NR_BLKS];

static uint32_t g_vid_vol[MTD4_UBI_NR_BLKS];
static uint32_t g_vid_lnum[MTD4_UBI_NR_BLKS];
static uint64_t g_vid_sq[MTD4_UBI_NR_BLKS];

struct ubi_status_cache {
	int valid;
	int ubi_ready;
	int fw_ok;
	uint32_t bad_cnt;
	uint32_t kernel_bytes;
	uint32_t avg_ec;
	uint32_t active_seq;
};
static struct ubi_status_cache s_ubi_cache;

static int is_part_block_bad(uint32_t idx)
{
	if (!s_bad_inited) {
		uint32_t i;
		for (i = 0; i < MTD4_UBI_NR_BLKS; i++)
			s_bad_blk[i] = nand_block_is_bad(MTD4_UBI_START_BLK + i) ? 1U : 0U;
		s_bad_inited = 1;
	}
	return s_bad_blk[idx] ? 1 : 0;
}

void ubi_invalidate_cache(void)
{
	s_ubi_cache.valid = 0;
}

static int scan_ubi_kernel_fast(uint32_t *k_vol_out, uint32_t *k_lebs_out)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t i;
	uint16_t vtbl_peb[2] = { 0xffff, 0xffff };
	uint64_t vtbl_sq[2] = { 0, 0 };
	uint32_t k_vol = 0;
	int have_vtbl = 0;

	for (i = 0; i < MTD4_UBI_NR_BLKS; i++) {
		g_k_peb[i] = 0xffff;
		g_k_sq[i] = 0;
		g_vid_vol[i] = 0xffffffffU;
	}

	/* Single-pass scan: read VID header (page 1) across all good blocks */
	for (i = 0; i < MTD4_UBI_NR_BLKS; i++) {
		uint32_t blk = MTD4_UBI_START_BLK + i;
		uint32_t vid_vol = 0, lnum = 0, dsz = 0, dcrc = 0;
		uint8_t vtype = 0, cflag = 0;
		uint64_t sq = 0;

		if (is_part_block_bad(i))
			continue;
		if (nand_read_page(blk, 1, pg) != 0)
			continue;
		if (parse_vid_hdr(pg, &vid_vol, &lnum, &vtype, &cflag,
				  &dsz, &dcrc, &sq) != 0)
			continue;

		g_vid_vol[i] = vid_vol;
		g_vid_lnum[i] = lnum;
		g_vid_sq[i] = sq;

		if (vid_vol == UBI_LAYOUT_VOL_ID && lnum < 2) {
			if (vtbl_peb[lnum] == 0xffff || sq >= vtbl_sq[lnum]) {
				vtbl_peb[lnum] = (uint16_t)blk;
				vtbl_sq[lnum] = sq;
				have_vtbl = 1;
			}
		}
	}

	if (!have_vtbl)
		return -1;

	/* Read vtbl from LEB 0 or LEB 1 (fits in 11 pages: 128*172 = 22016 B) */
	{
		static uint8_t vtbl_buf[11 * NAND_PAGE_SIZE];
		int v_ok = 0;
		for (i = 0; i < 2; i++) {
			uint32_t p;
			if (vtbl_peb[i] == 0xffff)
				continue;
			v_ok = 1;
			for (p = 0; p < 11; p++) {
				if (nand_read_page(vtbl_peb[i], 2 + p,
						   vtbl_buf + p * NAND_PAGE_SIZE) != 0) {
					v_ok = 0;
					break;
				}
			}
			if (v_ok && find_kernel_vol_from_vtbl(vtbl_buf, &k_vol) == 0)
				break;
			v_ok = 0;
		}
		if (!v_ok)
			return -1;
	}

	/* Resolve k_vol PEB map entirely in memory from single-pass cache */
	{
		uint32_t max_lnum = 0;
		int any = 0;
		for (i = 0; i < MTD4_UBI_NR_BLKS; i++) {
			uint32_t lnum;
			uint64_t sq;
			if (g_vid_vol[i] != k_vol)
				continue;
			lnum = g_vid_lnum[i];
			sq = g_vid_sq[i];
			if (lnum >= MTD4_UBI_NR_BLKS)
				continue;
			if (g_k_peb[lnum] == 0xffff || sq >= g_k_sq[lnum]) {
				g_k_peb[lnum] = (uint16_t)(MTD4_UBI_START_BLK + i);
				g_k_sq[lnum] = sq;
				if (!any || lnum + 1 > max_lnum)
					max_lnum = lnum + 1;
				any = 1;
			}
		}
		if (!any)
			return -1;
		if (k_vol_out)
			*k_vol_out = k_vol;
		if (k_lebs_out)
			*k_lebs_out = max_lnum;
	}
	return 0;
}

static int verify_kernel_fit_header(uint32_t *kernel_bytes_out)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t k_vol = 0, k_lebs = 0, total_sz;

	if (kernel_bytes_out)
		*kernel_bytes_out = 0;
	if (scan_ubi_kernel_fast(&k_vol, &k_lebs) != 0)
		return -1;
	if (g_k_peb[0] == 0xffff)
		return -1;
	if (nand_read_page(g_k_peb[0], 2, pg) != 0)
		return -1;
	if (be32_r(pg) != FDT_MAGIC)
		return -1;
	total_sz = be32_r(pg + 4);
	if (total_sz < 64 || total_sz > FIT_MAX_SIZE)
		return -1;
	if ((total_sz + UBI_LEB_SIZE - 1U) / UBI_LEB_SIZE > k_lebs)
		return -1;
	if (kernel_bytes_out)
		*kernel_bytes_out = total_sz;
	return 0;
}

void ubi_get_status(int *ubi_ready, int *fw_ok, uint32_t *bad_cnt,
		    uint32_t *kernel_bytes, uint32_t *avg_ec)
{
	if (!s_ubi_cache.valid) {
		static uint8_t pg[NAND_PAGE_SIZE];
		static uint32_t ec_seq[MTD4_UBI_NR_BLKS];
		static uint8_t ec_ok[MTD4_UBI_NR_BLKS];
		uint32_t i, bad = 0, good = 0, front_good = 0, rear_good = 0;
		uint32_t ec_valid = 0;
		uint64_t ec_sum = 0;
		uint32_t cands[8];
		uint32_t cand_cnt[8];
		uint32_t ncand = 0, best_seq = 0, best_hits = 0;
		uint32_t front_match = 0, rear_match = 0;
		int ready = 0, f_ok = 0;
		uint32_t kbytes = 0;

		bw_memset(ec_ok, 0, sizeof(ec_ok));
		bw_memset(cands, 0, sizeof(cands));
		bw_memset(cand_cnt, 0, sizeof(cand_cnt));

		for (i = 0; i < MTD4_UBI_NR_BLKS; i++) {
			uint32_t blk = MTD4_UBI_START_BLK + i;
			uint64_t ec_val = 0;
			uint32_t seq = 0;

			if (is_part_block_bad(i)) {
				bad++;
				continue;
			}
			good++;
			if (i < UBI_PART_FRONT_BLKS)
				front_good++;
			else
				rear_good++;

			if (nand_read_page(blk, 0, pg) != 0)
				continue;
			if (parse_ec_hdr(pg, &ec_val, &seq) != 0)
				continue;

			ec_ok[i] = 1U;
			ec_seq[i] = seq;
			ec_sum += ec_val;
			ec_valid++;

			{
				uint32_t c;
				int found = 0;
				for (c = 0; c < ncand; c++) {
					if (cands[c] == seq) {
						cand_cnt[c]++;
						found = 1;
						break;
					}
				}
				if (!found && ncand < 8U) {
					cands[ncand] = seq;
					cand_cnt[ncand] = 1U;
					ncand++;
				}
			}
		}

		for (i = 0; i < ncand; i++) {
			if (cand_cnt[i] > best_hits) {
				best_hits = cand_cnt[i];
				best_seq = cands[i];
			}
		}

		if (best_hits > 0 && best_seq != 0) {
			for (i = 0; i < MTD4_UBI_NR_BLKS; i++) {
				if (!ec_ok[i] || ec_seq[i] != best_seq)
					continue;
				if (i < UBI_PART_FRONT_BLKS)
					front_match++;
				else
					rear_match++;
			}
			if (good >= UBI_PART_MIN_GOOD &&
			    front_good > 0 && rear_good > 0 &&
			    front_match + 1U >= front_good &&
			    rear_match + 1U >= rear_good &&
			    front_match + rear_match + 2U >= good) {
				ready = 1;
			}
		}

		if (ready && verify_kernel_fit_header(&kbytes) == 0)
			f_ok = 1;

		s_ubi_cache.ubi_ready = ready;
		s_ubi_cache.fw_ok = f_ok;
		s_ubi_cache.bad_cnt = bad;
		s_ubi_cache.kernel_bytes = kbytes;
		s_ubi_cache.avg_ec = ec_valid ? (uint32_t)(ec_sum / ec_valid) : 1U;
		s_ubi_cache.active_seq = ready ? best_seq : 0U;
		s_ubi_cache.valid = 1;
	}

	if (ubi_ready)
		*ubi_ready = s_ubi_cache.ubi_ready;
	if (fw_ok)
		*fw_ok = s_ubi_cache.fw_ok;
	if (bad_cnt)
		*bad_cnt = s_ubi_cache.bad_cnt;
	if (kernel_bytes)
		*kernel_bytes = s_ubi_cache.kernel_bytes;
	if (avg_ec)
		*avg_ec = s_ubi_cache.avg_ec;
}

int mtd8_check_ubi(uint32_t *bad_cnt, uint32_t *kernel_bytes, uint32_t *avg_ec)
{
	int ready = 0, f_ok = 0;
	ubi_get_status(&ready, &f_ok, bad_cnt, kernel_bytes, avg_ec);
	return (ready && f_ok) ? 0 : -1;
}

/* ---------- Runtime FIT & inner DTB patcher (for legacy 48M -> 201.5M) ---------- */
static inline uint32_t align4_u32(uint32_t v)
{
	return (v + 3U) & ~3U;
}

static int fdt_next_token(const uint8_t *dtb, uint32_t struct_end, uint32_t strings_off,
			  uint32_t strings_sz, uint32_t *pos_io, uint32_t *tok_out,
			  const char **str_out, uint32_t *prop_len_out, uint32_t *prop_val_off)
{
	uint32_t pos = *pos_io;
	uint32_t tok;

	if (pos + 4U > struct_end)
		return -1;
	tok = be32_r(dtb + pos);
	pos += 4U;
	*tok_out = tok;

	if (tok == FDT_BEGIN_NODE) {
		const char *name = (const char *)(dtb + pos);
		uint32_t max_len = struct_end - pos;
		uint32_t n = 0;
		while (n < max_len && name[n] != '\0')
			n++;
		if (n >= max_len)
			return -1;
		pos += align4_u32(n + 1U);
		if (pos > struct_end)
			return -1;
		*str_out = name;
	} else if (tok == FDT_PROP) {
		uint32_t plen, nameoff;
		if (pos + 8U > struct_end)
			return -1;
		plen = be32_r(dtb + pos);
		nameoff = be32_r(dtb + pos + 4U);
		pos += 8U;
		if (plen > struct_end - pos || align4_u32(plen) > struct_end - pos)
			return -1;
		if (nameoff >= strings_sz)
			return -1;
		*str_out = (const char *)(dtb + strings_off + nameoff);
		*prop_len_out = plen;
		*prop_val_off = pos;
		pos += align4_u32(plen);
	} else if (tok == FDT_END_NODE || tok == FDT_NOP || tok == FDT_END) {
		*str_out = NULL;
	} else {
		return -1;
	}

	*pos_io = pos;
	return 0;
}

static int is_legacy_merged_part(const char *name)
{
	return (bw_strcmp(name, "partition@6680000") == 0 ||
		bw_strcmp(name, "partition@7680000") == 0 ||
		bw_strcmp(name, "partition@8680000") == 0 ||
		bw_strcmp(name, "partition@9e80000") == 0);
}

static int patch_inner_dtb_large_ubi(uint8_t *dtb, uint32_t dtb_len)
{
	uint32_t totalsize, struct_off, strings_off, strings_sz, struct_sz, struct_end;
	uint32_t pos;
	int depth = 0, in_k2 = 0, k2_depth = -1;
	int in_del = 0, del_depth = -1;
	int modified = 0;

	if (dtb_len < 40U || be32_r(dtb) != FDT_MAGIC)
		return 0;
	totalsize = be32_r(dtb + 4U);
	struct_off = be32_r(dtb + 8U);
	strings_off = be32_r(dtb + 12U);
	strings_sz = be32_r(dtb + 32U);
	struct_sz = be32_r(dtb + 36U);

	if (totalsize > dtb_len || struct_off < 40U || struct_off > totalsize ||
	    struct_sz > totalsize - struct_off || strings_off > totalsize ||
	    strings_sz > totalsize - strings_off)
		return 0;

	struct_end = struct_off + struct_sz;
	pos = struct_off;

	while (pos < struct_end) {
		uint32_t tok_start = pos;
		uint32_t tok = 0, plen = 0, pval_off = 0;
		const char *sname = NULL;

		if (fdt_next_token(dtb, struct_end, strings_off, strings_sz,
				   &pos, &tok, &sname, &plen, &pval_off) != 0)
			break;
		if (tok == FDT_END)
			break;

		if (tok == FDT_BEGIN_NODE) {
			depth++;
			if (!in_del) {
				if (bw_strcmp(sname, "partition@3680000") == 0) {
					in_k2 = 1;
					k2_depth = depth;
				} else if (is_legacy_merged_part(sname)) {
					in_del = 1;
					del_depth = depth;
				}
			}
		} else if (tok == FDT_PROP) {
			if (!in_del && in_k2 && depth == k2_depth &&
			    bw_strcmp(sname, "reg") == 0 && plen == 8U) {
				uint32_t p_addr = be32_r(dtb + pval_off);
				uint32_t p_size = be32_r(dtb + pval_off + 4U);
				if (p_addr == 0x03680000U && p_size != 0x0c980000U) {
					be32_w(dtb + pval_off + 4U, 0x0c980000U);
					modified = 1;
				}
			}
		} else if (tok == FDT_END_NODE) {
			if (in_del && depth == del_depth) {
				uint32_t w;
				for (w = tok_start; w < pos; w += 4U)
					be32_w(dtb + w, FDT_NOP);
				in_del = 0;
				del_depth = -1;
				modified = 1;
				depth--;
				continue;
			}
			if (in_k2 && depth == k2_depth) {
				in_k2 = 0;
				k2_depth = -1;
			}
			if (depth > 0)
				depth--;
		}

		if (in_del) {
			uint32_t w;
			for (w = tok_start; w < pos; w += 4U)
				be32_w(dtb + w, FDT_NOP);
			modified = 1;
		}
	}

	return modified;
}

int patch_fit_fdt_large_ubi(uint8_t *fit, uint32_t fit_len)
{
	uint32_t totalsize, struct_off, strings_off, strings_sz, struct_sz, struct_end;
	uint32_t pos;
	int depth = 0, in_images = 0, in_img = 0, is_fdt = 0, in_hash = 0;
	uint32_t fdt_data_off = 0, fdt_data_len = 0;
	uint32_t crc_val_off = 0, sha1_val_off = 0;
	uint32_t cur_hash_val_off = 0, cur_hash_val_len = 0;
	int cur_hash_algo = 0; /* 1=crc32, 2=sha1 */
	int any_patched = 0;

	if (fit_len < 40U || be32_r(fit) != FDT_MAGIC)
		return 0;
	totalsize = be32_r(fit + 4U);
	struct_off = be32_r(fit + 8U);
	strings_off = be32_r(fit + 12U);
	strings_sz = be32_r(fit + 32U);
	struct_sz = be32_r(fit + 36U);

	if (totalsize > fit_len || struct_off < 40U || struct_off > totalsize ||
	    struct_sz > totalsize - struct_off || strings_off > totalsize ||
	    strings_sz > totalsize - strings_off)
		return 0;

	struct_end = struct_off + struct_sz;
	pos = struct_off;

	while (pos < struct_end) {
		uint32_t tok = 0, plen = 0, pval_off = 0;
		const char *sname = NULL;

		if (fdt_next_token(fit, struct_end, strings_off, strings_sz,
				   &pos, &tok, &sname, &plen, &pval_off) != 0)
			break;
		if (tok == FDT_END)
			break;

		if (tok == FDT_BEGIN_NODE) {
			depth++;
			if (depth == 2 && bw_strcmp(sname, "images") == 0) {
				in_images = 1;
			} else if (in_images && depth == 3) {
				in_img = 1;
				is_fdt = (bw_strncmp(sname, "fdt", 3) == 0) ? 1 : 0;
				fdt_data_off = 0;
				fdt_data_len = 0;
				crc_val_off = 0;
				sha1_val_off = 0;
			} else if (in_img && depth == 4 && bw_strncmp(sname, "hash", 4) == 0) {
				in_hash = 1;
				cur_hash_algo = 0;
				cur_hash_val_off = 0;
				cur_hash_val_len = 0;
			}
		} else if (tok == FDT_PROP) {
			if (in_img && depth == 3) {
				if (bw_strcmp(sname, "type") == 0 &&
				    plen >= 7U && bw_strcmp((const char *)(fit + pval_off), "flat_dt") == 0) {
					is_fdt = 1;
				} else if (bw_strcmp(sname, "data") == 0 && plen >= 40U) {
					fdt_data_off = pval_off;
					fdt_data_len = plen;
				}
			} else if (in_hash && depth == 4) {
				if (bw_strcmp(sname, "algo") == 0) {
					const char *a = (const char *)(fit + pval_off);
					if (plen >= 5U && bw_strcmp(a, "crc32") == 0)
						cur_hash_algo = 1;
					else if (plen >= 4U && bw_strcmp(a, "sha1") == 0)
						cur_hash_algo = 2;
				} else if (bw_strcmp(sname, "value") == 0) {
					cur_hash_val_off = pval_off;
					cur_hash_val_len = plen;
				}
			}
		} else if (tok == FDT_END_NODE) {
			if (in_hash && depth == 4) {
				if (cur_hash_algo == 1 && cur_hash_val_len == 4U)
					crc_val_off = cur_hash_val_off;
				else if (cur_hash_algo == 2 && cur_hash_val_len == 20U)
					sha1_val_off = cur_hash_val_off;
				in_hash = 0;
			} else if (in_img && depth == 3) {
				if (is_fdt && fdt_data_off != 0U && fdt_data_len >= 40U) {
					uint8_t *inner = fit + fdt_data_off;
					if (patch_inner_dtb_large_ubi(inner, fdt_data_len)) {
						if (crc_val_off) {
							uint32_t c = crc32_ieee(inner, fdt_data_len);
							be32_w(fit + crc_val_off, c);
						}
						if (sha1_val_off) {
							uint8_t digest[20];
							sha1_sum(inner, fdt_data_len, digest);
							bw_memcpy(fit + sha1_val_off, digest, 20U);
						}
						any_patched = 1;
					}
				}
				in_img = 0;
				is_fdt = 0;
			} else if (in_images && depth == 2) {
				in_images = 0;
			}
			if (depth > 0)
				depth--;
		}
	}

	return any_patched;
}

int mtd8_load_fit_to_ram(uintptr_t dst_addr, uint32_t *out_size)
{
	uint8_t *dst = (uint8_t *)dst_addr;
	uint32_t k_vol = 0, k_lebs = 0, need_lebs, lnum;
	uint32_t total_sz = 0, copied = 0;

	if (scan_ubi_kernel_fast(&k_vol, &k_lebs) != 0) {
		bprintf("[BootWeb] No valid UBI kernel found\n");
		return -1;
	}
	if (g_k_peb[0] == 0xffff)
		return -1;

	/* Read first LEB page 2 to inspect FIT header */
	if (nand_read_page(g_k_peb[0], 2, dst) != 0)
		return -1;
	if (be32_r(dst) != FDT_MAGIC) {
		bprintf("[BootWeb] Invalid FIT magic in kernel vol: 0x%08x\n",
			be32_r(dst));
		return -1;
	}
	total_sz = be32_r(dst + 4);
	if (total_sz < 64 || total_sz > FIT_MAX_SIZE) {
		bprintf("[BootWeb] Invalid FIT size: %u\n", total_sz);
		return -1;
	}
	need_lebs = (total_sz + UBI_LEB_SIZE - 1U) / UBI_LEB_SIZE;
	if (need_lebs > k_lebs) {
		bprintf("[BootWeb] Truncated kernel vol (%u < %u LEBs)\n",
			k_lebs, need_lebs);
		return -1;
	}

	for (lnum = 0; lnum < need_lebs; lnum++) {
		uint32_t blk = g_k_peb[lnum];
		uint32_t p;
		if (blk == 0xffff) {
			bprintf("[BootWeb] Missing LEB %u in kernel vol\n", lnum);
			return -1;
		}
		for (p = 2; p < NAND_PAGES_PER_BLK && copied < total_sz; p++) {
			if (nand_read_page(blk, p, dst + copied) != 0)
				return -1;
			copied += NAND_PAGE_SIZE;
		}
	}

	if (patch_fit_fdt_large_ubi(dst, total_sz))
		bprintf("[BootWeb] Patched legacy kernel FIT FDT for unified 201.5 MiB UBI\n");

	dcache_clean_range(dst, (total_sz + 4095U) & ~4095U);
	if (out_size)
		*out_size = total_sz;
	return 0;
}

/* ---------- Flashing engine (rebuild UBI, factory-ubi.bin & sysupgrade.bin) ---------- */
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

static int parse_octal(const uint8_t *p, size_t n, uint64_t *val_out)
{
	size_t i = 0;
	uint64_t v = 0;
	while (i < n && (p[i] == ' ' || p[i] == '\0'))
		i++;
	while (i < n && p[i] >= '0' && p[i] <= '7') {
		v = (v << 3) | (uint64_t)(p[i] - '0');
		i++;
	}
	*val_out = v;
	return 0;
}

static int tar_ends_with(const char *name, const char *suffix)
{
	size_t nl = bw_strlen(name);
	size_t sl = bw_strlen(suffix);
	if (nl < sl)
		return 0;
	return bw_strcmp(name + nl - sl, suffix) == 0;
}

static int build_ubi_from_sysupgrade(const uint8_t *tar, size_t tar_len,
				     uint8_t *out_ubi, size_t *out_len,
				     char *msg_buf, size_t msg_sz)
{
	const uint8_t *kern_ptr = NULL, *root_ptr = NULL;
	size_t kern_len = 0, root_len = 0;
	size_t pos = 0;
	uint32_t k_pebs, r_pebs, total_pebs, peb_idx = 0, i;
	uint32_t img_seq = UBI_DEFAULT_SEQ;

	while (pos + 512 <= tar_len) {
		const uint8_t *hdr = tar + pos;
		uint64_t fsz = 0;
		size_t adv;
		int all_zero = 1;

		for (i = 0; i < 512; i++) {
			if (hdr[i] != 0) {
				all_zero = 0;
				break;
			}
		}
		if (all_zero)
			break;
		if (bw_memcmp(hdr + 257, "ustar", 5) != 0) {
			bsnprintf(msg_buf, msg_sz, "sysupgrade 固件格式无效");
			return -1;
		}
		parse_octal(hdr + 124, 12, &fsz);
		pos += 512;
		if (fsz > tar_len - pos) {
			bsnprintf(msg_buf, msg_sz, "sysupgrade 固件包不完整");
			return -1;
		}
		if (hdr[156] == '0' || hdr[156] == '\0') {
			char name[104];
			bw_memcpy(name, hdr, 100);
			name[100] = '\0';
			if (tar_ends_with(name, "/kernel")) {
				kern_ptr = tar + pos;
				kern_len = (size_t)fsz;
			} else if (tar_ends_with(name, "/root")) {
				root_ptr = tar + pos;
				root_len = (size_t)fsz;
			}
		}
		adv = ((size_t)fsz + 511U) & ~511U;
		pos += adv;
	}

	if (!kern_ptr || !root_ptr || kern_len < 64 || root_len < 4096) {
		bsnprintf(msg_buf, msg_sz, "固件包缺少 kernel 或 root 内容");
		return -1;
	}
	if (be32_r(kern_ptr) != FDT_MAGIC || bw_memcmp(root_ptr, "hsqs", 4) != 0) {
		bsnprintf(msg_buf, msg_sz, "内核 FIT 或 SquashFS 校验头部无效");
		return -1;
	}

	k_pebs = (uint32_t)((kern_len + UBI_LEB_SIZE - 1U) / UBI_LEB_SIZE);
	r_pebs = (uint32_t)((root_len + UBI_LEB_SIZE - 1U) / UBI_LEB_SIZE);
	total_pebs = 2U + k_pebs + r_pebs;
	if ((size_t)total_pebs * NAND_BLOCK_SIZE > SYNTH_UBI_MAX_SIZE) {
		bsnprintf(msg_buf, msg_sz, "合成 UBI 体积超出内存缓存限制");
		return -1;
	}

	/* Build vtbl payload once */
	static uint8_t vtbl_data[UBI_VTBL_RECS * UBI_VTBL_REC_SZ];
	for (i = 0; i < UBI_VTBL_RECS; i++)
		build_vtbl_rec(vtbl_data + i * UBI_VTBL_REC_SZ, 0, NULL, 0);
	build_vtbl_rec(vtbl_data + 0 * UBI_VTBL_REC_SZ, k_pebs, "kernel", 0x00);
	build_vtbl_rec(vtbl_data + 1 * UBI_VTBL_REC_SZ, r_pebs, "rootfs", 0x00);
	build_vtbl_rec(vtbl_data + 2 * UBI_VTBL_REC_SZ, 9U, "rootfs_data", UBI_VTBL_AUTORESIZE);

	/* PEB 0..1: layout volume */
	for (i = 0; i < 2; i++) {
		uint8_t *peb = out_ubi + (size_t)peb_idx * NAND_BLOCK_SIZE;
		bw_memset(peb, 0xff, NAND_BLOCK_SIZE);
		build_clean_ec_page(peb, 0, img_seq);
		build_vid_page(peb + NAND_PAGE_SIZE, UBI_LAYOUT_VOL_ID, i);
		bw_memcpy(peb + 2U * NAND_PAGE_SIZE, vtbl_data, sizeof(vtbl_data));
		peb_idx++;
	}

	/* kernel LEBs */
	for (i = 0; i < k_pebs; i++) {
		uint8_t *peb = out_ubi + (size_t)peb_idx * NAND_BLOCK_SIZE;
		size_t off = (size_t)i * UBI_LEB_SIZE;
		size_t cp = kern_len - off;
		if (cp > UBI_LEB_SIZE)
			cp = UBI_LEB_SIZE;
		bw_memset(peb, 0xff, NAND_BLOCK_SIZE);
		build_clean_ec_page(peb, 0, img_seq);
		build_vid_page(peb + NAND_PAGE_SIZE, 0U, i);
		bw_memcpy(peb + 2U * NAND_PAGE_SIZE, kern_ptr + off, cp);
		peb_idx++;
	}

	/* rootfs LEBs */
	for (i = 0; i < r_pebs; i++) {
		uint8_t *peb = out_ubi + (size_t)peb_idx * NAND_BLOCK_SIZE;
		size_t off = (size_t)i * UBI_LEB_SIZE;
		size_t cp = root_len - off;
		if (cp > UBI_LEB_SIZE)
			cp = UBI_LEB_SIZE;
		bw_memset(peb, 0xff, NAND_BLOCK_SIZE);
		build_clean_ec_page(peb, 0, img_seq);
		build_vid_page(peb + NAND_PAGE_SIZE, 1U, i);
		bw_memcpy(peb + 2U * NAND_PAGE_SIZE, root_ptr + off, cp);
		peb_idx++;
	}

	*out_len = (size_t)total_pebs * NAND_BLOCK_SIZE;
	bprintf("[BootWeb] Synthesized UBI from sysupgrade: kernel=%uB(%u), rootfs=%uB(%u), total=%u PEBs\n",
		(unsigned)kern_len, k_pebs, (unsigned)root_len, r_pebs, total_pebs);
	return 0;
}

static int is_page_all_ff(const uint8_t *pg)
{
	uint32_t i;
	for (i = 0; i < NAND_PAGE_SIZE; i += 4) {
		if (le32_r(pg + i) != 0xffffffffU)
			return 0;
	}
	return 1;
}

int ubi_rebuild_partition(char *msg_buf, size_t msg_sz)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t i, good = 0, formatted = 0;

	bprintf("[BootWeb] Rebuilding unified UBI (%u blocks)...\n", MTD4_UBI_NR_BLKS);

	for (i = 0; i < MTD4_UBI_NR_BLKS; i++) {
		uint32_t blk = MTD4_UBI_START_BLK + i;
		uint64_t old_ec = 0, new_ec = 1ULL;

		if (is_part_block_bad(i))
			continue;
		good++;

		if (nand_read_page(blk, 0, pg) == 0 && parse_ec_hdr(pg, &old_ec, NULL) == 0)
			new_ec = old_ec + 1ULL;

		if (nand_erase_block(blk) != 0) {
			ubi_invalidate_cache();
			bsnprintf(msg_buf, msg_sz, "重建 UBI 失败：擦除物理块 %u 出错", blk);
			return -1;
		}
		build_clean_ec_page(pg, new_ec, UBI_DEFAULT_SEQ);
		if (nand_write_page(blk, 0, pg) != 0) {
			ubi_invalidate_cache();
			bsnprintf(msg_buf, msg_sz, "重建 UBI 失败：写入头部 %u 出错", blk);
			return -1;
		}
		if (nand_read_page(blk, 0, pg) != 0 || be32_r(pg) != UBI_EC_MAGIC) {
			ubi_invalidate_cache();
			bsnprintf(msg_buf, msg_sz, "重建 UBI 失败：回读校验 %u 出错", blk);
			return -1;
		}
		formatted++;
		if ((formatted % 32U) == 0U)
			led_set(GPIO_LED_WAN, (formatted >> 5) & 1U);
		if ((formatted % 128U) == 0U || i + 1U == MTD4_UBI_NR_BLKS)
			bprintf("[BootWeb] UBI rebuild progress: %u / %u blocks\n",
				i + 1U, MTD4_UBI_NR_BLKS);
	}
	led_set(GPIO_LED_WAN, 1);

	if (good < UBI_PART_MIN_GOOD) {
		ubi_invalidate_cache();
		bsnprintf(msg_buf, msg_sz, "可用闪存好块不足 (%u < %u)", good, UBI_PART_MIN_GOOD);
		return -1;
	}

	{
		struct zxbw_state st;
		zxbw_load_state(&st);
		st.mode = ZXBW_MODE_OWRT;
		st.reserved0 |= ZXBW_FLAG_UBI_REBUILT;
		zxbw_save_state(&st);
	}

	ubi_invalidate_cache();
	bsnprintf(msg_buf, msg_sz, "重建 UBI 完成，请继续选择固件上传刷机");
	return 0;
}

static int flash_raw_ubi_to_part(const uint8_t *ubi, size_t ubi_len,
				 char *msg_buf, size_t msg_sz)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	static uint8_t pg1[NAND_PAGE_SIZE];
	static uint64_t old_ec[MTD4_UBI_NR_BLKS];
	static uint32_t old_seq_arr[MTD4_UBI_NR_BLKS];
	static uint8_t ec_valid_arr[MTD4_UBI_NR_BLKS];
	uint32_t i, good_blks = 0, need_pebs;
	uint32_t target_seq, wrote_peb = 0;

	if (ubi_len < 2U * NAND_BLOCK_SIZE || (ubi_len % NAND_BLOCK_SIZE) != 0) {
		bsnprintf(msg_buf, msg_sz, "无效的 UBI 镜像大小 (%u)", (unsigned)ubi_len);
		return -1;
	}
	if (be32_r(ubi) != UBI_EC_MAGIC) {
		bsnprintf(msg_buf, msg_sz, "缺少 UBI# 文件头标识");
		return -1;
	}

	target_seq = s_ubi_cache.active_seq ? s_ubi_cache.active_seq : UBI_DEFAULT_SEQ;
	need_pebs = (uint32_t)(ubi_len / NAND_BLOCK_SIZE);

	for (i = 0; i < MTD4_UBI_NR_BLKS; i++) {
		uint32_t blk = MTD4_UBI_START_BLK + i;
		uint64_t ec = 0;
		uint32_t seq = 0;

		old_ec[i] = 1;
		old_seq_arr[i] = 0;
		ec_valid_arr[i] = 0;
		if (is_part_block_bad(i))
			continue;
		good_blks++;
		if (nand_read_page(blk, 0, pg) == 0 && parse_ec_hdr(pg, &ec, &seq) == 0) {
			old_ec[i] = ec + 1ULL;
			old_seq_arr[i] = seq;
			ec_valid_arr[i] = 1;
		}
	}

	if (need_pebs + 16U > good_blks) {
		bsnprintf(msg_buf, msg_sz, "可用好块不足 (%u < %u)",
			  good_blks, need_pebs + 16U);
		return -1;
	}

	bprintf("[BootWeb] Flashing %u UBI PEBs (seq=0x%08x, %u good / %u bad blocks)...\n",
		need_pebs, target_seq, good_blks, MTD4_UBI_NR_BLKS - good_blks);

	for (i = 0; i < MTD4_UBI_NR_BLKS; i++) {
		uint32_t blk = MTD4_UBI_START_BLK + i;
		uint64_t ec = old_ec[i];

		if (is_part_block_bad(i))
			continue;

		if (wrote_peb < need_pebs) {
			const uint8_t *peb_src = ubi + (size_t)wrote_peb * NAND_BLOCK_SIZE;
			uint32_t p;

			if (nand_erase_block(blk) != 0) {
				ubi_invalidate_cache();
				bsnprintf(msg_buf, msg_sz, "擦除物理块 %u 失败", blk);
				return -1;
			}

			build_clean_ec_page(pg, ec, target_seq);
			if (nand_write_page(blk, 0, pg) != 0) {
				ubi_invalidate_cache();
				bsnprintf(msg_buf, msg_sz, "写入 EC 头失败 (%u)", blk);
				return -1;
			}
			for (p = 1; p < NAND_PAGES_PER_BLK; p++) {
				const uint8_t *src_pg = peb_src + p * NAND_PAGE_SIZE;
				if (is_page_all_ff(src_pg))
					continue;
				if (nand_write_page(blk, p, src_pg) != 0) {
					ubi_invalidate_cache();
					bsnprintf(msg_buf, msg_sz, "写入数据失败 (%u:%u)", blk, p);
					return -1;
				}
			}
			if (nand_read_page(blk, 0, pg) != 0 || be32_r(pg) != UBI_EC_MAGIC) {
				ubi_invalidate_cache();
				bsnprintf(msg_buf, msg_sz, "回读校验失败 (%u)", blk);
				return -1;
			}
			wrote_peb++;
			if ((wrote_peb % 16U) == 0 || wrote_peb == need_pebs)
				bprintf("[BootWeb] Flash progress: %u / %u PEBs\n",
					wrote_peb, need_pebs);
		} else {
			/* Fast skip if tail block is already a clean empty PEB with matching seq */
			if (ec_valid_arr[i] && old_seq_arr[i] == target_seq &&
			    nand_read_page(blk, 1, pg1) == 0 && is_page_all_ff(pg1))
				continue;

			if (nand_erase_block(blk) != 0) {
				ubi_invalidate_cache();
				bsnprintf(msg_buf, msg_sz, "清理剩余块 %u 失败", blk);
				return -1;
			}
			build_clean_ec_page(pg, ec, target_seq);
			if (nand_write_page(blk, 0, pg) != 0) {
				ubi_invalidate_cache();
				bsnprintf(msg_buf, msg_sz, "写入空闲 EC 头失败 (%u)", blk);
				return -1;
			}
		}

		led_set(GPIO_LED_WAN, (i & 1U) ? 1 : 0);
	}
	led_set(GPIO_LED_WAN, 1);

	{
		struct zxbw_state st;
		zxbw_load_state(&st);
		st.mode = ZXBW_MODE_OWRT;
		st.reserved0 |= ZXBW_FLAG_UBI_REBUILT;
		zxbw_save_state(&st);
	}

	ubi_invalidate_cache();
	bsnprintf(msg_buf, msg_sz, "固件写入并校验完成");
	return 0;
}

int mtd8_flash_image(const uint8_t *img, size_t img_len, char *msg_buf, size_t msg_sz)
{
	int ubi_ready = 0;

	ubi_get_status(&ubi_ready, NULL, NULL, NULL, NULL);
	if (!ubi_ready) {
		bsnprintf(msg_buf, msg_sz, "首次刷机请先点击「重建 UBI」，完成后再上传固件刷机");
		return -1;
	}

	if (img_len >= 512 && be32_r(img) == UBI_EC_MAGIC) {
		return flash_raw_ubi_to_part(img, img_len, msg_buf, msg_sz);
	}
	if (img_len >= 1024 && bw_memcmp(img + 257, "ustar", 5) == 0) {
		uint8_t *synth = (uint8_t *)SYNTH_UBI_ADDR;
		size_t synth_len = 0;
		if (build_ubi_from_sysupgrade(img, img_len, synth, &synth_len,
					      msg_buf, msg_sz) != 0)
			return -1;
		return flash_raw_ubi_to_part(synth, synth_len, msg_buf, msg_sz);
	}
	bsnprintf(msg_buf, msg_sz, "不支持的固件格式（请上传 factory-ubi.bin 或 sysupgrade.bin）");
	return -1;
}

/* ---------- BootWeb self-update (with 8 strict uImage safety checks) ---------- */
int validate_bootweb_uimage(const uint8_t *img, size_t img_len,
			    uint32_t *ih_size_out, char *msg_buf, size_t msg_sz)
{
	uint8_t hdr[64];
	uint32_t hcrc_stored, hcrc_calc, ih_size, dcrc_stored, dcrc_calc;

	if (img_len < 4096U || img_len > BOOTWEB_MAX_UIMAGE_SIZE) {
		bsnprintf(msg_buf, msg_sz, "BootWeb 文件大小异常 (%u 字节)", (unsigned)img_len);
		return -1;
	}
	if (be32_r(img + 0) != 0x27051956U) {
		bsnprintf(msg_buf, msg_sz, "无效镜像：不是 U-Boot uImage 格式");
		return -1;
	}
	bw_memcpy(hdr, img, 64U);
	hcrc_stored = be32_r(hdr + 4U);
	bw_memset(hdr + 4U, 0, 4U);
	hcrc_calc = crc32_ieee(hdr, 64U);
	if (hcrc_calc != hcrc_stored) {
		bsnprintf(msg_buf, msg_sz, "BootWeb 镜像头部 CRC 校验失败");
		return -1;
	}

	ih_size = be32_r(img + 12U);
	if (ih_size > img_len - 64U || 64U + ih_size != img_len) {
		bsnprintf(msg_buf, msg_sz, "BootWeb 镜像长度字段与文件大小不匹配");
		return -1;
	}
	if (be32_r(img + 16U) != 0x8f000000U || be32_r(img + 20U) != 0x8f000000U) {
		bsnprintf(msg_buf, msg_sz, "加载/入口地址校验失败，非 BootWeb 镜像");
		return -1;
	}
	if (img[28] != 17U || img[29] != 22U || img[30] != 1U || img[31] != 0U) {
		bsnprintf(msg_buf, msg_sz, "架构或镜像类型不匹配（非 ARM64 Standalone BootWeb）");
		return -1;
	}
	if (bw_strncmp((const char *)(img + 32U), "F7615MV30 BootWeb", 17U) != 0) {
		bsnprintf(msg_buf, msg_sz, "镜像标识不是 F7615MV30 BootWeb");
		return -1;
	}

	dcrc_stored = be32_r(img + 24U);
	dcrc_calc = crc32_ieee(img + 64U, ih_size);
	if (dcrc_calc != dcrc_stored) {
		bsnprintf(msg_buf, msg_sz, "BootWeb 镜像数据 CRC32 校验失败");
		return -1;
	}

	if (ih_size_out)
		*ih_size_out = ih_size;
	return 0;
}

int bootweb_self_update(const uint8_t *img, size_t img_len, char *msg_buf, size_t msg_sz)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	static uint8_t vpg[NAND_PAGE_SIZE];
	uint32_t ih_size = 0;
	uint32_t good_blks[4];
	uint32_t good_cnt = 0, need_blks, b, off = 0;

	if (validate_bootweb_uimage(img, img_len, &ih_size, msg_buf, msg_sz) != 0)
		return -1;

	/* Use only first half of mtd6 (blocks 44..47); blocks 48..51 store zxbw_state */
	for (b = 0; b < 4U; b++) {
		uint32_t blk = MTD5_BOOTWEB_START_BLK + b;
		if (!nand_block_is_bad(blk))
			good_blks[good_cnt++] = blk;
	}

	need_blks = ((uint32_t)img_len + NAND_BLOCK_SIZE - 1U) / NAND_BLOCK_SIZE;
	if (need_blks == 0 || need_blks > good_cnt) {
		bsnprintf(msg_buf, msg_sz, "BootWeb 分区可用好块不足 (%u < %u)",
			  good_cnt, need_blks);
		return -1;
	}

	bprintf("[BootWeb] Self-updating BootWeb (%u bytes, %u blocks)...\n",
		(unsigned)img_len, need_blks);

	if (good_cnt > need_blks) {
		uint32_t test_blk = good_blks[good_cnt - 1];
		uint32_t take = ((uint32_t)img_len > NAND_PAGE_SIZE) ? NAND_PAGE_SIZE : (uint32_t)img_len;

		bw_memset(pg, 0xff, NAND_PAGE_SIZE);
		bw_memcpy(pg, img, take);
		if (nand_erase_block(test_blk) != 0 ||
		    nand_write_page(test_blk, 0, pg) != 0 ||
		    nand_read_page(test_blk, 0, vpg) != 0 ||
		    bw_memcmp(pg, vpg, NAND_PAGE_SIZE) != 0 ||
		    nand_erase_block(test_blk) != 0) {
			bsnprintf(msg_buf, msg_sz, "闪存写入预检失败 (%u)，原引导未受影响", test_blk);
			return -1;
		}
	}

	for (b = 0; b < need_blks; b++) {
		uint32_t blk = good_blks[b];
		uint32_t p;

		if (nand_erase_block(blk) != 0) {
			bsnprintf(msg_buf, msg_sz, "擦除 BootWeb 块 %u 失败", blk);
			return -1;
		}
		for (p = 0; p < NAND_PAGES_PER_BLK && off < (uint32_t)img_len; p++) {
			uint32_t take = (uint32_t)img_len - off;
			if (take > NAND_PAGE_SIZE)
				take = NAND_PAGE_SIZE;
			bw_memset(pg, 0xff, NAND_PAGE_SIZE);
			bw_memcpy(pg, img + off, take);

			if (nand_write_page(blk, p, pg) != 0) {
				bsnprintf(msg_buf, msg_sz, "写入 BootWeb 失败 (%u:%u)", blk, p);
				return -1;
			}
			if (nand_read_page(blk, p, vpg) != 0 ||
			    bw_memcmp(pg, vpg, NAND_PAGE_SIZE) != 0) {
				bsnprintf(msg_buf, msg_sz, "校验 BootWeb 失败 (%u:%u)", blk, p);
				return -1;
			}
			off += take;
		}
	}

	uboot_env_ensure_order();
	{
		struct zxbw_state st;
		zxbw_load_state(&st);
		st.mode = ZXBW_MODE_BOOTWEB;
		zxbw_save_state(&st);
	}

	bprintf("[BootWeb] Self-update verified (%u bytes).\n", (unsigned)img_len);
	bsnprintf(msg_buf, msg_sz, "BootWeb 固件校验并写入成功，重启后生效");
	return 0;
}

static uint8_t s_env_buf[NAND_BLOCK_SIZE];
static uint8_t s_env_new[NAND_BLOCK_SIZE];

/* F7615MV30: bootweb image at 0x0ff00000 (1 MiB), stock kernel at 0x700000.
 * BootWeb FIT is 0x8f000000; stock FIT loads at 0x88000000. */
static const char BOOTWEB_BOOTCMD_STR[] =
	"nand read 0x8f000000 0x0ff00000 0x100000; "
	"bootm 0x8f000000; mtd read kernel 0x88000000; bootm 0x88000000#config-1";
static const char BOOTWEB_BOOTCMD_KV[] =
	"bootcmd=nand read 0x8f000000 0x0ff00000 0x100000; "
	"bootm 0x8f000000; mtd read kernel 0x88000000; bootm 0x88000000#config-1";
static const char OEM_BOOTCMD_FALLBACK[] =
	"mtd read kernel 0x88000000; bootm 0x88000000#config-1";

static int mem_contains(const char *hay, uint32_t hay_len, const char *needle)
{
	uint32_t nlen = (uint32_t)bw_strlen(needle);
	uint32_t i;

	if (nlen == 0U || hay_len < nlen)
		return 0;
	for (i = 0; i <= hay_len - nlen; i++) {
		if (bw_memcmp(hay + i, needle, nlen) == 0)
			return 1;
	}
	return 0;
}

static int env_append_pair(uint8_t *buf, uint32_t *dst_off,
			   const char *prefix, uint32_t plen,
			   const char *val, uint32_t vlen)
{
	if (*dst_off + plen + vlen + 2U > NAND_BLOCK_SIZE)
		return -1;
	if (plen > 0U) {
		bw_memcpy(buf + *dst_off, prefix, plen);
		*dst_off += plen;
	}
	if (vlen > 0U) {
		bw_memcpy(buf + *dst_off, val, vlen);
		*dst_off += vlen;
	}
	buf[(*dst_off)++] = 0;
	return 0;
}

static int write_verified_env_block(uint32_t env_blk, uint8_t *env_buf, uint32_t used_len,
				  char *msg_buf, size_t msg_sz)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t npages, p;

	env_buf[used_len++] = 0;
	le32_w(env_buf, crc32_ieee(env_buf + 4, NAND_BLOCK_SIZE - 4U));
	npages = (used_len + NAND_PAGE_SIZE - 1U) / NAND_PAGE_SIZE;

	if (nand_erase_block(env_blk) != 0) {
		if (msg_buf != NULL)
			bsnprintf(msg_buf, msg_sz, "擦除 U-Boot 环境变量块 %u 失败", env_blk);
		return -1;
	}
	for (p = 0; p < npages; p++) {
		if (nand_write_page(env_blk, p, env_buf + p * NAND_PAGE_SIZE) != 0) {
			if (msg_buf != NULL)
				bsnprintf(msg_buf, msg_sz, "写入 U-Boot 环境变量失败 (%u:%u)",
					  env_blk, p);
			return -1;
		}
	}
	for (p = 0; p < npages; p++) {
		if (nand_read_page(env_blk, p, pg) != 0 ||
		    bw_memcmp(pg, env_buf + p * NAND_PAGE_SIZE, NAND_PAGE_SIZE) != 0) {
			if (msg_buf != NULL)
				bsnprintf(msg_buf, msg_sz, "校验 U-Boot 环境变量失败 (%u:%u)",
					  env_blk, p);
			return -1;
		}
	}
	if (npages < NAND_PAGES_PER_BLK) {
		if (nand_read_page(env_blk, npages, pg) != 0 || !is_page_all_ff(pg)) {
			if (msg_buf != NULL)
				bsnprintf(msg_buf, msg_sz, "U-Boot 环境变量尾页校验失败 (%u:%u)",
					  env_blk, npages);
			return -1;
		}
	}
	return (int)npages;
}

/*
 * Returns:
 *   0  - env already has BootWeb bootcmd (with "; run bootcmd_orig"), bootcmd_orig, and proper .flags order
 *   1  - env was updated and written to flash (caller may need reboot so U-Boot reloads bootcmd)
 *  -1  - warning / error reading or updating env
 */
int uboot_env_ensure_order(void)
{
	uint32_t env_blk = 0;
	int found_blk = 0;
	uint32_t p, off, dst_off;
	uint32_t stored_crc, calc_crc;
	uint32_t ent_off[128], ent_len[128];
	int n = 0, flags_idx = -1, bootcmd_idx = -1, orig_idx = -1, i;
	int need_bootcmd, need_orig, need_order, npages;
	const char *orig_val = OEM_BOOTCMD_FALLBACK;
	uint32_t orig_val_len = (uint32_t)(sizeof(OEM_BOOTCMD_FALLBACK) - 1U);
	const uint32_t bcmd_kv_len = (uint32_t)(sizeof(BOOTWEB_BOOTCMD_KV) - 1U);

	(void)BOOTWEB_BOOTCMD_STR;

	for (env_blk = ENV_START_BLK;
	     env_blk < ENV_START_BLK + ENV_NR_BLKS; env_blk++) {
		if (!nand_block_is_bad(env_blk)) {
			found_blk = 1;
			break;
		}
	}
	if (!found_blk) {
		bprintf("[BootWeb] warn: no good U-Boot env block!\n");
		return -1;
	}

	for (p = 0; p < NAND_PAGES_PER_BLK; p++) {
		if (nand_read_page(env_blk, p, s_env_buf + p * NAND_PAGE_SIZE) != 0) {
			bprintf("[BootWeb] warn: failed reading U-Boot env blk=%u pg=%u\n",
				env_blk, p);
			return -1;
		}
	}

	stored_crc = le32_r(s_env_buf);
	calc_crc = crc32_ieee(s_env_buf + 4, NAND_BLOCK_SIZE - 4U);
	if (stored_crc != calc_crc) {
		bprintf("[BootWeb] warn: U-Boot env CRC mismatch (0x%08x != 0x%08x)\n",
			stored_crc, calc_crc);
		return -1;
	}

	off = 4;
	while (off < NAND_BLOCK_SIZE && s_env_buf[off] != 0U &&
	       s_env_buf[off] != 0xffU && n < 128) {
		uint32_t end = off;
		const char *kv;
		while (end < NAND_BLOCK_SIZE && s_env_buf[end] != 0U)
			end++;
		if (end >= NAND_BLOCK_SIZE) {
			bprintf("[BootWeb] warn: unterminated U-Boot env entry\n");
			return -1;
		}
		ent_off[n] = off;
		ent_len[n] = end - off;
		kv = (const char *)&s_env_buf[off];
		if (ent_len[n] >= 7U && bw_strncmp(kv, ".flags=", 7) == 0)
			flags_idx = n;
		else if (ent_len[n] >= 8U && bw_strncmp(kv, "bootcmd=", 8) == 0)
			bootcmd_idx = n;
		else if (ent_len[n] >= 13U && bw_strncmp(kv, "bootcmd_orig=", 13) == 0)
			orig_idx = n;
		n++;
		off = end + 1U;
	}

	need_bootcmd = (bootcmd_idx < 0) ||
		       (ent_len[bootcmd_idx] != bcmd_kv_len) ||
		       (bw_memcmp(&s_env_buf[ent_off[bootcmd_idx]],
				  BOOTWEB_BOOTCMD_KV, bcmd_kv_len) != 0);
	need_orig = (orig_idx < 0) || (ent_len[orig_idx] <= 13U);
	need_order = (flags_idx >= 0) && (bootcmd_idx < 0 || flags_idx < bootcmd_idx);

	if (!need_bootcmd && !need_orig && !need_order)
		return 0;

	if (orig_idx >= 0 && ent_len[orig_idx] > 13U) {
		orig_val = (const char *)&s_env_buf[ent_off[orig_idx] + 13U];
		orig_val_len = ent_len[orig_idx] - 13U;
	} else if (bootcmd_idx >= 0 && ent_len[bootcmd_idx] > 8U) {
		const char *cur = (const char *)&s_env_buf[ent_off[bootcmd_idx] + 8U];
		uint32_t cur_len = ent_len[bootcmd_idx] - 8U;
		if (!mem_contains(cur, cur_len, "0x8e000000")) {
			orig_val = cur;
			orig_val_len = cur_len;
		}
	}

	bw_memset(s_env_new, 0xff, NAND_BLOCK_SIZE);
	dst_off = 4;
	for (i = 0; i < n; i++) {
		if (i == flags_idx || i == bootcmd_idx || i == orig_idx)
			continue;
		if (env_append_pair(s_env_new, &dst_off, NULL, 0,
				    (const char *)&s_env_buf[ent_off[i]], ent_len[i]) != 0) {
			bprintf("[BootWeb] warn: U-Boot env overflow while updating\n");
			return -1;
		}
	}

	if (env_append_pair(s_env_new, &dst_off, NULL, 0,
			    BOOTWEB_BOOTCMD_KV, bcmd_kv_len) != 0 ||
	    env_append_pair(s_env_new, &dst_off, "bootcmd_orig=", 13U,
			    orig_val, orig_val_len) != 0 ||
	    (flags_idx >= 0 &&
	     env_append_pair(s_env_new, &dst_off, NULL, 0,
			     (const char *)&s_env_buf[ent_off[flags_idx]],
			     ent_len[flags_idx]) != 0)) {
		bprintf("[BootWeb] warn: U-Boot env overflow adding bootcmd/orig\n");
		return -1;
	}

	npages = write_verified_env_block(env_blk, s_env_new, dst_off, NULL, 0);
	if (npages < 0) {
		bprintf("[BootWeb] warn: failed writing updated U-Boot env (blk=%u)\n", env_blk);
		return -1;
	}

	bprintf("[BootWeb] Updated U-Boot env bootcmd/orig/order (blk=%u, %d pages)\n",
		env_blk, npages);
	return 1;
}

static int verify_oem_k1_header_raw(const uint8_t *hdr, size_t len)
{
	if (len < 0x200U)
		return 0;
	if (le32_r(hdr + 0) != 0x99999999U ||
	    le32_r(hdr + 4) != 0x44444444U ||
	    le32_r(hdr + 8) != 0x55555555U ||
	    le32_r(hdr + 12) != 0xaaaaaaaaU ||
	    le32_r(hdr + 0x160U) != 0x00680000U)
		return 0;
	return 1;
}

static int verify_oem_k1_on_flash(void)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t blk;

	for (blk = 52U; blk < 60U; blk++) {
		if (nand_block_is_bad(blk))
			continue;
		if (nand_read_page(blk, 0, pg) != 0)
			return 0;
		return verify_oem_k1_header_raw(pg, sizeof(pg));
	}
	return 0;
}

int oem_k1_is_valid(void)
{
	return verify_oem_k1_on_flash();
}

static int write_verified_good_blocks(uint32_t start_blk, uint32_t nr_blks,
				      const uint8_t *img, uint32_t write_bytes,
				      const char *tag, char *msg_buf, size_t msg_sz)
{
	static uint8_t vpg[NAND_PAGE_SIZE];
	static uint8_t pad_pg[NAND_PAGE_SIZE];
	uint32_t i, off = 0, good_done = 0;

	for (i = 0; i < nr_blks; i++) {
		uint32_t blk = start_blk + i;
		uint32_t p;

		if (nand_block_is_bad(blk))
			continue;

		if (nand_erase_block(blk) != 0) {
			led_set(GPIO_LED_WAN, 1);
			bsnprintf(msg_buf, msg_sz, "擦除 %s 物理块 %u 失败", tag, blk);
			return -1;
		}

		for (p = 0; p < NAND_PAGES_PER_BLK && off < write_bytes; p++) {
			uint32_t rem = write_bytes - off;
			uint32_t take = (rem >= NAND_PAGE_SIZE) ? NAND_PAGE_SIZE : rem;
			const uint8_t *src_pg;

			if (take == NAND_PAGE_SIZE) {
				src_pg = img + off;
			} else {
				bw_memset(pad_pg, 0xff, NAND_PAGE_SIZE);
				bw_memcpy(pad_pg, img + off, take);
				src_pg = pad_pg;
			}

			if (!is_page_all_ff(src_pg)) {
				if (nand_write_page(blk, p, src_pg) != 0) {
					led_set(GPIO_LED_WAN, 1);
					bsnprintf(msg_buf, msg_sz, "写入 %s 失败 (%u:%u)",
						  tag, blk, p);
					return -1;
				}
				if (nand_read_page(blk, p, vpg) != 0 ||
				    bw_memcmp(src_pg, vpg, NAND_PAGE_SIZE) != 0) {
					led_set(GPIO_LED_WAN, 1);
					bsnprintf(msg_buf, msg_sz, "校验 %s 失败 (%u:%u)",
						  tag, blk, p);
					return -1;
				}
			}
			off += take;
		}

		good_done++;
		if ((good_done & 15U) == 0U)
			led_set(GPIO_LED_WAN, (int)((good_done >> 4) & 1U));
		if ((good_done & 63U) == 0U)
			bprintf("[BootWeb] Restore %s progress: %u blocks\n", tag, good_done);
	}
	led_set(GPIO_LED_WAN, 1);
	return 0;
}

static int uboot_env_restore_oem(char *msg_buf, size_t msg_sz)
{
	uint32_t env_blk = 0;
	int found_blk = 0;
	uint32_t p, off, dst_off;
	uint32_t stored_crc, calc_crc;
	uint32_t ent_off[128], ent_len[128];
	int n = 0, i, wrote_bootcmd = 0, npages;
	const char *orig_val = OEM_BOOTCMD_FALLBACK;
	uint32_t orig_val_len = (uint32_t)(sizeof(OEM_BOOTCMD_FALLBACK) - 1U);

	for (env_blk = ENV_START_BLK;
	     env_blk < ENV_START_BLK + ENV_NR_BLKS; env_blk++) {
		if (!nand_block_is_bad(env_blk)) {
			found_blk = 1;
			break;
		}
	}
	if (!found_blk) {
		bsnprintf(msg_buf, msg_sz, "未找到可用的 U-Boot 环境变量块");
		return -1;
	}

	for (p = 0; p < NAND_PAGES_PER_BLK; p++) {
		if (nand_read_page(env_blk, p, s_env_buf + p * NAND_PAGE_SIZE) != 0) {
			bsnprintf(msg_buf, msg_sz, "读取 U-Boot 环境变量失败 (%u:%u)", env_blk, p);
			return -1;
		}
	}

	stored_crc = le32_r(s_env_buf);
	calc_crc = crc32_ieee(s_env_buf + 4, NAND_BLOCK_SIZE - 4U);
	if (stored_crc != calc_crc) {
		bsnprintf(msg_buf, msg_sz, "U-Boot 环境变量区 CRC 校验异常，已中止修改");
		return -1;
	}

	off = 4;
	while (off < NAND_BLOCK_SIZE && s_env_buf[off] != 0U &&
	       s_env_buf[off] != 0xffU && n < 128) {
		uint32_t end = off;
		while (end < NAND_BLOCK_SIZE && s_env_buf[end] != 0U)
			end++;
		if (end >= NAND_BLOCK_SIZE) {
			bsnprintf(msg_buf, msg_sz, "U-Boot 环境变量区格式异常");
			return -1;
		}
		ent_off[n] = off;
		ent_len[n] = end - off;
		if (ent_len[n] > 13U &&
		    bw_strncmp((const char *)&s_env_buf[off], "bootcmd_orig=", 13) == 0) {
			orig_val = (const char *)&s_env_buf[off + 13U];
			orig_val_len = ent_len[n] - 13U;
		}
		n++;
		off = end + 1U;
	}

	bw_memset(s_env_new, 0xff, NAND_BLOCK_SIZE);
	dst_off = 4;
	for (i = 0; i < n; i++) {
		const char *kv = (const char *)&s_env_buf[ent_off[i]];
		uint32_t len = ent_len[i];

		if ((len >= 7U && bw_strncmp(kv, ".flags=", 7) == 0) ||
		    (len >= 10U && bw_strncmp(kv, "ethrotate=", 10) == 0) ||
		    (len >= 8U && bw_strncmp(kv, "oemboot=", 8) == 0))
			continue;

		if (len >= 8U && bw_strncmp(kv, "bootcmd=", 8) == 0) {
			if (!wrote_bootcmd) {
				if (env_append_pair(s_env_new, &dst_off, "bootcmd=", 8U,
						    orig_val, orig_val_len) != 0) {
					bsnprintf(msg_buf, msg_sz, "U-Boot 环境变量空间不足");
					return -1;
				}
				wrote_bootcmd = 1;
			}
			continue;
		}

		if (len >= 7U && bw_strncmp(kv, "ethact=", 7) == 0) {
			static const char eth_str[] = "ethact=eth0";
			if (env_append_pair(s_env_new, &dst_off, NULL, 0, eth_str,
					    (uint32_t)(sizeof(eth_str) - 1U)) != 0) {
				bsnprintf(msg_buf, msg_sz, "U-Boot 环境变量空间不足");
				return -1;
			}
			continue;
		}

		if (len == 16U && bw_strncmp(kv, "serverip=0.0.0.0", 16) == 0) {
			static const char srv_str[] = "serverip=192.168.1.100";
			if (env_append_pair(s_env_new, &dst_off, NULL, 0, srv_str,
					    (uint32_t)(sizeof(srv_str) - 1U)) != 0) {
				bsnprintf(msg_buf, msg_sz, "U-Boot 环境变量空间不足");
				return -1;
			}
			continue;
		}

		if (env_append_pair(s_env_new, &dst_off, NULL, 0, kv, len) != 0) {
			bsnprintf(msg_buf, msg_sz, "U-Boot 环境变量空间不足");
			return -1;
		}
	}
	if (!wrote_bootcmd) {
		if (env_append_pair(s_env_new, &dst_off, "bootcmd=", 8U,
				    orig_val, orig_val_len) != 0) {
			bsnprintf(msg_buf, msg_sz, "U-Boot 环境变量空间不足");
			return -1;
		}
	}

	npages = write_verified_env_block(env_blk, s_env_new, dst_off, msg_buf, msg_sz);
	if (npages < 0)
		return -1;

	bprintf("[BootWeb] Restored OEM U-Boot env (blk=%u, %d pages)\n", env_blk, npages);
	return 0;
}

int mtd_restore_partition(uint32_t mtd_idx, const uint8_t *img, size_t img_len,
			  char *msg_buf, size_t msg_sz)
{
	uint32_t cnt = 0, start_blk, nr_blks, i, good_cnt = 0;
	uint32_t good_sz, part_sz;
	const struct mtd_info_entry *tbl = get_mtd_table(&cnt);
	int rc;

	if (mtd_idx < 8U || mtd_idx >= cnt) {
		bsnprintf(msg_buf, msg_sz,
			  "仅允许还原 mtd8 及之后的可恢复分区（mtd0 ~ mtd7 受保护，恢复原厂请点击下方按钮）");
		return -1;
	}

	start_blk = tbl[mtd_idx].offset / NAND_BLOCK_SIZE;
	nr_blks = tbl[mtd_idx].size / NAND_BLOCK_SIZE;
	part_sz = tbl[mtd_idx].size;
	for (i = 0; i < nr_blks; i++) {
		if (!nand_block_is_bad(start_blk + i))
			good_cnt++;
	}
	good_sz = good_cnt * NAND_BLOCK_SIZE;

	if (good_cnt == 0U || (img_len != (size_t)good_sz && img_len != (size_t)part_sz)) {
		bsnprintf(msg_buf, msg_sz,
			  "文件大小与 mtd%u (%s) 不匹配（上传 %u 字节，期望 %u 字节）",
			  mtd_idx, tbl[mtd_idx].name, (unsigned)img_len, good_sz);
		return -1;
	}

	if (img_len > (size_t)good_sz) {
		size_t j;
		for (j = good_sz; j < img_len; j++) {
			if (img[j] != 0xffU) {
				bsnprintf(msg_buf, msg_sz,
					  "mtd%u 存在坏块，有效容量不足以容纳镜像尾部数据", mtd_idx);
				return -1;
			}
		}
	}

	bprintf("[BootWeb] Restoring mtd%u (%s), %u bytes (%u good blocks)...\n",
		mtd_idx, tbl[mtd_idx].name, good_sz, good_cnt);

	nand_set_restore_unlock(1);
	rc = write_verified_good_blocks(start_blk, nr_blks, img, good_sz,
					tbl[mtd_idx].name, msg_buf, msg_sz);
	nand_set_restore_unlock(0);

	ubi_invalidate_cache();
	if (rc != 0)
		return -1;

	{
		struct zxbw_state st;
		if (zxbw_load_state(&st) == 0 && (st.reserved0 & ZXBW_FLAG_UBI_REBUILT)) {
			st.reserved0 &= (uint8_t)~ZXBW_FLAG_UBI_REBUILT;
			zxbw_save_state(&st);
		}
	}

	bsnprintf(msg_buf, msg_sz, "mtd%u (%s) 还原并校验成功 (%u KiB)",
		  mtd_idx, tbl[mtd_idx].name, good_sz / 1024U);
	return 0;
}

int bootweb_boot_oem_once(char *msg_buf, size_t msg_sz)
{
	struct zxbw_state st;

	if (!verify_oem_k1_on_flash()) {
		bsnprintf(msg_buf, msg_sz,
			  "安全拦截：检测到 mtd7 (kernel1) 原厂内核头无效，无法引导原厂系统！");
		return -1;
	}

	uboot_env_ensure_order();

	if (zxbw_load_state(&st) != 0) {
		bw_memset(&st, 0, sizeof(st));
		st.magic = ZXBW_STATE_MAGIC;
		st.version = ZXBW_STATE_VERSION;
	}
	st.mode = ZXBW_MODE_OEM_ONCE;
	if (zxbw_save_state(&st) != 0) {
		bsnprintf(msg_buf, msg_sz, "写入 mtd6 启动状态失败，请重试");
		return -1;
	}

	bsnprintf(msg_buf, msg_sz,
		  "已设置引导进入原厂系统（保留 BootWeb），设备正在重启...");
	return 0;
}

int bootweb_restore_oem_boot(char *msg_buf, size_t msg_sz)
{
	uint32_t i;

	if (!verify_oem_k1_on_flash()) {
		bsnprintf(msg_buf, msg_sz,
			  "安全拦截：检测到 mtd7 (kernel1) 原厂内核头无效，无法恢复原厂引导！");
		return -1;
	}

	/* Restore U-Boot env FIRST so partial mtd6 erase cannot leave BootWeb bootcmd orphaned */
	if (uboot_env_restore_oem(msg_buf, msg_sz) != 0)
		return -1;

	for (i = 0; i < MTD5_BOOTWEB_NR_BLKS; i++) {
		uint32_t blk = MTD5_BOOTWEB_START_BLK + i;
		if (nand_block_is_bad(blk))
			continue;
		if (nand_erase_block(blk) != 0) {
			bsnprintf(msg_buf, msg_sz, "清空 mtd6 物理块 %u 失败", blk);
			return -1;
		}
	}

	bsnprintf(msg_buf, msg_sz,
		  "已卸载 BootWeb 并恢复原厂 U-Boot 引导（已清空 mtd6），设备正在重启进入原厂系统...");
	return 0;
}
