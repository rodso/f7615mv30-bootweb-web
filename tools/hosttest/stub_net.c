/* Host test stubs for web_net.c (protocol / routing tests). */
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "web_recovery.h"

uint32_t test_now_ms = 1000;
static uint8_t txbuf[1024][1514];
static uint32_t txlen[1024];
static int txcount;

int  test_susp, test_res;
int  test_val_rc = 0;
char test_val_msg[256] = "ok";
char test_info_json[512] = "{\"model\":\"F7615MV30\",\"parts\":[]}";
int  test_bw_rc = 0;
char test_bw_msg[256] = "bw ok";
int  test_rst_rc = 0;
char test_rst_msg[256] = "rst ok";
uint32_t test_backup_size = 200000;

void test_reset(void) { txcount = 0; test_susp = 0; test_res = 0; }
void test_clear_tx(void) { txcount = 0; }
int  test_get_susp(void) { return test_susp; }
int  test_get_res(void) { return test_res; }
int  test_tx_count(void) { return txcount; }
uint32_t test_tx_len(int i) { return txlen[i]; }
uint8_t *test_tx_ptr(int i) { return txbuf[i]; }
void test_set_now(uint32_t t) { test_now_ms = t; }
int  test_sizeof_rt(void) { return (int)sizeof(struct web_runtime); }
void test_set_validate(int rc, const char *m) { test_val_rc = rc; snprintf(test_val_msg, sizeof(test_val_msg), "%s", m); }
void test_set_info(const char *j) { snprintf(test_info_json, sizeof(test_info_json), "%s", j); }
void test_set_bw(int rc, const char *m) { test_bw_rc = rc; snprintf(test_bw_msg, sizeof(test_bw_msg), "%s", m); }
void test_set_rst(int rc, const char *m) { test_rst_rc = rc; snprintf(test_rst_msg, sizeof(test_rst_msg), "%s", m); }
void test_set_backup_size(uint32_t n) { test_backup_size = n; }

void web_puts(const char *s) { (void)s; }
uint32_t web_now_ms(void) { return test_now_ms; }
int web_eth_tx(const uint8_t *f, uint32_t l) {
    if (txcount < 1024 && l <= 1514) {
        memcpy(txbuf[txcount], f, l);
        txlen[txcount] = l;
        txcount++;
    }
    return 0;
}
void web_wdt_suspend(void) { test_susp++; }
void web_wdt_resume(void) { test_res++; }

int web_validate_pkg(const uint8_t *b, uint32_t l, const struct sr74_slot_geom *g,
                     char *m, uint32_t mc) {
    (void)b; (void)l; (void)g;
    snprintf(m, mc, "%s", test_val_msg);
    return test_val_rc;
}
int web_info_json(const char *last_msg, int last_result, char *b, size_t c) {
    int n = snprintf(b, c, "{\"info\":%s,\"last\":\"%s\",\"result\":%d}", test_info_json,
                     last_msg ? last_msg : "", last_result);
    return (n < 0 || (size_t)n >= c) ? -1 : 0;
}
const char *web_mtd_name(int i) {
    static const char *n[5] = { "u-boot", "others", "parameter-tags", "kernel", "ubi" };
    return (i >= 0 && i < 5) ? n[i] : "";
}
uint32_t web_mtd_part_size(int i) {
    if (i == 3) return 16u * 1024u * 1024u;
    if (i == 4) return 233u * 1024u * 1024u;
    return 2u * 1024u * 1024u;
}
int web_backup_prepare(int i, uint32_t *sz) {
    if (i <= 0 || i >= WEB_MTD_COUNT) return -1;
    *sz = test_backup_size;
    return 0;
}
void web_backup_read(int i, uint32_t off, uint8_t *d, uint32_t l) {
    for (uint32_t k = 0; k < l; k++) {
        uint32_t o = off + k;
        d[k] = (uint8_t)((o * 7u + (uint32_t)i * 13u + 3u) & 0xffu);
    }
}
int web_bootweb_check(const uint8_t *img, size_t len, char *msg, size_t cap) {
    (void)img;
    if (len < 64) { snprintf(msg, cap, "too small"); return -1; }
    snprintf(msg, cap, "%s", test_bw_msg);
    return test_bw_rc;
}
int web_restore_check(int m, size_t len, char *msg, size_t cap) {
    if (m == 0 || m == 4 || len == 0) { snprintf(msg, cap, "refused"); return -1; }
    snprintf(msg, cap, "%s", test_rst_msg);
    return test_rst_rc;
}