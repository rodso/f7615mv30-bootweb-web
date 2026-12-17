/* SPDX-License-Identifier: GPL-2.0 */
#include "hw.h"

/* U-Boot bootm re-copies the standalone payload for each of its two entry
 * invocations (FAKE_GO then GO), so .data inside the image is reset every
 * time and cannot hold an "already ran" flag. Keep the flag in low DDR
 * scratch outside the image instead. It is written only when the web server
 * returns (user clicked Reboot) and cleared by the second invocation. */
#define BW_ONCE_SCRATCH_ADDR	0x8df00100UL
#define BW_ONCE_RETURNED_MAGIC	0x42574f4eU	/* "BWON" */

int bootweb_main(int argc, char *const argv[])
{
	uint8_t nand_id[4];
	uint8_t mac[6];
	char sn[32];
	struct zxbw_state st;
	int enter_web = 0;
	int env_upgraded = 0;

	(void)argc;
	(void)argv;

#ifdef BW_UBCALL_PROBE
	extern int uboot_rx_probe(void);
	return uboot_rx_probe();
#endif
#ifdef BW_RXSCAN_PROBE
	extern int uboot_rxscan_probe(void);
	return uboot_rxscan_probe();
#endif
#ifdef BW_HOOKSCAN_PROBE
	extern int uboot_hookscan_probe(void);
	return uboot_hookscan_probe();
#endif
#ifdef BW_DUMP_PROBE
	extern int uboot_dump_probe(void);
	return uboot_dump_probe();
#endif
#ifdef BW_WEB_PROBE
	extern int f7615_web_recovery_entry(void);
	if (mmio_r32(BW_ONCE_SCRATCH_ADDR) == BW_ONCE_RETURNED_MAGIC) {
		mmio_w32(BW_ONCE_SCRATCH_ADDR, 0U);
		dcache_clean_range((void *)BW_ONCE_SCRATCH_ADDR, 64U);
		return 0;
	}
	{
		int rc = f7615_web_recovery_entry();
		mmio_w32(BW_ONCE_SCRATCH_ADDR, BW_ONCE_RETURNED_MAGIC);
		dcache_clean_range((void *)BW_ONCE_SCRATCH_ADDR, 64U);
		return rc;
	}
#endif

	timer_init();
	gpio_init();

	if (nand_init(nand_id) != 0) {
		bprintf("[BootWeb] SPI-NAND init failed!\n");
		return -1;
	}

	bprintf("\n[BootWeb] ZTE %s BootWeb %s (NAND ID=%02x %02x %02x)\n",
		hw_get_model_name(), BOOTWEB_VERSION, nand_id[0], nand_id[1], nand_id[2]);

	if (uboot_env_ensure_order() > 0)
		env_upgraded = 1;

	zxbw_load_state(&st);
	zxbw_get_identity(mac, sn);

	if (mmio_r32(FORCE_WEB_MAGIC_ADDR) == FORCE_WEB_MAGIC) {
		mmio_w32(FORCE_WEB_MAGIC_ADDR, 0U);
		dcache_clean_range((void *)FORCE_WEB_MAGIC_ADDR, 64U);
		bprintf("[BootWeb] RAM magic detected -> entering Web recovery\n");
		enter_web = 1;
	} else if (st.mode == ZXBW_MODE_BOOTWEB) {
		bprintf("[BootWeb] One-shot BootWeb flag detected -> resetting to OWRT\n");
		st.mode = ZXBW_MODE_OWRT;
		zxbw_save_state(&st);
		enter_web = 1;
	} else {
		/* 3000ms WPS / Reset button window (active-low GPIO 0.0 / 1.14) */
		uint64_t t0 = get_time_ms();
		uint32_t low_ms = 0;
		int pressed_btn = 0;
		bprintf("[BootWeb] Hold WiFi / LED / Reset button within 3s for Web recovery...\n");
		while ((get_time_ms() - t0) < 3000ULL) {
			uint64_t elapsed = get_time_ms() - t0;
			int btn = recovery_button_pressed();
			led_set(GPIO_LED_FAULT, ((elapsed / 80ULL) & 1ULL) ? 1 : 0);
			if (btn != 0) {
				low_ms += 10U;
				pressed_btn = btn;
				if (low_ms >= 50U) {
					bprintf("[BootWeb] Button GPIO %d pressed -> entering Web recovery\n",
						pressed_btn);
					enter_web = 1;
					break;
				}
			} else {
				low_ms = 0;
				pressed_btn = 0;
			}
			mdelay(10);
		}
		led_set(GPIO_LED_FAULT, 0);
		if (enter_web && st.mode != ZXBW_MODE_OWRT) {
			st.mode = ZXBW_MODE_OWRT;
			zxbw_save_state(&st);
		}
	}

	if (enter_web) {
		bootweb_server_run(mac, sn);
		return 0;
	}

	/* Ensure FIT buffer starts invalid unless loaded */
	mmio_w32(FIT_LOAD_ADDR, 0U);
	dcache_clean_range((void *)FIT_LOAD_ADDR, 64U);

	if (st.mode == ZXBW_MODE_OEM_ONCE) {
		if (env_upgraded) {
			bprintf("[BootWeb] U-Boot env upgraded -> rebooting once for OEM boot\n");
			soc_reset();
		}
		bprintf("[BootWeb] One-shot OEM boot flag detected -> clearing to OWRT and booting OEM\n");
		st.mode = ZXBW_MODE_OWRT;
		zxbw_save_state(&st);
		return 0;
	}

	{
		uint32_t fit_sz = 0;
		uint64_t t_start = get_time_ms();
		if (mtd8_load_fit_to_ram(FIT_LOAD_ADDR, &fit_sz) == 0) {
			bprintf("[BootWeb] Loaded PonWrt FIT (%u bytes) to 0x%08x in %u ms\n",
				fit_sz, (unsigned)FIT_LOAD_ADDR,
				(unsigned)(get_time_ms() - t_start));
			led_set(GPIO_LED_POWER, 1);
			led_set(GPIO_LED_PON, 1);
		} else if (oem_k1_is_valid()) {
			mmio_w32(FIT_LOAD_ADDR, 0U);
			dcache_clean_range((void *)FIT_LOAD_ADDR, 64U);
			if (env_upgraded) {
				bprintf("[BootWeb] U-Boot env upgraded -> rebooting once for OEM boot\n");
				soc_reset();
			}
			bprintf("[BootWeb] No OpenWrt firmware & OEM kernel1 valid -> booting OEM\n");
			return 0;
		} else {
			bprintf("[BootWeb] No valid PonWrt firmware -> entering Web recovery\n");
			mmio_w32(FIT_LOAD_ADDR, 0U);
			dcache_clean_range((void *)FIT_LOAD_ADDR, 64U);
			bootweb_server_run(mac, sn);
			return 0;
		}
	}

	return 0;
}
