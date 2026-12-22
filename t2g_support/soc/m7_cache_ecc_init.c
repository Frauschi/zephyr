/* SPDX-License-Identifier: Apache-2.0 */

#include <zephyr/init.h>
#include <cmsis_core.h>

/* The cache RAM holds random ECC bits after power-on, so invalidate it with checking off. */
static int m7_cache_ecc_init(void)
{
	SCB->CACR |= SCB_CACR_ECCDIS_Msk;
	__DSB();
	__ISB();

	SCB_InvalidateDCache();
	SCB_InvalidateICache();

	SCB->CACR &= ~SCB_CACR_ECCDIS_Msk;
	__DSB();
	__ISB();

	return 0;
}

/* Runs before soc_early_init_hook(), which enables the caches. */
SYS_INIT(m7_cache_ecc_init, EARLY, 0);
