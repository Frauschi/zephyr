/* SPDX-License-Identifier: Apache-2.0 */

#include <zephyr/devicetree.h>
#include <zephyr/init.h>

#include <cy_device_headers.h>

static void write_sram(uintptr_t start, size_t size)
{
	for (volatile uint64_t *p = (volatile uint64_t *)start;
	     p < (volatile uint64_t *)(start + size); p++) {
		*p = 0;
	}
}

/* Power-on leaves the SRAM ECC bits undefined, and the M7 image does not initialize them. */
static int m7_sram_ecc_init(void)
{
	uint32_t ctl0 = CPUSS->RAM0_CTL0;
	uint32_t ctl1 = CPUSS->RAM1_CTL0;
	uint32_t ctl2 = CPUSS->RAM2_CTL0;

	CPUSS->RAM0_CTL0 = ctl0 | CPUSS_RAM0_CTL0_ECC_CHECK_DIS_Msk;
	CPUSS->RAM1_CTL0 = ctl1 | CPUSS_RAM1_CTL0_ECC_CHECK_DIS_Msk;
	CPUSS->RAM2_CTL0 = ctl2 | CPUSS_RAM2_CTL0_ECC_CHECK_DIS_Msk;

	if (IS_ENABLED(CONFIG_SOC_SERIES_CYT4XX_START_M7_0)) {
		write_sram(DT_REG_ADDR(DT_NODELABEL(sram_m7_0)),
			   DT_REG_SIZE(DT_NODELABEL(sram_m7_0)));
	}
	if (IS_ENABLED(CONFIG_SOC_SERIES_CYT4XX_START_M7_1)) {
		write_sram(DT_REG_ADDR(DT_NODELABEL(sram_m7_1)),
			   DT_REG_SIZE(DT_NODELABEL(sram_m7_1)));
	}
	__DSB();

	CPUSS->RAM0_CTL0 = ctl0;
	CPUSS->RAM1_CTL0 = ctl1;
	CPUSS->RAM2_CTL0 = ctl2;

	return 0;
}

/* Runs before soc_late_init_hook(), which starts the M7 cores. */
SYS_INIT(m7_sram_ecc_init, POST_KERNEL, 0);
