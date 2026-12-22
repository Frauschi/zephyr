# SPDX-License-Identifier: Apache-2.0

if(CONFIG_ETH_INFINEON_CAT1C_CDNS_MACB)
  zephyr_library_named(t2g_eth)
  zephyr_library_include_directories(${ZEPHYR_BASE}/drivers)
  zephyr_library_compile_options(
    -include ${CMAKE_CURRENT_LIST_DIR}/drivers/cdns_macb/compat_zephyr_4_5.h
  )
  zephyr_library_sources(
    drivers/cdns_macb/eth_cdns_macb_core.c
    drivers/cdns_macb/eth_infineon_cat1c_cdns_macb.c
  )
  zephyr_library_sources_ifdef(CONFIG_MDIO_CDNS_MACB drivers/cdns_macb/mdio_cdns_macb.c)
endif()

# Zephyr only adds these MXCRYPTO sources to PSE84 builds
if(CONFIG_USE_INFINEON_MXCRYPTO_TRNG AND CONFIG_SOC_FAMILY_INFINEON_CAT1C)
  set(pdl ${ZEPHYR_HAL_INFINEON_MODULE_DIR}/mtb-pdl-cat1/drivers/source)
  zephyr_library_named(t2g_mxcrypto)
  zephyr_library_sources(
    ${pdl}/cy_crypto.c
    ${pdl}/cy_crypto_core_hw.c
    ${pdl}/cy_crypto_core_hw_v1.c
    ${pdl}/cy_crypto_core_mem_v2.c
    ${pdl}/cy_crypto_core_trng.c
  )
endif()

if(CONFIG_SOC_SERIES_CYT4XX)
  zephyr_library_named(t2g_soc)
  zephyr_library_sources_ifdef(CONFIG_CPU_CORTEX_M7 soc/m7_cache_ecc_init.c)
  zephyr_library_sources_ifdef(CONFIG_CPU_CORTEX_M0PLUS soc/m7_sram_ecc_init.c)
  if(CONFIG_T2G_BUILD_TIME_CLOCK)
    string(TIMESTAMP build_epoch %s UTC)
    zephyr_library_sources(soc/build_time_clock.c)
    zephyr_library_compile_definitions(BUILD_EPOCH=${build_epoch})
  endif()
endif()
