/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Maps the Zephyr 4.6 names used by the cdns_macb driver to Zephyr 4.5.
 */

#ifndef T2G_COMPAT_ZEPHYR_4_5_H_
#define T2G_COMPAT_ZEPHYR_4_5_H_

#include <zephyr/device.h>
#include <zephyr/net/ethernet.h>

#define ethernet_driver_api ethernet_api

/* Zephyr 4.5 has no iterable section for the ethernet API */
#undef DEVICE_API
#define DEVICE_API(_class, _name) const struct _class##_driver_api _name

#define ETHERNET_CHECKSUM_SUPPORT_IPV4_TCP                                                         \
	(ETHERNET_CHECKSUM_SUPPORT_IPV4_HEADER | ETHERNET_CHECKSUM_SUPPORT_TCP)
#define ETHERNET_CHECKSUM_SUPPORT_IPV4_UDP                                                         \
	(ETHERNET_CHECKSUM_SUPPORT_IPV4_HEADER | ETHERNET_CHECKSUM_SUPPORT_UDP)
#define ETHERNET_CHECKSUM_SUPPORT_IPV6_TCP                                                         \
	(ETHERNET_CHECKSUM_SUPPORT_IPV6_HEADER | ETHERNET_CHECKSUM_SUPPORT_TCP)
#define ETHERNET_CHECKSUM_SUPPORT_IPV6_UDP                                                         \
	(ETHERNET_CHECKSUM_SUPPORT_IPV6_HEADER | ETHERNET_CHECKSUM_SUPPORT_UDP)

#endif /* T2G_COMPAT_ZEPHYR_4_5_H_ */
