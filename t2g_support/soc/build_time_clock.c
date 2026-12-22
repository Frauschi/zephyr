/* SPDX-License-Identifier: Apache-2.0 */

#define _POSIX_C_SOURCE 200809L
#include <time.h>

#include <zephyr/init.h>
#include <zephyr/sys/clock.h>

static int set_build_time(void)
{
	struct timespec ts = {.tv_sec = BUILD_EPOCH};

	return sys_clock_settime(SYS_CLOCK_REALTIME, &ts);
}

SYS_INIT(set_build_time, APPLICATION, 0);
