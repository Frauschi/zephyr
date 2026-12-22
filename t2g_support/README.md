# t2g_support

Ethernet, TRNG and wolfSSL support for the KIT_T2G-B-H_LITE (CYT4BF8CDS), as an external module. It needs the Zephyr branch `t2g-cyt4bf` it is part of, which carries the CYT4BF port of zephyrproject-rtos/zephyr PR #128413.

## Build and flash

Setup on a new machine:

1. Create the west workspace in `~/wolfssl/zephyr` with `west-manifest.yml` as `manifest/west.yml`, and the Python venv in `~/zephyrproject/.venv`.
2. Check out the branch `t2g-cyt4bf` as a worktree in `~/wolfssl/_worktrees/zephyr/t2g-cyt4bf`.
3. Install Infineon's OpenOCD 5.20.0 in `~/.local/infineon-openocd-5.20.0`.
4. Link `t2g_support/t2g-env.sh` into the workspace topdir. For other paths, edit that script.

Run everything from the west topdir. `t2g-env.sh` selects the Zephyr worktree and adds this module.

```sh
. ./t2g-env.sh

# M0+: starts the M7. Flash it once, it stays valid for every M7 app.
west build -p always -b kit_t2g_b_h_lite/cyt4bf8cds/m0p -d build-t2g-m0p -S t2g-start-m7 zephyr/samples/hello_world
t2g_flash build-t2g-m0p

# M7: wolfSSL TLS echo server on 192.168.0.50:4242
west build -p always -b kit_t2g_b_h_lite/cyt4bf8cds/m7_0 -d build-t2g-tls -S t2g-net zephyr/samples/net/sockets/echo_server -- "-DEXTRA_CONF_FILE=overlay-wolfssl.conf;$T2G/samples/echo_server.conf"
t2g_flash build-t2g-tls
$T2G/samples/echo_test.py --tls zephyr/samples/net/sockets/echo_server/src/ca.der
```

The M0+ has the first 64 KB of SRAM (2 KB of it reserved for the boot ROM) and M7_0 the next 768 KB. If you change the split in the board's `kit_t2g_b_h_lite_common.dtsi`, rebuild and flash both cores.

Give app paths inside the topdir, such as `zephyr/samples/...`. west refuses apps inside the worktree.

Without `overlay-wolfssl.conf;` the same build is a plain TCP echo server, tested by `echo_test.py` without `--tls`. For the wolfCrypt tests, build `modules/crypto/wolfssl/zephyr/samples/wolfssl_test` with `-DEXTRA_CONF_FILE=$T2G/samples/wolfssl_test.conf`.

`echo_server` exits when a TLS handshake fails, for example when a client rejects its certificate. Reset the board to restart it.

## Contents

- `drivers/cdns_macb/` and the `cdns,*` and `infineon,cat1c-gem` bindings: unmodified copies from PR #120353 at 9337e33df39c649083449c73a5c49b6cf28b6954. `Kconfig` is that PR's file without the other platforms and PTP. `compat_zephyr_4_5.h` maps the Zephyr 4.6 names to 4.5; drop it when moving to 4.6.
- `snippets/t2g-net`: devicetree nodes for Ethernet and the TRNG.
- `snippets/t2g-start-m7`: lets the M0+ image start M7_0.
- `soc/m7_cache_ecc_init.c`: invalidates the M7 cache RAM, which holds random ECC bits after power-on. Without it, cache maintenance in drivers can cause bus faults that survive warm resets.
- `soc/m7_sram_ecc_init.c`: writes the M7 SRAM from the M0+, because its ECC bits are also undefined after power-on.
- `soc/build_time_clock.c`: sets the clock to the build time, on by default with wolfSSL. The board has no battery-backed clock, so certificates would otherwise count as not yet valid. Rebuild with `-p always` to refresh the time.
- `samples/echo_server.conf`: the larger buffer and TCP window settings matter. With the defaults, bulk TCP drops to about 0.1 Mbit/s.

Build every image for this board with this module, including those without networking.
