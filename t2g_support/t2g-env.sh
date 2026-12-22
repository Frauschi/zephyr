# Source this to build for the KIT_T2G-B-H_LITE: selects the Zephyr worktree with
# the CYT4BF backport and adds its t2g_support module. That shell builds T2G only.
_t2g_top=$HOME/wolfssl/zephyr
. $HOME/zephyrproject/.venv/bin/activate
unset ZEPHYR_BASE ZEPHYR_MODULES
# The worktree is outside the west workspace, so west cannot find its modules
ZEPHYR_MODULES=$(cd "$_t2g_top" && west list -f '{name} {abspath}' |
	awk '$1 != "manifest" && $1 != "zephyr" { printf "%s%s", s, $2; s = ";" }')
export ZEPHYR_MODULES
export ZEPHYR_BASE=$HOME/wolfssl/_worktrees/zephyr/t2g-cyt4bf
export EXTRA_ZEPHYR_MODULES=$ZEPHYR_BASE/t2g_support
export T2G=$EXTRA_ZEPHYR_MODULES

t2g_flash() {
	west flash -d "$1" --no-rebuild \
		--openocd "$HOME/.local/infineon-openocd-5.20.0/bin/openocd" \
		--openocd-search "$HOME/.local/infineon-openocd-5.20.0/scripts"
}
unset _t2g_top
