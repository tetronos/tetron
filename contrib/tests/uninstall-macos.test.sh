#!/usr/bin/env bash
# Installs the suite on a real Mac, uninstalls it, and checks what is left
# (PACKAGING-020). DESTRUCTIVE: it deletes this machine's tetron identity, so it
# only runs on a throwaway CI machine.
set -uo pipefail
[ "$(uname -s)" = Darwin ] && [ "${GITHUB_ACTIONS:-}" = true ] \
	|| { echo "refusing: this test only runs on a macOS CI runner" >&2; exit 1; }
cd "$(dirname "$0")/.." || exit 1

fails=0
check() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }
data="/var/root/Library/Application Support/tetron"
core=/Library/LaunchDaemons/com.tetron.vpn.plist
webui="$HOME/Library/LaunchAgents/com.tetron.webui.plist"
tray="$HOME/Library/LaunchAgents/com.tetron.systray.plist"
bins="tetron tetron-webui tetron-tui tetron-systray"
no_programs() { for b in $bins; do [ ! -e "/usr/local/bin/$b" ] || return 1; done; }
no_services() { [ ! -e "$core" ] && [ ! -e "$webui" ] && [ ! -e "$tray" ] && ! sudo launchctl list com.tetron.vpn >/dev/null 2>&1; }

# No terminal in CI, so name the add-ons a Mac user gets by default.
install_suite() {
	bash ./install-tetron-suite.sh --install-webui --install-tui --install-systray
	check "install finished" "[ $? -eq 0 ]"
	sleep 5
}

echo "== install"
install_suite
check "core service running" "sudo launchctl list com.tetron.vpn >/dev/null 2>&1"
sudo tetron create --network-name ci-uninstall --hostname ci-mac
check "network created" "sudo tetron status --json | grep -q ci-uninstall"

echo "== uninstall, keeping identity, answering both prompts with Enter"
expect -c '
	set timeout 120
	spawn bash ./install-tetron-suite.sh --uninstall
	expect "Uninstall all of the above?" { send "\r" }
	expect "identity and settings?" { send "\r" }
	expect eof
	exit [lindex [wait] 3]'
check "uninstall exit 0" "[ $? -eq 0 ]"
check "programs removed" no_programs
check "services removed" no_services
check "tray app removed" "[ ! -e \"$HOME/Applications/TetronSystray.app\" ]"
check "no tetron process left" "! pgrep -x 'tetron|tetron-webui|tetron-systray' >/dev/null"
check "identity kept" "sudo test -e \"$data/secret_key\""

echo "== reinstall restores the network"
install_suite
check "network restored" "sudo tetron status --json | grep -q ci-uninstall"

echo "== uninstall --purge"
bash ./install-tetron-suite.sh --uninstall --purge --yes
check "purge exit 0" "[ $? -eq 0 ]"
check "programs removed" no_programs
check "services removed" no_services
check "identity deleted" "! sudo test -e \"$data\""

echo "failed: $fails"
[ "$fails" -eq 0 ]
