#!/usr/bin/env bash
# Default install and `--join` in throwaway Docker containers (PACKAGING-024,
# -025). curl is a stub serving a fake release; the fake programs log how they
# were called. Nothing on the host is touched.
#
# Usage: contrib/tests/install-suite-join.test.sh [path to script]
set -uo pipefail

SRC="$(realpath "${1:-$(dirname "$0")/../install-tetron-suite.sh}")"
IMAGE="${IMAGE:-debian:trixie}"
command -v docker >/dev/null 2>&1 || { echo "docker is required" >&2; exit 1; }
FIX="$(mktemp -d)"
trap 'rm -rf "$FIX"' EXIT
cp "$SRC" "$FIX/script"

cat >"$FIX/setup.sh" <<'SETUP'
# The fake release: every program reports 9.9.9 and logs its arguments, and
# `join` also logs what arrived on standard input.
cat >/tmp/bin <<'BIN'
#!/bin/sh
name=$(basename "$0")
case "$1" in --version | version) echo "$name ${VER:-9.9.9}"; exit ;; esac
echo "$name $*" >>/tmp/actions.log
[ "$1" = join ] && { echo "stdin:$(cat)" >>/tmp/actions.log; [ -e /tmp/fail-join ] && exit 1; }
exit 0
BIN
cat >/usr/bin/curl <<'CURL'
#!/bin/sh
out="" url=""
while [ $# -gt 0 ]; do case "$1" in -o) out=$2; shift ;; -*) ;; *) url=$1 ;; esac; shift; done
case "$url" in
https://api.github.com/*) echo '{"tag_name": "v9.9.9"}' ;;
*.sha256) f=${out%.sha256}; (cd "$(dirname "$f")" && sha256sum "$(basename "$f")") >"$out" ;;
*.py) echo '#!/usr/bin/env python3' >"$out" ;;
*) cp /tmp/bin "$out" ;;
esac
CURL
chmod +x /usr/bin/curl
: >/tmp/actions.log
ok() { "$@" || { echo "CHECK FAILED: $*"; cat /tmp/out /tmp/actions.log; exit 1; }; }
has() { for b in "$@"; do ok test -x "/usr/local/bin/$b"; done; }
lacks() { for b in "$@"; do ok test ! -e "/usr/local/bin/$b"; done; }
run() { bash /fix/script "$@" </dev/null >/tmp/out 2>&1; rc=$?; }
# Types answers on a real terminal (script(1) gives one).
run_tty() { printf "$1" | script -qec "bash /fix/script ${2:-}" /tmp/out >/dev/null 2>&1; rc=$?; }
SETUP

pass=0 fail=0
case_() {
	local out
	if out="$(docker run --rm -e DISPLAY=:0 -v "$FIX:/fix:ro" "$IMAGE" bash -c ". /fix/setup.sh; $2" 2>&1)"; then
		echo "PASS $1"; pass=$((pass + 1))
	else
		echo "FAIL $1"; printf '%s\n' "$out" | sed 's/^/    /'; fail=$((fail + 1))
	fi
}

case_ "yes to the defaults asks once, and leaves out the web dashboard" '
	run_tty "\n"; ok test $rc = 0
	has tetron tetron-tui tetron-systray; lacks tetron-webui
	ok test "$(grep -c "\[Y/n\]\|\[y/N\]" /tmp/out)" = 1'

case_ "no to the defaults offers the web dashboard, default no" '
	run_tty "n\n\n\n\n\n\n\n\n"; ok test $rc = 0
	ok grep -q "Install webui? \[y/N\]" /tmp/out; lacks tetron-webui'

case_ "an upgrade asks before core only" '
	run_tty "\n"; sed -i "s/9\.9\.9}/1.0.0}/" /usr/local/bin/tetron*
	run_tty "\n\n"; ok test $rc = 0
	ok test "$(grep -c "now?" /tmp/out)" = 1; ok grep -q "Upgrade core now?" /tmp/out'

case_ "--join installs without a question and joins" '
	run_tty "" "--join abc123XYZ"; ok test $rc = 0
	ok test "$(grep -c "\[Y/n\]\|\[y/N\]" /tmp/out)" = 0
	has tetron tetron-tui tetron-systray; lacks tetron-webui
	ok grep -qx "tetron join -" /tmp/actions.log; ok grep -qx "stdin:abc123XYZ" /tmp/actions.log'

case_ "pasted quotes, backticks and spaces are removed" '
	run "--join= \`abc123\`\" " --hostname "my mac"; ok test $rc = 0
	ok grep -qx "tetron join - --hostname my mac" /tmp/actions.log
	ok grep -qx "stdin:abc123" /tmp/actions.log'

case_ "curly quotes are removed" 'run --join "“abc123”"; ok grep -qx "stdin:abc123" /tmp/actions.log'

case_ "a mangled invite stops before installing" '
	run --join "abc-123"; ok test $rc != 0; lacks tetron
	run --join ""; ok test $rc != 0; run --join; ok test $rc != 0; lacks tetron'

case_ "a failed join keeps tetron and exits 1" '
	touch /tmp/fail-join; run --join abc123; ok test $rc = 1; has tetron
	ok grep -q "new invite" /tmp/out'

case_ "already installed: --join just joins" '
	run --join abc123; : >/tmp/actions.log
	run --join def456; ok test $rc = 0; ok grep -qx "stdin:def456" /tmp/actions.log'

case_ "--join is refused with --uninstall and --check" '
	run --join abc --uninstall; ok test $rc != 0; run --join abc --check; ok test $rc != 0
	run --hostname x; ok test $rc != 0'

echo "passed $pass, failed $fail"
[ "$fail" -eq 0 ]
