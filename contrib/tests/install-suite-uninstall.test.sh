#!/usr/bin/env bash
# Runs `install-tetron-suite.sh --uninstall` in throwaway Docker containers
# (PACKAGING-020). Nothing on the host is touched.
#
# Usage: contrib/tests/install-suite-uninstall.test.sh [path to script]
#
# Each case starts a fresh container, puts fake tetron programs in
# /usr/local/bin that log how they were called, plus identity and settings
# files, then runs the uninstaller and checks what is left.
set -uo pipefail

SRC="$(realpath "${1:-$(dirname "$0")/../install-tetron-suite.sh}")"
IMAGE="${IMAGE:-debian:trixie}"
command -v docker >/dev/null 2>&1 || { echo "docker is required" >&2; exit 1; }

FIX="$(mktemp -d)"
trap 'rm -rf "$FIX"' EXIT
cp "$SRC" "$FIX/script"

# Set up inside the container: fake programs, state files, helpers.
cat >"$FIX/setup.sh" <<'SETUP'
# The script requires curl to exist; uninstall must never call it.
printf '#!/bin/sh\necho "$@" >> /tmp/curl.log\nexit 1\n' >/usr/bin/curl
chmod +x /usr/bin/curl
: >/tmp/actions.log
fake() {
	cat >"/usr/local/bin/$1" <<'BIN'
#!/bin/sh
name=$(basename "$0")
echo "$name $*" >>/tmp/actions.log
[ -e "/tmp/fail-$name-$1" ] && exit 1
[ "$name $1" = "tetron status" ] && echo '{"networks":[{"network":"home"},{"network": "work"}]}'
exit 0
BIN
	chmod +x "/usr/local/bin/$1"
}
install_fakes() { for b in tetron tetron-webui tetron-tui tetron-hosts tetron-messageboard; do fake "$b"; done; }
state() {
	mkdir -p /etc/tetron /var/log/tetron /etc/tetron-hosts /root/.config/tetron-webui \
		/root/.local/share/tetron-messageboard /usr/share/tetron
	touch /etc/tetron/secret_key /root/.local/share/tetron-messageboard/messages /usr/share/tetron/tetron-invite-serve.py
	printf '127.0.0.1 localhost\n# BEGIN TETRON-HOSTS home\n10.88.0.2 a.home\n# END TETRON-HOSTS home\n10.0.0.1 keep\n' >/tmp/hosts
	mkdir -p /tmp/root/etc && cp /tmp/hosts /tmp/root/etc/hosts
}
ok() { "$@" || { echo "CHECK FAILED: $*"; exit 1; }; }
gone() { for p in "$@"; do ok test ! -e "$p"; done; }
there() { for p in "$@"; do ok test -e "$p"; done; }
run() { bash /fix/script --uninstall "$@" >/tmp/out 2>&1; rc=$?; cat /tmp/out; }
# Answers prompts on a real terminal (script(1) gives one).
run_tty() { printf "$1" | script -qec "bash /fix/script --uninstall" /tmp/out >/dev/null 2>&1; rc=$?; cat /tmp/out; }
SETUP

pass=0 fail=0
case_() {
	local name="$1" body="$2" out
	# TETRON_SUITE_ROOT keeps /etc/hosts (a Docker mount) out of it; the other
	# system paths are the container's own, reached through links.
	out="$(docker run --rm -v "$FIX:/fix:ro" "$IMAGE" bash -c "
		. /fix/setup.sh; state
		ln -s /etc/tetron /tmp/root/etc/tetron; ln -s /etc/tetron-hosts /tmp/root/etc/tetron-hosts
		mkdir -p /tmp/root/var/log; ln -s /var/log/tetron /tmp/root/var/log/tetron
		export TETRON_SUITE_ROOT=/tmp/root
		$body" 2>&1)"
	if [ $? -eq 0 ]; then
		echo "PASS $name"; pass=$((pass + 1))
	else
		echo "FAIL $name"; printf '%s\n' "$out" | sed 's/^/    /'; fail=$((fail + 1))
	fi
}

case_ "removes programs, keeps identity, cleans hosts" '
	install_fakes; run --yes; ok test $rc = 0
	gone /usr/local/bin/tetron /usr/local/bin/tetron-webui /usr/local/bin/tetron-tui /usr/local/bin/tetron-hosts /usr/local/bin/tetron-messageboard /usr/share/tetron/tetron-invite-serve.py
	there /etc/tetron/secret_key /root/.config/tetron-webui
	ok grep -qx "tetron uninstall" /tmp/actions.log
	ok grep -qx "tetron-messageboard uninstall --all" /tmp/actions.log
	ok grep -qx "tetron-hosts uninstall" /tmp/actions.log
	ok test "$(tail -1 /tmp/actions.log)" = "tetron uninstall"
	ok test ! -e /tmp/curl.log
	ok test "$(cat /tmp/root/etc/hosts)" = "$(printf "127.0.0.1 localhost\n10.0.0.1 keep")"
	there /tmp/root/etc/hosts.before-tetron-uninstall'

case_ "--purge leaves networks, deletes identity, keeps messages" '
	install_fakes; run --yes --purge; ok test $rc = 0
	ok grep -qx "tetron leave home" /tmp/actions.log
	ok grep -qx "tetron leave work" /tmp/actions.log
	gone /tmp/root/etc/tetron /tmp/root/var/log/tetron /root/.config/tetron-webui
	there /root/.local/share/tetron-messageboard/messages'

case_ "a failed leave keeps the identity" '
	install_fakes; touch /tmp/fail-tetron-leave; run --yes --purge; ok test $rc = 1
	there /etc/tetron/secret_key; gone /usr/local/bin/tetron'

case_ "no answer from the daemon keeps the identity" '
	install_fakes; touch /tmp/fail-tetron-status; run --yes --purge; ok test $rc = 1
	there /etc/tetron/secret_key'

case_ "a failed service removal keeps that program" '
	install_fakes; touch /tmp/fail-tetron-webui-uninstall; run --yes; ok test $rc = 1
	there /usr/local/bin/tetron-webui; gone /usr/local/bin/tetron'

case_ "no terminal and no --yes changes nothing" '
	install_fakes; bash /fix/script --uninstall </dev/null >/tmp/out 2>&1; ok test $? != 0
	there /usr/local/bin/tetron; ok test ! -s /tmp/actions.log'

case_ "--check only lists" '
	install_fakes; run --check; ok test $rc = 0
	there /usr/local/bin/tetron; ok test ! -s /tmp/actions.log
	ok grep -q "installed here:.*core" /tmp/out'

case_ "nothing installed" 'run --yes; ok test $rc = 0; ok grep -q "nothing to uninstall" /tmp/out'

case_ "selection options are refused" '
	install_fakes; run --install-tui; ok test $rc != 0; there /usr/local/bin/tetron
	bash /fix/script --purge >/tmp/out 2>&1; ok test $? != 0'

case_ "prompts: Enter twice uninstalls and keeps identity" '
	install_fakes; run_tty "\n\n"; ok test $rc = 0
	gone /usr/local/bin/tetron; there /etc/tetron/secret_key'

case_ "prompts: yes to the second question deletes identity" '
	install_fakes; run_tty "y\ny\n"; ok test $rc = 0
	gone /tmp/root/etc/tetron'

case_ "prompts: n changes nothing" '
	install_fakes; run_tty "n\n"; there /usr/local/bin/tetron; ok test ! -s /tmp/actions.log'

case_ "a .deb install is removed with apt-get" '
	mkdir -p /tmp/p/DEBIAN /tmp/p/usr/bin
	fake tetron; mv /usr/local/bin/tetron /tmp/p/usr/bin/
	printf "Package: tetron\nVersion: 1\nArchitecture: all\nMaintainer: t\nDescription: t\n" >/tmp/p/DEBIAN/control
	ok dpkg-deb --build /tmp/p /tmp/t.deb >/dev/null; ok dpkg -i /tmp/t.deb >/dev/null
	run --yes; ok test $rc = 0
	gone /usr/bin/tetron; ok test "$(dpkg-query -W -f="\${Status}" tetron 2>/dev/null | cut -d" " -f1)" != install'

case_ "macOS: its own paths, on the same script" '
	printf "#!/bin/sh\n[ \"\$1\" = -s ] && { echo Darwin; exit; }\n[ \"\$1\" = -m ] && { echo arm64; exit; }\necho Darwin\n" >/usr/local/sbin/uname; chmod +x /usr/local/sbin/uname
	install_fakes
	mkdir -p "/tmp/root/var/root/Library/Application Support/tetron" /usr/local/share/tetron
	touch /usr/local/share/tetron/tetron-invite-serve.py
	run --yes --purge; ok test $rc = 0
	gone "/tmp/root/var/root/Library/Application Support/tetron" /usr/local/share/tetron/tetron-invite-serve.py /usr/local/bin/tetron'

echo "passed $pass, failed $fail"
[ "$fail" -eq 0 ]
