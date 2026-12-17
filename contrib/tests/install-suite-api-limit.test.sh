#!/usr/bin/env bash
# release_json when GitHub's API refuses (PACKAGING-023). Extracts the shipped
# functions from install-tetron-suite.sh and runs them against a stub curl.
#
# Usage: contrib/tests/install-suite-api-limit.test.sh [path to script]
set -uo pipefail

SRC="${1:-$(dirname "$0")/../install-tetron-suite.sh}"
for fn in release_json release_json_from_web tag_from_json deb_asset_from_json; do
	eval "$(awk -v f="$fn" '$0 ~ "^"f"\\(\\) \\{" { p = 1 } p { print } p && /^}/ { exit }' "$SRC")"
done
log_info() { :; }

# What the stub serves: API, WEB and LIST set to 1 mean "answers".
curl() {
	local url="${*: -1}"
	case "$url" in
	https://api.github.com/*) [ "$API" = 1 ] && echo '{"tag_name": "v1.0.0"}' || return 22 ;;
	*/releases/latest) [ "$WEB" = 1 ] && printf 'https://github.com/o/r/releases/tag/v2.0.0' || return 22 ;;
	*/expanded_assets/v2.0.0)
		[ "$LIST" = 1 ] || return 22
		for f in r_2.0.0-1_amd64.deb r_2.0.0-1_amd64.deb.sha256 r-linux-x86_64; do
			echo "<a href=\"/o/r/releases/download/v2.0.0/$f\" rel=\"nofollow\">"
		done
		;;
	esac
}

pass=0 fail=0
check() {
	if [ "$2" = "$3" ]; then pass=$((pass + 1)); else echo "FAIL $1: got '$2', want '$3'"; fail=$((fail + 1)); fi
}
got() { release_json o/r | tag_from_json; }

API=1 WEB=1 LIST=1; check "API used when it answers" "$(got)" v1.0.0
API=0 WEB=1 LIST=1; check "tag from the web" "$(got)" v2.0.0
check "deb name from the asset list" "$(release_json o/r | deb_asset_from_json r amd64)" r_2.0.0-1_amd64.deb
API=0 WEB=1 LIST=0; check "tag without the asset list" "$(got)" v2.0.0
check "no deb without the asset list" "$(release_json o/r | deb_asset_from_json r amd64)" ""
API=0 WEB=0 LIST=0; release_json o/r >/dev/null; check "both fail" "$?" 1

echo "passed $pass, failed $fail"
[ "$fail" -eq 0 ]
