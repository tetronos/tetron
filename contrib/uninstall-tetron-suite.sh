#!/usr/bin/env bash
# uninstall.sh: remove tetron and its add-ons (PACKAGING-022).
#
#   curl -fsSL https://tetronos.github.io/tetron/uninstall.sh | bash
#
# All the work is in the suite installer: this fetches it and runs it with
# --uninstall, so there is one list of components to keep right. Options such
# as --purge or --yes go after `bash -s --`.
set -euo pipefail

# Everything is inside one function so a download cut short runs nothing.
main() {
	local script
	# Fetched whole before running, for the same reason.
	script="$(curl -fsSL https://tetronos.github.io/tetron/install.sh)"
	bash -c "$script" install.sh --uninstall "$@"
}
main "$@"
