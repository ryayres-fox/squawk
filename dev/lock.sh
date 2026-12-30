#!/usr/bin/env bash
# Write the lock files: every package a scanner from pipx or the test suite brings along,
# at one version, with the sha256 of each file. Needs uv and the internet.
#
#   dev/lock.sh             all of them
#   dev/lock.sh semgrep     one
#
# The scanners' versions come from the PINS table in install-tools.sh and the test tools'
# from dev/locks/*.in. Only ready-made packages are used (--no-build): one that is built
# on the spot brings build tools that no lock holds.
set -euo pipefail
cd "$(dirname "$0")/.."

lock() { # oldest Python, requirements file or -, lock file
  uv pip compile "$2" --quiet --universal --generate-hashes --no-build \
    --python-version "$1" --custom-compile-command "dev/lock.sh" --output-file "$3"
  echo "wrote $3"
}

wanted() { [ "$#" -eq 1 ] || [[ " ${*:2} " == *" $1 "* ]]; }

while read -r tool version; do
  wanted "$tool" "$@" || continue
  case "$tool" in
    zizmor|schemathesis) oldest=3.11 ;;      # neither installs on an older one
    *)                   oldest=3.10 ;;
  esac
  echo "$tool==$version" | lock "$oldest" - "squawk/locks/$tool.txt"
done < <(awk '$1 == "pipx" && NF == 3 {print $2, $3}' install-tools.sh)

for python in 3.11 3.9; do
  wanted "ci-$python" "$@" || continue
  lock "$python" "dev/locks/ci-$python.in" "dev/locks/ci-$python.txt"
done
