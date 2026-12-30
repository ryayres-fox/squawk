#!/usr/bin/env bash
#
# Squawk — install or update the scanner toolbench on Unix.
#
#   ./install-tools.sh            # install what is missing   (or: squawk.py --install)
#   ./install-tools.sh --update   # update everything present (or: squawk.py --update)
#   ./install-tools.sh --detect   # say what it would do here, change nothing
#
# Idempotent and best-effort in both modes: it skips anything already present on
# install, and a single tool that fails does NOT stop the rest — the same
# "absence is a gap, not a failure" stance the tool itself takes. Re-run
# `python3 squawk.py --doctor` afterwards to see what landed.
#
# Update mode exists because of a specific silent failure: **a stale
# vulnerability database reports fewer CVEs and still looks clean.** Scanner
# binaries age slowly; their vulnerability data ages daily. So the update path
# refreshes the databases as well as the tools, and --doctor reports how old
# each database is.
#
# Portability. The scanner set is the same everywhere; only the package manager
# differs, so distribution-specific knowledge is confined to one table and one
# dispatch function. Everything after that is shared. Supported: apt (Debian,
# Kali, Ubuntu), dnf and yum (Fedora, RHEL, Rocky, Alma), apk (Alpine), pacman
# (Arch), zypper (openSUSE) and brew (macOS).
#
# The heaviest tools need no package manager at all. syft, grype, trivy and the
# other release binaries come from their GitHub releases, and semgrep, bandit
# and checkov from pipx, each at the version pinned below, so on an
# unrecognised system most of the toolbench still lands.
#
# Privilege. It escalates only where a system install requires it, and works out
# how: nothing when already root, sudo when not. A container image running as
# root usually has no sudo at all, which used to make every privileged step fail
# with "sudo: command not found" — found by running this script in one.
#
# Read it before you run it. A security tool should not ask you to pipe an
# unread script into a shell.

set -uo pipefail

MODE=install
case "${1:-}" in
  --update) MODE=update ;;
  --detect) MODE=detect ;;
  "")       MODE=install ;;
  *) echo "usage: $0 [--update|--detect]"; exit 2 ;;
esac

have() { command -v "$1" >/dev/null 2>&1; }

# --- privilege -------------------------------------------------------------
# Root needs no escalation and often has no sudo; a normal user needs sudo and
# has no way to proceed without it. Stating which of the three applies beats
# discovering it one failed command at a time.
if [ "$(id -u)" -eq 0 ]; then
  SUDO=""
  PRIV="already root"
elif have sudo; then
  SUDO="sudo"
  PRIV="via sudo"
else
  SUDO=""
  PRIV="none"
fi

# --- package manager -------------------------------------------------------
# One table, one dispatch. PKG_* names differ per manager because the same tool
# is packaged under different names, and a missing entry means "this manager
# does not ship it" rather than "install a package called empty string".
PM=""
for candidate in apt-get dnf yum apk pacman zypper brew; do
  if have "$candidate"; then PM="$candidate"; break; fi
done

OSNAME="$(uname -s)"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  OSNAME="$(. /etc/os-release && printf '%s' "${PRETTY_NAME:-$NAME}")"
fi

pkg_name() { # logical-name -> package name for this manager, or empty
  case "$PM:$1" in
    apt-get:pipx)     echo pipx ;;
    apt-get:docker)   echo docker.io ;;
    apt-get:curl)     echo curl ;;
    apt-get:git)      echo git ;;
    apt-get:nmap)     echo nmap ;;
    apt-get:ca)       echo ca-certificates ;;
    dnf:pipx|yum:pipx)         echo pipx ;;
    dnf:docker|yum:docker)     echo docker ;;
    dnf:gh|yum:gh)             echo gh ;;
    dnf:curl|yum:curl)         echo curl ;;
    dnf:git|yum:git)           echo git ;;
    dnf:nmap|yum:nmap)         echo nmap ;;
    dnf:ca|yum:ca)             echo ca-certificates ;;
    apk:pipx)   echo pipx ;;
    apk:docker) echo docker ;;
    apk:gh)     echo github-cli ;;
    apk:curl)   echo curl ;;
    apk:git)    echo git ;;
    apk:nmap)   echo nmap ;;
    apk:ca)     echo ca-certificates ;;
    pacman:pipx)   echo python-pipx ;;
    pacman:docker) echo docker ;;
    pacman:gh)     echo github-cli ;;
    pacman:curl)   echo curl ;;
    pacman:git)    echo git ;;
    pacman:nmap)   echo nmap ;;
    pacman:ca)     echo ca-certificates ;;
    zypper:pipx)   echo python3-pipx ;;
    zypper:docker) echo docker ;;
    zypper:gh)     echo gh ;;
    zypper:curl)   echo curl ;;
    zypper:git)    echo git ;;
    zypper:nmap)   echo nmap ;;
    zypper:ca)     echo ca-certificates ;;
    brew:pipx)     echo pipx ;;
    brew:gh)       echo gh ;;
    brew:nmap)     echo nmap ;;
    brew:curl)     echo curl ;;
    brew:git)      echo git ;;
    *) echo "" ;;
  esac
}

pm_refresh() {
  case "$PM" in
    apt-get) $SUDO apt-get update -qq ;;
    dnf|yum) $SUDO "$PM" -q makecache ;;
    apk)     $SUDO apk update -q ;;
    pacman)  $SUDO pacman -Sy --noconfirm >/dev/null ;;
    zypper)  $SUDO zypper --non-interactive refresh >/dev/null ;;
    brew)    brew update >/dev/null ;;
    *) return 0 ;;
  esac
}

pm_install() { # package names
  [ "$#" -gt 0 ] || return 0
  case "$PM" in
    apt-get) $SUDO apt-get install -y "$@" ;;
    dnf|yum) $SUDO "$PM" install -y "$@" ;;
    apk)     $SUDO apk add --no-cache "$@" ;;
    pacman)  $SUDO pacman -S --noconfirm --needed "$@" ;;
    zypper)  $SUDO zypper --non-interactive install "$@" ;;
    brew)    brew install "$@" ;;
    *) return 1 ;;
  esac
}

pm_upgrade_all() {
  case "$PM" in
    apt-get) $SUDO apt-get full-upgrade -y ;;
    dnf|yum) $SUDO "$PM" upgrade -y ;;
    apk)     $SUDO apk upgrade ;;
    pacman)  $SUDO pacman -Su --noconfirm ;;
    zypper)  $SUDO zypper --non-interactive update ;;
    brew)    brew upgrade ;;
    *) return 1 ;;
  esac
}

# Count of pending upgrades, or "unknown". Reported rather than guessed: a
# number nobody measured is worse than saying it was not measured.
#
# Every branch ends in `|| true` and prints exactly one line. `grep -c` prints
# "0" AND exits 1 when nothing matches, so a caller writing
# `X="$(pm_pending || echo unknown)"` captured both, giving the literal value
# "0\nunknown" and the message "OS packages (0 unknown upgraded)". Seen in a
# container before it was seen by a user.
pm_pending() {
  case "$PM" in
    apt-get) apt-get -s full-upgrade 2>/dev/null | grep -c '^Inst ' || true ;;
    dnf|yum) "$PM" -q check-update 2>/dev/null | grep -c '^[a-zA-Z0-9]' || true ;;
    apk)     apk version -l '<' 2>/dev/null | tail -n +2 | grep -c . || true ;;
    pacman)  pacman -Qu 2>/dev/null | grep -c . || true ;;
    zypper)  zypper --non-interactive list-updates 2>/dev/null | grep -c '^v ' || true ;;
    brew)    brew outdated 2>/dev/null | grep -c . || true ;;
    *) echo unknown ;;
  esac
}
ok()   { printf '  \033[32mok\033[0m   %s\n' "$*"; }
add()  { printf '  \033[36m..\033[0m   %s\n' "$*"; }
bad()  { printf '  \033[31m!!\033[0m   %s\n' "$*"; FAILURES=$((FAILURES+1)); }

FAILURES=0

# Facts for the caller's record. squawk.py passes SQUAWK_INSTALL_FACTS and reads
# this back into install.json. Only the shell knows what it downloaded and from
# where, so only the shell can report it.
fact() {
  [ -n "${SQUAWK_INSTALL_FACTS:-}" ] || return 0
  printf '%s\n' "$1" >> "$SQUAWK_INSTALL_FACTS" 2>/dev/null || true
}

# Version of a tool, one line, or "-" when it is not installed. Printed rather
# than discarded: "ok syft" does not tell you which syft.
ver() {
  have "$1" || { printf -- '-'; return; }
  # nuclei prints its version as a coloured log line ("[INF] Nuclei Engine
  # Version: v3.11.1"): the colour codes and the level tag are not the version.
  # tr and a plain sed pattern, so this reads the same on BSD sed.
  { "$1" "${2:---version}" 2>&1 || true; } | head -1 | tr -d '\r\033' \
    | sed -e 's/\[[0-9;]*m//g' -e 's/^\[INF\] //'
}

# Report a tool with its version, so the terminal shows what actually landed.
okv() { ok "$(printf '%-9s %s' "$1" "$(ver "$1" "${2:---version}")")"; }

export PATH="$HOME/.local/bin:$PATH"   # pipx installs here

# The command that runs the Squawk this belongs to. Squawk passes its own,
# because a zipapp has no squawk.py beside this script; run by hand from a
# checkout, it is the squawk.py beside it, by its full path. "python3
# squawk.py --doctor" was printed either way (found 2026-12-20).
NEXT="${SQUAWK_DOCTOR_COMMAND:-python3 \"$(cd "$(dirname "$0")" && pwd)/squawk.py\" --doctor}"

# What each scanner from pipx brings along, by name, version and sha256.
LOCKS="$(cd "$(dirname "$0")" && pwd)/squawk/locks"

# --- pins -------------------------------------------------------------------
# The toolbench Squawk is tested with. Nothing here fetches "latest": a
# release or a script on a vendor's main branch changes under you, so two
# installs a week apart ran different code, and the vendor install scripts
# ran as root. Each release row names the version and the sha256 of the
# asset for one platform, copied from that release's checksums file; the
# download is checked against this line, not against a file from the same
# server, and refused on a mismatch. A pipx row pins the tool, and its file in
# squawk/locks/ every package it brings along, each with its sha256
# (dev/lock.sh writes them). The image row is the ZAP image by digest, which
# `squawk/stages.py` runs (a test holds the two equal).
#
# Moving a pin is a reviewed change to these lines and those files: CONTRIBUTING.md says how.
#
# Columns: release  tool repo version platform sha256 asset member
#          pipx     tool version
#          image    name reference
PINS='
release gitleaks    gitleaks/gitleaks          8.30.1  linux-x86_64 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb gitleaks_8.30.1_linux_x64.tar.gz       gitleaks
release gitleaks    gitleaks/gitleaks          8.30.1  linux-arm64  e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 gitleaks_8.30.1_linux_arm64.tar.gz     gitleaks
release gitleaks    gitleaks/gitleaks          8.30.1  macos-x86_64 dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709 gitleaks_8.30.1_darwin_x64.tar.gz      gitleaks
release gitleaks    gitleaks/gitleaks          8.30.1  macos-arm64  b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5 gitleaks_8.30.1_darwin_arm64.tar.gz    gitleaks
release syft        anchore/syft               1.58.0  linux-x86_64 8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8 syft_1.58.0_linux_amd64.tar.gz         syft
release syft        anchore/syft               1.58.0  linux-arm64  3d9c44f7ce58599d3bd81461dfec1db79d0df5590485376831b079896448b1e2 syft_1.58.0_linux_arm64.tar.gz         syft
release syft        anchore/syft               1.58.0  macos-x86_64 2c9a9b71cc4437e3cf32a4f1ff05867cb4afc8a8f7fa93ee1dc4dcd6de632cc4 syft_1.58.0_darwin_amd64.tar.gz        syft
release syft        anchore/syft               1.58.0  macos-arm64  24818be31c9473ad791e80802412e0942da8a2747facb53432b0c3053a699053 syft_1.58.0_darwin_arm64.tar.gz        syft
release grype       anchore/grype              0.124.0 linux-x86_64 eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe grype_0.124.0_linux_amd64.tar.gz       grype
release grype       anchore/grype              0.124.0 linux-arm64  aa47fcf12b17facbb55c7d620ce2eb819e2bc4a2fd3f1b5a67c416532cb5f145 grype_0.124.0_linux_arm64.tar.gz       grype
release grype       anchore/grype              0.124.0 macos-x86_64 99d9e657523dd7299c7ec382ce1ee42749bbd8a1dce9f04dc4fcd4d35b83422e grype_0.124.0_darwin_amd64.tar.gz      grype
release grype       anchore/grype              0.124.0 macos-arm64  0b7a3ebc5060c8b5d45c3f888c8d51c7d07b722326618c4bd3b1cfcffc5ed2e8 grype_0.124.0_darwin_arm64.tar.gz      grype
release trivy       aquasecurity/trivy         0.77.0  linux-x86_64 c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 trivy_0.77.0_Linux-64bit.tar.gz        trivy
release trivy       aquasecurity/trivy         0.77.0  linux-arm64  fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595 trivy_0.77.0_Linux-ARM64.tar.gz        trivy
release trivy       aquasecurity/trivy         0.77.0  macos-x86_64 80418b41b3371b2013a28d438f6051e0d430ba6619a71efb4bcb423b367fdfd7 trivy_0.77.0_macOS-64bit.tar.gz        trivy
release trivy       aquasecurity/trivy         0.77.0  macos-arm64  83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5 trivy_0.77.0_macOS-ARM64.tar.gz        trivy
release trufflehog  trufflesecurity/trufflehog 3.100.1 linux-x86_64 b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69 trufflehog_3.100.1_linux_amd64.tar.gz  trufflehog
release trufflehog  trufflesecurity/trufflehog 3.100.1 linux-arm64  017b4f2124199c164579caff85c07839be1c79f6e5908b0f1dd3bccc775c6452 trufflehog_3.100.1_linux_arm64.tar.gz  trufflehog
release trufflehog  trufflesecurity/trufflehog 3.100.1 macos-x86_64 928cb350c72861077e1e05cca1570513418c54ad22a4fd61141f9fc97634c62f trufflehog_3.100.1_darwin_amd64.tar.gz trufflehog
release trufflehog  trufflesecurity/trufflehog 3.100.1 macos-arm64  baf7600403c029adcaabbc7efd262c5e26b7c654fb88d7334eb56682aaa2f000 trufflehog_3.100.1_darwin_arm64.tar.gz trufflehog
release hadolint    hadolint/hadolint          2.15.1  linux-x86_64 c7187db94eeeeca956519a6af171adc31453941a1e777961f6e680f697c8c507 hadolint-linux-x86_64                  -
release hadolint    hadolint/hadolint          2.15.1  linux-arm64  f6198ef8090f404dbb771abfee086eb8c48ac177f30da7fd3510aca35b344b5d hadolint-linux-arm64                   -
release hadolint    hadolint/hadolint          2.15.1  macos-x86_64 ffe9bb18b23d5ed1eae50237aecdbb523d016e96da0bd4e7aa432040acfc3fde hadolint-macos-x86_64                  -
release hadolint    hadolint/hadolint          2.15.1  macos-arm64  5c09f3213f8e40406abe048233d985eebef336d4a6a20021be47fadb6cf480a2 hadolint-macos-arm64                   -
release osv-scanner google/osv-scanner         2.7.0   linux-x86_64 160c6253e2922e9e0a6a9771c5c4c40a4b3c6090b34a3cdd5e80c96cc2e4218b osv-scanner_linux_amd64                -
release osv-scanner google/osv-scanner         2.7.0   linux-arm64  4061ef4c021ed3c47f203b818f337e351336cc5cd67c0274fc36bd1dfc728dd7 osv-scanner_linux_arm64                -
release osv-scanner google/osv-scanner         2.7.0   macos-x86_64 e82c5df7ab0a42dff29a1cd0660711447b56b4c0483ff66ad8634df10fd81a45 osv-scanner_darwin_amd64               -
release osv-scanner google/osv-scanner         2.7.0   macos-arm64  d4926ef8da134332543be276dff157e4c170f99ad91fc48e89448a8816bdf70b osv-scanner_darwin_arm64               -
release dockle      goodwithtech/dockle        0.4.15  linux-x86_64 8bfc9183d1d3d67800edb45bea4bb63ddf1d28bec5f89944075a07007d79caad dockle_0.4.15_Linux-64bit.tar.gz       dockle
release dockle      goodwithtech/dockle        0.4.15  linux-arm64  14c2fbcd675afaa0f1717e97ab71eee178dabdef676066189f49bad0f53b8762 dockle_0.4.15_Linux-ARM64.tar.gz       dockle
release dockle      goodwithtech/dockle        0.4.15  macos-x86_64 e6b68aca0e7776d857d7f5f226c6dae9b74d8905376636ac4ad93355ec84892d dockle_0.4.15_macOS-64bit.tar.gz       dockle
release dockle      goodwithtech/dockle        0.4.15  macos-arm64  dc6120234cd74a40fedba84290f6b5c397c8f09c645063a3b59dce8283056847 dockle_0.4.15_macOS-ARM64.tar.gz       dockle
release nuclei      projectdiscovery/nuclei    3.11.1  linux-x86_64 ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6 nuclei_3.11.1_linux_amd64.zip          nuclei
release nuclei      projectdiscovery/nuclei    3.11.1  linux-arm64  8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07 nuclei_3.11.1_linux_arm64.zip          nuclei
release nuclei      projectdiscovery/nuclei    3.11.1  macos-x86_64 75c47ce11e9dbd4288a1c895ed85e3c4df9f4acb8237d6d178da6dccd1628f2a nuclei_3.11.1_macOS_amd64.zip          nuclei
release nuclei      projectdiscovery/nuclei    3.11.1  macos-arm64  7d7e291addd1fc29a9bf8d089afe878a9799b20229cbea2fb1693fc40fd4c5f0 nuclei_3.11.1_macOS_arm64.zip          nuclei
pipx    semgrep      1.189.0
pipx    bandit       1.9.4
pipx    checkov      3.4.15
pipx    zizmor       1.31.1
pipx    schemathesis 4.36.3
pip     pip          26.3.1
key     gh           6084d5d7bd8e288441e0e94fc6275570895da18e6751f70f057485dc2d1a811b
image   zap          ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c
'
RELEASE_TOOLS="gitleaks syft grype trivy trufflehog hadolint osv-scanner dockle nuclei"
PIPX_TOOLS="semgrep bandit checkov zizmor schemathesis"

REL_OS=""; REL_ARCH=""
case "$(uname -s)" in Linux) REL_OS=linux ;; Darwin) REL_OS=macos ;; esac
case "$(uname -m)" in x86_64|amd64) REL_ARCH=x86_64 ;; aarch64|arm64) REL_ARCH=arm64 ;; esac
if [ "$PRIV" = none ]; then REL_DIR="$HOME/.local/bin"; else REL_DIR=/usr/local/bin; fi

pin_release() { # tool platform -> "repo version sha256 asset member", or nothing
  printf '%s\n' "$PINS" | awk -v t="$1" -v p="$2" \
    '$1 == "release" && $2 == t && $5 == p {print $3, $4, $6, $7, $8; exit}'
}

pin_version() { # tool -> its pinned version, release or pipx, or the sha256 of a key
  printf '%s\n' "$PINS" | awk -v t="$1" \
    '$1 == "release" && $2 == t {print $4; exit} $1 ~ /^(pipx|pip|key)$/ && $2 == t {print $3; exit}'
}

pin_image() { # name -> the image reference, by digest
  printf '%s\n' "$PINS" | awk -v t="$1" '$1 == "image" && $2 == t {print $3; exit}'
}

ver_arg() { case "$1" in gitleaks|syft|grype) echo version ;; *) echo --version ;; esac; }

# Only the first line with a version in it is the tool's own. The next can be a library's.
at_pin() { # tool version: does the installed tool report this version?
  local v="${2//./\\.}"
  "$1" "$(ver_arg "$1")" 2>&1 | grep -E '[0-9]+\.[0-9]+' | head -1 \
    | grep -Eq "(^|[^0-9.])v?$v([^0-9.]|\$)"
}

sha256_of() {
  if have sha256sum; then sha256sum "$1" | awk '{print $1}'
  elif have shasum; then shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# A version is what a program says of itself. So each install from here is noted down: the
# file a scan runs, its sha256, and what it was made from (the sha256 of the release in the
# table, or of the lock file). A tool that does not match its note is installed again.
INSTALLED="${XDG_STATE_HOME:-$HOME/.local/state}/squawk/installed.txt"

is_checked() { # tool source: is the copy a scan runs the one installed from this source?
  local path
  path="$(command -v "$1")" && [ -r "$INSTALLED" ] \
    && grep -qxF "$1 $(sha256_of "$path") $2 $path" "$INSTALLED"
}

note_install() { # tool source file: write it down, in place of an older note
  local new
  mkdir -p "$(dirname "$INSTALLED")" && new="$(mktemp "$INSTALLED.XXXXXX")" || return 1
  { [ -r "$INSTALLED" ] && grep -v "^$1 " "$INSTALLED"
    echo "$1 $(sha256_of "$3") $2 $3"; } > "$new"
  mv "$new" "$INSTALLED"
}

# A tool at its pinned version. True when it is to be left alone: it is the copy that was
# installed from here, or this is no update.
leave_alone() { # tool version source
  at_pin "$1" "$2" || return 1
  if is_checked "$1" "$3"; then okv "$1" "$(ver_arg "$1")"; return 0; fi
  if [ "$MODE" = update ]; then
    add "$1: $2 is here, and nothing shows it came from a checked download. Installing it again"
    return 1
  fi
  okv "$1" "$(ver_arg "$1")"
  add "$1: nothing shows this copy came from a checked download; --update installs it again"
  fact "{\"kind\":\"pin\",\"tool\":\"$1\",\"pinned\":\"$2\",\"at_pin\":true,\"checked\":false}"
}

# Called after an install that worked. A scan runs the first copy on PATH, and an
# older one ahead of the new one left the update saying ok while every scan ran
# the old version. Leaving the older file alone is right: it may be somebody's.
runs_at_pin() { # tool version source folder: ok, or name the copy that is in the way
  if at_pin "$1" "$2" && [ "$(command -v "$1")" -ef "$4/$1" ]; then
    note_install "$1" "$3" "$(command -v "$1")" \
      || add "$1: could not write $INSTALLED, so the next update installs it again"
    okv "$1" "$(ver_arg "$1")"; return 0
  fi
  fact "{\"kind\":\"pin\",\"tool\":\"$1\",\"pinned\":\"$2\",\"at_pin\":false}"
  bad "$1 — $2 is installed in $4, and a scan still runs $(command -v "$1" || echo 'no copy at all: it is not on PATH'). Remove that copy, or put the new one first on PATH"
  return 1
}

case "$MODE" in
  install) echo "Squawk — installing the scanner toolbench" ;;
  update)  echo "Squawk — updating the toolbench, its databases and its images" ;;
  detect)  echo "Squawk — reporting what an install would do here (changing nothing)" ;;
esac
echo "  system     $OSNAME ($(uname -m))"
echo "  packages   ${PM:-none recognised}"
echo "  privilege  $PRIV"
fact "{\"kind\":\"system\",\"os\":\"$OSNAME\",\"arch\":\"$(uname -m)\",\"pm\":\"${PM:-none}\",\"privilege\":\"$PRIV\"}"
echo

if [ "$MODE" = detect ]; then
  # Reports and exits. Worth having on its own: the answer to "what will this
  # do on my machine" should not require running it on your machine.
  echo "Would use:"
  for logical in curl git pipx docker gh nmap; do
    pkg="$(pkg_name "$logical")"
    if have "$logical"; then
      printf '  %-9s present   %s\n' "$logical" "$(ver "$logical")"
    elif [ -n "$pkg" ]; then
      printf '  %-9s install   %s package "%s"\n' "$logical" "$PM" "$pkg"
    else
      printf '  %-9s no route  no %s package known\n' "$logical" "${PM:-manager}"
    fi
  done
  for logical in $RELEASE_TOOLS; do
    if have "$logical" && at_pin "$logical" "$(pin_version "$logical")"; then
      note=""
      is_checked "$logical" "$(pin_release "$logical" "$REL_OS-$REL_ARCH" | cut -d' ' -f3)" \
        || note=", with no note of a checked download: --update installs it again"
      printf '  %-12s present   at the pin, %s%s\n' "$logical" "$(pin_version "$logical")" "$note"
    elif have "$logical"; then
      printf '  %-12s present   not at the pin, %s: --update moves it\n' "$logical" \
        "$(pin_version "$logical")"
    elif [ -n "$(pin_release "$logical" "$REL_OS-$REL_ARCH")" ]; then
      printf '  %-12s install   release %s over https, sha256 pinned here\n' \
        "$logical" "$(pin_version "$logical")"
    else
      printf '  %-12s no route  no pinned release for %s %s\n' "$logical" "$(uname -s)" "$(uname -m)"
    fi
  done
  for logical in $PIPX_TOOLS; do
    if have "$logical" && at_pin "$logical" "$(pin_version "$logical")"; then
      note=""
      is_checked "$logical" "$(sha256_of "$LOCKS/$logical.txt" 2>/dev/null)" \
        || note=", with no note of a checked download: --update installs it again"
      printf '  %-12s present   at the pin, %s%s\n' "$logical" "$(pin_version "$logical")" "$note"
    elif have "$logical"; then
      printf '  %-12s present   not at the pin, %s: --update moves it\n' "$logical" \
        "$(pin_version "$logical")"
    else
      printf '  %-12s install   pipx %s, into $HOME, no privilege needed\n' \
        "$logical" "$(pin_version "$logical")"
    fi
  done
  echo
  if ! have python3; then
    bad "python3 is missing — Squawk itself will not run here"
  else
    ok "python3    $(python3 -V 2>&1)"
  fi
  [ "$FAILURES" -gt 0 ] && exit 1
  exit 0
fi

if [ -z "$PM" ]; then
  bad "no supported package manager found (apt, dnf, yum, apk, pacman, zypper, brew)"
  echo "     Continuing anyway. pipx and the release downloads do not need one,"
  echo "     so most of the toolbench can still land."
elif [ "$PRIV" = none ] && [ "$PM" != brew ]; then
  bad "not root and sudo is not installed — system packages cannot be installed"
  echo "     Continuing anyway: pipx tools install into \$HOME and need no"
  echo "     privilege. Anything needing the package manager will be skipped."
fi

# --- prerequisites ----------------------------------------------------------
# curl is not optional here: every vendor installer is fetched with it, and its
# absence used to surface as three separate "installer failed" lines rather
# than one "curl is missing". Found by running this script on a minimal image.
for prereq in curl git; do
  have "$prereq" && continue
  pkg="$(pkg_name "$prereq")"
  if [ -n "$pkg" ] && [ "$PRIV" != none ]; then
    add "$prereq is missing — installing $pkg first"
    pm_refresh >/dev/null 2>&1 || true
    pm_install "$pkg" >/dev/null 2>&1 || bad "could not install $prereq"
  else
    bad "$prereq is missing and cannot be installed here"
  fi
done
if ! have curl; then
  bad "curl is unavailable — syft, grype and trivy cannot be fetched"
fi
echo

# --- OS packages ------------------------------------------------------------
if [ -z "$PM" ] || { [ "$PRIV" = none ] && [ "$PM" != brew ]; }; then
  add "skipping system packages — no usable package manager or no privilege"
elif [ "$MODE" = update ]; then
  add "$PM: updating the OS and its packages"
  pm_refresh >/dev/null 2>&1 || bad "$PM refresh failed"
  PENDING="$(pm_pending 2>/dev/null | head -1)"
  [ -n "$PENDING" ] || PENDING=unknown
  add "$PM: $PENDING package(s) to upgrade"
  fact "{\"kind\":\"packages\",\"pm\":\"$PM\",\"pending_upgrades\":\"${PENDING:-unknown}\"}"
  # The upgrade list is named where the manager can name it. "47 packages were
  # upgraded" is not an answer to "what changed on this machine".
  if [ "$PM" = apt-get ]; then
    apt-get -s full-upgrade 2>/dev/null | awk '/^Inst /{print $2}' | while read -r pkg; do
      fact "{\"kind\":\"package-upgrade\",\"package\":\"$pkg\"}"
    done
  fi
  # An upgrade that failed must not be followed by a line saying it worked.
  # This printed "!! apt-get upgrade failed" and then "ok OS packages (47
  # upgraded)" on the same screen, which is the exact failure this tool exists
  # to refuse: a step that did not run looking like one that did. It also ran
  # autoremove afterwards, which is a package operation on a database the
  # manager has just said is in a bad state.
  if pm_upgrade_all; then
    [ "$PM" = apt-get ] && $SUDO apt-get autoremove -y >/dev/null 2>&1
    # What is pending AFTER the upgrade is the measurement. The number before
    # it is what we hoped to do, and reporting a hope as a result is how "47
    # upgraded" gets printed when none were.
    REMAIN="$(pm_pending 2>/dev/null | head -1)"
    [ -n "$REMAIN" ] || REMAIN=unknown
    if [ "$REMAIN" = 0 ]; then
      ok "OS packages — $PENDING upgraded, none pending"
    else
      ok "OS packages — was $PENDING pending, now $REMAIN"
    fi
    fact "{\"kind\":\"packages_after\",\"pm\":\"$PM\",\"pending_upgrades\":\"$REMAIN\"}"
    if [ -f /var/run/reboot-required ]; then
      add "a reboot is required to finish this upgrade"
      fact '{"kind":"reboot_required","value":true}'
    fi
  else
    bad "$PM upgrade failed — no OS package was upgraded"
    fact "{\"kind\":\"packages_after\",\"pm\":\"$PM\",\"ok\":false}"
    # A failure with no fix line is a complaint. Name the two states that
    # actually cause this and the command that clears each, so the next step is
    # on screen rather than in a search engine.
    if [ "$PM" = apt-get ]; then
      if $SUDO dpkg --audit 2>/dev/null | grep -q . \
         || [ -f /var/lib/dpkg/updates/0000 ]; then
        add "dpkg was interrupted. Clear it, then run this again:"
        add "    sudo dpkg --configure -a"
      fi
      if $SUDO fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1; then
        add "another package manager holds the dpkg lock. Wait for it, then run this again."
      fi
      add "the scanners below are still updated; only the OS packages were skipped"
    fi
  fi
else
  WANT=()
  for logical in pipx docker nmap; do
    case "$logical" in
      pipx)     have pipx     && continue ;;
      docker)   have docker   && continue ;;
      nmap)     have nmap     && continue ;;
    esac
    pkg="$(pkg_name "$logical")"
    if [ -n "$pkg" ]; then
      WANT+=("$pkg")
    else
      # Named rather than skipped in silence. A tool with no package on some
      # managers, and "we did not try" is a different statement from "it failed".
      add "$logical: no $PM package known — install it by hand if you need it"
    fi
  done
  if [ "${#WANT[@]}" -gt 0 ]; then
    add "$PM: ${WANT[*]}"
    pm_refresh >/dev/null 2>&1 || bad "$PM refresh failed"
    pm_install "${WANT[@]}" || bad "$PM install failed for: ${WANT[*]}"
  fi
fi
have pipx && pipx ensurepath >/dev/null 2>&1 || true

# gh only powers GitHub-issue baselines; no scan service needs it, so a failure
# here is a gap rather than a problem. Most managers ship it; apt does not, and
# needs GitHub's own repository added first.
if have gh; then
  okv gh
elif [ "$PRIV" = none ] && [ "$PM" != brew ]; then
  add "gh: skipped, needs privilege (optional; only used for baselines)"
elif [ "$PM" = apt-get ]; then
  add "gh: adding the GitHub CLI apt repo"
  # Its key is trusted from here on, so it has to be the pinned one.
  GHKEY="$(mktemp)"
  curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg -o "$GHKEY"
  if [ "$(sha256_of "$GHKEY")" != "$(pin_version gh)" ]; then
    rm -f "$GHKEY"
    bad "gh — GitHub's signing key could not be fetched or is not the pinned one; nothing was added (optional; only used for baselines)"
  else
    $SUDO install -D -m 0644 "$GHKEY" /etc/apt/keyrings/githubcli-archive-keyring.gpg
    rm -f "$GHKEY"
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" \
      | $SUDO tee /etc/apt/sources.list.d/github-cli.list >/dev/null
    pm_refresh >/dev/null 2>&1 && pm_install gh >/dev/null 2>&1 \
      && okv gh || bad "gh — repo add or install failed (optional; only used for baselines)"
  fi
else
  ghpkg="$(pkg_name gh)"
  if [ -n "$ghpkg" ]; then
    add "$PM: $ghpkg"
    pm_install "$ghpkg" >/dev/null 2>&1 && okv gh \
      || bad "gh — install failed (optional; only used for baselines)"
  else
    add "gh: no $PM package known (optional; only used for baselines)"
  fi
fi

# --- Python scanners via pipx, pinned ---------------------------------------
# Each at its pinned version. Update moves a tool that is off its pin to it,
# and touches nothing else: it used to run `pipx upgrade-all`, which took
# every pipx tool on the machine to whatever was newest that day.
#
# pip takes the lock as a constraint file: a package that is not in it, or whose
# file does not have the sha256 it names, stops the install. uv, which newer
# pipx versions use, has to be told so in its environment. Packages that would
# be built here are refused, since no lock holds the tools that build them.
pipx_pinned() { # tool
  local want lock said why copy bin
  want="$(pin_version "$1")"
  lock="$LOCKS/$1.txt"
  if have "$1"; then
    if leave_alone "$1" "$want" "$(sha256_of "$lock" 2>/dev/null)"; then return 0; fi
    if [ "$MODE" = install ]; then
      add "$1: $(ver "$1") is not the pinned $want; --update moves it to the pin"
      fact "{\"kind\":\"pin\",\"tool\":\"$1\",\"pinned\":\"$want\",\"at_pin\":false}"
      return 0
    fi
  elif [ "$MODE" = update ]; then
    return 0                       # update does not add new tools
  fi
  if ! have pipx; then bad "$1 — pipx is not installed"; return 1; fi
  if [ ! -r "$lock" ]; then bad "$1 — its lock file is missing: $lock"; return 1; fi
  add "pipx: $1==$want, each package held to its sha256"
  # A copy, because pipx 1.7.1 cannot take a path in quotes, and this checkout
  # may stand in a folder with a space in its name.
  copy="$(mktemp -d)" && cp "$lock" "$copy/lock.txt" \
    || { bad "$1 — its lock file could not be copied"; return 1; }
  # pipx updates a pip of its own first, with the same options, and no lock has
  # pip in it. Versions without this command do not need it. An older pip cannot
  # check the sha256 of the new one, so it is held to its version.
  echo "pip==$(pin_version pip)" > "$copy/pip.txt"
  pipx upgrade-shared --pip-args="--constraint $copy/pip.txt" >/dev/null 2>&1 || true
  if said="$(PIP_ONLY_BINARY=:all: UV_NO_BUILD=1 UV_REQUIRE_HASHES=1 pipx install --force \
             "$1==$want" --pip-args="--constraint $copy/lock.txt" 2>&1)"; then
    rm -r "$copy"
    fact "{\"kind\":\"pipx\",\"tool\":\"$1\",\"version\":\"$want\",\"ok\":true}"
    bin="$(pipx environment --value PIPX_BIN_DIR 2>/dev/null)"
    runs_at_pin "$1" "$want" "$(sha256_of "$lock")" "${bin:-$HOME/.local/bin}"; return
  fi
  rm -r "$copy"
  fact "{\"kind\":\"pipx\",\"tool\":\"$1\",\"version\":\"$want\",\"ok\":false}"
  case "$said" in
    *"DO NOT MATCH THE HASHES"*|*"Hash mismatch"*)
      why="refused: a package does not have the sha256 that $lock names" ;;
    *"Hashes are required"*)
      why="its pip is older than 26.1 and cannot check a lock. Run: pipx upgrade-shared" ;;
    *) why="$(printf '%s\n' "$said" | grep -iE 'error|no matching|requires' | head -2 | tr '\n' ' ')" ;;
  esac
  bad "$1 — pipx install $1==$want failed. ${why:-pipx gave no reason}"
  return 1
}

for tool in $PIPX_TOOLS; do pipx_pinned "$tool"; done

# --- Release binaries, pinned -----------------------------------------------
# Each comes from its GitHub release at the pinned version, and the asset is
# checked against the sha256 in the pin table before anything is installed:
# into /usr/local/bin with privilege, into ~/.local/bin without (already on
# PATH above). syft, grype, trivy and trufflehog used to come from install
# scripts on each vendor's main branch, run as root; hadolint, osv-scanner,
# dockle and nuclei from `latest`, checked against a checksum file from the
# same server, which proves the download is whole, not that it is the
# release this script was tested with.
install_release() { # name  url  sha256  [member in the archive, or -]
  local tmp got bytes xdir src asset member
  asset="${2##*/}"; member="${4:--}"
  add "release: $1"
  tmp="$(mktemp)" || { bad "$1 — could not create a temp file"; return 1; }
  if ! curl -sSfL "$2" -o "$tmp"; then
    bad "$1 — download failed from $2"
    fact "{\"kind\":\"download\",\"tool\":\"$1\",\"url\":\"$2\",\"ok\":false}"
    rm -f "$tmp"; return 1
  fi
  got="$(sha256_of "$tmp")"
  bytes="$(wc -c < "$tmp" | tr -d ' ')"
  if [ -z "$got" ] || [ "$got" != "$3" ]; then
    bad "$1 — sha256 ${got:-unknown} is not the pinned $3; not installed"
    fact "{\"kind\":\"download\",\"tool\":\"$1\",\"url\":\"$2\",\"sha256\":\"${got:-unknown}\",\"pinned\":\"$3\",\"ok\":false}"
    rm -f "$tmp"; return 1
  fi
  fact "{\"kind\":\"download\",\"tool\":\"$1\",\"url\":\"$2\",\"sha256\":\"$got\",\"bytes\":${bytes:-0},\"ok\":true}"
  add "$1: fetched $bytes bytes, sha256 ${got:0:16}... matches the pin"
  src="$tmp"; xdir=""
  if [ "$member" != - ]; then
    # The sha256 covers the archive; the binary is taken out of it after.
    xdir="$(mktemp -d)" || { bad "$1 — could not create a temp directory"; rm -f "$tmp"; return 1; }
    # Only the named member is taken out, from a tar.gz or a zip (nuclei
    # ships zips); a member that is not there installs nothing.
    case "$asset" in
      *.zip)
        if ! have unzip; then
          bad "$1 — unzip is needed to unpack $asset; install unzip and re-run"
          rm -rf "$tmp" "$xdir"; return 1
        fi
        if ! unzip -q -o "$tmp" "$member" -d "$xdir" >/dev/null 2>&1 || [ ! -f "$xdir/$member" ]; then
          bad "$1 — $member is not in the archive"
          rm -rf "$tmp" "$xdir"; return 1
        fi ;;
      *)
        if ! tar -xzf "$tmp" -C "$xdir" "$member"; then
          bad "$1 — $member is not in the archive"
          rm -rf "$tmp" "$xdir"; return 1
        fi ;;
    esac
    src="$xdir/$member"
  fi
  if [ "$PRIV" = none ]; then mkdir -p "$REL_DIR"; fi
  if $SUDO install -m 0755 "$src" "$REL_DIR/$1"; then
    rm -rf "$tmp" ${xdir:+"$xdir"}; return 0
  fi
  bad "$1 — could not install into $REL_DIR"
  rm -rf "$tmp" ${xdir:+"$xdir"}; return 1
}

install_pinned() { # tool: install or move it to its pin, as MODE says
  local want row repo version sha asset member
  want="$(pin_version "$1")"
  row="$(pin_release "$1" "$REL_OS-$REL_ARCH")"
  read -r repo version sha asset member <<PINROW
$row
PINROW
  if have "$1"; then
    # With no release for this platform there is nothing to hold a copy to.
    if [ -z "$row" ] && at_pin "$1" "$want"; then okv "$1" "$(ver_arg "$1")"; return 0; fi
    if [ -n "$row" ] && leave_alone "$1" "$want" "$sha"; then return 0; fi
    if [ "$MODE" = install ]; then
      add "$1: $(ver "$1" "$(ver_arg "$1")") is not the pinned $want; --update moves it to the pin"
      fact "{\"kind\":\"pin\",\"tool\":\"$1\",\"pinned\":\"$want\",\"at_pin\":false}"
      return 0
    fi
  elif [ "$MODE" = update ]; then
    return 0                       # update does not add new tools
  fi
  if [ -z "$row" ]; then
    add "$1: no pinned release for $(uname -s) $(uname -m) — install $want by hand"
    return 0
  fi
  install_release "$1" "https://github.com/$repo/releases/download/v$version/$asset" \
    "$sha" "$member" && runs_at_pin "$1" "$want" "$sha" "$REL_DIR"
}

for tool in $RELEASE_TOOLS; do install_pinned "$tool"; done

# nuclei's templates are data, like the vulnerability databases below: they
# move with every install and update, and Squawk's cveprobe runs nuclei with
# -duc (no update check mid-run), so they are fetched here.
if have nuclei; then
  add "nuclei: fetching its templates"
  if nuclei -update-templates -silent >/dev/null 2>&1; then
    ok "nuclei templates"; fact '{"kind":"templates","tool":"nuclei","ok":true}'
  else
    bad "nuclei templates not fetched (network or rate limit) — cveprobe finds nothing without them"
    fact '{"kind":"templates","tool":"nuclei","ok":false}'
  fi
fi

# --- Vulnerability databases (update mode only) -----------------------------
# The part that actually matters for accuracy. A tool at the right version with
# a month-old database quietly reports fewer CVEs than exist.
if [ "$MODE" = update ]; then
  echo
  if have trivy; then
    add "trivy: refreshing the vulnerability database"
    if trivy image --download-db-only >/dev/null 2>&1; then
      ok "trivy vuln DB"; fact '{"kind":"vulndb","tool":"trivy","ok":true}'
    else
      bad "trivy DB refresh failed (rate limit or network) — findings may be stale"
      fact '{"kind":"vulndb","tool":"trivy","ok":false}'
    fi
  fi
  if have grype; then
    add "grype: refreshing the vulnerability database"
    if grype db update >/dev/null 2>&1; then
      ok "grype vuln DB"; fact '{"kind":"vulndb","tool":"grype","ok":true}'
    else
      bad "grype DB refresh failed — findings may be stale"
      fact '{"kind":"vulndb","tool":"grype","ok":false}'
    fi
  fi

  # --- Container images Squawk runs -----------------------------------------
  if have docker; then
    ZAP_REF="$(pin_image zap)"
    add "docker: pulling the pinned ZAP image used for DAST"
    if docker pull "$ZAP_REF" >/dev/null 2>&1; then
      ok "ZAP image  $ZAP_REF"
      fact "{\"kind\":\"image\",\"ref\":\"$ZAP_REF\",\"ok\":true}"
    else
      bad "ZAP image pull failed — liveprobe will report it rather than scan"
      fact "{\"kind\":\"image\",\"ref\":\"$ZAP_REF\",\"ok\":false}"
    fi
  fi
fi

echo
if have docker && ! groups | grep -qw docker; then
  echo "Docker installed — add yourself to the group so you can run it without sudo:"
  echo "    sudo usermod -aG docker \"\$USER\" && newgrp docker"
fi
if [ "$MODE" = install ]; then
  echo "ZAP (DAST) needs no install — Squawk runs it from the ZAP Docker image."
  echo "If pipx tools show as gaps, open a new shell so ~/.local/bin is on PATH."
else
  echo "Squawk itself is not updated here — that would change the code mid-run."
  echo "Update it deliberately:  git -C <checkout> pull"
fi
echo
if [ "$FAILURES" -gt 0 ]; then
  echo "$FAILURES step(s) failed. This script now exits non-zero so the caller"
  echo "records the failure rather than treating a partial update as a clean one."
  echo
  echo "Next: $NEXT"
  exit 1
fi
echo "Next: $NEXT"
