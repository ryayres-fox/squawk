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
# The heaviest tools need no package manager at all. syft, grype and trivy come
# from vendor installers, and semgrep, bandit and checkov come from pipx, so on
# an unrecognised system most of the toolbench still lands.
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
    apt-get:gitleaks) echo gitleaks ;;
    apt-get:pipx)     echo pipx ;;
    apt-get:docker)   echo docker.io ;;
    apt-get:curl)     echo curl ;;
    apt-get:git)      echo git ;;
    apt-get:nmap)     echo nmap ;;
    apt-get:ca)       echo ca-certificates ;;
    dnf:gitleaks|yum:gitleaks) echo gitleaks ;;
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
    brew:gitleaks) echo gitleaks ;;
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
  for logical in curl git gitleaks pipx docker gh nmap; do
    pkg="$(pkg_name "$logical")"
    if have "$logical"; then
      printf '  %-9s present   %s\n' "$logical" "$(ver "$logical")"
    elif [ -n "$pkg" ]; then
      printf '  %-9s install   %s package "%s"\n' "$logical" "$PM" "$pkg"
    else
      printf '  %-9s no route  no %s package known\n' "$logical" "${PM:-manager}"
    fi
  done
  for logical in syft grype trivy; do
    if have "$logical"; then
      printf '  %-9s present   %s\n' "$logical" "$(ver "$logical" version)"
    else
      printf '  %-9s install   vendor installer over https (needs curl)\n' "$logical"
    fi
  done
  for logical in semgrep bandit checkov zizmor schemathesis; do
    if have "$logical"; then
      printf '  %-9s present   %s\n' "$logical" "$(ver "$logical")"
    else
      printf '  %-9s install   pipx, into $HOME, no privilege needed\n' "$logical"
    fi
  done
  if have trufflehog; then
    printf '  %-9s present   %s\n' trufflehog "$(ver trufflehog)"
  else
    printf '  %-9s install   vendor installer over https (needs curl)\n' trufflehog
  fi
  for logical in hadolint dockle osv-scanner nuclei; do
    if have "$logical"; then
      printf '  %-9s present   %s\n' "$logical" "$(ver "$logical")"
    else
      printf '  %-9s install   release binary over https, checked against its checksum file\n' "$logical"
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
  echo "     Continuing anyway. pipx and the vendor installers do not need one,"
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
  for logical in gitleaks pipx docker nmap; do
    case "$logical" in
      gitleaks) have gitleaks && continue ;;
      pipx)     have pipx     && continue ;;
      docker)   have docker   && continue ;;
      nmap)     have nmap     && continue ;;
    esac
    pkg="$(pkg_name "$logical")"
    if [ -n "$pkg" ]; then
      WANT+=("$pkg")
    else
      # Named rather than skipped in silence. gitleaks has no package on some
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
  $SUDO mkdir -p -m 755 /etc/apt/keyrings
  curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg \
    | $SUDO tee /etc/apt/keyrings/githubcli-archive-keyring.gpg >/dev/null 2>&1
  $SUDO chmod go+r /etc/apt/keyrings/githubcli-archive-keyring.gpg 2>/dev/null
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" \
    | $SUDO tee /etc/apt/sources.list.d/github-cli.list >/dev/null
  pm_refresh >/dev/null 2>&1 && pm_install gh >/dev/null 2>&1 \
    && okv gh || bad "gh — repo add or install failed (optional; only used for baselines)"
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

# --- Python scanners via pipx ----------------------------------------------
if [ "$MODE" = update ]; then
  if have pipx; then
    add "pipx: upgrading semgrep, bandit, checkov, zizmor, schemathesis"
    # Output kept. "ok pipx tools" was true whether three tools upgraded or
    # none did, which makes it not worth printing.
    if PIPX_OUT="$(pipx upgrade-all 2>&1)"; then
      printf '%s\n' "$PIPX_OUT" | sed 's/^/       /'
      ok "pipx tools"
    else
      printf '%s\n' "$PIPX_OUT" | sed 's/^/       /'
      bad "pipx upgrade-all reported a problem"
    fi
    for t in semgrep bandit checkov zizmor schemathesis; do have "$t" && okv "$t"; done
  fi
else
  for tool in semgrep bandit checkov zizmor schemathesis; do
    if have "$tool"; then okv "$tool"; else
      add "pipx: $tool"
      if pipx install "$tool" >/dev/null 2>&1; then okv "$tool"; else
        bad "$tool — pipx install failed (on Python 3.13+ try: pipx install --python python3.12 $tool)"
      fi
    fi
  done
fi

# --- Go scanners via official installers (they always fetch latest) ---------
# Downloads the vendor installer, records its sha256, and only then runs it as
# root. It used to be `curl ... | sudo sh`, which runs unseen code as root and
# leaves nothing behind saying which code that was — the exact practice the
# header of this file warns the reader about. Hashing does not make a hostile
# installer safe. It makes the thing that ran identifiable afterwards, so a
# change between two runs is visible instead of invisible.
run_vendor_installer() { # name  url
  local tmp sum bytes
  tmp="$(mktemp)" || { bad "$1 — could not create a temp file"; return 1; }
  if ! curl -sSfL "$2" -o "$tmp"; then
    bad "$1 — download failed from $2"
    fact "{\"kind\":\"download\",\"tool\":\"$1\",\"url\":\"$2\",\"ok\":false}"
    rm -f "$tmp"; return 1
  fi
  sum="$(sha256sum "$tmp" 2>/dev/null | awk '{print $1}')"
  bytes="$(wc -c < "$tmp" | tr -d ' ')"
  fact "{\"kind\":\"download\",\"tool\":\"$1\",\"url\":\"$2\",\"sha256\":\"${sum:-unknown}\",\"bytes\":${bytes:-0},\"ok\":true}"
  add "$1: fetched $bytes bytes, sha256 ${sum:0:16}..."
  if $SUDO sh "$tmp" -b /usr/local/bin >/dev/null 2>&1; then
    rm -f "$tmp"; return 0
  fi
  bad "$1 — vendor installer exited non-zero"
  rm -f "$tmp"; return 1
}

install_bin() { # name  url
  if [ "$MODE" = install ] && have "$1"; then okv "$1" "${3:---version}"; return; fi
  [ "$MODE" = update ] && ! have "$1" && return   # update does not add new tools
  add "installer: $1"
  run_vendor_installer "$1" "$2" && okv "$1" "${3:---version}"
}
install_bin syft  https://raw.githubusercontent.com/anchore/syft/main/install.sh version
install_bin grype https://raw.githubusercontent.com/anchore/grype/main/install.sh version
# trufflehog's script checks the release checksum itself before it installs.
install_bin trufflehog \
  https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh
if [ "$MODE" = update ] && ! have trivy; then :; else
  if [ "$MODE" = install ] && have trivy; then okv trivy; else
    add "installer: trivy"
    run_vendor_installer trivy \
      https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
      && okv trivy
  fi
fi

# --- Single-binary scanners from their GitHub releases ----------------------
# These publish no install script, only the binary and a checksum file in the
# same release. Both are fetched, the binary is checked against the checksum
# file and refused on a mismatch, and only then installed: into /usr/local/bin
# with privilege, into ~/.local/bin without (already on PATH above). A
# checksum from the same server proves the download is the file the release
# published, not that the release is trustworthy; the sha256 is recorded so a
# change between two installs is visible.
REL_OS=""; REL_ARCH=""
case "$(uname -s)" in Linux) REL_OS=linux ;; Darwin) REL_OS=macos ;; esac
case "$(uname -m)" in x86_64|amd64) REL_ARCH=x86_64 ;; aarch64|arm64) REL_ARCH=arm64 ;; esac
if [ "$PRIV" = none ]; then REL_DIR="$HOME/.local/bin"; else REL_DIR=/usr/local/bin; fi

sha256_of() {
  if have sha256sum; then sha256sum "$1" | awk '{print $1}'
  elif have shasum; then shasum -a 256 "$1" | awk '{print $1}'
  fi
}

install_release() { # name  binary-or-archive-url  checksums-url  [member-in-tar.gz]
  local tmp sums asset want got bytes xdir src
  if [ "$MODE" = install ] && have "$1"; then okv "$1"; return; fi
  [ "$MODE" = update ] && ! have "$1" && return   # update does not add new tools
  if [ -z "$REL_OS" ] || [ -z "$REL_ARCH" ] || [ -z "$2" ]; then
    add "$1: no release binary for $(uname -s) $(uname -m) — install it by hand"
    return
  fi
  add "release: $1"
  tmp="$(mktemp)" || { bad "$1 — could not create a temp file"; return 1; }
  sums="$(mktemp)" || { bad "$1 — could not create a temp file"; rm -f "$tmp"; return 1; }
  if ! curl -sSfL "$2" -o "$tmp" || ! curl -sSfL "$3" -o "$sums"; then
    bad "$1 — download failed from $2"
    fact "{\"kind\":\"download\",\"tool\":\"$1\",\"url\":\"$2\",\"ok\":false}"
    rm -f "$tmp" "$sums"; return 1
  fi
  asset="${2##*/}"
  # `<sum>  <asset>` or `<sum> *<asset>`; the asset is matched whole.
  want="$(awk -v a="$asset" '$2 == a || $2 == "*" a {print $1; exit}' "$sums")"
  got="$(sha256_of "$tmp")"
  bytes="$(wc -c < "$tmp" | tr -d ' ')"
  if [ -z "$want" ] || [ "$want" != "$got" ]; then
    bad "$1 — checksum ${got:-unknown} is not the release's ${want:-(no entry for $asset)}; not installed"
    fact "{\"kind\":\"download\",\"tool\":\"$1\",\"url\":\"$2\",\"sha256\":\"${got:-unknown}\",\"ok\":false}"
    rm -f "$tmp" "$sums"; return 1
  fi
  fact "{\"kind\":\"download\",\"tool\":\"$1\",\"url\":\"$2\",\"sha256\":\"$got\",\"bytes\":${bytes:-0},\"ok\":true}"
  add "$1: fetched $bytes bytes, sha256 ${got:0:16}... matches the release"
  src="$tmp"; xdir=""
  if [ -n "${4:-}" ]; then
    # The checksum covers the archive; the binary is taken out of it after.
    xdir="$(mktemp -d)" || { bad "$1 — could not create a temp directory"; rm -f "$tmp" "$sums"; return 1; }
    # Only the named member is taken out, from a tar.gz or a zip (nuclei
    # ships zips); a member that is not there installs nothing.
    case "$asset" in
      *.zip)
        if ! have unzip; then
          bad "$1 — unzip is needed to unpack $asset; install unzip and re-run"
          rm -rf "$tmp" "$sums" "$xdir"; return 1
        fi
        if ! unzip -q -o "$tmp" "$4" -d "$xdir" >/dev/null 2>&1 || [ ! -f "$xdir/$4" ]; then
          bad "$1 — $4 is not in the archive"
          rm -rf "$tmp" "$sums" "$xdir"; return 1
        fi ;;
      *)
        if ! tar -xzf "$tmp" -C "$xdir" "$4"; then
          bad "$1 — $4 is not in the archive"
          rm -rf "$tmp" "$sums" "$xdir"; return 1
        fi ;;
    esac
    src="$xdir/$4"
  fi
  if [ "$PRIV" = none ]; then mkdir -p "$REL_DIR"; fi
  if $SUDO install -m 0755 "$src" "$REL_DIR/$1"; then
    rm -rf "$tmp" "$sums" ${xdir:+"$xdir"}; okv "$1"; return 0
  fi
  bad "$1 — could not install into $REL_DIR"
  rm -rf "$tmp" "$sums" ${xdir:+"$xdir"}; return 1
}

# The tag GitHub's `latest` redirect lands on, for a release whose asset names
# carry the version. Empty when it cannot be read.
latest_tag() { # owner/repo
  curl -sSfLI -o /dev/null -w '%{url_effective}' "https://github.com/$1/releases/latest" \
    2>/dev/null | sed -n 's#.*/releases/tag/##p'
}

HADOLINT_REL=https://github.com/hadolint/hadolint/releases/latest/download
install_release hadolint "$HADOLINT_REL/hadolint-$REL_OS-$REL_ARCH" \
  "$HADOLINT_REL/checksums.sha256"

# osv-scanner names its platforms the Go way: darwin, amd64.
OSV_REL=https://github.com/google/osv-scanner/releases/latest/download
OSV_PLAT=""
case "$REL_OS-$REL_ARCH" in
  linux-x86_64) OSV_PLAT=linux_amd64 ;;  linux-arm64) OSV_PLAT=linux_arm64 ;;
  macos-x86_64) OSV_PLAT=darwin_amd64 ;; macos-arm64) OSV_PLAT=darwin_arm64 ;;
esac
install_release osv-scanner "${OSV_PLAT:+$OSV_REL/osv-scanner_$OSV_PLAT}" \
  "$OSV_REL/osv-scanner_SHA256SUMS"

# dockle's asset names carry the version, so the tag is read first, and only
# when there is something to fetch.
if { [ "$MODE" = install ] && have dockle; } || { [ "$MODE" = update ] && ! have dockle; }; then
  install_release dockle "" ""     # present, or not installed on update: no fetch
else
  DOCKLE_PLAT=""
  case "$REL_OS-$REL_ARCH" in
    linux-x86_64) DOCKLE_PLAT=Linux-64bit ;;  linux-arm64) DOCKLE_PLAT=Linux-ARM64 ;;
    macos-x86_64) DOCKLE_PLAT=macOS-64bit ;;  macos-arm64) DOCKLE_PLAT=macOS-ARM64 ;;
  esac
  DOCKLE_TAG="$(latest_tag goodwithtech/dockle)"
  if [ -z "$DOCKLE_TAG" ]; then
    bad "dockle — could not read the latest release tag from github.com"
  else
    DOCKLE_REL="https://github.com/goodwithtech/dockle/releases/download/$DOCKLE_TAG"
    DOCKLE_V="${DOCKLE_TAG#v}"
    install_release dockle \
      "${DOCKLE_PLAT:+$DOCKLE_REL/dockle_${DOCKLE_V}_$DOCKLE_PLAT.tar.gz}" \
      "$DOCKLE_REL/dockle_${DOCKLE_V}_checksums.txt" dockle
  fi
fi

# nuclei: versioned zip assets and a checksums file, like dockle's tar.gz.
# Squawk's cveprobe runs it with -duc (no update check mid-run), so the
# templates are fetched here, on install and on every update.
if { [ "$MODE" = install ] && have nuclei; } || { [ "$MODE" = update ] && ! have nuclei; }; then
  install_release nuclei "" ""     # present, or not installed on update: no fetch
else
  NUCLEI_PLAT=""
  case "$REL_OS-$REL_ARCH" in
    linux-x86_64) NUCLEI_PLAT=linux_amd64 ;;  linux-arm64) NUCLEI_PLAT=linux_arm64 ;;
    macos-x86_64) NUCLEI_PLAT=macOS_amd64 ;;  macos-arm64) NUCLEI_PLAT=macOS_arm64 ;;
  esac
  NUCLEI_TAG="$(latest_tag projectdiscovery/nuclei)"
  if [ -z "$NUCLEI_TAG" ]; then
    bad "nuclei — could not read the latest release tag from github.com"
  else
    NUCLEI_REL="https://github.com/projectdiscovery/nuclei/releases/download/$NUCLEI_TAG"
    NUCLEI_V="${NUCLEI_TAG#v}"
    install_release nuclei \
      "${NUCLEI_PLAT:+$NUCLEI_REL/nuclei_${NUCLEI_V}_$NUCLEI_PLAT.zip}" \
      "$NUCLEI_REL/nuclei_${NUCLEI_V}_checksums.txt" nuclei
  fi
fi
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
    add "docker: pulling the ZAP image used for DAST"
    if docker pull ghcr.io/zaproxy/zaproxy:stable >/dev/null 2>&1; then
      ZAPDIG="$(docker image inspect --format '{{index .RepoDigests 0}}' \
                ghcr.io/zaproxy/zaproxy:stable 2>/dev/null || echo unknown)"
      ok "ZAP image  $ZAPDIG"
      fact "{\"kind\":\"image\",\"ref\":\"ghcr.io/zaproxy/zaproxy:stable\",\"digest\":\"$ZAPDIG\"}"
    else
      bad "ZAP image pull failed — liveprobe will report it rather than scan"
      fact '{"kind":"image","ref":"ghcr.io/zaproxy/zaproxy:stable","ok":false}'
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
  echo "Next: python3 squawk.py --doctor"
  exit 1
fi
echo "Next: python3 squawk.py --doctor"
