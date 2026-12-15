#!/usr/bin/env bash
# Linux server security audit: read-only checks, Markdown report on stdout.
# shellcheck disable=SC2015  # row() always returns 0, so "A && B || C" is a safe if/else here
#
# Usage: audit.sh                # audit this machine (run as root for full coverage)
#        AUDIT_ROOT=/path audit.sh   # audit a copy of a filesystem tree (used by tests)
#
# Exit code: 0 = no FAIL, 1 = at least one FAIL.
# Safety: this script only reads. It changes nothing on the host.
set -uo pipefail

ROOT="${AUDIT_ROOT:-}"
PASS=0 WARN=0 FAIL=0

row() {  # row STATUS "check" "detail"
  case "$1" in PASS) ((PASS++));; WARN) ((WARN++));; FAIL) ((FAIL++));; esac
  printf '| %s | %s | %s |\n' "$1" "$2" "$3"
}

section() { printf '\n## %s\n\n| Status | Check | Detail |\n|---|---|---|\n' "$1"; }

# --- SSH ---------------------------------------------------------------
# Effective sshd value: first match wins in sshd_config, and Include'd
# drop-ins (sshd_config.d) are read first on modern Debian/Ubuntu.
ssh_value() {  # ssh_value Keyword default
  local key="$1" default="$2" val files
  files=$(ls "$ROOT"/etc/ssh/sshd_config.d/*.conf 2>/dev/null; echo "$ROOT/etc/ssh/sshd_config")
  val=$(echo "$files" | while read -r f; do [ -r "$f" ] && cat "$f"; done \
        | awk -v k="$key" 'tolower($1)==tolower(k) {print $2; exit}')
  echo "${val:-$default}"
}

check_ssh() {
  section "SSH"
  if [ ! -r "$ROOT/etc/ssh/sshd_config" ]; then
    row WARN "sshd_config" "not readable or sshd not installed"; return
  fi
  local v
  v=$(ssh_value PermitRootLogin prohibit-password)
  case "${v,,}" in
    no) row PASS "PermitRootLogin" "no";;
    prohibit-password|without-password|forced-commands-only) row WARN "PermitRootLogin" "$v (keys only; prefer 'no')";;
    *) row FAIL "PermitRootLogin" "$v";;
  esac
  v=$(ssh_value PasswordAuthentication yes)
  [ "${v,,}" = "no" ] && row PASS "PasswordAuthentication" "no" || row FAIL "PasswordAuthentication" "$v (use keys)"
  v=$(ssh_value PermitEmptyPasswords no)
  [ "${v,,}" = "no" ] && row PASS "PermitEmptyPasswords" "no" || row FAIL "PermitEmptyPasswords" "$v"
  v=$(ssh_value MaxAuthTries 6)
  if [ "$v" -le 4 ] 2>/dev/null; then row PASS "MaxAuthTries" "$v"; else row WARN "MaxAuthTries" "$v (<= 4 recommended)"; fi
  v=$(ssh_value X11Forwarding no)
  [ "${v,,}" = "no" ] && row PASS "X11Forwarding" "no" || row WARN "X11Forwarding" "$v"
}

# --- Accounts ----------------------------------------------------------
check_accounts() {
  section "Accounts"
  local passwd="$ROOT/etc/passwd" shadow="$ROOT/etc/shadow"
  if [ -r "$passwd" ]; then
    local uid0
    uid0=$(awk -F: '$3==0 && $1!="root" {print $1}' "$passwd" | paste -sd, -)
    [ -z "$uid0" ] && row PASS "Extra UID 0 accounts" "none" || row FAIL "Extra UID 0 accounts" "$uid0"
  else
    row WARN "/etc/passwd" "not readable"
  fi
  if [ -r "$shadow" ]; then
    # Field 2 empty = no password at all. "!" or "*" = locked, which is fine.
    local empty
    empty=$(awk -F: '$2=="" {print $1}' "$shadow" | paste -sd, -)
    [ -z "$empty" ] && row PASS "Empty passwords" "none" || row FAIL "Empty passwords" "$empty"
  else
    row WARN "Empty passwords" "/etc/shadow not readable (run as root)"
  fi
  local grp="$ROOT/etc/group" admins
  if [ -r "$grp" ]; then
    admins=$(awk -F: '$1=="sudo"||$1=="wheel"||$1=="admin" {print $4}' "$grp" | paste -sd, - | sed 's/,,*/,/g;s/^,//;s/,$//')
    row PASS "sudo/wheel members (review)" "${admins:-none}"
  fi
}

# --- File permissions --------------------------------------------------
perm_of() { stat -c '%a %U' "$1" 2>/dev/null; }

check_perms() {
  section "File permissions"
  local f p
  for f in etc/passwd etc/group; do
    [ -e "$ROOT/$f" ] || continue
    p=$(perm_of "$ROOT/$f")
    case "${p%% *}" in 644|640|600|444) row PASS "/$f" "$p";; *) row FAIL "/$f" "$p (expected 644 or stricter)";; esac
  done
  if [ -e "$ROOT/etc/shadow" ]; then
    p=$(perm_of "$ROOT/etc/shadow")
    case "${p%% *}" in 640|600|400|000) row PASS "/etc/shadow" "$p";; *) row FAIL "/etc/shadow" "$p (must not be world-readable)";; esac
  fi
  if [ -e "$ROOT/etc/ssh/sshd_config" ]; then
    p=$(perm_of "$ROOT/etc/ssh/sshd_config")
    case "${p%% *}" in 644|640|600) row PASS "/etc/ssh/sshd_config" "$p";; *) row FAIL "/etc/ssh/sshd_config" "$p";; esac
  fi
  # World-writable regular files under /etc (stay on one filesystem; cap output).
  local ww
  ww=$(find "$ROOT/etc" -xdev -type f -perm -0002 2>/dev/null | head -5 | sed "s|^$ROOT||" | paste -sd, -)
  [ -z "$ww" ] && row PASS "World-writable files in /etc" "none" || row FAIL "World-writable files in /etc" "$ww"
}

# --- Network exposure --------------------------------------------------
listening_ports() {  # prints "port" per line; uses ss, falls back to /proc
  if command -v ss >/dev/null 2>&1; then
    ss -tulnH 2>/dev/null | awk '{n=split($5,a,":"); print a[n]}' | sort -un
  else
    # /proc/net/tcp: state 0A = LISTEN; local_address is HEXIP:HEXPORT
    # Hex -> decimal in bash because mawk (Debian default awk) lacks strtonum().
    awk 'NR>1 && $4=="0A" {split($2,a,":"); print a[2]}' \
      /proc/net/tcp /proc/net/tcp6 2>/dev/null | while read -r hex; do echo $((16#$hex)); done | sort -un
  fi
}

check_network() {
  section "Network"
  [ -n "$ROOT" ] && { row WARN "Listening ports" "skipped (AUDIT_ROOT mode)"; return; }
  local ports
  ports=$(listening_ports | paste -sd, -)
  row PASS "Listening TCP/UDP ports (review each)" "${ports:-none}"
  if command -v ufw >/dev/null 2>&1; then
    ufw status 2>/dev/null | grep -qi "Status: active" \
      && row PASS "Firewall (ufw)" "active" || row WARN "Firewall (ufw)" "inactive or needs root"
  elif command -v nft >/dev/null 2>&1 && [ "$(nft list ruleset 2>/dev/null | wc -l)" -gt 0 ]; then
    row PASS "Firewall (nftables)" "ruleset present"
  elif command -v iptables >/dev/null 2>&1 && [ "$(iptables -S 2>/dev/null | wc -l)" -gt 3 ]; then
    row PASS "Firewall (iptables)" "rules present"
  else
    row WARN "Firewall" "no active ufw/nftables/iptables rules detected"
  fi
}

# --- Updates -----------------------------------------------------------
check_updates() {
  section "Updates"
  [ -n "$ROOT" ] && { row WARN "Automatic updates" "skipped (AUDIT_ROOT mode)"; return; }
  if dpkg -s unattended-upgrades >/dev/null 2>&1; then
    row PASS "unattended-upgrades" "installed"
  elif command -v dnf >/dev/null 2>&1 && systemctl is-enabled dnf-automatic.timer >/dev/null 2>&1; then
    row PASS "dnf-automatic" "enabled"
  else
    row WARN "Automatic security updates" "not detected"
  fi
}

main() {
  echo "# Linux security audit"
  echo
  echo "- Host: $(hostname 2>/dev/null || echo unknown)"
  echo "- Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "- Run as: $(id -un 2>/dev/null) (uid $(id -u 2>/dev/null))"
  [ -n "$ROOT" ] && echo "- Audit root: $ROOT"
  check_ssh
  check_accounts
  check_perms
  check_network
  check_updates
  printf '\n## Summary\n\n**%d PASS, %d WARN, %d FAIL**\n' "$PASS" "$WARN" "$FAIL"
  [ "$FAIL" -eq 0 ]
}

main
