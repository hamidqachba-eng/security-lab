#!/usr/bin/env bash
# Tests for audit.sh using fake filesystem trees (AUDIT_ROOT mode). No root needed.
# shellcheck disable=SC2016  # literal $ in fixture data is intentional
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
AUDIT="$HERE/../audit.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
fails=0

assert_contains() {  # assert_contains "name" "haystack" "needle"
  if grep -qF -- "$3" <<<"$2"; then echo "ok   - $1"; else echo "FAIL - $1 (missing: $3)"; fails=$((fails+1)); fi
}
assert_eq() {
  if [ "$2" = "$3" ]; then echo "ok   - $1"; else echo "FAIL - $1 (got $2, want $3)"; fails=$((fails+1)); fi
}

mk_tree() {  # mk_tree dir
  mkdir -p "$1/etc/ssh"
  : >"$1/etc/passwd"; : >"$1/etc/group"; : >"$1/etc/shadow"
  chmod 644 "$1/etc/passwd" "$1/etc/group"
}

# ---- insecure host ----
BAD="$TMP/bad"; mk_tree "$BAD"
cat >"$BAD/etc/ssh/sshd_config" <<'EOF'
PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords yes
MaxAuthTries 10
X11Forwarding yes
EOF
printf 'root:x:0:0::/root:/bin/bash\nbackdoor:x:0:0::/:/bin/sh\n' >"$BAD/etc/passwd"
printf 'root:!:19000:0:99999:7:::\nguest::19000:0:99999:7:::\n' >"$BAD/etc/shadow"
printf 'sudo:x:27:alice,bob\n' >"$BAD/etc/group"
chmod 666 "$BAD/etc/shadow"   # world-readable AND writable
chmod 666 "$BAD/etc/ssh/sshd_config"
out=$(AUDIT_ROOT="$BAD" "$AUDIT"); code=$?
assert_eq "bad host exits 1" "$code" "1"
assert_contains "flags PermitRootLogin yes"  "$out" "| FAIL | PermitRootLogin | yes |"
assert_contains "flags password auth"        "$out" "| FAIL | PasswordAuthentication |"
assert_contains "flags empty ssh passwords"  "$out" "| FAIL | PermitEmptyPasswords |"
assert_contains "flags extra uid 0"          "$out" "| FAIL | Extra UID 0 accounts | backdoor |"
assert_contains "flags empty account passwd" "$out" "| FAIL | Empty passwords | guest |"
assert_contains "flags shadow perms"         "$out" "| FAIL | /etc/shadow | 666"
assert_contains "lists sudo members"         "$out" "alice,bob"

# ---- hardened host ----
GOOD="$TMP/good"; mk_tree "$GOOD"
cat >"$GOOD/etc/ssh/sshd_config" <<'EOF'
PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
MaxAuthTries 3
X11Forwarding no
EOF
printf 'root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n' >"$GOOD/etc/passwd"
printf 'root:!:19000:0:99999:7:::\nalice:$6$x:19000:0:99999:7:::\n' >"$GOOD/etc/shadow"
chmod 640 "$GOOD/etc/shadow"; chmod 644 "$GOOD/etc/ssh/sshd_config"
out=$(AUDIT_ROOT="$GOOD" "$AUDIT"); code=$?
assert_eq "hardened host exits 0" "$code" "0"
assert_contains "0 FAIL in summary" "$out" "0 FAIL"
assert_contains "PermitRootLogin passes" "$out" "| PASS | PermitRootLogin | no |"

# ---- drop-in config overrides (first match wins; .d is read first) ----
mkdir -p "$GOOD/etc/ssh/sshd_config.d"
echo "PermitRootLogin yes" >"$GOOD/etc/ssh/sshd_config.d/50-override.conf"
out=$(AUDIT_ROOT="$GOOD" "$AUDIT")
assert_contains "drop-in override detected" "$out" "| FAIL | PermitRootLogin | yes |"

# ---- missing files must warn, not crash ----
EMPTY="$TMP/empty"; mkdir -p "$EMPTY/etc"
out=$(AUDIT_ROOT="$EMPTY" "$AUDIT"); code=$?
assert_contains "missing sshd_config warns" "$out" "| WARN | sshd_config |"
assert_eq "missing files do not crash (exit 0/1)" "$([ "$code" -le 1 ] && echo yes || echo no)" "yes"

# ---- live run on this machine: must produce a report without crashing ----
out=$("$AUDIT"); code=$?
assert_contains "live run prints header" "$out" "# Linux security audit"
assert_eq "live run exit is 0 or 1" "$([ "$code" -le 1 ] && echo yes || echo no)" "yes"

echo; [ "$fails" -eq 0 ] && echo "ALL TESTS PASSED" || echo "$fails TEST(S) FAILED"
exit "$fails"
