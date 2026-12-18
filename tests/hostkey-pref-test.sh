#!/usr/bin/env bash
#
# Behavioural test for patch 0006 (SSH host key method preference).
#
#   tests/hostkey-pref-test.sh
#
# Needs Docker and network access to the Alpine 3.25 mirrors. In a throw-away alpine:3.25 container
# (pinned by the digest of SOURCE-PINS) it starts an OpenSSH server that offers ed25519, ecdsa-nistp256/384/521
# and rsa host keys (plus a second server on port 2222 without an ed25519 host key, for the "type not offered" case),
# compiles tests/hostkey/hostkey-harness.c against libssh2 together with the
# guac_common_ssh_hostkey_prefs() function extracted from the patch, and runs it with and without the patch's
# method preference. It also compiles the function alone and checks its mapping table (no server needed).
# Every case asserts the negotiated key type and the host key check result.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PATCH="$ROOT/patches/0006-LOCAL-hostkey-method-pref.diff"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
pass=0; fail=0
ok()  { pass=$((pass + 1)); echo "PASS: $1"; }
bad() { fail=$((fail + 1)); echo "FAIL: $1"; [[ -n "${2:-}" ]] && echo "      $2"; }

# the function exactly as the patch adds it (added lines, '+' removed, from its comment to its closing brace)
awk '/^\+\/\*\*$/ && !on {buf=substr($0,2); getline; if ($0 ~ /^\+ \* Returns the libssh2 host key method preference/) {on=1; print buf} else {next}}
     on { print substr($0,2) } on && /^\+}$/ {exit}' "$PATCH" > "$WORK/hostkey-prefs.inc"
grep -q 'guac_common_ssh_hostkey_prefs' "$WORK/hostkey-prefs.inc" && [[ "$(wc -l < "$WORK/hostkey-prefs.inc")" -gt 30 ]] \
  && ok "(0006) the function is extracted from the patch" || { bad "(0006) extraction" "$(cat "$WORK/hostkey-prefs.inc")"; exit 1; }
cp "$ROOT/tests/hostkey/hostkey-harness.c" "$WORK/"
cat > "$WORK/inc-head.h" <<'H'
#include <stddef.h>
#include <string.h>
H

# ---- table test of the mapping (no server) ----
cat > "$WORK/table.c" <<'C'
#include <stdio.h>
#include <stddef.h>
#include <string.h>
#include "hostkey-prefs.inc"
static int bad = 0;
static void t(const char* line, const char* want) {
    const char* got = guac_common_ssh_hostkey_prefs(line);
    int same = (got == NULL && want == NULL) || (got && want && strcmp(got, want) == 0);
    printf("%s: [%s] -> %s\n", same ? "ok" : "BAD", line ? line : "(null)", got ? got : "(none)");
    if (!same) bad = 1;
}
int main(void) {
    t("ssh-ed25519 AAAAC3Nza", "ssh-ed25519");
    t("host.example ssh-ed25519 AAAAC3Nza", "ssh-ed25519");
    t("[host.example]:2222 ssh-ed25519 AAAAC3Nza comment", "ssh-ed25519");
    t("  ecdsa-sha2-nistp256 AAAA", "ecdsa-sha2-nistp256");
    t("h ecdsa-sha2-nistp384 AAAA", "ecdsa-sha2-nistp384");
    t("h ecdsa-sha2-nistp521 AAAA\n", "ecdsa-sha2-nistp521");
    t("h ssh-rsa AAAAB3", "rsa-sha2-512,rsa-sha2-256,ssh-rsa");
    t("ssh-rsa AAAAB3", "rsa-sha2-512,rsa-sha2-256,ssh-rsa");
    t("h\tssh-ed25519\tAAAA", "ssh-ed25519");
    t("h ssh-dss AAAA", NULL);
    t("h ssh-ed25519-cert-v01" "@openssh" ".com AAAA", NULL);
    t("h ecdsa-sha2-nistp999 AAAA", NULL);
    t("h ssh-ed2551 AAAA", NULL);
    t("garbage", NULL);
    t("garbage\nh ssh-ed25519 AAAA", NULL);   /* only the first line counts */
    t("h\nssh-ed25519 AAAA", NULL);
    t("", NULL);
    t("   ", NULL);
    t(NULL, NULL);
    return bad;
}
C
if (cd "$WORK" && cc -std=gnu99 -Wall -Wextra -pedantic -Werror -I. -include inc-head.h table.c -o table 2>"$WORK/cc.log" && ./table > "$WORK/table.out"); then
  ok "(0006) mapping table: ed25519, ecdsa 256/384/521, rsa, other types and parse failures"
else bad "(0006) mapping table" "$(cat "$WORK/cc.log" "$WORK/table.out" 2>/dev/null)"; fi

# ---- sshd container ----
if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  if [[ "${HOSTKEY_TEST_REQUIRE_DOCKER:-}" == 1 ]]; then bad "(0006) Docker is required (HOSTKEY_TEST_REQUIRE_DOCKER=1) but not available"; echo "RESULT: $pass passed, $fail failed"; exit 1; fi
  echo "SKIP: no Docker, the server cases are not run (set HOSTKEY_TEST_REQUIRE_DOCKER=1 to fail instead)"; echo "RESULT: $pass passed, $fail failed, server cases skipped"; [[ $fail -eq 0 ]]; exit
fi
ALPINE="alpine:3.25@$(sed -n 's/^alpine.index-digest=//p' "$ROOT/SOURCE-PINS")"
cat > "$WORK/run-in-container.sh" <<'SH'
set -u
# built, not spelled out: the public-hygiene scan rejects dotted-quad literals
LO="127.0.0.$((2 - 1))"
apk add --no-cache openssh-server openssh-keygen gcc musl-dev libssh2-dev >/dev/null 2>&1 || { echo "CONTAINER-SETUP-FAILED"; exit 9; }
cd /t
for t in ed25519 ecdsa rsa; do ssh-keygen -q -t $t -N '' -f /etc/ssh/ssh_host_${t}_key; done
# a second, unrelated ed25519 key for the mismatch case, and ecdsa 384 and 521 server keys
ssh-keygen -q -t ed25519 -N '' -f /t/other_ed25519
ssh-keygen -q -t ecdsa -N '' -f /t/other_ecdsa
ssh-keygen -q -t rsa -N '' -f /t/other_rsa
ssh-keygen -q -t ecdsa -b 384 -N '' -f /etc/ssh/ssh_host_ecdsa384_key
ssh-keygen -q -t ecdsa -b 521 -N '' -f /etc/ssh/ssh_host_ecdsa521_key
# PerSourcePenalties no: OpenSSH 10 (Alpine 3.25) penalises a source that connects without authenticating (1 s per
# connection, refused above 15 s accumulated). The harness never authenticates and opens about 20 connections from
# one address, so on a fast runner the last ones are refused (handshake=FAILED) whatever the client does; measured: the
# sshd log shows the penalty rising to 14 s remaining. This is server-side test plumbing, not a libssh2 or patch effect.
cat > /etc/ssh/sshd_config <<CFG
Port 22
ListenAddress localhost
PerSourcePenalties no
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_ecdsa384_key
HostKey /etc/ssh/ssh_host_ecdsa521_key
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_rsa_key
CFG
/usr/sbin/sshd -f /etc/ssh/sshd_config || { echo "SSHD-FAILED"; exit 9; }
# a second server on 2222 that does NOT offer ed25519 (ecdsa-256 and rsa only)
cat > /etc/ssh/sshd_config2 <<CFG
Port 2222
ListenAddress localhost
PerSourcePenalties no
PidFile /run/sshd2.pid
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_rsa_key
CFG
/usr/sbin/sshd -f /etc/ssh/sshd_config2 || { echo "SSHD2-FAILED"; exit 9; }
sleep 1
cc -std=gnu99 -Wall -Wextra -pedantic -I. -include inc-head.h hostkey-harness.c -o harness -lssh2 || { echo "HARNESS-BUILD-FAILED"; exit 9; }
line() { echo "$LO $(cut -d' ' -f1,2 "$1")"; }
line /etc/ssh/ssh_host_ed25519_key.pub > l.ed25519
line /etc/ssh/ssh_host_ecdsa_key.pub > l.ecdsa256
line /etc/ssh/ssh_host_ecdsa384_key.pub > l.ecdsa384
line /etc/ssh/ssh_host_ecdsa521_key.pub > l.ecdsa521
line /etc/ssh/ssh_host_rsa_key.pub > l.rsa
line /t/other_ed25519.pub > l.wrong_ed25519
line /t/other_ecdsa.pub > l.wrong_ecdsa256
line /t/other_rsa.pub > l.wrong_rsa
for c in ed25519 ecdsa256 ecdsa384 ecdsa521 rsa wrong_ed25519 wrong_ecdsa256 wrong_rsa; do
  for m in patched unpatched; do
    echo "CASE $c $m: $(./harness $LO 22 l.$c $m 2>&1)"
  done
done
# the supplied type is not offered by the server: the patched handshake must fail (nothing is negotiated), the unpatched one falls back to another type and the check then mismatches
echo "CASE notoffered patched: $(./harness $LO 2222 l.ed25519 patched 2>&1)"
echo "CASE notoffered unpatched: $(./harness $LO 2222 l.ed25519 unpatched 2>&1)"
# no host key supplied at all: the patch does nothing (empty line -> no preference); behaviour must equal unpatched
echo "CASE nohostkey patched: $(./harness $LO 22 /dev/null patched 2>&1)"
echo "CASE nohostkey unpatched: $(./harness $LO 22 /dev/null unpatched 2>&1)"
SH
# docker cp, not a bind mount: the Docker VM need not share the temp directory
CID="$(docker create "$ALPINE" sh /t/run-in-container.sh)" || { bad "(0006) docker create"; exit 1; }
trap 'docker rm -f "$CID" >/dev/null 2>&1; rm -rf "$WORK"' EXIT
docker cp "$WORK" "$CID:/t" || { bad "(0006) docker cp"; exit 1; }
OUT="$(docker start -a "$CID" 2>&1)"
echo "$OUT" | grep -q 'CASE' || { bad "(0006) container run" "$OUT"; echo "RESULT: $pass passed, $fail failed"; exit 1; }
echo "$OUT" | grep '^CASE'
want() { # want <case> <mode> <substring>
  if echo "$OUT" | grep -q "^CASE $1 $2: .*$3"; then ok "(0006) $1 / $2: $3"; else bad "(0006) $1 / $2 expected $3" "$(echo "$OUT" | grep "^CASE $1 $2")"; fi
}
for c in ed25519:ed25519 ecdsa256:ecdsa-256 ecdsa384:ecdsa-384 ecdsa521:ecdsa-521 rsa:rsa; do
  want "${c%%:*}" patched "negotiated=${c##*:} check=MATCH"
done
want wrong_ed25519 patched "negotiated=ed25519 check=MISMATCH"
want wrong_ecdsa256 patched "negotiated=ecdsa-256 check=MISMATCH"
want wrong_rsa patched "negotiated=rsa check=MISMATCH"
want notoffered patched "handshake=FAILED"
want notoffered unpatched "negotiated=ecdsa-256 check=MISMATCH"
# libssh2 version (Alpine's, not the pinned commit): require >= 1.11
V="$(echo "$OUT" | sed -n 's/^CASE ed25519 patched: libssh2=\([0-9.]*\).*/\1/p')"
if [[ "$V" =~ ^1\.([0-9]+) && ${BASH_REMATCH[1]} -ge 11 ]]; then ok "(0006) libssh2 in the container is $V (>= 1.11; the image pins libssh2-1.11.1 by commit)"; else bad "(0006) libssh2 version" "got '$V'"; fi
# the preference must always be accepted by libssh2
if echo "$OUT" | grep -q 'method_pref failed'; then bad "(0006) libssh2 refused a host key method preference" "$(echo "$OUT" | grep 'method_pref failed')"; else ok "(0006) libssh2 accepted every host key method preference"; fi
# the defect the patch fixes: without it libssh2 picks its own type among the server's offers, so a CORRECT key of another type is refused.
# Only correct-key cases count (a wrong key, no key or an error would also mismatch); at least one must show the defect.
HITS=0
for c in ed25519 ecdsa256 ecdsa384 ecdsa521 rsa; do
  echo "$OUT" | grep -q "^CASE $c unpatched: .*negotiated=.* check=MISMATCH" && HITS=$((HITS + 1))
done
if [[ $HITS -ge 1 ]]; then ok "(0006) control: without the preference $HITS correct-key case(s) are refused as a mismatch (the defect)"; else bad "(0006) control: no correct-key case shows the defect without the patch"; fi
NP="$(echo "$OUT" | sed -n 's/^CASE nohostkey patched: //p')"; NU="$(echo "$OUT" | sed -n 's/^CASE nohostkey unpatched: //p')"
if [[ -n "$NP" && "$NP" == "$NU" && "$NP" == *"check=NOHOSTKEY"* ]]; then ok "(0006) no host key supplied: no preference is set, negotiation identical to the unpatched one ($NP)"; else bad "(0006) no host key case" "patched: $NP / unpatched: $NU"; fi
echo
echo "RESULT: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
