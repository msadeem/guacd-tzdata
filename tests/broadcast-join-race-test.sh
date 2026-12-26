#!/usr/bin/env bash
#
# Behavioural test for patch 0014 (join or leave in the middle of a broadcast instruction).
#
#   tests/broadcast-join-race-test.sh
#
# Needs Docker and network access to the Alpine 3.25 mirrors, and to github.com unless GUACAMOLE_SERVER_SRC names an
# existing clone of apache/guacamole-server. It applies every patch of SOURCE-PINS except 0014 to the pinned source,
# builds libguac in a throw-away alpine:3.25 container (pinned by the digest of SOURCE-PINS; musl, as in the image),
# runs tests/broadcast/join-race-harness.c, then adds 0014, rebuilds and runs it again. Every case runs three times.
# Without 0014 the join and leave cases must fail 3/3; with it every case must pass 3/3.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PINS="$ROOT/SOURCE-PINS"
# shellcheck source=scripts/guacd-source-lib.sh
source "$ROOT/scripts/guacd-source-lib.sh"
WORK="$(mktemp -d)"
CID=""
trap '[[ -n "$CID" ]] && docker rm -f "$CID" >/dev/null 2>&1; rm -rf "$WORK"' EXIT
pass=0; fail=0
ok()  { pass=$((pass + 1)); echo "PASS: $1"; }
bad() { fail=$((fail + 1)); echo "FAIL: $1"; [[ -n "${2:-}" ]] && echo "      $2"; }
die() { bad "$1" "${2:-}"; echo "RESULT: $pass passed, $fail failed"; exit 1; }

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  [[ "${BROADCAST_TEST_REQUIRE_DOCKER:-}" == 1 ]] && die "(0014) Docker is required (BROADCAST_TEST_REQUIRE_DOCKER=1) but not available"
  echo "SKIP: no Docker (set BROADCAST_TEST_REQUIRE_DOCKER=1 to fail instead)"; exit 0
fi

# ---- the pinned source with every patch but 0014 ----
harden_git
SRC="${GUACAMOLE_SERVER_SRC:-}"
if [[ -z "$SRC" ]]; then
  git clone -q --filter=blob:none https://github.com/apache/guacamole-server.git "$WORK/src" || die "(0014) cannot clone upstream"
  SRC="$WORK/src"
fi
COMMIT="$(pins_get "$PINS" guacamole-server.commit)" || die "(0014) no commit pin"
mkdir -p "$WORK/t/tree"
git -C "$SRC" -c tar.umask=0022 archive "$COMMIT" | tar -x -C "$WORK/t/tree" || die "(0014) cannot export $COMMIT"
COUNT="$(pins_patch_count "$PINS")" || die "(0014) bad patch list"
FIX=""
for ((i = 1; i <= COUNT; i++)); do
  f="$(pins_get "$PINS" "patch.$i.file")" || die "(0014) no patch.$i.file"
  case "$f" in
    patches/0014-*) FIX="$ROOT/$f" ;;
    *) (cd "$WORK/t/tree" && GIT_CEILING_DIRECTORIES="$WORK" git apply "$ROOT/$f") || die "(0014) $f does not apply" ;;
  esac
done
[[ -n "$FIX" ]] || die "(0014) SOURCE-PINS lists no patch 0014"
# 0014 changes this one file: keep the patched copy aside for the second build
mkdir -p "$WORK/fixed/src/libguac"
cp "$WORK/t/tree/src/libguac/socket-broadcast.c" "$WORK/fixed/src/libguac/"
(cd "$WORK/fixed" && GIT_CEILING_DIRECTORIES="$WORK" git apply "$FIX") || die "(0014) 0014 does not apply"
cmp -s "$WORK/fixed/src/libguac/socket-broadcast.c" "$WORK/t/tree/src/libguac/socket-broadcast.c" && die "(0014) 0014 changed nothing"
cp "$WORK/fixed/src/libguac/socket-broadcast.c" "$WORK/t/socket-broadcast.fixed.c"
cp "$ROOT/tests/broadcast/join-race-harness.c" "$WORK/t/"

cat > "$WORK/t/run-in-container.sh" <<'IN'
set -u
apk add --no-cache build-base autoconf automake libtool cairo-dev libjpeg-turbo-dev libpng-dev libwebp-dev util-linux-dev >/dev/null 2>&1 \
  || { echo "CONTAINER-SETUP-FAILED"; exit 9; }
cd /t/tree
{ autoreconf -fi && ./configure && make -j"$(nproc)" -C src/libguac; } >/t/build.log 2>&1 || { tail -n 40 /t/build.log; echo "BUILD-FAILED"; exit 9; }
cc -std=gnu99 -Wall -Werror -Isrc/libguac /t/join-race-harness.c -o /t/harness -Lsrc/libguac/.libs -lguac -lpthread \
  || { echo "HARNESS-BUILD-FAILED"; exit 9; }
run() { # run <label>
  for c in join leave reader; do
    for n in 1 2 3; do
      out="$(LD_LIBRARY_PATH=/t/tree/src/libguac/.libs /t/harness $c 2>/dev/null)"; rc=$?
      echo "CASE $1 $c $n rc=$rc: $out"
    done
  done
}
run unpatched
cp /t/socket-broadcast.fixed.c src/libguac/socket-broadcast.c
make -C src/libguac >>/t/build.log 2>&1 || { tail -n 40 /t/build.log; echo "BUILD-FAILED"; exit 9; }
run patched
IN
ALPINE="alpine:3.25@$(pins_get "$PINS" alpine.index-digest)"
# docker cp, not a bind mount: the Docker VM need not share the temp directory
CID="$(docker create "$ALPINE" sh /t/run-in-container.sh)" || die "(0014) docker create"
docker cp "$WORK/t" "$CID:/t" || die "(0014) docker cp"
OUT="$(docker start -a "$CID" 2>&1)"
grep -q '^CASE patched' <<<"$OUT" || die "(0014) container run" "$OUT"
grep '^CASE' <<<"$OUT"

count() { grep -c -E "^CASE $1 $2 [1-3] rc=$3: $4 " <<<"$OUT" || true; }
for c in join leave; do
  n="$(count unpatched $c 1 FAIL)"
  if [[ "$n" == 3 ]]; then ok "(0014) control: without 0014 the $c case fails 3/3"; else bad "(0014) control: without 0014 the $c case fails 3/3" "failed $n/3"; fi
done
for c in join leave reader; do
  n="$(count patched $c 0 PASS)"
  if [[ "$n" == 3 ]]; then ok "(0014) with 0014 the $c case passes 3/3"; else bad "(0014) with 0014 the $c case passes 3/3" "passed $n/3"; fi
done
echo
echo "RESULT: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
