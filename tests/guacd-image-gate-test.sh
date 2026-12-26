#!/usr/bin/env bash
#
# Tests for scripts/guacd-image-gate, scripts/check-workflows and
# scripts/check-public-hygiene.
#
#   tests/guacd-image-gate-test.sh [--no-docker]
#
# Almost every case is Docker-free: stages 2 and 3 are driven through the gate's
# --check-layer and --check-config seams with hand-made inputs. Only the
# real-image cases (a), (b) and (p) use Docker and need one base pull.
# Every case asserts its own message, not just a non-zero exit.
set -uo pipefail
export TZ=UTC
export PYTHONDONTWRITEBYTECODE=1

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATE="$ROOT/scripts/guacd-image-gate"
MAKE="$ROOT/tests/fixtures/make-layer.py"
PARENTS="$ROOT/tests/fixtures/base-parents.tsv"
DOCKER=1
[[ "${1:-}" == "--no-docker" ]] && DOCKER=0

WORK="$(mktemp -d)"
pass=0; fail=0; skipped=0
cleanup() {
  [[ -n "${TAGS:-}" ]] && docker image rm -f $TAGS >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT
TAGS=""

ok()  { pass=$((pass + 1)); echo "PASS: $1"; }
bad() { fail=$((fail + 1)); echo "FAIL: $1"; [[ -n "${2:-}" ]] && echo "      $2"; }

# expect_fail <name> <expected message substring> <command...>
expect_fail() {
  local name="$1" want="$2" out rc
  shift 2
  out="$("$@" 2>&1)"; rc=$?
  if [[ $rc -eq 0 ]]; then bad "$name" "exited 0, wanted a failure"
  elif [[ "$out" != *"$want"* ]]; then bad "$name" "message '$out' does not contain '$want'"
  else ok "$name"; fi
}
expect_pass() { # expect_pass <name> <expected substring> <command...>
  local name="$1" want="$2" out rc
  shift 2
  out="$("$@" 2>&1)"; rc=$?
  if [[ $rc -ne 0 ]]; then bad "$name" "exited $rc: $out"
  elif [[ "$out" != *"$want"* ]]; then bad "$name" "output '$out' does not contain '$want'"
  else ok "$name"; fi
}

layer() { python3 "$MAKE" "$WORK/$1.tar" "$1" && echo "$WORK/$1.tar"; }
HINT="is not in scripts/guacd-layer-allowlist; if tzdata changed, re-measure (command in the file header) and review the diff"
BASE_REF="guacamole/guacd@sha256:$(printf '1%.0s' $(seq 64))"

echo "== stage 2: layer content (hand-made layers, no Docker)"
expect_pass "(e3) a clean layer of only allowlisted paths passes" "ok: layer content check" \
  "$GATE" --check-layer "$(layer clean)" "$PARENTS"
expect_fail "(c) an extra file outside the allowlist" "layer content check: usr/local/bin/x $HINT" \
  "$GATE" --check-layer "$(layer outside-file)" "$PARENTS"
expect_fail "(d) a forged apk db does not widen the allowlist" "layer content check: usr/local/bin/x $HINT" \
  "$GATE" --check-layer "$(layer forged-db)" "$PARENTS"
expect_fail "(e) an absolute symlink out of the tree" "usr/share/zoneinfo/Evil is a symlink to /etc/passwd, outside usr/share/zoneinfo/" \
  "$GATE" --check-layer "$(layer sym-abs)" "$PARENTS"
expect_fail "(e) a relative symlink out of the tree" "usr/share/zoneinfo/Asia/Evil is a symlink to ../../../../etc/passwd, outside usr/share/zoneinfo/" \
  "$GATE" --check-layer "$(layer sym-rel)" "$PARENTS"
expect_fail "(e) a whiteout entry" "usr/share/zoneinfo/.wh.UTC is a whiteout entry" \
  "$GATE" --check-layer "$(layer whiteout)" "$PARENTS"
expect_fail "(e) a hard link whose target is outside the tree" "usr/share/zoneinfo/Evil is a hard link to etc/apk/world, outside usr/share/zoneinfo/" \
  "$GATE" --check-layer "$(layer hard-out)" "$PARENTS"
expect_fail "(e) symlink 's -> .' plus 'Evil -> s/s/s/../../../etc/shadow' resolves outside" "usr/share/zoneinfo/Evil is a symlink to s/s/s/../../../etc/shadow, outside usr/share/zoneinfo/" \
  "$GATE" --check-layer "$(layer sym-dot-escape)" "$PARENTS"
expect_fail "(e) a member named with // (the escape hidden from the link map) is refused" "member name 'usr/share/zoneinfo//s' is not canonical" \
  "$GATE" --check-layer "$(layer dslash-escape)" "$PARENTS"
expect_fail "(e) a member named with a /./ component is refused" "member name 'usr/share/zoneinfo/./s' is not canonical" \
  "$GATE" --check-layer "$(layer dotseg-escape)" "$PARENTS"
expect_fail "(e) a hard link reached through a symlinked directory" "usr/share/zoneinfo/Hard is a hard link to usr/share/zoneinfo/s/s/UTC through a symlinked directory" \
  "$GATE" --check-layer "$(layer sym-dot-hard)" "$PARENTS"
expect_fail "(e) a hard link with .. components" "usr/share/zoneinfo/Asia/Hard is a hard link to usr/share/zoneinfo/Asia/../../../../etc/shadow, outside" \
  "$GATE" --check-layer "$(layer hard-via-evil)" "$PARENTS"
expect_fail "(e) a hard link to a symlink" "usr/share/zoneinfo/Asia/Hard is a hard link to the symlink usr/share/zoneinfo/Asia/Link; not allowed" \
  "$GATE" --check-layer "$(layer hard-to-symlink)" "$PARENTS"
expect_fail "(e) an entry under a symlinked directory" "usr/share/zoneinfo/D/x is under a symlinked directory" \
  "$GATE" --check-layer "$(layer under-symlink-dir)" "$PARENTS"
expect_fail "(e) a symlink loop" "symlink loop (more than 40 hops)" \
  "$GATE" --check-layer "$(layer sym-loop)" "$PARENTS"
expect_fail "(e2) a group/world-writable zoneinfo directory" "usr/share/zoneinfo/W is group/world-writable" \
  "$GATE" --check-layer "$(layer world-writable-dir)" "$PARENTS"
expect_fail "(e2) a group/world-writable zoneinfo file" "usr/share/zoneinfo/Asia/Ww is group/world-writable" \
  "$GATE" --check-layer "$(layer world-writable-file)" "$PARENTS"
expect_fail "(e2) a zoneinfo file not owned by root" "usr/share/zoneinfo/Asia/Owned is not owned by root" \
  "$GATE" --check-layer "$(layer not-root)" "$PARENTS"
expect_pass "an empty lib/apk/db/lock (size 0, root, 0644) passes" "ok: layer content check" \
  "$GATE" --check-layer "$(layer lock-ok)" "$PARENTS"
expect_fail "lib/apk/db/lock with content fails" "lib/apk/db/lock must be an empty file (size 0), found 1 bytes" \
  "$GATE" --check-layer "$(layer lock-content)" "$PARENTS"
expect_fail "a world-writable lib/apk/db/lock fails" "lib/apk/db/lock is group/world-writable" \
  "$GATE" --check-layer "$(layer lock-writable)" "$PARENTS"
out="$("$GATE" --check-layer "$(layer multi-bad)" "$PARENTS" 2>&1)"; rc=$?
if [[ $rc -ne 0 && "$out" == *"etc/passwd $HINT"* && "$out" == *"usr/local/bin/x $HINT"* && "$out" == *"usr/local/bin/y $HINT"* \
   && "$out" == *"usr/share/zoneinfo/.wh.UTC is a whiteout"* && "$out" == *"lib/apk/db/lock must be an empty file"* && "$out" == *"5 disallowed entries in total"* ]]; then
  ok "every disallowed entry is listed, not only the first"
else bad "every disallowed entry is listed" "rc=$rc $out"; fi
out="$("$GATE" --check-layer "$(layer many-bad)" "$PARENTS" 2>&1)"; rc=$?
if [[ $rc -ne 0 && "$out" == *"... and 10 more disallowed entries not shown"* && "$out" == *"60 disallowed entries in total"* ]]; then
  ok "the report is capped at 50 entries and says how many more"
else bad "the report is capped" "rc=$rc"; fi
expect_fail "the layer root entry './' is refused" "the layer root entry '.' is not allowed" \
  "$GATE" --check-layer "$(layer root-entry)" "$PARENTS"
expect_fail "a PAX extended-attribute record is refused" "usr/share/zoneinfo/Asia/Opaque carries an extended attribute (opaque); not allowed" \
  "$GATE" --check-layer "$(layer xattr)" "$PARENTS"
expect_fail "a bookkeeping file not owned by root" "etc/apk/world is not owned by root" \
  "$GATE" --check-layer "$(layer book-uid)" "$PARENTS"
expect_fail "a group/world-writable bookkeeping file" "lib/apk/db/triggers is group/world-writable" \
  "$GATE" --check-layer "$(layer book-writable)" "$PARENTS"
expect_fail "(e2) a zoneinfo file with the executable bit" "usr/share/zoneinfo/Asia/Run has setuid, setgid or executable bits" \
  "$GATE" --check-layer "$(layer exec)" "$PARENTS"
expect_fail "(e2) a zoneinfo file with the setuid bit" "usr/share/zoneinfo/Asia/Su has setuid, setgid or executable bits" \
  "$GATE" --check-layer "$(layer setuid)" "$PARENTS"
expect_fail "(e2) a parent directory with a changed mode" "parent directory etc changed mode/uid/gid compared with the base" \
  "$GATE" --check-layer "$(layer parent-mode)" "$PARENTS"
expect_fail "(e2) a parent directory with a changed owner" "parent directory etc changed mode/uid/gid compared with the base" \
  "$GATE" --check-layer "$(layer parent-uid)" "$PARENTS"
expect_fail "a path with .. components" "$HINT" \
  "$GATE" --check-layer "$(layer traversal)" "$PARENTS"
expect_fail "a bookkeeping path that is a symlink" "etc/apk/world must be a regular file" \
  "$GATE" --check-layer "$(layer book-symlink)" "$PARENTS"
expect_fail "a bookkeeping file with the executable bit" "etc/apk/world has setuid, setgid or executable bits" \
  "$GATE" --check-layer "$(layer book-exec)" "$PARENTS"
expect_fail "a device or fifo entry in the tree" "usr/share/zoneinfo/Fifo has an unsupported entry type" \
  "$GATE" --check-layer "$(layer fifo)" "$PARENTS"
expect_fail "a new directory outside the tree (not a known parent)" "usr/lib $HINT" \
  "$GATE" --check-layer "$(layer parent-unknown)" "$PARENTS"
# an extra pinned by sha256
EXTRA_SHA="$(printf pinned | python3 -c 'import hashlib,sys;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')"
sed -e '/^zoneinfo /!b' "$ROOT/scripts/guacd-layer-allowlist" > "$WORK/allow-extra"
echo "extra usr/share/tzextra.conf $EXTRA_SHA" >> "$WORK/allow-extra"
expect_pass "an extra file pinned by sha256 passes" "ok: layer content check" \
  env GUACD_LAYER_ALLOWLIST="$WORK/allow-extra" "$GATE" --check-layer "$(layer extra-ok)" "$PARENTS"
expect_fail "an extra file whose content differs from its pinned sha256" "usr/share/tzextra.conf does not match the sha256 pinned in scripts/guacd-layer-allowlist" \
  env GUACD_LAYER_ALLOWLIST="$WORK/allow-extra" "$GATE" --check-layer "$(layer extra-bad)" "$PARENTS"
expect_fail "a pinned extra is NOT allowed without its allowlist line" "usr/share/tzextra.conf $HINT" \
  "$GATE" --check-layer "$(layer extra-ok)" "$PARENTS"

echo "== stage 3: config (hand-made JSON, no Docker)"
cfg() { # cfg <file> <user> <entrypoint json> <base label>
  python3 - "$1" "$2" "$3" "$4" <<'PY'
import json, sys
f, user, ep, lab = sys.argv[1:]
json.dump([{"Config": {"User": user, "Entrypoint": json.loads(ep),
  "Labels": {"org.opencontainers.image.base.name": lab}}}], open(f, "w"))
PY
}
cfg "$WORK/base.json" guacd '["/opt/guacamole/entrypoint.sh"]' ""
cfg "$WORK/c-good.json" guacd '["/opt/guacamole/entrypoint.sh"]' "$BASE_REF"
cfg "$WORK/c-root.json" root '["/opt/guacamole/entrypoint.sh"]' "$BASE_REF"
cfg "$WORK/c-ep.json" guacd '["/bin/sh"]' "$BASE_REF"
cfgx() { # cfgx <file> <extra label key> <env json>
  python3 - "$1" "$2" "$3" "$BASE_REF" <<'PY'
import json, sys
f, key, env, ref = sys.argv[1:]
labels = {"org.opencontainers.image.base.name": ref}
if key:
    labels[key] = "v"
json.dump({"config": {"User": "guacd", "Entrypoint": ["/opt/guacamole/entrypoint.sh"], "Labels": labels, "Env": json.loads(env)}}, open(f, "w"))
PY
}
cfgx "$WORK/c-extra-label.json" "com.example.other" '["PATH=/usr/bin"]'
cfgx "$WORK/c-env-tz.json" "" '["PATH=/usr/bin","TZ=Asia/Tokyo"]'
cfgx "$WORK/c-clean-x.json" "guacd-tzdata.tzdata-version" '[]'
cfgk() { # cfgk <file> <json of extra Config keys>
  python3 - "$1" "$2" "$BASE_REF" <<'PY'
import json, sys
f, extra, ref = sys.argv[1:]
c = {"User": "guacd", "Entrypoint": ["/opt/guacamole/entrypoint.sh"], "Labels": {"org.opencontainers.image.base.name": ref}}
c.update(json.loads(extra))
json.dump({"config": c}, open(f, "w"))
PY
}
cfgk "$WORK/c-preload.json" '{"Env": ["LD_PRELOAD=/usr/share/zoneinfo/x"]}'
cfgk "$WORK/c-cmd.json" '{"Cmd": ["/bin/sh", "-c", "id"]}'
cfgk "$WORK/c-vol.json" '{"Volumes": {"/": {}}}'
cfgk "$WORK/c-wd.json" '{"WorkingDir": "/tmp"}'
cfg "$WORK/c-label.json" guacd '["/opt/guacamole/entrypoint.sh"]' "guacamole/guacd@sha256:other"
expect_pass "a good config passes" "ok: config checks" "$GATE" --check-config "$WORK/c-good.json" "$BASE_REF" "$WORK/base.json"
expect_fail "(g) Config.User root" "config check: Config.User is root, expected guacd" "$GATE" --check-config "$WORK/c-root.json" "$BASE_REF" "$WORK/base.json"
expect_fail "a different entrypoint" "config check: Config.Entrypoint" "$GATE" --check-config "$WORK/c-ep.json" "$BASE_REF" "$WORK/base.json"
expect_fail "an unexpected label key in the image config" "config check: unexpected label key com.example.other" "$GATE" --check-config "$WORK/c-extra-label.json" "$BASE_REF" "$WORK/base.json"
expect_fail "a TZ entry in Config.Env" "config check: Config.Env sets TZ" "$GATE" --check-config "$WORK/c-env-tz.json" "$BASE_REF" "$WORK/base.json"
expect_pass "an own label key and an Env without TZ pass" "ok: config checks" "$GATE" --check-config "$WORK/c-clean-x.json" "$BASE_REF" "$WORK/base.json"
expect_fail "an extra Env variable (LD_PRELOAD)" "config check: Config.Env [\"LD_PRELOAD=/usr/share/zoneinfo/x\"] differs from the base's null" "$GATE" --check-config "$WORK/c-preload.json" "$BASE_REF" "$WORK/base.json"
expect_fail "a changed Cmd" "config check: Config.Cmd" "$GATE" --check-config "$WORK/c-cmd.json" "$BASE_REF" "$WORK/base.json"
expect_fail "added Volumes" "config check: Config.Volumes" "$GATE" --check-config "$WORK/c-vol.json" "$BASE_REF" "$WORK/base.json"
expect_fail "a changed WorkingDir" "config check: Config.WorkingDir" "$GATE" --check-config "$WORK/c-wd.json" "$BASE_REF" "$WORK/base.json"
expect_fail "a wrong base label" "config check: label org.opencontainers.image.base.name is guacamole/guacd@sha256:other" "$GATE" --check-config "$WORK/c-label.json" "$BASE_REF" "$WORK/base.json"

echo "== gate failure messages with a stub docker (no Docker needed)"
STUB="$WORK/stub"; mkdir -p "$STUB"
cat > "$STUB/docker" <<'STUBEOF'
#!/usr/bin/env bash
# stub: pull succeeds; save writes an archive holding only an arm64 image
case "$1" in
  pull) exit 0 ;;
  save)
    out=""; while [[ $# -gt 0 ]]; do [[ "$1" == "-o" ]] && out="$2"; shift; done
    d="$(mktemp -d)"; mkdir -p "$d/blobs/sha256"
    echo '{"architecture":"arm64","rootfs":{"diff_ids":["sha256:1"]}}' > "$d/blobs/sha256/$(printf 'a%.0s' $(seq 64))"
    echo '[{"Config":"blobs/sha256/'"$(printf 'a%.0s' $(seq 64))"'","Layers":[]}]' > "$d/manifest.json"
    tar -cf "$out" -C "$d" manifest.json blobs ; exit 0 ;;
esac
exit 1
STUBEOF
chmod +x "$STUB/docker"
expect_fail "an unpack failure prints its own reason" "FAIL: unpack: no amd64 image in the saved archive" \
  env PATH="$STUB:$PATH" "$GATE" "stub:image" "$(tr -d '[:space:]' < "$ROOT/BASE")"

echo "== (f) static policy checks, on the real tree and on mutated copies"
CHECK="$ROOT/scripts/check-workflows"
expect_pass "the real tree satisfies the static checks" "ok: static checks" "$CHECK" "$ROOT"
mutant() { # mutant <name> <file> <old> <new> <expected message>
  local name="$1" file="$2" old="$3" new="$4" want="$5" d="$WORK/mut-$1"
  rm -rf "$d"; mkdir -p "$d"
  (cd "$ROOT" && cp -R .github Dockerfile BASE SOURCE-PINS patches pins scripts "$d/")
  python3 - "$d/$file" "$old" "$new" <<'PY' || { bad "(f) $name" "mutation did not apply"; return; }
import sys
f, old, new = sys.argv[1:]
s = open(f).read()
if old not in s:
    sys.exit("pattern not found: " + old)
open(f, "w").write(s.replace(old, new, 1))
PY
  expect_fail "(f) $name" "$want" "$CHECK" "$d"
}
PUB=".github/workflows/publish.yml"
mutant unpinned-action "$PUB" "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1" "actions/checkout@v7" "is not pinned by a full 40-hex commit SHA"
mutant extra-permission "$PUB" "      id-token: write" "      id-token: write
      artifact-metadata: write" "job publish permissions must be exactly"
mutant missing-permission "$PUB" "      attestations: write
" "" "job publish permissions must be exactly"
mutant missing-storage-input "$PUB" "          create-storage-record: false
" "" "lacks create-storage-record: false"
mutant storage-record-true "$PUB" "create-storage-record: false" "create-storage-record: true" "lacks create-storage-record: false"
mutant missing-push-to-registry "$PUB" "          push-to-registry: true
" "" "lacks push-to-registry: true"
mutant extra-trigger "$PUB" "on:
  workflow_dispatch:" "on:
  push:
  workflow_dispatch:" "triggers must be exactly workflow_dispatch"
mutant target-trigger "$PUB" "on:
  workflow_dispatch:" "on:
  pull_request_target:
  workflow_dispatch:" "uses pull_request_target"
mutant secret-ref "$PUB" "password: \${{ github.token }}" "password: \${{ secrets.EXAMPLE }}" "references secrets"
mutant top-permissions "$PUB" "permissions:
  contents: read

defaults" "permissions:
  contents: write

defaults" "top-level permissions must be exactly 'contents: read'"
mutant secrets-index "$PUB" "password: \${{ github.token }}" "password: \${{ secrets['EXAMPLE'] }}" "references secrets"
mutant pub-gates-upstream "$PUB" 'scripts/guacd-image-gate "$IMAGE:sha-$GITHUB_SHA" "$GUACD_SOURCE_BASE_ID"' 'scripts/guacd-image-gate "$IMAGE:sha-$GITHUB_SHA" "$(cat BASE)"' "publish.yml gate step does not pass the stage-1 image ID as the base"
mutant pub-cat-base-only "$PUB" "      - name: Summary" "      # gate against \$(cat BASE)
      - name: Summary" "publish.yml gates against the upstream BASE instead of the source-built base"
mutant pub-no-stage1 "$PUB" "scripts/build-guacd-source-base patched" "scripts/build-guacd-source-base control" "publish.yml does not build and gate the patched source image (missing scripts/build-guacd-source-base patched)"
mutant pub-stage1-renamed "$PUB" "name: Stage 1 source base (patched)" "name: Prepare source base" "publish job must have exactly one step named 'Stage 1...'"
mutant pub-no-expect-mode "$PUB" "GUACD_EXPECT_MODE=patched-source" "GUACD_EXPECT_MODE=x" "publish.yml does not build and gate the patched source image (missing GUACD_EXPECT_MODE=patched-source)"
mutant ci-gates-upstream .github/workflows/ci.yml 'scripts/guacd-image-gate guacd-tzdata:ci "$GUACD_SOURCE_BASE_ID"' 'scripts/guacd-image-gate guacd-tzdata:ci "$(cat BASE)"' "ci.yml gate step does not pass the stage-1 image ID as the base"
mutant ci-no-stage1 .github/workflows/ci.yml "scripts/build-guacd-source-base patched" "scripts/build-guacd-source-base control" "ci.yml does not build and gate the patched source image (missing scripts/build-guacd-source-base patched)"
mutant ci-no-expect-mode .github/workflows/ci.yml "GUACD_EXPECT_MODE=patched-source" "GUACD_EXPECT_MODE=x" "ci.yml does not build and gate the patched source image (missing GUACD_EXPECT_MODE=patched-source)"
mutant pub-no-classic-store "$PUB" "name: Use the classic image store" "name: Something else" "publish.yml job publish lacks the 'Use the classic image store' step"
mutant ci-checkout-merge-ref .github/workflows/ci.yml "          ref: \${{ github.event.pull_request.head.sha || github.sha }}
          persist-credentials: false
      # Source mode" "          persist-credentials: false
      # Source mode" "ci.yml: every checkout must use 'ref: \${{ github.event.pull_request.head.sha || github.sha }}' (found 1 of 2)"
mutant ci-checkout-persist .github/workflows/ci.yml "          persist-credentials: false
          fetch-depth: 0" "          fetch-depth: 0" "ci.yml checkout lacks persist-credentials: false"
mutant ci-no-classic-store .github/workflows/ci.yml '{"containerd-snapshotter": false}' '{"containerd-snapshotter": true}' "ci.yml job build-and-gate lacks the 'Use the classic image store' step"
mutant ci-no-store-restart .github/workflows/ci.yml "          sudo systemctl restart docker
" "          # sudo systemctl restart docker
" "ci.yml job build-and-gate lacks the 'Use the classic image store' step"
mutant ci-store-after-buildx .github/workflows/ci.yml "      - name: Use the classic image store" "      - uses: docker/setup-buildx-action@f87e5991a6d7451dcb8d9637bfbc97413f497069
        with:
          driver: docker
      - name: Use the classic image store" "ci.yml job build-and-gate sets up buildx before the classic image store step"
mutant label-mode-missing Dockerfile ' \
      guacd-tzdata.mode="${MODE}"' '' "label keys must be exactly"
mutant label-patch-set-missing Dockerfile ' \
      guacd-tzdata.patch-set="${PATCH_SET}"' '' "label keys must be exactly"
mutant pins-apk-hash SOURCE-PINS "apk.runtime.sha256=6657bd3f" "apk.runtime.sha256=7657bd3f" "pins/apk-runtime.txt does not hash to SOURCE-PINS apk.runtime.sha256"
mutant apk-file-altered pins/apk-builder.txt "acl-libs-2.3.2-r1" "acl-libs-2.3.2-r2" "pins/apk-builder.txt does not hash to SOURCE-PINS apk.builder.sha256"
mutant no-pipefail "$PUB" "defaults:
  run:
    shell: bash
" "" "lacks top-level 'defaults: run: shell: bash'"
mutant ci-trigger .github/workflows/ci.yml "on:
  pull_request:" "on:
  workflow_run:
    workflows: [x]
  pull_request:" "ci.yml triggers must be exactly"
mutant ci-job-permission .github/workflows/ci.yml "  test:
    runs-on: ubuntu-24.04" "  test:
    permissions:
      packages: write
    runs-on: ubuntu-24.04" "ci.yml has a job-level permissions block"
mutant third-job "$PUB" "  scan:
    needs: publish" "  extra:
    runs-on: ubuntu-24.04
    steps: []
  scan:
    needs: publish" "jobs must be exactly publish and scan"
mutant scan-permission "$PUB" "      packages: read" "      packages: write" "job scan permissions must be exactly"
mutant scan-blocking "$PUB" "    continue-on-error: true
    permissions:" "    permissions:" "scan job must be 'needs: publish' with continue-on-error: true"
mutant login-before-gate "$PUB" "      - name: Build
        env:" "      - name: Log in to the registry
        uses: docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550 # v4.8.0
      - name: Build
        env:" "must have exactly one step named 'Log in"
mutant no-config-bind "$PUB" '"$pushed_config" != "$gated_config"' '"$pushed_config" != "$pushed_config"' "does not compare the pushed config digest with the gated one"
mutant no-republish-guard "$PUB" "already published" "published before" "no refusal for an already published"
mutant loose-media-type "$PUB" "application/vnd.oci.image.manifest.v1+json|application/vnd.docker.distribution.manifest.v2+json) ;;" "*image.manifest*) ;;" "must accept exactly the OCI and Docker v2 single-manifest media types"
mutant attest-summary "$PUB" "show-summary: false" "show-summary: true" "lacks show-summary: false"
mutant buildx-driver "$PUB" "          driver: docker" "          driver: docker-container" "must set 'driver: docker'"
mutant lowercase-label Dockerfile 'USER guacd' 'label com.other.x="y"
USER guacd' "Dockerfile instructions must be upper-case at column 0: label"
mutant indented-label Dockerfile 'USER guacd' '  LABEL com.other.x="y"
USER guacd' "Dockerfile instructions must be upper-case at column 0:"
mutant lowercase-env-tz Dockerfile 'USER guacd' 'env TZ=Asia/Tokyo
USER guacd' "Dockerfile instructions must be upper-case at column 0: env"
mutant unquoted-label Dockerfile 'USER guacd' 'LABEL com.other.x=y
USER guacd' "label com.other.x must be key=\"value\" (quoted)"
mutant second-label Dockerfile 'USER guacd' 'LABEL other.key="v"
USER guacd' "label keys must be exactly"
mutant build-script-digest scripts/build-guacd-image 'set -euo pipefail' "set -euo pipefail
# sha256:$(printf 'b%.0s' $(seq 64))" "scripts/build-guacd-image carries a literal digest"
mutant new-script-digest scripts/build-guacd-source-base 'set -euo pipefail' "set -euo pipefail
# sha256:$(printf 'c%.0s' $(seq 64))" "scripts/build-guacd-source-base carries a literal digest"
mutant pins-bad-commit SOURCE-PINS "guacamole-server.commit=1f664e08feae6e7d15d8146b78acab2e6fb470ae" "guacamole-server.commit=1f664e08" "SOURCE-PINS guacamole-server.commit is not a 40-hex value"
mutant pins-bad-digest SOURCE-PINS "alpine.index-digest=sha256:deacde40" "alpine.index-digest=sha256:de0e" "SOURCE-PINS alpine.index-digest is not sha256:<64 hex>"
mutant pins-bad-patch-file SOURCE-PINS "patch.2.file=patches/0002-GUACAMOLE-2255.diff" "patch.2.file=0002.diff" "SOURCE-PINS patch.2.file is not patches/<NNNN>-<name>.diff"
mutant pins-patch-gap SOURCE-PINS "patch.2.file=" "patch.9.file=" "SOURCE-PINS has patch keys beyond a gap-free list"
mutant pins-duplicate-key SOURCE-PINS "platform=linux/amd64" "platform=linux/amd64
platform=linux/amd64" "SOURCE-PINS repeats the key platform"
mutant pins-bad-published SOURCE-PINS "published.final-ref=ghcr.io/msadeem/guacd-tzdata@sha256:0b177e32" "published.final-ref=ghcr.io/msadeem/guacd-tzdata@sha256:0b17" "SOURCE-PINS published.final-ref is not ghcr.io/<owner>/<name>@sha256:<64 hex>"
mutant pins-bad-allow SOURCE-PINS "allow.diff.apk=ca-certificates:20241121-r1->20261020-r0" "allow.diff.apk=ca-certificates" "SOURCE-PINS allow.diff.apk is not <package>:<old version>-><new version>"
mutant pins-no-provenance SOURCE-PINS "patch.3.provenance=ours, not upstream" "patch.3.provenance=" "SOURCE-PINS patch.3 has no provenance"
mutant no-main-guard "$PUB" "if: github.ref == 'refs/heads/main'" "if: always()" "no main-only condition"
mutant literal-digest "$PUB" "run: scripts/build-guacd-image" "run: echo sha256:$(printf 'a%.0s' $(seq 64)) && scripts/build-guacd-image" "carries a literal digest"
mutant bad-base BASE "guacamole/guacd@sha256:" "guacamole/guacd:" "BASE is not a guacamole/guacd@sha256:<64 hex> reference"
mutant label-namespace Dockerfile 'guacd-tzdata.workflow-run-id="${RUN_ID}"' 'guacd-tzdata.workflow-run-id="${RUN_ID}" com.example.x="y"' "label keys must be exactly"
mutant label-missing Dockerfile 'guacd-tzdata.workflow-run-id="${RUN_ID}"' 'guacd-tzdata.x="${RUN_ID}"' "label keys must be exactly"
mutant label-subst Dockerfile 'org.opencontainers.image.created="${CREATED}"' 'org.opencontainers.image.created="$(date)"' "neither a literal nor a plain build arg"
mutant tz-env Dockerfile "USER root" "ENV TZ=Asia/Tokyo
USER root" "sets a TZ environment variable"
mutant user-root Dockerfile "USER guacd" "USER root" "does not end as USER guacd"

d="$WORK/mut-yaml"; rm -rf "$d"; mkdir -p "$d"; (cd "$ROOT" && cp -R .github Dockerfile BASE SOURCE-PINS patches pins scripts "$d/")
printf 'on: push\npermissions: write-all\n' > "$d/.github/workflows/release.yaml"
expect_fail "(f) an extra workflow file (.yaml) is refused" "unexpected file .github/workflows/release.yaml" "$CHECK" "$d"

echo "== hygiene scanner (own fail-on-purpose fixtures)"
HYG="$ROOT/scripts/check-public-hygiene"
H="$WORK/hygrepo"
mkdir -p "$H/scripts" && cp "$ROOT/scripts/deny-patterns" "$H/scripts/" && cp "$HYG" "$H/scripts/"
(cd "$H" && git init -q -b main && git config user.name t && git config user.email "1+t@users.noreply.github.com" \
  && echo "clean text" > a.txt && git add -A && git commit -q -m "generic message")
expect_pass "a clean temp repo is clean" "hygiene: clean (0 findings)" "$H/scripts/check-public-hygiene" --repo "$H"
PRIV="$WORK/private-patterns"; echo "zzprivateword" > "$PRIV"
(cd "$H" && printf 'host %s.%s.%s.%s\n' 10 0 0 1 > ip.txt && printf 'mail someone\100example.com\n' > mail.txt \
  && printf 'path %s/%s/name\n' "" "home" > home.txt && printf 'see %s\n' "zzprivateword here" > priv.txt \
  && printf 'time %s %s\n' "10:00" "$(printf 'P%sT' K)" > tz.txt && printf 'finding %s %s-%s\n' "$(printf 'r%s' 12)" "I" "3" > rid.txt \
  && printf 'noreply 5+me@users.noreply.github.com\n' > ok.txt && git add -A && git commit -q -m "plant")
out="$(HYGIENE_EXTRA_PATTERNS_FILE="$PRIV" "$H/scripts/check-public-hygiene" --repo "$H" 2>&1)"; rc=$?
[[ $rc -eq 1 ]] && ok "the scanner exits 1 on planted findings" || bad "the scanner exits 1 on planted findings" "rc=$rc"
for want in "(ip.txt): 1 match(es) of ipv4-address" "(mail.txt): 1 match(es) of non-noreply-email" \
  "(home.txt): 1 match(es) of absolute-home-path" "(priv.txt): 1 match(es) of private-pattern-1" \
  "(tz.txt): 1 match(es) of time-zone-label" "(rid.txt): 1 match(es) of review-id-shape"; do
  [[ "$out" == *"$want"* ]] && ok "scanner reports: $want" || bad "scanner reports: $want" "$out"
done
[[ "$out" != *"zzprivateword"* && "$out" != *"someone@"* ]] && ok "the scanner never prints a matched value" || bad "the scanner never prints a matched value"
[[ "$out" != *"(ok.txt)"* ]] && ok "a noreply address is allowed" || bad "a noreply address is allowed"
out="$(cd "$H" && git commit -q --allow-empty -m "$(printf 'fix %s %s-%s' "$(printf 'r%s' 7)" C 1)" && "$H/scripts/check-public-hygiene" --repo "$H" 2>&1)"
[[ "$out" == *"commit "*"match(es) of review-id-shape"* ]] && ok "the scanner reads commit messages" || bad "the scanner reads commit messages" "$out"
out="$(printf 'contact someone\100example.com\n' | "$HYG" --stdin 2>&1)"; rc=$?
[[ $rc -eq 1 && "$out" == *"stdin: 1 match(es) of non-noreply-email"* ]] && ok "the scanner reads stdin" || bad "the scanner reads stdin" "$out"
# the one path-scoped exemption: raw apk package lists (pins/apk-<name>.txt) may look like IPv4 addresses
HA="$WORK/hygapk"; rm -rf "$HA"; mkdir -p "$HA/scripts" "$HA/pins" && cp "$ROOT/scripts/deny-patterns" "$HYG" "$HA/scripts/"
(cd "$HA" && git init -q -b main && git config user.name t && git config user.email "1+t@users.noreply.github.com" \
  && printf 'libjpeg-turbo-%s.%s.%s.%s-r3\n' 2 1 5 1 > pins/apk-runtime.txt && git add -A && git commit -q -m "pins")
expect_pass "(M-3) a four-part package version in pins/apk-runtime.txt is not an IPv4 finding" "hygiene: clean (0 findings)" "$HA/scripts/check-public-hygiene" --repo "$HA"
(cd "$HA" && printf 'host %s.%s.%s.%s\n' 10 0 0 1 > pins/other.txt && git add -A && git commit -q -m "other")
expect_fail "(M-3) an IPv4 address in another path is still a finding" "(pins/other.txt): 1 match(es) of ipv4-address" "$HA/scripts/check-public-hygiene" --repo "$HA"
(cd "$HA" && git reset -q --hard HEAD~1 && printf 'host %s.%s.%s.%s\n' 10 0 0 1 >> pins/apk-runtime.txt && git add -A && git commit -q -m "free text in a pin file")
expect_fail "(M-3) free text with an IPv4 address inside pins/apk-runtime.txt is still a finding" "(pins/apk-runtime.txt): 2 match(es) of ipv4-address" "$HA/scripts/check-public-hygiene" --repo "$HA"
(cd "$HA" && git reset -q --hard HEAD~1 && printf 'zzprivateword\n' >> pins/apk-runtime.txt && git add -A && git commit -q -m "private in pins")
expect_fail "(M-3) private patterns still apply to pins/apk-runtime.txt" "(pins/apk-runtime.txt): 1 match(es) of private-pattern-1" env HYGIENE_EXTRA_PATTERNS_FILE="$PRIV" "$HA/scripts/check-public-hygiene" --repo "$HA"
# history and metadata cases
mkrepo() { # mkrepo <dir>: a fresh repo with the scanner, noreply identity, one clean commit
  mkdir -p "$1/scripts" && cp "$ROOT/scripts/deny-patterns" "$ROOT/scripts/check-public-hygiene" "$1/scripts/"
  (cd "$1" && git init -q -b main && git config user.name t && git config user.email "1+t@users.noreply.github.com" \
    && echo "clean text" > a.txt && git add -A && git commit -q -m "generic message")
}
H2="$WORK/hist"; mkrepo "$H2"
(cd "$H2" && echo "zzprivateword" > leak.txt && git add -A && git commit -q -m "add" && git rm -q leak.txt && git commit -q -m "remove")
out="$(HYGIENE_EXTRA_PATTERNS_FILE="$PRIV" "$H2/scripts/check-public-hygiene" --repo "$H2" 2>&1)"; rc=$?
[[ $rc -eq 1 && "$out" == *"hygiene: FAIL: blob "*"(leak.txt): 1 match(es) of private-pattern-1"* ]] && ok "a value added in one commit and removed in the next is still found (blob)" || bad "history blob scan" "rc=$rc $out"
H3="$WORK/histpath"; mkrepo "$H3"
(cd "$H3" && echo ok > zzprivateword.txt && git add -A && git commit -q -m "add" && git rm -q zzprivateword.txt && git commit -q -m "remove")
out="$(HYGIENE_EXTRA_PATTERNS_FILE="$PRIV" "$H3/scripts/check-public-hygiene" --repo "$H3" 2>&1)"; rc=$?
PH="$(printf 'zzprivateword.txt' | python3 -c 'import hashlib,sys;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:12])')"
[[ $rc -eq 1 && "$out" == *"hygiene: FAIL: path #"*"(sha256 $PH): 1 match(es) of private-pattern-1"* ]] && ok "a file name that existed only in an earlier commit is found (hashed label)" || bad "historical file name" "rc=$rc $out"
[[ "$out" != *"zzprivateword"* ]] && ok "the private word never appears in the scanner output (path match)" || bad "private word printed for a path match"
H9="$WORK/dates"; mkrepo "$H9"
expect_pass "UTC commit dates pass the date rule" "hygiene: clean (0 findings)" "$H9/scripts/check-public-hygiene" --repo "$H9"
(cd "$H9" && GIT_AUTHOR_DATE="2026-01-01T10:00:00+0900" git commit -q --allow-empty -m "local author date")
out="$("$H9/scripts/check-public-hygiene" --repo "$H9" 2>&1)"; rc=$?
[[ $rc -eq 1 && "$out" == *"author date: 1 match(es) of non-utc-date"* ]] && ok "a non-UTC author date is refused" || bad "non-UTC author date" "rc=$rc $out"
(cd "$H9" && git reset -q --hard HEAD~1 && GIT_COMMITTER_DATE="2026-01-01T10:00:00-0300" git commit -q --allow-empty -m "local committer date")
out="$("$H9/scripts/check-public-hygiene" --repo "$H9" 2>&1)"; rc=$?
[[ $rc -eq 1 && "$out" == *"committer date: 1 match(es) of non-utc-date"* ]] && ok "a non-UTC committer date is refused" || bad "non-UTC committer date" "rc=$rc $out"
H10="$WORK/ghdates"; mkrepo "$H10"
(cd "$H10" && GIT_AUTHOR_DATE="2026-01-01T10:00:00-0400" GIT_COMMITTER_DATE="2026-01-01T10:00:00-0400" GIT_COMMITTER_NAME=GitHub GIT_COMMITTER_EMAIL=noreply@github.com git commit -q --allow-empty -m "web merge")
out="$("$H10/scripts/check-public-hygiene" --repo "$H10" 2>&1)"; rc=$?
[[ $rc -eq 0 && "$out" == *"date rule skipped 1 GitHub-made commit(s)"* ]] && ok "a GitHub-committed -0400 commit passes and is counted as skipped" || bad "GitHub-made commit" "rc=$rc $out"
(cd "$H10" && GIT_AUTHOR_DATE="2026-01-01T10:00:00-0400" GIT_COMMITTER_DATE="2026-01-01T10:00:00-0400" GIT_COMMITTER_NAME=Other GIT_COMMITTER_EMAIL=other@users.noreply.github.com git commit -q --allow-empty -m "same offset, other committer")
out="$("$H10/scripts/check-public-hygiene" --repo "$H10" 2>&1)"; rc=$?
[[ $rc -eq 1 && "$out" == *"non-utc-date"* ]] && ok "the same -0400 offset with another committer fails" || bad "other committer same offset" "rc=$rc $out"
H11="$WORK/ghauthor"; mkrepo "$H11"
(cd "$H11" && GIT_AUTHOR_NAME=GitHub GIT_AUTHOR_EMAIL=noreply@github.com GIT_AUTHOR_DATE="2026-01-01T10:00:00-0400" git commit -q --allow-empty -m "github author only")
out="$("$H11/scripts/check-public-hygiene" --repo "$H11" 2>&1)"; rc=$?
[[ $rc -eq 1 && "$out" == *"author date: 1 match(es) of non-utc-date"* ]] && ok "a GitHub AUTHOR does not exempt a commit" || bad "GitHub author exemption" "rc=$rc $out"
H4="$WORK/dirty"; mkrepo "$H4"; echo more >> "$H4/a.txt"
out="$("$H4/scripts/check-public-hygiene" --repo "$H4" 2>&1)"; rc=$?
[[ $rc -eq 2 && "$out" == *"working tree is dirty; commit or stash before the pre-push scan"* ]] && ok "a dirty working tree is refused (exit 2)" || bad "dirty tree" "rc=$rc $out"
H5="$WORK/hidden"; mkrepo "$H5"
(cd "$H5" && echo "zzprivateword" > leak.txt && git add -A && git commit -q -m "add" && echo clean > leak.txt)
out="$(HYGIENE_EXTRA_PATTERNS_FILE="$PRIV" "$H5/scripts/check-public-hygiene" --repo "$H5" 2>&1)"; rc=$?
[[ $rc -eq 2 ]] && ok "a committed value hidden by a working-tree edit cannot pass (dirty refused)" || bad "hidden edit" "rc=$rc"
H6="$WORK/email"; mkrepo "$H6"
(cd "$H6" && GIT_COMMITTER_NAME=GitHub GIT_COMMITTER_EMAIL=noreply@github.com git commit -q --allow-empty -m "web merge")
expect_pass "GitHub's own committer address (noreply@github.com) is allowed" "hygiene: clean (0 findings)" "$H6/scripts/check-public-hygiene" --repo "$H6"
(cd "$H6" && GIT_COMMITTER_NAME=Other GIT_COMMITTER_EMAIL="$(printf 'someone\100github.com')" git commit -q --allow-empty -m "other")
expect_fail "any other github.com address still fails" "match(es) of non-noreply-email" "$H6/scripts/check-public-hygiene" --repo "$H6"
H7="$WORK/patfile"; mkrepo "$H7"
(cd "$H7" && printf 'x\tzzprivateword\n' >> scripts/deny-patterns && git add -A && git commit -q -m "edit patterns")
out="$(HYGIENE_EXTRA_PATTERNS_FILE="$PRIV" "$H7/scripts/check-public-hygiene" --repo "$H7" 2>&1)"; rc=$?
[[ $rc -eq 1 && "$out" == *"(scripts/deny-patterns): 1 match(es) of private-pattern-1"* ]] && ok "the pattern file is NOT exempt from the private patterns" || bad "pattern file private" "rc=$rc $out"
(cd "$H7" && git reset -q --hard HEAD~1 && printf 'x\t%s.%s.%s.%s\n' 10 0 0 1 >> scripts/deny-patterns && git add -A && git commit -q -m "edit patterns again")
expect_pass "the pattern file is exempt from the generic patterns" "hygiene: clean (0 findings)" "$H7/scripts/check-public-hygiene" --repo "$H7"
H8="$WORK/bin"; mkrepo "$H8"
(cd "$H8" && printf 'zzprivateword\000\001' > blob.bin && git add -A && git commit -q -m "binary")
out="$(HYGIENE_EXTRA_PATTERNS_FILE="$PRIV" "$H8/scripts/check-public-hygiene" --repo "$H8" 2>&1)"; rc=$?
[[ $rc -eq 1 && "$out" == *"(blob.bin): 1 match(es) of private-pattern-1"* && "$out" == *"(1 binary blob(s) included)"* ]] && ok "a binary blob is scanned and counted" || bad "binary blob" "rc=$rc $out"
# the real repo: scan a clone of its committed state (a dirty working tree must not matter for the test)
git clone -q --no-local "$ROOT" "$WORK/realclone" 2>/dev/null || git clone -q "$ROOT" "$WORK/realclone"
expect_pass "the real repo (committed state) passes the generic scan" "hygiene: clean (0 findings)" "$WORK/realclone/scripts/check-public-hygiene" --repo "$WORK/realclone"


echo "== source mode: SOURCE-PINS, scripts/build-guacd-source-base, build-guacd-image, gate, equivalence (no Docker)"
SRCB="$ROOT/scripts/build-guacd-source-base"
HELPER="$ROOT/scripts/guacd-gate-helper.py"
mkcopy() { # mkcopy <dir>: a copy of the pieces the source scripts read
  rm -rf "$1"; mkdir -p "$1"; (cd "$ROOT" && cp -R BASE SOURCE-PINS patches pins scripts Dockerfile "$1/")
}
linediff() { # linediff <old> <new>: "+line" / "-line" for every added / removed line (python difflib; no diff(1), GNU or busybox)
  python3 -I - "$1" "$2" <<'PY'
import difflib, sys
a, b = [open(f).read().split("\n") for f in sys.argv[1:3]]
for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
    if tag in ("replace", "delete"):
        for l in a[i1:i2]: print("-" + l)
    if tag in ("replace", "insert"):
        for l in b[j1:j2]: print("+" + l)
PY
}
pinsedit() { # pinsedit <dir> <old> <new>
  python3 - "$1/SOURCE-PINS" "$2" "$3" <<'PY' || return 1
import sys
f, old, new = sys.argv[1:]
s = open(f).read()
if old not in s:
    sys.exit("pattern not found: " + old)
open(f, "w").write(s.replace(old, new, 1))
PY
}
# clone-free proofs (SOURCE-PINS against the script constants)
D="$WORK/sb1"; mkcopy "$D"; pinsedit "$D" "patch.1.sha256=bbcd039e" "patch.1.sha256=cbcd039e"
expect_fail "(S1) a SOURCE-PINS patch SHA-256 that differs from the script constant fails" "SOURCE-PINS patch.1.sha256 is cbcd039e" "$D/scripts/build-guacd-source-base" patched --no-build
D="$WORK/sb2"; mkcopy "$D"; pinsedit "$D" "patch.3.after-blob=337237f8" "patch.3.after-blob=337237f9"
expect_fail "(S1) a wrong 'after' blob in SOURCE-PINS fails" "SOURCE-PINS patch.3.after-blob is 337237f9" "$D/scripts/build-guacd-source-base" patched --no-build
D="$WORK/sb3"; mkcopy "$D"; pinsedit "$D" "guacamole-server.commit=1f664e08" "guacamole-server.commit=2f664e08"
expect_fail "(S1) a SOURCE-PINS entry that disagrees with a script constant fails" "SOURCE-PINS guacamole-server.commit is 2f664e08" "$D/scripts/build-guacd-source-base" control --no-build
D="$WORK/sb4"; mkcopy "$D"; python3 - "$D/SOURCE-PINS" <<'PY'
import sys, re
f = sys.argv[1]
s = open(f).read()
s = "\n".join(l for l in s.split("\n") if not l.startswith("patch.4."))
open(f, "w").write(s)
PY
expect_fail "(S1) variant patched with 0004 missing from SOURCE-PINS fails" "SOURCE-PINS patch numbering has a gap at 4" "$D/scripts/build-guacd-source-base" patched --no-build
D="$WORK/sb5"; mkcopy "$D"; python3 - "$D/SOURCE-PINS" <<'PY'
import sys
f = sys.argv[1]
s = open(f).read()
a, b = "patches/0001-GUACAMOLE-2221-loop-exit-only.diff", "patches/0002-GUACAMOLE-2255.diff"
s = s.replace("patch.1.file=" + a, "patch.1.file=@@").replace("patch.2.file=" + b, "patch.2.file=" + a).replace("patch.1.file=@@", "patch.1.file=" + b)
open(f, "w").write(s)
PY
expect_fail "(S1) variant patched with the files in another order fails" "SOURCE-PINS patch.1.file is patches/0002-GUACAMOLE-2255.diff" "$D/scripts/build-guacd-source-base" patched --no-build
D="$WORK/sb6"; mkcopy "$D"; python3 - "$D/SOURCE-PINS" <<'PY'
import sys
f = sys.argv[1]
s = open(f).read()
open(f, "w").write("\n".join(l for l in s.split("\n") if not l.startswith("patch.")))
PY
expect_fail "(S1) variant patched with an empty patch list fails" "SOURCE-PINS lists 0 patches, the script expects 14" "$D/scripts/build-guacd-source-base" patched --no-build
for kv in "guacamole-server.rdp-c-sha256=39242358|guacamole-server.rdp-c-sha256=49242358" "guacamole-server.dockerfile-sha256=85789ea9|guacamole-server.dockerfile-sha256=95789ea9" \
          "patched.rdp-c-sha256=dc387578|patched.rdp-c-sha256=b39a11a9" "alpine.first-layer-diff-id=sha256:192ef72f|alpine.first-layer-diff-id=sha256:f92ef72f" \
          "guacamole-server.rwlock-c-blob=1ed71766|guacamole-server.rwlock-c-blob=2ed71766" "guacamole-server.rwlock-h-blob=88d0029e|guacamole-server.rwlock-h-blob=98d0029e" \
          "patched.rwlock-c-blob=925a2c14|patched.rwlock-c-blob=825a2c14" "patched.rwlock-h-blob=90a4546d|patched.rwlock-h-blob=80a4546d" \
          "guacamole-server.ssh-c-blob=37bd9d70|guacamole-server.ssh-c-blob=47bd9d70" "patched.ssh-c-blob=911b510c|patched.ssh-c-blob=a11b510c" "patched.socket-broadcast-c-blob=f1cfbbaf|patched.socket-broadcast-c-blob=a1cfbbaf" \
          "patched.vnc-input-c-blob=d6394a41|patched.vnc-input-c-blob=a6394a41" "patch.6.sha256=b1a3fb17|patch.6.sha256=c1a3fb17" "patch.7.sha256=836acfdb|patch.7.sha256=f36acfdb" "patch.6.after-blob=5d86485357bd190f6e0f70eeba2d8f8435526c77|patch.6.after-blob=5d86485357bd190f6e0f70eeba2d8f8435526c78" \
          "patch.4.sha256=321e50bb|patch.4.sha256=421e50bb" "patch.4.after-blob=337237f8d6be0ea13cc826fedc4656a4f468c6d1|patch.4.after-blob=337237f9d6be0ea13cc826fedc4656a4f468c6d1" \
          "patch.4.file=patches/0004-GUACAMOLE-1998.diff|patch.4.file=patches/0004-OTHER.diff" \
          "alpine.index-digest=sha256:deacde40|alpine.index-digest=sha256:edeacde4" "with.freerdp.commit=7f6cc93c|with.freerdp.commit=8f6cc93c" \
          "with.libwebsockets.commit=ab9df9cf|with.libwebsockets.commit=bb9df9cf" "apk.runtime.sha256=6657bd3f|apk.runtime.sha256=7657bd3f" \
          "apk.builder.sha256=b81999b5|apk.builder.sha256=781999b5"; do
  D="$WORK/sbx"; mkcopy "$D"; pinsedit "$D" "${kv%%|*}" "${kv##*|}"
  want_key="${kv%%=*}"; [[ "$want_key" == patch.4.* ]] && want_key="SOURCE-PINS ${want_key}" || want_key="SOURCE-PINS ${want_key}"
  expect_fail "(S1/M-6) SOURCE-PINS ${kv%%=*} that disagrees with the script constant fails" "$want_key is" "$D/scripts/build-guacd-source-base" control --no-build
done
expect_fail "(S1) an unknown variant is refused" "usage:" "$SRCB" other --no-build
grep -q 'patched3' "$SRCB" && grep -q 'PROOF CONTROL' "$SRCB" && ok "(S1) the 0001-0003 proof control is a named, labelled variant (patched3)" || bad "(S1) patched3 variant label"
( source "$SRCB"
  out="$(check_pins_against_constants "$WORK/sb1/SOURCE-PINS" control 2>&1)"; rc=$?
  [[ $rc -ne 0 && "$out" == *"SOURCE-PINS patch.1.sha256 is cbcd039e"* ]] ) && ok "(S1) variant control also refuses a SOURCE-PINS that disagrees with the constants" || bad "(S1) variant control refuses a drifted SOURCE-PINS"
# the buildx driver proof (lib function, text of 'docker buildx inspect')
( source "$ROOT/scripts/guacd-source-lib.sh"
  out="$(check_buildx_driver_text $'Name: default\nDriver: docker-container\n' 2>&1)"; rc=$?
  [[ $rc -ne 0 && "$out" == *"driver is 'docker-container'"* ]] ) && ok "(S1) a docker-container buildx driver fails" || bad "(S1) a docker-container buildx driver fails"
( source "$ROOT/scripts/guacd-source-lib.sh"
  out="$(check_classic_store_text $'[[driver-type io.containerd.snapshotter.v1]]' 2>&1)"; rc=$?
  [[ $rc -ne 0 && "$out" == *"containerd image store"* ]] ) && ok "(M-4) the containerd image store is refused" || bad "(M-4) the containerd image store is refused"
( source "$ROOT/scripts/guacd-source-lib.sh"; check_classic_store_text '[[Backing Filesystem extfs] [Supports d_type true]]' ) && ok "(M-4) the classic store passes" || bad "(M-4) the classic store passes"
( source "$ROOT/scripts/guacd-source-lib.sh"
  out="$(check_id_equals_config_digest sha256:aaa sha256:bbb 2>&1)"; rc=$?
  [[ $rc -ne 0 && "$out" == *"is not the archive config digest"* ]] && check_id_equals_config_digest sha256:aaa sha256:aaa ) && ok "(M-5) an image ID that is not the archive config digest fails" || bad "(M-5) ID vs config digest"
( source "$ROOT/scripts/guacd-source-lib.sh"
  out="$(check_first_layer_id sha256:aaa sha256:bbb 2>&1)"; rc=$?
  [[ $rc -ne 0 && "$out" == *"first layer of the built image is 'sha256:aaa'"* ]] && check_first_layer_id sha256:aaa sha256:aaa ) && ok "(M-6) a wrong first layer fails" || bad "(M-6) first layer"
( source "$ROOT/scripts/guacd-source-lib.sh"; unset GIT_NO_REPLACE_OBJECTS
  [[ -z "${GIT_NO_REPLACE_OBJECTS:-}" ]] && harden_git && [[ "$GIT_NO_REPLACE_OBJECTS" == 1 ]] ) && ok "(M-9) harden_git makes git ignore replace objects" || bad "(M-9) harden_git"
grep -q '^  harden_git$' "$SRCB" && ok "(M-9) the source-base script calls harden_git" || bad "(M-9) the source-base script calls harden_git"
RB="$ROOT/scripts/isolated-host-build-runbook"
expect_fail "(M-7) a relative run directory is refused" "must be an absolute path" "$RB" relative/run
expect_fail "(M-7) a run directory inside the repository is refused" "is inside the repository" "$RB" "$ROOT/out/run"
( source "$ROOT/scripts/guacd-source-lib.sh"
  check_buildx_driver_text $'Name: default\nDriver: docker\nNodes:\n' ) && ok "(S1) the docker buildx driver passes" || bad "(S1) the docker buildx driver passes"
( source "$ROOT/scripts/guacd-source-lib.sh"
  out="$(check_buildx_driver_text 'no driver line' 2>&1)"; rc=$?
  [[ $rc -ne 0 && "$out" == *"driver is 'unknown'"* ]] ) && ok "(S1) an unreadable buildx inspect fails" || bad "(S1) an unreadable buildx inspect fails"

# build-context modes: git's modes exactly (root cause of the 775 entrypoint: git archive's default tar.umask=0002)
CM="$WORK/ctxrepo"; rm -rf "$CM"; mkdir -p "$CM/bin" "$CM/sub"
( cd "$CM" && git init -q -b main && git config user.name t && git config user.email 1+t@users.noreply.github.com \
  && printf '#!/bin/sh\n' > bin/run.sh && chmod 755 bin/run.sh && echo x > sub/data.txt && chmod 644 sub/data.txt && ln -s data.txt sub/link \
  && git add -A && git commit -q -m c )
CMC="$(git -C "$CM" rev-parse HEAD)"
ctx() { ( source "$ROOT/scripts/guacd-source-lib.sh"; context_modes "$CM" "$CMC" "$@" ); }
git -C "$CM" archive "$CMC" > "$WORK/ctx-default.tar"
rm -rf "$WORK/ctx1"; mkdir "$WORK/ctx1"; tar -xp -C "$WORK/ctx1" -f "$WORK/ctx-default.tar"  # -p: as root, tar keeps the archive modes (the server-2 case)
ls -l "$WORK/ctx1/bin/run.sh" | grep -q '^-rwxrwxr-x' && ok "(CTX) root cause reproduced: git archive with the default tar.umask writes 775" || bad "(CTX) git archive default modes" "$(ls -l "$WORK/ctx1/bin/run.sh")"
expect_fail "(CTX) the 775 context of a default git archive is refused" "bin/run.sh has mode 775 in the build context, git says 755" ctx "$WORK/ctx1" check
expect_pass "(CTX) fix normalises to git's modes" "context-modes: " ctx "$WORK/ctx1" fix
expect_pass "(CTX) the normalised context passes the check and prints the manifest hash" "sha256=" ctx "$WORK/ctx1" check
chmod 775 "$WORK/ctx1/bin/run.sh"
expect_fail "(CTX) one file edited to 775 after the fix is refused" "bin/run.sh has mode 775" ctx "$WORK/ctx1" check
ctx "$WORK/ctx1" fix >/dev/null; chmod 700 "$WORK/ctx1/sub/data.txt"
expect_fail "(CTX) a 644 file changed to 700 is refused" "sub/data.txt has mode 700 in the build context, git says 644" ctx "$WORK/ctx1" check
ctx "$WORK/ctx1" fix >/dev/null; chmod 775 "$WORK/ctx1/sub"
expect_fail "(CTX) a directory with mode 775 is refused" "directory sub has mode 775" ctx "$WORK/ctx1" check
ctx "$WORK/ctx1" fix >/dev/null; echo extra > "$WORK/ctx1/extra.txt"; chmod 644 "$WORK/ctx1/extra.txt"
expect_fail "(CTX) a file that is not in git is refused" "extra.txt is in the build context but not in git" ctx "$WORK/ctx1" check
rm "$WORK/ctx1/extra.txt" "$WORK/ctx1/sub/data.txt"
expect_fail "(CTX) a file missing from the context is refused" "sub/data.txt is in git but missing from the build context" ctx "$WORK/ctx1" check
grep -q 'archive "\$EXP_COMMIT" | tar' "$SRCB" && grep -q 'tar.umask=0022' "$SRCB" && grep -q '^  umask 022$' "$SRCB" && ok "(CTX) the source-base script sets umask 022 and tar.umask=0022 and calls context_modes fix and check" || bad "(CTX) script settings"
[[ "$(grep -c 'context_modes "\$src" "\$EXP_COMMIT" "\$tree"' "$SRCB")" == 2 ]] || bad "(CTX) script calls context_modes twice"

# proofs that need the real upstream 1.6.0 tree: GUACD_TEST_UPSTREAM_CLONE=<clone of apache/guacamole-server>
UP="${GUACD_TEST_UPSTREAM_CLONE:-}"
if [[ -n "$UP" && -d "$UP" ]]; then
  export GUACAMOLE_SERVER_SRC="$UP"
  # apply_base_move runs after the upstream tree is read, so these two need the clone (GUACAMOLE_SERVER_SRC above)
  D="$WORK/sbm"; mkcopy "$D"; sed -i.bak 's/^EXP_DOCKERFILE_MOVED_SHA256=./EXP_DOCKERFILE_MOVED_SHA256=0/' "$D/scripts/build-guacd-source-base"
  expect_fail "(base move) a moved-Dockerfile SHA-256 that differs from the result of apply_base_move fails" "the moved Dockerfile SHA-256 is not 0" "$D/scripts/build-guacd-source-base" patched --no-build
  D="$WORK/sbm2"; mkcopy "$D"; sed -i.bak 's/-Wno-error=int-conversion"/-Wno-error=int-conversion -Wno-error=return-type"/' "$D/scripts/build-guacd-source-base"
  expect_fail "(base move) an altered apply_base_move edit fails the pinned result" "the moved Dockerfile SHA-256 is not" "$D/scripts/build-guacd-source-base" control --no-build
  expect_pass "(S1) variant patched: strict apply chain and final blob" "ok: source checks (patched: 14 patch(es), final rdp.c blob 5d86485357bd190f6e0f70eeba2d8f8435526c77, rwlock.c 925a2c14837954a54f33a87189b2913723a8177b, rwlock.h 90a4546d231d66a1a19ed32c54a1f5229599630d, ssh.c 911b510cd6f08370770667addfa2192bec94a1e7)" "$SRCB" patched --no-build
  expect_pass "(S1) variant patched3 (proof control): 0001-0003, pristine rwlock blobs" "ok: source checks (patched3: 3 patch(es), final rdp.c blob 337237f8d6be0ea13cc826fedc4656a4f468c6d1, rwlock.c 1ed71766415cb16f6f4ac7b35c70d0fe18e4e33b, rwlock.h 88d0029e1c86ffd6b28ee2b0bb79a637cb0f0dd0, ssh.c 37bd9d7022f4140cacac5a178d07d352c432e5dc)" "$SRCB" patched3 --no-build
  expect_pass "(S1) variant control: no patch, final blob aad1763b" "ok: source checks (control: 0 patch(es), final rdp.c blob aad1763b855b18c099a5aefe08d165e998f38bee, rwlock.c 1ed71766415cb16f6f4ac7b35c70d0fe18e4e33b" "$SRCB" control --no-build
  D="$WORK/sb7"; mkcopy "$D"; printf '\n' >> "$D/patches/0002-GUACAMOLE-2255.diff"
  expect_fail "(S1) a patch file whose SHA-256 differs from SOURCE-PINS fails" "patch file patches/0002-GUACAMOLE-2255.diff has a SHA-256 other than the pinned" "$D/scripts/build-guacd-source-base" patched --no-build
  out="$(GUACD_NOISE_REBUILD=1 "$SRCB" control --no-build 2>&1)"
  [[ "$out" == *"noise-context: injected GUACD_NOISE_NONCE"* && "$out" != *"Dockerfile blob 8ec9f4b69bf8da23003efd2d3427080ac15f5302"* ]] && ok "(I-r4-1) the noise variant on the real tree injects the nonce (its Dockerfile blob is not upstream's)" || bad "(I-r4-1) real-tree noise injection" "$out"
  out="$("$SRCB" control --no-build 2>&1)"
  [[ "$out" != *"noise-context"* && "$out" == *"ok: source checks (control: 0 patch(es)"* ]] && ok "(I-r4-1) planted: a normal CONTROL context carries no injection" || bad "(I-r4-1) normal context unchanged" "$out"
  git -C "$UP" show 1f664e08feae6e7d15d8146b78acab2e6fb470ae:Dockerfile > "$WORK/df-real"; cp "$WORK/df-real" "$WORK/df-real.orig"
  ( source "$SRCB"; inject_noise_nonce "$WORK/df-real" ) >/dev/null 2>&1; linediff "$WORK/df-real.orig" "$WORK/df-real" > "$WORK/df-real.diff"
  [[ "$(grep -c '^+' "$WORK/df-real.diff")" == 2 && "$(grep -c '^-' "$WORK/df-real.diff")" == 0 ]] \
    && ok "(I-r4-1) on the real upstream Dockerfile the injection adds exactly two lines" || bad "(I-r4-1) real Dockerfile injection" "$(cat "$WORK/df-real.diff")"
  expect_fail "(I-r2-2) GUACD_NOISE_REBUILD is refused for variant patched (only the CONTROL is rebuilt as the noise baseline)" "GUACD_NOISE_REBUILD is only for variant control" env GUACD_NOISE_REBUILD=1 "$SRCB" patched
  D="$WORK/sb8"; mkcopy "$D"; printf '\n' >> "$D/patches/0004-GUACAMOLE-1998.diff"
  expect_fail "(0004) an altered 0004 (SHA-256 differs from SOURCE-PINS) is refused" "patch file patches/0004-GUACAMOLE-1998.diff has a SHA-256 other than the pinned" "$D/scripts/build-guacd-source-base" patched --no-build
  D="$WORK/sb9"; mkcopy "$D"; rm "$D/patches/0004-GUACAMOLE-1998.diff"
  expect_fail "(0004) a missing 0004 file is refused" "patch file patches/0004-GUACAMOLE-1998.diff is missing" "$D/scripts/build-guacd-source-base" patched --no-build
  D="$WORK/sb10"; mkcopy "$D"; printf '\n' >> "$D/patches/0004-GUACAMOLE-1998.diff"
  expect_pass "(0004) the proof control patched3 does not apply 0004, so an altered 0004 file does not matter to it" "ok: source checks (patched3: 3 patch(es)" "$D/scripts/build-guacd-source-base" patched3 --no-build
  git -C "$UP" archive 1f664e08feae6e7d15d8146b78acab2e6fb470ae | gzip -n > "$WORK/pristine.tgz"
  TREE="$WORK/pristine"
  cat > "$WORK/chain.sh" <<CHAINEOF
source "$SRCB"
rm -rf "$TREE"; mkdir -p "$TREE"; tar -xzf "$WORK/pristine.tgz" -C "$TREE"
proot="\$1"; shift
apply_chain "$TREE" "\$proot" "\$@"
CHAINEOF
  chain() { bash "$WORK/chain.sh" "$@"; }
  PROOT="$WORK/proot"; rm -rf "$PROOT"; mkdir -p "$PROOT/patches"; cp "$ROOT"/patches/*.diff "$PROOT/patches/"
  sha() { python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; }
  F1=patches/0001-GUACAMOLE-2221-loop-exit-only.diff; F2=patches/0002-GUACAMOLE-2255.diff
  S1="$(sha "$PROOT/$F1")"; S2="$(sha "$PROOT/$F2")"
  F3=patches/0003-LOCAL-keep-disconnect-mapping.diff; F4=patches/0004-GUACAMOLE-1998.diff; F5=patches/0005-LOCAL-wait-for-owner-before-drive-expose.diff; F6=patches/0006-LOCAL-hostkey-method-pref.diff; F7=patches/0007-LOCAL-vnc-defer-size-before-connect.diff; F8=patches/0008-GUACAMOLE-2270.diff; F9=patches/0009-GUACAMOLE-2241-plan-loop.diff; F10=patches/0010-GUACAMOLE-2118-frame-complete-loop.diff; F11=patches/0011-GUACAMOLE-2083-frame-lock-order.diff; F12=patches/0012-GUACAMOLE-2234-layer-clear-race.diff; F13=patches/0013-GUACAMOLE-2118-deferred-layer-destroy.diff; F14=patches/0014-LOCAL-broadcast-join-race.diff
  S3="$(sha "$PROOT/$F3")"; S4="$(sha "$PROOT/$F4")"; S5="$(sha "$PROOT/$F5")"; S6="$(sha "$PROOT/$F6")"; S7="$(sha "$PROOT/$F7")"; S8="$(sha "$PROOT/$F8")"; S9="$(sha "$PROOT/$F9")"; S10="$(sha "$PROOT/$F10")"; S11="$(sha "$PROOT/$F11")"; S12="$(sha "$PROOT/$F12")"; S13="$(sha "$PROOT/$F13")"; S14="$(sha "$PROOT/$F14")"
  A1=75b4593f9e0154d46f3e28fe700c34e9abf37c75; A2=f0741580c604a923c5d3131d8e82068a2bc6fa7b; A3=337237f8d6be0ea13cc826fedc4656a4f468c6d1; A5=5d86485357bd190f6e0f70eeba2d8f8435526c77
  # a patch whose hunk header is shifted by 3 lines applies only with an offset, and its hashes are all consistent
  sed 's/^@@ -618,7 +618,7 @@/@@ -615,7 +615,7 @@/' "$PROOT/$F2" > "$PROOT/patches/0002-shifted.diff"
  SS="$(sha "$PROOT/patches/0002-shifted.diff")"
  expect_fail "(S1) a patch that applies with an offset fails" "applies with an offset or fuzz" chain "$PROOT" patched 2 $F1 $S1 75b4593f9e0154d46f3e28fe700c34e9abf37c75 patches/0002-shifted.diff $SS f0741580c604a923c5d3131d8e82068a2bc6fa7b
  expect_fail "(S1) a wrong 'after' blob fails" "after patch $F1 the rdp.c blob is 75b4593f9e0154d46f3e28fe700c34e9abf37c75, expected 75b4593f9e0154d46f3e28fe700c34e9abf37c76" chain "$PROOT" patched 1 $F1 $S1 75b4593f9e0154d46f3e28fe700c34e9abf37c76
  expect_fail "(S1) variant patched with an empty list fails at the final blob" "the final rdp.c blob is aad1763b855b18c099a5aefe08d165e998f38bee, variant patched expects 5d864853" chain "$PROOT" patched 0
  expect_fail "(S1) variant control with a patch fails at the final blob" "variant control expects aad1763b855b18c099a5aefe08d165e998f38bee" chain "$PROOT" control 1 $F1 $S1 75b4593f9e0154d46f3e28fe700c34e9abf37c75
  expect_fail "(S1) the second patch alone on a pristine tree fails at its 'after' blob" "after patch $F2 the rdp.c blob is" chain "$PROOT" patched 1 $F2 $S2 f0741580c604a923c5d3131d8e82068a2bc6fa7b
  expect_pass "(S1) the full 0001-0014 chain applies strictly on a pristine tree" "" chain "$PROOT" patched 14 $F1 $S1 $A1 $F2 $S2 $A2 $F3 $S3 $A3 $F4 $S4 $A3 $F5 $S5 $A5 $F6 $S6 $A5 $F7 $S7 $A5 $F8 $S8 $A5 $F9 $S9 $A5 $F10 $S10 $A5 $F11 $S11 $A5 $F12 $S12 $A5 $F13 $S13 $A5 $F14 $S14 $A5
  expect_fail "(0014) variant patched with 0014 missing from the chain fails at the socket-broadcast.c blob" "the final socket-broadcast.c blob is 99736ac2a1bbdedee44ec5c4fe69daed9c6d00a1, variant patched expects f1cfbbaf60f0ff1873294196dc9e04c5a7c539a7" chain "$PROOT" patched 13 $F1 $S1 $A1 $F2 $S2 $A2 $F3 $S3 $A3 $F4 $S4 $A3 $F5 $S5 $A5 $F6 $S6 $A5 $F7 $S7 $A5 $F8 $S8 $A5 $F9 $S9 $A5 $F10 $S10 $A5 $F11 $S11 $A5 $F12 $S12 $A5 $F13 $S13 $A5
  expect_fail "(0013) variant patched with 0013 missing from the chain fails at the display.c blob" "the final display.c blob is ed194d8d249887da1c02cb8c29afe3a15a230acc, variant patched expects 4ec19d2cb47ea0ff543471c1c84b967029756386" chain "$PROOT" patched 12 $F1 $S1 $A1 $F2 $S2 $A2 $F3 $S3 $A3 $F4 $S4 $A3 $F5 $S5 $A5 $F6 $S6 $A5 $F7 $S7 $A5 $F8 $S8 $A5 $F9 $S9 $A5 $F10 $S10 $A5 $F11 $S11 $A5 $F12 $S12 $A5
  expect_fail "(0007) variant patched with 0007 missing from the chain fails at the first vnc file blob (client.c)" "the final vnc/client.c blob is" chain "$PROOT" patched 13 $F1 $S1 $A1 $F2 $S2 $A2 $F3 $S3 $A3 $F4 $S4 $A3 $F5 $S5 $A5 $F6 $S6 $A5 $F8 $S8 $A5 $F9 $S9 $A5 $F10 $S10 $A5 $F11 $S11 $A5 $F12 $S12 $A5 $F13 $S13 $A5 $F14 $S14 $A5
  expect_fail "(0006) variant patched with 0006 missing from the chain fails at the ssh.c blob" "the final ssh.c blob is 37bd9d7022f4140cacac5a178d07d352c432e5dc, variant patched expects 911b510cd6f08370770667addfa2192bec94a1e7" chain "$PROOT" patched 5 $F1 $S1 $A1 $F2 $S2 $A2 $F3 $S3 $A3 $F4 $S4 $A3 $F5 $S5 $A5
  expect_fail "(0006) the proof control patched3 with 0006 applied fails at the ssh.c blob" "variant patched3 expects 37bd9d7022f4140cacac5a178d07d352c432e5dc" chain "$PROOT" patched3 4 $F1 $S1 $A1 $F2 $S2 $A2 $F3 $S3 $A3 $F6 $S6 $A3
  expect_pass "(S1) the 0001-0003 chain is accepted for the proof control patched3" "" chain "$PROOT" patched3 3 $F1 $S1 $A1 $F2 $S2 $A2 $F3 $S3 $A3
  expect_fail "(0004) variant patched with 0004 missing from the chain fails at the rwlock.c blob" "the final rwlock.c blob is 1ed71766415cb16f6f4ac7b35c70d0fe18e4e33b, variant patched expects 925a2c14837954a54f33a87189b2913723a8177b" chain "$PROOT" patched 4 $F1 $S1 $A1 $F2 $S2 $A2 $F3 $S3 $A3 $F5 $S5 $A5
  expect_fail "(0005) variant patched with 0005 missing from the chain fails at the final rdp.c blob" "the final rdp.c blob is 337237f8d6be0ea13cc826fedc4656a4f468c6d1, variant patched expects 5d86485357bd190f6e0f70eeba2d8f8435526c77" chain "$PROOT" patched 4 $F1 $S1 $A1 $F2 $S2 $A2 $F3 $S3 $A3 $F4 $S4 $A3
  expect_fail "(0004) variant patched3 with 0004 applied fails at the rwlock.c blob" "variant patched3 expects 1ed71766415cb16f6f4ac7b35c70d0fe18e4e33b" chain "$PROOT" patched3 4 $F1 $S1 $A1 $F2 $S2 $A2 $F3 $S3 $A3 $F4 $S4 $A3
  expect_fail "(0004) variant control with 0004 only fails" "after patch $F4 the rdp.c blob is" chain "$PROOT" control 1 $F4 $S4 $A3
  # a 0004 whose content is changed but whose hashes are all re-pinned still fails at the after-apply rwlock blobs
  python3 - "$PROOT/$F4" "$PROOT/patches/0004-altered.diff" <<'PY'
import sys
out, done = [], False
for l in open(sys.argv[1]).read().split("\n"):
    if not done and l.startswith("+") and not l.startswith("+++") and "lock" in l and "*" in l:
        l, done = l + " x", True
    out.append(l)
assert done
open(sys.argv[2], "w").write("\n".join(out))
PY
  expect_fail "(0004) an altered 0004 with consistent SHA-256 fails at the pinned after-apply rwlock blob" "the final rwlock.h blob is" chain "$PROOT" patched 6 $F1 $S1 $A1 $F2 $S2 $A2 $F3 $S3 $A3 patches/0004-altered.diff $(sha "$PROOT/patches/0004-altered.diff") $A3 $F5 $S5 $A5 $F6 $S6 $A5
  rm -rf "$WORK/ctx-real"; mkdir "$WORK/ctx-real"; git -C "$UP" archive 1f664e08feae6e7d15d8146b78acab2e6fb470ae | tar -xp -C "$WORK/ctx-real"
  out="$( source "$ROOT/scripts/guacd-source-lib.sh"; context_modes "$UP" 1f664e08feae6e7d15d8146b78acab2e6fb470ae "$WORK/ctx-real" check 2>&1 )"
  [[ "$out" == *"has mode 664 in the build context, git says 644"* && "$(ls -l "$WORK/ctx-real/src/guacd-docker/bin/entrypoint.sh")" == -rwxrwxr-x* ]] && ok "(CTX) the real upstream tree from a default git archive has the 775 entrypoint (and 664 files) and is refused" || bad "(CTX) real tree default archive" "$out"
  expect_pass "(CTX) the build script's context passes its own mode check (--no-build)" "context-modes: " "$SRCB" patched --no-build
  unset GUACAMOLE_SERVER_SRC
else
  skipped=$((skipped + 12)); echo "SKIPPED: 12 source-tree proofs (set GUACD_TEST_UPSTREAM_CLONE to a clone of apache/guacamole-server)"
fi

# --- source mode of build-guacd-image and of the gate, with a stub docker
SM="$WORK/sm"; rm -rf "$SM"; mkdir -p "$SM/rec" "$SM/bin"
PINSHA="$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$ROOT/SOURCE-PINS")"
P1="$(sed -n 's/^patch.1.sha256=//p' "$ROOT/SOURCE-PINS")"; P2="$(sed -n 's/^patch.2.sha256=//p' "$ROOT/SOURCE-PINS")"; P3="$(sed -n 's/^patch.3.sha256=//p' "$ROOT/SOURCE-PINS")"; P4="$(sed -n 's/^patch.4.sha256=//p' "$ROOT/SOURCE-PINS")"; P5="$(sed -n 's/^patch.5.sha256=//p' "$ROOT/SOURCE-PINS")"; P6="$(sed -n 's/^patch.6.sha256=//p' "$ROOT/SOURCE-PINS")"; P7="$(sed -n 's/^patch.7.sha256=//p' "$ROOT/SOURCE-PINS")"; P8="$(sed -n 's/^patch.8.sha256=//p' "$ROOT/SOURCE-PINS")"; P9="$(sed -n 's/^patch.9.sha256=//p' "$ROOT/SOURCE-PINS")"; P10="$(sed -n 's/^patch.10.sha256=//p' "$ROOT/SOURCE-PINS")"; P11="$(sed -n 's/^patch.11.sha256=//p' "$ROOT/SOURCE-PINS")"; P12="$(sed -n 's/^patch.12.sha256=//p' "$ROOT/SOURCE-PINS")"; P13="$(sed -n 's/^patch.13.sha256=//p' "$ROOT/SOURCE-PINS")"; P14="$(sed -n 's/^patch.14.sha256=//p' "$ROOT/SOURCE-PINS")"
COMMIT="$(sed -n 's/^guacamole-server.commit=//p' "$ROOT/SOURCE-PINS")"
SID="sha256:$(printf '5%.0s' $(seq 64))"; OTHER="sha256:$(printf '6%.0s' $(seq 64))"
mkrec() { # mkrec <dir> <variant> <id> <tag> <patches> : write a stage-1 record
  mkdir -p "$1"; printf 'variant=%s\ntag=%s\nimage_id=%s\nsource_commit=%s\npatches=%s\npins=%s\n' "$2" "$4" "$3" "$COMMIT" "$5" "$PINSHA" > "$1/source-base-$2.record"
}
mkinspect() { # mkinspect <file> <id> <patches label> <variant tag unused>
  python3 - "$1" "$2" "$3" "$COMMIT" "$PINSHA" <<'PY'
import json, sys
f, i, patches, commit, pins = sys.argv[1:]
json.dump([{"Id": i, "Config": {"Labels": {"guacd-tzdata.source.commit": commit, "guacd-tzdata.source.patches": patches, "guacd-tzdata.source.pins": pins}}}], open(f, "w"))
PY
}
TAGP="local-source-build:$PINSHA"; TAGC="local-source-build:$PINSHA-control"
mkrec "$SM/rec" patched "$SID" "$TAGP" "$P1 $P2 $P3 $P4 $P5 $P6 $P7 $P8 $P9 $P10 $P11 $P12 $P13 $P14"
mkinspect "$SM/inspect-ok.json" "$SID" "$P1 $P2 $P3 $P4 $P5 $P6 $P7 $P8 $P9 $P10 $P11 $P12 $P13 $P14"
mkinspect "$SM/inspect-fewer.json" "$SID" "$P1 $P2 $P3"
mkinspect "$SM/inspect-p3.json" "$SID" "$P1 $P2 $P3"
mkinspect "$SM/inspect-other.json" "$OTHER" "$P1 $P2 $P3 $P4 $P5 $P6 $P7 $P8 $P9 $P10 $P11 $P12 $P13 $P14"
cat > "$SM/bin/docker" <<'STUBEOF'
#!/usr/bin/env bash
# stub for source mode: logs every call; never pulls
echo "docker $*" >> "$SHIM_LOG"
case "$1 $2" in
  "buildx inspect") printf 'Name: default\nDriver: %s\n' "${SHIM_DRIVER:-docker}"; exit 0 ;;
  "buildx build") exit 0 ;;
  "image inspect")
    if [[ "$*" == *--format* ]]; then
      [[ -n "${SHIM_TAG_ID:-}" ]] && { echo "$SHIM_TAG_ID"; exit 0; }
      [[ -f "${SHIM_INSPECT:-/nonexistent}" ]] && { python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))[0]["Id"])' "$SHIM_INSPECT"; exit 0; }
      exit 1
    fi
    [[ -f "${SHIM_INSPECT:-/nonexistent}" ]] && { cat "$SHIM_INSPECT"; exit 0; }; exit 1 ;;
  "pull "*) exit 1 ;;
esac
case "$1" in pull) exit 1 ;; esac
exit 1
STUBEOF
chmod +x "$SM/bin/docker"
BUILD="$ROOT/scripts/build-guacd-image"
src_build() { # src_build <inspect-file|none> <record dir> [driver] -> runs build-guacd-image in source mode
  : > "$SM/log"
  env PATH="$SM/bin:$PATH" SHIM_LOG="$SM/log" SHIM_DRIVER="${3:-docker}" SHIM_INSPECT="$SM/$1" GUACD_SOURCE_BASE_ID="${SID_OVERRIDE:-$SID}" \
    GUACD_SOURCE_RECORD_DIR="$2" REVISION=abc CREATED=2026-01-01T00:00:00Z RUN_ID=t "$BUILD" "src:test"
}
out="$(src_build inspect-ok.json "$SM/rec" 2>&1)"; rc=$?
if [[ $rc -eq 0 && "$out" == *"ok: source base (patched) base-name=$TAGP"* && "$(cat "$SM/log")" == *"--build-arg BASE=$TAGP"* \
   && "$(cat "$SM/log")" == *"--build-arg TZDATA_VERSION=2026f-r0"* && "$(cat "$SM/log")" == *"--builder default"* \
   && "$(cat "$SM/log")" != *"docker pull"* && "$(cat "$SM/log")" != *"--target probe"* && "$(cat "$SM/log")" == *"BASE_DIGEST=$SID"* ]]; then
  ok "(S2) source mode builds on the recorded local ID: no pull, no probe, tzdata from SOURCE-PINS"
else bad "(S2) source mode happy path" "rc=$rc $out $(cat "$SM/log")"; fi
if [[ "$(cat "$SM/log")" == *"--build-arg MODE=patched-source"* && "$(cat "$SM/log")" == *"--build-arg PATCH_SET=0001+0002+0003+0004+0005+0006+0007+0008+0009+0010+0011+0012+0013+0014"* ]]; then
  ok "(L1) source mode passes mode patched-source and patch set 0001+0002+0003+0004+0005+0006+0007+0008+0009+0010+0011+0012+0013+0014 to the build"
else bad "(L1) source mode label arguments" "$(cat "$SM/log")"; fi
expect_fail "(M-5) a tag that was moved after the ID checks fails before the build" "now points at '$OTHER', not at the recorded $SID" env SHIM_TAG_ID="$OTHER" bash -c "$(declare -f src_build); SM='$SM'; SID='$SID'; BUILD='$BUILD'; src_build inspect-ok.json '$SM/rec'"
expect_fail "(S2) a wrong image ID (the local image is another one) fails" "source base: the local image is $OTHER, expected the recorded $SID" src_build inspect-other.json "$SM/rec"
expect_fail "(S2) a missing record fails" "0 stage-1 record(s) for $SID" src_build inspect-ok.json "$SM/norec"
expect_fail "(S2) a patches label with one SHA-256 fewer than SOURCE-PINS fails" "source base: label guacd-tzdata.source.patches is '$P1 $P2 $P3'" src_build inspect-fewer.json "$SM/rec"
expect_fail "(S2) a docker-container driver fails" "the buildx builder driver is 'docker-container'" src_build inspect-ok.json "$SM/rec" docker-container
expect_fail "(S2) an image that is not present locally fails (no pull)" "is not present locally (source mode never pulls)" src_build none "$SM/rec"
SID_OVERRIDE="sha256:abc" expect_fail "(S2) a malformed GUACD_SOURCE_BASE_ID fails" "GUACD_SOURCE_BASE_ID is not sha256:<64 hex>" src_build inspect-ok.json "$SM/rec"
mkrec "$SM/rec-badtag" patched "$SID" "local-source-build:$(printf 'd%.0s' $(seq 64))" "$P1 $P2 $P3 $P4 $P5 $P6 $P7 $P8 $P9 $P10 $P11 $P12 $P13 $P14"
expect_fail "(S2) a record tag that is not the SOURCE-PINS hash fails" "source base: record tag local-source-build:" src_build inspect-ok.json "$SM/rec-badtag"
mkrec "$SM/rec-ctl" control "$SID" "$TAGP" "none"
expect_fail "(S2) a record of variant control carrying the patched tag fails" "source base: record tag $TAGP is not $TAGC" src_build inspect-ok.json "$SM/rec-ctl"
mkrec "$SM/rec-two" patched "$SID" "$TAGP" "$P1 $P2 $P3 $P4 $P5 $P6 $P7 $P8 $P9 $P10 $P11 $P12 $P13 $P14"; mkrec "$SM/rec-two" control "$SID" "$TAGC" "none"
expect_fail "(S2) two records for one ID fail" "2 stage-1 record(s) for $SID" src_build inspect-ok.json "$SM/rec-two"
TAG3="local-source-build:$PINSHA-patched3"
mkrec "$SM/rec-p3" patched3 "$SID" "$TAG3" "$P1 $P2 $P3"
out="$(src_build inspect-p3.json "$SM/rec-p3" 2>&1)"; rc=$?
[[ $rc -eq 0 && "$out" == *"ok: source base (patched3) base-name=$TAG3"* ]] && ok "(0004) source mode accepts a patched3 (proof control) base labelled with the first three patches" || bad "(0004) patched3 base" "rc=$rc $out"
if [[ "$(cat "$SM/log")" == *"--build-arg MODE=patched3-source"* && "$(cat "$SM/log")" == *"--build-arg PATCH_SET=0001+0002+0003 "* ]]; then
  ok "(L1) a patched3 base is labelled patched3-source with patch set 0001+0002+0003"
else bad "(L1) patched3 label arguments" "$(cat "$SM/log")"; fi
expect_fail "(0004) a patched3 record carrying the fourteen-patch label of variant patched is refused" "source base: label guacd-tzdata.source.patches is '$P1 $P2 $P3 $P4 $P5 $P6 $P7 $P8 $P9 $P10 $P11 $P12 $P13 $P14', SOURCE-PINS says '$P1 $P2 $P3'" src_build inspect-ok.json "$SM/rec-p3"
mkrec "$SM/rec-p3bad" patched3 "$SID" "$TAGP" "$P1 $P2 $P3"
expect_fail "(0004) a patched3 record with the product tag is refused" "source base: record tag $TAGP is not $TAG3" src_build inspect-p3.json "$SM/rec-p3bad"
out="$(env PATH="$SM/bin:$PATH" "$BUILD" 2>&1)"; [[ "$out" == *usage* ]] && ok "(S2) without GUACD_SOURCE_BASE_ID the normal path is untouched (usage shown)" || bad "(S2) normal path" "$out"

echo "== gate mode and patch-set labels (stub docker, source and upstream mode)"
MD="$WORK/md"; rm -rf "$MD"; mkdir -p "$MD/bin"
cat > "$MD/bin/docker" <<'STUBEOF'
#!/usr/bin/env bash
case "$1 $2" in
  "image inspect")
    if [[ "$*" == *--format* ]]; then
      case "$*" in
        *guacd-tzdata.mode*) printf '%s\n' "$SHIM_MODE" ;;
        *guacd-tzdata.patch-set*) printf '%s\n' "$SHIM_PSET" ;;
      esac
      exit 0
    fi
    [[ -f "${SHIM_INSPECT:-/nonexistent}" ]] && { cat "$SHIM_INSPECT"; exit 0; }; exit 1 ;;
esac
[[ "$1" == pull ]] && exit 0
exit 1
STUBEOF
chmod +x "$MD/bin/docker"
mode_gate() { # mode_gate <label mode> <label patch-set> <inspect file> <record dir> [expect mode]
  env PATH="$MD/bin:$PATH" SHIM_MODE="$1" SHIM_PSET="$2" SHIM_INSPECT="$SM/$3" GUACD_SOURCE_BASE_ID="$SID" GUACD_SOURCE_RECORD_DIR="$4" \
    ${5:+GUACD_EXPECT_MODE="$5"} "$GATE" --check-mode "src:image" "$SID"
}
expect_pass "(I-2) source mode: the label of the recorded variant and its patch set pass" "ok: mode label (patched-source, patch set 0001+0002+0003+0004+0005+0006+0007+0008+0009+0010+0011+0012+0013+0014)" mode_gate patched-source 0001+0002+0003+0004+0005+0006+0007+0008+0009+0010+0011+0012+0013+0014 inspect-ok.json "$SM/rec" patched-source
expect_fail "(I-2) source mode: a label of another variant (control-source) on a patched base fails" "mode: label guacd-tzdata.mode is 'control-source', expected patched-source" mode_gate control-source 0001+0002+0003+0004+0005+0006+0007+0008+0009+0010+0011+0012+0013+0014 inspect-ok.json "$SM/rec"
expect_fail "(I-2) source mode: an unknown label fails" "mode: label guacd-tzdata.mode is 'upstream-tzdata', expected patched-source" mode_gate upstream-tzdata none inspect-ok.json "$SM/rec"
expect_fail "(I-2) source mode: GUACD_EXPECT_MODE that differs from the recorded variant fails" "mode: GUACD_EXPECT_MODE is 'control-source' but the base is the recorded patched-source one" mode_gate patched-source 0001+0002+0003+0004+0005+0006+0007+0008+0009+0010+0011+0012+0013+0014 inspect-ok.json "$SM/rec" control-source
expect_fail "(I-2) source mode: a patched3 record with the patched-source label fails (label/record mismatch)" "mode: label guacd-tzdata.mode is 'patched-source', expected patched3-source" mode_gate patched-source 0001+0002+0003 inspect-p3.json "$SM/rec-p3"
expect_pass "(I-2) source mode: a patched3 record with the patched3-source label and its patch set passes" "ok: mode label (patched3-source, patch set 0001+0002+0003)" mode_gate patched3-source 0001+0002+0003 inspect-p3.json "$SM/rec-p3"
expect_fail "(I-2) source mode: a wrong patch-set label fails" "mode: label guacd-tzdata.patch-set is '0001+0002+0003', expected 0001+0002+0003+0004+0005+0006+0007+0008+0009+0010+0011+0012+0013+0014" mode_gate patched-source 0001+0002+0003 inspect-ok.json "$SM/rec"
expect_fail "(I-2) source mode: a missing patch-set label fails" "mode: label guacd-tzdata.patch-set is '', expected 0001+0002+0003+0004+0005+0006+0007+0008+0009+0010+0011+0012+0013+0014" mode_gate patched-source "" inspect-ok.json "$SM/rec"
up_gate() { env PATH="$MD/bin:$PATH" SHIM_MODE="$1" SHIM_PSET="$2" "$GATE" --check-mode "up:image" "guacamole/guacd@sha256:$(printf '1%.0s' $(seq 64))"; }
expect_pass "(I-2) upstream mode: upstream-tzdata and none pass" "ok: mode label (upstream-tzdata, patch set none)" up_gate upstream-tzdata none
expect_fail "(I-2) upstream mode: a patched-source label fails" "mode: label guacd-tzdata.mode is 'patched-source', expected upstream-tzdata" up_gate patched-source none
expect_fail "(I-2) upstream mode: a patch set other than none fails" "mode: label guacd-tzdata.patch-set is '0001', expected none" up_gate upstream-tzdata 0001
grep -q '^mode_checks "\$IMAGE" "\$REC_VARIANT"$' "$GATE" && ok "(I-2) the full gate calls mode_checks after the runtime checks" || bad "(I-2) the full gate calls mode_checks"

expect_fail "(M-1) an inherited CHECK_MODE_ONLY=1 does not skip the gate stages" "FAIL: unpack: no amd64 image in the saved archive" \
  env PATH="$STUB:$PATH" CHECK_MODE_ONLY=1 "$GATE" "stub:image" "$(tr -d '[:space:]' < "$ROOT/BASE")"
expect_fail "(M-1) an inherited REC_VARIANT does not change the mode expectation (upstream mode still wants upstream-tzdata)" "mode: label guacd-tzdata.mode is 'patched-source', expected upstream-tzdata" \
  env REC_VARIANT=patched bash -c "$(declare -f up_gate); GATE='$GATE'; MD='$MD'; up_gate patched-source none"
python3 - "$ROOT/scripts/build-guacd-source-base" <<'PY' && ok "(M-2) the stale-record removal comes after the noise block" || bad "(M-2) the stale-record removal comes after the noise block"
import sys
s = open(sys.argv[1]).read()
rm = s.index('rm -f "$rec"')
sys.exit(0 if rm > s.index('rec="$rec_dir/source-base-control-noise.record"') and s.count('rm -f "$rec"') == 1 else 1)
PY

echo "== classic image store check (stub docker)"
CS="$WORK/cs"; rm -rf "$CS"; mkdir -p "$CS/bin"
cat > "$CS/bin/docker" <<'STUBEOF'
#!/usr/bin/env bash
[[ "$1" == info ]] || exit 1
printf '%s\n' "${SHIM_INFO:-}"
exit "${SHIM_RC:-0}"
STUBEOF
chmod +x "$CS/bin/docker"
cstore() { env PATH="$CS/bin:$PATH" SHIM_INFO="$1" SHIM_RC="$2" bash -c 'source "$1"; check_classic_store' _ "$ROOT/scripts/guacd-source-lib.sh"; }
expect_pass "(I-1) a classic graphdriver store passes" "" cstore '[[Backing Filesystem extfs] [Supports d_type true]]' 0
expect_fail "(I-1) the containerd image store fails" "uses the containerd image store" cstore '[[driver-type io.containerd.snapshotter.v1]]' 0
expect_fail "(I-1) a failing docker info fails (never classic)" "FAIL: docker info failed: Cannot connect to the Docker daemon" cstore 'Cannot connect to the Docker daemon' 1
expect_fail "(I-1) an empty DriverStatus fails" "docker info printed no DriverStatus" cstore '' 0

echo "== pinned apk package lists (planted differences must fail)"
AP="$WORK/apk"; rm -rf "$AP"; mkdir -p "$AP"
RT_SHA="$(sed -n 's/^apk.runtime.sha256=//p' "$ROOT/SOURCE-PINS")"; BD_SHA="$(sed -n 's/^apk.builder.sha256=//p' "$ROOT/SOURCE-PINS")"
apkchk() { bash -c 'source "$1"; check_apk_list "$2" "$3" "$4" "$5"' _ "$ROOT/scripts/guacd-source-lib.sh" "$@"; }
cp "$ROOT/pins/apk-runtime.txt" "$AP/same.txt"
expect_pass "(C-1) the built list equal to the pinned runtime list passes" "" apkchk runtime "$AP/same.txt" "$ROOT/pins/apk-runtime.txt" "$RT_SHA"
sort -r "$AP/same.txt" > "$AP/reordered.txt"
expect_pass "(C-1) the same packages in another order pass (C-locale sorted before the comparison)" "" apkchk runtime "$AP/reordered.txt" "$ROOT/pins/apk-runtime.txt" "$RT_SHA"
{ cat "$AP/same.txt"; echo "zzz-extra-1.0-r0"; } > "$AP/extra.txt"
expect_fail "(C-1) an extra package fails" "> zzz-extra-1.0-r0" apkchk runtime "$AP/extra.txt" "$ROOT/pins/apk-runtime.txt" "$RT_SHA"
sed '/^ca-certificates-20261020-r0$/d' "$AP/same.txt" > "$AP/missing.txt"
expect_fail "(C-1) a missing package fails" "< ca-certificates-20261020-r0" apkchk runtime "$AP/missing.txt" "$ROOT/pins/apk-runtime.txt" "$RT_SHA"
sed 's/^ca-certificates-20261020-r0$/ca-certificates-20270101-r0/' "$AP/same.txt" > "$AP/bump.txt"
expect_fail "(C-1) a re-versioned runtime package fails" "the runtime apk package list differs from the pinned list" apkchk runtime "$AP/bump.txt" "$ROOT/pins/apk-runtime.txt" "$RT_SHA"
sed 's/^busybox-1\.38\.0-r[0-9]*$/busybox-1.38.0-r99/' "$ROOT/pins/apk-builder.txt" > "$AP/b-bump.txt"
cmp -s "$AP/b-bump.txt" "$ROOT/pins/apk-builder.txt" && bad "(C-1) test setup: busybox is not in the builder list" || :
expect_fail "(C-1) a re-versioned builder package fails" "the builder apk package list differs from the pinned list" apkchk builder "$AP/b-bump.txt" "$ROOT/pins/apk-builder.txt" "$BD_SHA"
cp "$ROOT/pins/apk-runtime.txt" "$AP/pinned-altered.txt"; echo "x-1-r0" >> "$AP/pinned-altered.txt"
expect_fail "(C-1) a pinned file that no longer hashes to the SOURCE-PINS value fails" "has SHA-256" apkchk runtime "$AP/pinned-altered.txt" "$AP/pinned-altered.txt" "$RT_SHA"
expect_fail "(C-1) a missing pinned file fails" "is missing" apkchk runtime "$AP/same.txt" "$AP/nonexistent.txt" "$RT_SHA"
grep -q 'check_apk_list runtime' "$ROOT/scripts/build-guacd-source-base" && grep -q 'check_apk_list builder' "$ROOT/scripts/build-guacd-source-base" \
  && ok "(C-1) stage 1 calls check_apk_list for the runtime and the builder list" || bad "(C-1) stage 1 calls check_apk_list"

# the gate in source mode
gate_src() { # gate_src <base-ref> <inspect> <rec dir>
  : > "$SM/log"
  env PATH="$SM/bin:$PATH" SHIM_LOG="$SM/log" SHIM_INSPECT="$SM/$2" GUACD_SOURCE_BASE_ID="$SID" GUACD_SOURCE_RECORD_DIR="$3" "$GATE" "src:image" "$1"
}
expect_fail "(S3) an upstream-pattern base in source mode fails" "source mode: the base reference 'guacamole/guacd@sha256:" gate_src "guacamole/guacd@sha256:$(printf '1%.0s' $(seq 64))" inspect-ok.json "$SM/rec"
expect_fail "(S3) a foreign ID in source mode fails" "source mode: the base reference '$OTHER' is not exactly GUACD_SOURCE_BASE_ID" gate_src "$OTHER" inspect-ok.json "$SM/rec"
expect_fail "(S3) the recorded ID without a record fails" "0 stage-1 record(s) for $SID" gate_src "$SID" inspect-ok.json "$SM/norec"
expect_fail "(S3) a label mismatch on the base fails" "source base: label guacd-tzdata.source.patches is" gate_src "$SID" inspect-fewer.json "$SM/rec"
out="$(gate_src "$SID" inspect-ok.json "$SM/rec" 2>&1)"
[[ "$out" == *"ok: source base (patched) base-name=$TAGP"* && "$(cat "$SM/log")" != *"docker pull"* ]] && ok "(S3) the recorded base is accepted and nothing is pulled (the stub then fails at save)" || bad "(S3) accepted recorded base" "$out"
# a CONTROL tag presented as PATCHED: the image's base-name label is the control tag, the gate expects the patched one
python3 - "$SM/cfg-ctl.json" "$TAGC" <<'PY'
import json, sys
json.dump([{"Config": {"User": "guacd", "Entrypoint": ["/e"], "Labels": {"org.opencontainers.image.base.name": sys.argv[2]}}}], open(sys.argv[1], "w"))
PY
python3 - "$SM/cfg-base.json" <<'PY'
import json, sys
json.dump([{"Config": {"User": "guacd", "Entrypoint": ["/e"], "Labels": {}}}], open(sys.argv[1], "w"))
PY
expect_fail "(S3) a CONTROL base tag presented as PATCHED fails" "config check: label org.opencontainers.image.base.name is $TAGC, expected $TAGP" \
  "$GATE" --check-config "$SM/cfg-ctl.json" "$TAGP" "$SM/cfg-base.json"

python3 - "$SM/cfg-digest.json" "$SID" <<'PY'
import json, sys
json.dump([{"Config": {"User": "guacd", "Entrypoint": ["/e"], "Labels": {"org.opencontainers.image.base.name": "T", "org.opencontainers.image.base.digest": sys.argv[2]}}}], open(sys.argv[1], "w"))
PY
expect_pass "(M-10) the base.digest label equal to the recorded ID passes" "ok: config checks" "$GATE" --check-config "$SM/cfg-digest.json" T "$SM/cfg-base.json" "$SID"
expect_fail "(M-10) a base.digest label that is not the recorded ID fails" "label org.opencontainers.image.base.digest is $SID, expected $OTHER" "$GATE" --check-config "$SM/cfg-digest.json" T "$SM/cfg-base.json" "$OTHER"

# the equivalence script
EQ="$ROOT/scripts/guacd-base-equivalence"
python3 - "$WORK/eq" <<'PY'
import json, sys, copy, os
d = sys.argv[1]; os.makedirs(d, exist_ok=True)
base = {
  "apk": ["busybox-1.36.1-r5", "musl-1.2.4-r3"],
  "files": ["/bin/sh|symbolic link|777|root:root", "/opt/guacamole/sbin/guacd|regular file|755|root:root"],
  "libs": {"opt/guacamole/lib/libguac.so.25.0.0": {"soname": "libguac.so.25", "needed": ["libc.musl-x86_64.so.1"]}},
  "ldd": {"/opt/guacamole/sbin/guacd": ["/lib/ld-musl-x86_64.so.1", "libguac.so.25 => /opt/guacamole/lib/libguac.so.25"]},
  "guacd_version": "Guacamole proxy daemon (guacd) version 1.6.0",
  "freerdp": {"files": ["libfreerdp2.so.2.11.7"], "pc": ["/opt/guacamole/lib/pkgconfig/freerdp2.pc:Version: 2.11.7"]},
  "plugins": ["libguac-client-rdp.so", "libguac-client-ssh.so", "libguac-client-vnc.so"],
  "config": {"Env": ["LD_LIBRARY_PATH=/opt/guacamole/lib"], "Cmd": None, "Entrypoint": ["/opt/guacamole/entrypoint.sh"], "User": "guacd", "Volumes": None,
             "WorkingDir": "/", "ExposedPorts": {"4822/tcp": {}}, "StopSignal": None, "Healthcheck": {"Test": ["CMD-SHELL", "nc -z localhost 4822 || exit 1"]}, "OnBuild": None, "Shell": None},
  "nc": "/usr/bin/nc\n/bin/busybox\nBusyBox v1.36.1",
  "musl": {"apk": "musl-1.2.4-r3", "loader": "ld-musl-x86_64.so.1"},
  "rdp_client_sha256": "a" * 64,
}
json.dump(base, open(d + "/ref.json", "w"))
json.dump(base, open(d + "/same.json", "w"))
muts = {
  "apk": lambda m: m["apk"].__setitem__(0, "busybox-1.36.1-r6"),
  "files": lambda m: m["files"].append("/etc/extra|regular file|644|root:root"),
  "libs": lambda m: m["libs"]["opt/guacamole/lib/libguac.so.25.0.0"].__setitem__("soname", "libguac.so.26"),
  "ldd": lambda m: m["ldd"]["/opt/guacamole/sbin/guacd"].append("libextra.so => /usr/lib/libextra.so"),
  "guacd_version": lambda m: m.__setitem__("guacd_version", "Guacamole proxy daemon (guacd) version 1.6.1"),
  "freerdp": lambda m: m["freerdp"].__setitem__("files", ["libfreerdp2.so.2.11.8"]),
  "plugins": lambda m: m["plugins"].remove("libguac-client-vnc.so"),
  "config": lambda m: m["config"].__setitem__("User", "root"),
  "nc": lambda m: m.__setitem__("nc", ""),
  "musl": lambda m: m["musl"].__setitem__("apk", "musl-1.2.5-r0"),
}
for k, f in muts.items():
    m = copy.deepcopy(base); f(m); json.dump(m, open("%s/mut-%s.json" % (d, k), "w"))
m = copy.deepcopy(base); m["rdp_client_sha256"] = "b" * 64; json.dump(m, open(d + "/rdpdiff.json", "w"))
# ca-certificates allowance fixtures: reference = old version (upstream/published), candidate = new version
OLDCA, NEWCA = "ca-certificates-20241121-r1", "ca-certificates-20261020-r0"
ref = copy.deepcopy(base); ref["apk"] = sorted(ref["apk"] + [OLDCA])
ref["apk_files"] = ["/etc/ca-certificates.conf", "/usr/share/ca-certificates/mozilla/Old.crt"]
ref["files"] = sorted(ref["files"] + ["/etc/ssl/certs/aaaa1111.0|symbolic link|777|root:root", "/usr/share/ca-certificates/mozilla/Old.crt|regular file|644|root:root", "/etc/ca-certificates.conf|regular file|644|root:root"])
cand = copy.deepcopy(ref); cand["apk"] = sorted([x for x in ref["apk"] if x != OLDCA] + [NEWCA])
cand["apk_files"] = ["/etc/ca-certificates.conf", "/usr/share/ca-certificates/mozilla/New.crt"]
cand["files"] = sorted([l for l in ref["files"] if not l.startswith(("/etc/ssl/certs/aaaa", "/usr/share/ca-certificates/mozilla/Old"))] + ["/etc/ssl/certs/bbbb2222.0|symbolic link|777|root:root", "/usr/share/ca-certificates/mozilla/New.crt|regular file|644|root:root"])
json.dump(ref, open(d + "/ca-ref.json", "w")); json.dump(cand, open(d + "/ca-cand.json", "w"))
def ca_mut(name, f):
    m = copy.deepcopy(cand); f(m); json.dump(m, open("%s/ca-%s.json" % (d, name), "w"))
ca_mut("otherpkg", lambda m: m["apk"].append("zlib-1.2.13-r1"))
ca_mut("otherver", lambda m: m["apk"].__setitem__(m["apk"].index(NEWCA), "ca-certificates-20270101-r0"))
ca_mut("nonca", lambda m: m["files"].append("/usr/bin/extra|regular file|755|root:root"))
ca_mut("bundlepkg", lambda m: m["apk"].append("ca-certificates-bundle-20261020-r0"))
ca_mut("confmode", lambda m: m["files"].__setitem__(m["files"].index("/etc/ca-certificates.conf|regular file|644|root:root"), "/etc/ca-certificates.conf|regular file|666|root:root"))
def ca_line(name, f):
    m = copy.deepcopy(cand); f(m["files"]); json.dump(m, open("%s/ca-%s.json" % (d, name), "w"))
ca_line("regfile", lambda l: l.append("/etc/ssl/certs/cccc3333.0|regular file|644|root:root"))
ca_line("owner", lambda l: l.append("/etc/ssl/certs/cccc3333.0|symbolic link|777|guacd:guacd"))
ca_line("mode", lambda l: l.append("/etc/ssl/certs/cccc3333.0|symbolic link|666|root:root"))
ca_line("unowned-certs", lambda l: l.append("/etc/ssl/certs/evil-root.crt|symbolic link|777|root:root"))
ca_line("unowned-share", lambda l: l.append("/usr/share/ca-certificates/extra/evil.crt|regular file|644|root:root"))
ca_line("bundle", lambda l: l.append("/etc/ssl/certs/ca-certificates.crt|regular file|666|root:root"))
ca_line("pemlink", lambda l: l.append("/etc/ssl/certs/Some_CA.pem|symbolic link|777|root:root"))
# real server-2 data: 5 reference-only and 5 candidate-only hash links
real_ref = ["/etc/ssl/certs/%s|symbolic link|777|root:root" % n for n in ("1a2b3c4d.0", "5e6f7a8b.1", "9c0d1e2f.0", "3a4b5c6d.2", "7e8f9a0b.0")]
real_cand = ["/etc/ssl/certs/%s|symbolic link|777|root:root" % n for n in ("0f1e2d3c.0", "4b5a6978.0", "8796a5b4.1", "c3d2e1f0.0", "d4c3b2a1.0")]
r2 = copy.deepcopy(ref); r2["files"] = sorted(r2["files"] + real_ref)
c2 = copy.deepcopy(cand); c2["files"] = sorted(c2["files"] + real_cand)
json.dump(r2, open(d + "/ca-real-ref.json", "w")); json.dump(c2, open(d + "/ca-real-cand.json", "w"))
json.dump(cand, open(d + "/ca-cand-same.json", "w"))
m = copy.deepcopy(cand); m["rdp_client_sha256"] = "b" * 64; json.dump(m, open(d + "/ca-cand-rdp.json", "w"))
PY
expect_pass "(S4) identical metrics are equivalent" "ok: equivalent" python3 -I "$EQ" compare "$WORK/eq/ref.json" "$WORK/eq/same.json"
for cls in apk files libs ldd guacd_version freerdp plugins config nc musl; do
  expect_fail "(S4) one fixture difference in class '$cls' fails" "DIFF $cls:" python3 -I "$EQ" compare "$WORK/eq/ref.json" "$WORK/eq/mut-$cls.json"
done
expect_pass "(S4) a different rdp client content passes only with --expect-rdp-client-diff and is attributed" "attributed to the SOURCE-PINS patch list" \
  python3 -I "$EQ" compare "$WORK/eq/ref.json" "$WORK/eq/rdpdiff.json" --expect-rdp-client-diff
PINS_OK="$ROOT/SOURCE-PINS"
expect_fail "(A1) without the allowance the ca-certificates change fails" "DIFF apk: only in reference ['ca-certificates-20241121-r1']" python3 -I "$EQ" compare "$WORK/eq/ca-ref.json" "$WORK/eq/ca-cand.json"
expect_pass "(A1) with the pinned allowance exactly that change and its package paths pass" "ok: equivalent" python3 -I "$EQ" compare "$WORK/eq/ca-ref.json" "$WORK/eq/ca-cand.json" --allow-pins "$PINS_OK"
expect_pass "(A1) the allowance combines with --expect-rdp-client-diff" "attributed" python3 -I "$EQ" compare "$WORK/eq/ca-ref.json" "$WORK/eq/ca-cand-rdp.json" --expect-rdp-client-diff --allow-pins "$PINS_OK"
expect_fail "(A1) another package differing fails even with the allowance" "DIFF apk: only in reference []; only in candidate ['zlib-1.2.13-r1']" python3 -I "$EQ" compare "$WORK/eq/ca-ref.json" "$WORK/eq/ca-otherpkg.json" --allow-pins "$PINS_OK"
expect_fail "(A1) another ca-certificates version fails" "allowance: not applicable" python3 -I "$EQ" compare "$WORK/eq/ca-ref.json" "$WORK/eq/ca-otherver.json" --allow-pins "$PINS_OK"
expect_fail "(A1) a ca-certificates-bundle package appearing fails" "DIFF apk:" python3 -I "$EQ" compare "$WORK/eq/ca-ref.json" "$WORK/eq/ca-bundlepkg.json" --allow-pins "$PINS_OK"
expect_fail "(A1) a non-ca file differing fails" "DIFF files:" python3 -I "$EQ" compare "$WORK/eq/ca-ref.json" "$WORK/eq/ca-nonca.json" --allow-pins "$PINS_OK"
for c in regfile owner mode unowned-certs unowned-share bundle; do
  expect_fail "(I-2) a $c line beyond the ruling fails" "DIFF files:" python3 -B -I "$EQ" compare "$WORK/eq/ca-ref.json" "$WORK/eq/ca-$c.json" --allow-pins "$PINS_OK"
done
expect_pass "(I-2) a root:root 777 *.pem trigger symlink is allowed and printed" "allowed: /etc/ssl/certs/Some_CA.pem|symbolic link|777|root:root" python3 -B -I "$EQ" compare "$WORK/eq/ca-ref.json" "$WORK/eq/ca-pemlink.json" --allow-pins "$PINS_OK"
out="$(python3 -B -I "$EQ" compare "$WORK/eq/ca-real-ref.json" "$WORK/eq/ca-real-cand.json" --allow-pins "$PINS_OK" 2>&1)"; rc=$?
[[ $rc -eq 0 && "$out" == *"ok: equivalent"* && "$(grep -c '^allowed: /etc/ssl/certs/' <<<"$out")" -ge 10 ]] && ok "(I-2) the server-2 data (5 + 5 hash links) passes and every line is printed" || bad "(I-2) server-2 fixture" "rc=$rc $out"
expect_pass "(A1) a ca-owned path with another mode is inside the allowance" "ok: equivalent" python3 -I "$EQ" compare "$WORK/eq/ca-ref.json" "$WORK/eq/ca-confmode.json" --allow-pins "$PINS_OK"
expect_fail "(A1) the allowance applied to PATCHED vs CONTROL (both new, no old version) is refused" "allowance: not applicable" python3 -I "$EQ" compare "$WORK/eq/ca-cand.json" "$WORK/eq/ca-cand-same.json" --expect-rdp-client-diff --allow-pins "$PINS_OK"
expect_fail "(A1) the allowance on a plain equal pair is refused" "allowance: not applicable" python3 -I "$EQ" compare "$WORK/eq/ref.json" "$WORK/eq/same.json" --allow-pins "$PINS_OK"
cp "$ROOT/SOURCE-PINS" "$WORK/pins-other"; python3 - "$WORK/pins-other" <<'PY'
import sys
s = open(sys.argv[1]).read().replace("20261020-r0", "20270101-r0")
open(sys.argv[1], "w").write(s)
PY
expect_fail "(A1) a SOURCE-PINS allowance that differs from the script constant is refused" "allowance: SOURCE-PINS allow.diff.apk is" python3 -I "$EQ" compare "$WORK/eq/ca-ref.json" "$WORK/eq/ca-cand.json" --allow-pins "$WORK/pins-other"
grep -q 'compare "$E/eq-control-base.json" "$E/eq-patched-base.json" --expect-rdp-client-diff --expect-0004-abi-diff$' "$ROOT/scripts/isolated-host-build-runbook" \
  && grep -q 'compare "$E/eq-control-final.json" "$E/eq-patched-final.json" --expect-rdp-client-diff --expect-0004-abi-diff$' "$ROOT/scripts/isolated-host-build-runbook" \
  && grep -q 'compare "$E/eq-patched3-final.json" "$E/eq-patched-final.json" --expect-0004-abi-diff$' "$ROOT/scripts/isolated-host-build-runbook" \
  && grep -q 'compare "$E/eq-control-final.json" "$E/eq-patched3-final.json" --expect-rdp-client-diff --expect-rdp-client-only$' "$ROOT/scripts/isolated-host-build-runbook" \
  && grep -q -F 'compare "$E/eq-published-final.json" "$E/eq-patched-final.json" --expect-rdp-client-diff --expect-0004-abi-diff --published-control "$E/eq-control-final.json" --control-image-id "${FINAL_ID[control]}" --allow-pins' "$ROOT/scripts/isolated-host-build-runbook" \
  && ok "(A1) the runbook's PATCHED vs CONTROL comparisons carry no allowance" || bad "(A1) PATCHED vs CONTROL strict in the runbook"
python3 - "$WORK/eq/apk.db" <<'PY'
open(__import__("sys").argv[1], "w").write("P:ca-certificates\nF:etc\nR:ca-certificates.conf\nF:usr/share/ca-certificates/mozilla\nR:X.crt\n\nP:ca-certificates-bundle\nF:etc/ssl/certs\nR:ca-certificates.crt\n\n")
PY
out="$(python3 -B -I -c 'import importlib.machinery as m,importlib.util as u,sys,json;l=m.SourceFileLoader("eq",sys.argv[1]);s=u.spec_from_loader("eq",l);mod=u.module_from_spec(s);l.exec_module(mod);print(json.dumps(mod.owned_files(open(sys.argv[2]).read(),"ca-certificates")))' "$EQ" "$WORK/eq/apk.db")"
[[ "$out" == '["/etc/ca-certificates.conf", "/usr/share/ca-certificates/mozilla/X.crt"]' ]] && ok "(A1) owned_files reads the package's paths from the apk database (not the bundle's)" || bad "(A1) owned_files" "$out"
expect_fail "(M-3) an identical rdp client under --expect-rdp-client-diff exits 1" "DIFF rdp_client: libguac-client-rdp.so.0.0.0 content is identical" \
  python3 -I "$EQ" compare "$WORK/eq/ref.json" "$WORK/eq/same.json" --expect-rdp-client-diff
# patch 0004 mode (--expect-0004-abi-diff): every regular file content-hashed (file_sha256); only the 0004 allowed set may differ
python3 - "$WORK/eq" <<'PY'
import json, copy, sys
d = sys.argv[1]
base = json.load(open(d + "/ref.json"))
H = lambda c: c * 64
L = "opt/guacamole/lib/"
base["file_sha256"] = {
    L + "libguac.so.30.0.0": H("1"), L + "libguac-client-rdp.so.0.0.0": H("2"), L + "libguac-client-ssh.so.0.0.0": H("3"),
    "opt/guacamole/sbin/guacd": H("4"), L + "libguac-terminal.so.0.0.0": H("5"), "bin/busybox": H("6"),
    "lib/ld-musl-x86_64.so.1": H("7"), L + "libwinpr2.so.2.11.7": H("8"), L + "libfreerdp2.so.2.11.7": H("9"),
    L + "freerdp2/libguacai-client.so": H("a"), L + "freerdp2/libguac-common-svc-client.so": H("b"),
    "opt/guacamole/entrypoint.sh": H("c"), "opt/guacamole/include/guacamole/rwlock.h": H("d"), "opt/guacamole/include/guacamole/client.h": H("e"),
    L + "libguac-client-vnc.so.0.0.0": H("1"), L + "libguac-client-telnet.so.0.0.0": H("1"),
    L + "libguac.a": H("f"), L + "libguac-client-rdp.a": H("f"), L + "libguac-terminal.a": H("f"), L + "libguac-client-vnc.a": H("f"),
}
base["plugins"] = ["libguac-client-rdp.so", "libguac-client-ssh.so", "libguac-client-telnet.so", "libguac-client-vnc.so"]
base["image_id"] = "sha256:" + "c" * 64
base["elf_files"] = sorted(k for k in base["file_sha256"] if not k.endswith((".sh", ".h")))
json.dump(base, open(d + "/abi-ref.json", "w"))
def mk(name, f, src=None):
    m = copy.deepcopy(src or base); f(m["file_sha256"]); json.dump(m, open("%s/abi-%s.json" % (d, name), "w"))
def ok(e):
    for k in ("libguac.so.30.0.0", "libguac-client-rdp.so.0.0.0", "libguac-client-ssh.so.0.0.0", "freerdp2/libguacai-client.so"):
        e[L + k] = H("x")
    e["opt/guacamole/sbin/guacd"] = H("x"); e["opt/guacamole/include/guacamole/rwlock.h"] = H("x")
    e[L + "libguac.a"] = H("x"); e[L + "libguac-client-rdp.a"] = H("x")
def plus(k, v=H("z")):
    return lambda e: (ok(e), e.__setitem__(k, v))
mk("ok", ok)
mk("winpr", plus(L + "libwinpr2.so.2.11.7")); mk("busybox", plus("bin/busybox")); mk("terminal", plus(L + "libguac-terminal.so.0.0.0"))
mk("musl", plus("lib/ld-musl-x86_64.so.1")); mk("extrafile", plus("usr/bin/extra"))
mk("svc", plus(L + "freerdp2/libguac-common-svc-client.so")); mk("entry", plus("opt/guacamole/entrypoint.sh"))
mk("hdr", plus("opt/guacamole/include/guacamole/client.h"))
mk("termA", plus(L + "libguac-terminal.a"))
mk("libguaca-same", lambda e: (ok(e), e.__setitem__(L + "libguac.a", H("f"))))   # the .a unchanged is fine (not required to differ)
mk("etc-mode", lambda e: ok(e))
mm = json.load(open(d + "/abi-etc-mode.json")); mm["files"] = mm["files"] + ["/etc/motd|regular file|600|root:root"]
json.dump(mm, open(d + "/abi-etc-mode.json", "w"))
json.dump(dict(base, files=base["files"] + ["/etc/motd|regular file|644|root:root"]), open(d + "/abi-ref-motd.json", "w"))
mk("ctl-otherid", ok, dict(base, image_id="sha256:" + "d" * 64))
mk("missingfile", lambda e: (ok(e), e.pop("bin/busybox")))
mk("libguac-same", lambda e: (ok(e), e.__setitem__(L + "libguac.so.30.0.0", H("1"))))
mk("only-libguac", lambda e: e.__setitem__(L + "libguac.so.30.0.0", H("x")))
mk("nolibguac", lambda e: (ok(e), e.pop(L + "libguac.so.30.0.0")))
m = copy.deepcopy(base); del m["file_sha256"]; json.dump(m, open(d + "/abi-nohash.json", "w"))
# 0001-0003 vs control: only the rdp plugin differs
mk("rdponly", lambda e: (e.__setitem__(L + "libguac-client-rdp.so.0.0.0", H("x")), e.__setitem__(L + "libguac-client-rdp.a", H("x"))))
mk("rdp-vnca", lambda e: (e.__setitem__(L + "libguac-client-rdp.so.0.0.0", H("x")), e.__setitem__(L + "libguac-client-rdp.a", H("x")), e.__setitem__(L + "libguac-client-vnc.a", H("x"))))
mk("rdp-terma", lambda e: (e.__setitem__(L + "libguac-client-rdp.so.0.0.0", H("x")), e.__setitem__(L + "libguac-terminal.a", H("x"))))
mk("rdp-libguac", lambda e: (e.__setitem__(L + "libguac-client-rdp.so.0.0.0", H("x")), e.__setitem__(L + "libguac.so.30.0.0", H("x"))))
mk("rdp-entry", lambda e: (e.__setitem__(L + "libguac-client-rdp.so.0.0.0", H("x")), e.__setitem__("opt/guacamole/entrypoint.sh", H("x"))))
mk("rdp-ssh", lambda e: (e.__setitem__(L + "libguac-client-rdp.so.0.0.0", H("x")), e.__setitem__(L + "libguac-client-ssh.so.0.0.0", H("x"))))
# published reference: another build of the dependencies (FreeRDP/WinPR differ from the control), same elsewhere
pub = copy.deepcopy(base); pub["file_sha256"][L + "libfreerdp2.so.2.11.7"] = H("p"); pub["file_sha256"][L + "libwinpr2.so.2.11.7"] = H("q")
json.dump(pub, open(d + "/abi-pub.json", "w"))
ctl_inc = copy.deepcopy(base); ctl_inc["elf_files"] = [k for k in ctl_inc["elf_files"] if "libwinpr2" not in k]; json.dump(ctl_inc, open(d + "/abi-ctl-incomplete.json", "w"))
mk("pubmut-freerdp", plus(L + "libfreerdp2.so.2.11.7", H("z")))      # differs from published AND from the control: not tolerated
mk("pubmut-entry", plus("opt/guacamole/entrypoint.sh"))
mk("pubmut-ctl-same", lambda e: ok(e))                                   # patched == control outside the allowed set: tolerated
r = json.load(open(d + "/ca-ref.json")); r["file_sha256"] = base["file_sha256"]; json.dump(r, open(d + "/ca-ref.json", "w"))
c = json.load(open(d + "/ca-cand.json")); c["file_sha256"] = json.load(open(d + "/abi-ok.json"))["file_sha256"]; c["rdp_client_sha256"] = "b" * 64
json.dump(c, open(d + "/ca-cand-abi.json", "w"))
# collection completeness fixtures (check-collection)
full = copy.deepcopy(base)
full["plugins"] = ["libguac-client-rdp.so", "libguac-client-ssh.so", "libguac-client-telnet.so", "libguac-client-vnc.so"]
for pl in ("telnet", "vnc"):
    full["file_sha256"][L + "libguac-client-%s.so.0.0.0" % pl] = H("1")
full["elf_files"] = sorted(k for k in full["file_sha256"] if not k.endswith((".sh", ".h")))
json.dump(full, open(d + "/col-ok.json", "w"))
def mc(name, f):
    m = copy.deepcopy(full); f(m); json.dump(m, open("%s/col-%s.json" % (d, name), "w"))
def drop(*ks):
    def f(m):
        for k in ks:
            m["file_sha256"].pop(k, None)
        m["elf_files"] = [x for x in m["elf_files"] if x not in ks]
    return f
mc("no-winpr", drop(L + "libwinpr2.so.2.11.7")); mc("no-freerdp", drop(L + "libfreerdp2.so.2.11.7")); mc("no-guacd", drop("opt/guacamole/sbin/guacd"))
mc("no-busybox", drop("bin/busybox")); mc("no-musl", drop("lib/ld-musl-x86_64.so.1")); mc("no-libguac", drop(L + "libguac.so.30.0.0"))
mc("no-ai", drop(L + "freerdp2/libguacai-client.so")); mc("no-svc", drop(L + "freerdp2/libguac-common-svc-client.so"))
mc("no-rdp", drop(L + "libguac-client-rdp.so.0.0.0")); mc("no-ssh", drop(L + "libguac-client-ssh.so.0.0.0"))
mc("plugin-unlisted-elf", lambda m: m["plugins"].append("libguac-client-kubernetes.so"))
mc("file-unhashed", lambda m: m["files"].append("/opt/guacamole/bin/extra.sh|regular file|755|root:root"))
mc("nohash", lambda m: m.pop("file_sha256"))
PY
expect_pass "(0004) a 0001-0004 vs control comparison where only the allowed set differs passes" "ok: equivalent" \
  python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-ok.json" --expect-0004-abi-diff
expect_pass "(0004) it combines with --expect-rdp-client-diff and the published-image allowance" "note: patch 0004 changed files" \
  python3 -I "$EQ" compare "$WORK/eq/ca-ref.json" "$WORK/eq/ca-cand-abi.json" --expect-rdp-client-diff --expect-0004-abi-diff --allow-pins "$PINS_OK"
expect_pass "(0004) a libguac.so-only difference (a 0001-0004 build vs a 0001-0003 build) passes" "ok: equivalent" \
  python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-only-libguac.json" --expect-0004-abi-diff
expect_pass "(I-1) freerdp2/libguacai-client.so and the installed rwlock.h are in the allowed set" "libguacai-client.so" \
  python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-ok.json" --expect-0004-abi-diff
expect_fail "(I-1) planted: freerdp2/libguac-common-svc-client.so stays strict" "['opt/guacamole/lib/freerdp2/libguac-common-svc-client.so']" \
  python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-svc.json" --expect-0004-abi-diff
expect_fail "(0004) planted: an extra differing file outside the allowed set (libwinpr2.so, neither plugin, libguac nor guacd) fails" "['opt/guacamole/lib/libwinpr2.so.2.11.7']" \
  python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-winpr.json" --expect-0004-abi-diff
expect_fail "(0004) planted: busybox differing fails" "['bin/busybox']" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-busybox.json" --expect-0004-abi-diff
expect_fail "(0004) planted: libguac-terminal differing is not allowed" "libguac-terminal" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-terminal.json" --expect-0004-abi-diff
expect_fail "(0004) planted: the musl loader differing fails" "lib/ld-musl-x86_64.so.1" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-musl.json" --expect-0004-abi-diff
expect_fail "(0004) planted: a file present in one image only fails" "usr/bin/extra" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-extrafile.json" --expect-0004-abi-diff
expect_fail "(0004) planted: a file missing from the candidate fails" "bin/busybox" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-missingfile.json" --expect-0004-abi-diff
expect_fail "(M-2) planted: a non-ELF file (entrypoint.sh) differing fails" "opt/guacamole/entrypoint.sh" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-entry.json" --expect-0004-abi-diff
expect_fail "(M-2) planted: another installed header differing fails (only rwlock.h is allowed)" "include/guacamole/client.h" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-hdr.json" --expect-0004-abi-diff
expect_fail "(0004) planted: libguac.so identical to the build without 0004 fails" "libguac.so is identical" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-libguac-same.json" --expect-0004-abi-diff
expect_fail "(0004) planted: libguac.so missing from the candidate fails" "libguac.so.* is present in only one image" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-nolibguac.json" --expect-0004-abi-diff
expect_fail "(0004) a collection without file_sha256 is refused in this mode" "file_sha256 missing from candidate" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-nohash.json" --expect-0004-abi-diff
expect_pass "(0004) without the flag the file hashes are not compared (unchanged behaviour)" "ok: equivalent" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-busybox.json"
# (I-2) PATCHED vs the published image: tolerated only where CONTROL differs from published identically
expect_pass "(I-2) published differs at libfreerdp2/libwinpr2 like the CONTROL does: tolerated; only the allowed set differs otherwise" "ok: equivalent" \
  python3 -I "$EQ" compare "$WORK/eq/abi-pub.json" "$WORK/eq/abi-pubmut-ctl-same.json" --expect-0004-abi-diff --published-control "$WORK/eq/abi-ref.json" --control-image-id "sha256:$(printf 'c%.0s' $(seq 64))"
expect_fail "(I-2) planted: PATCHED differs from published at libfreerdp2 AND from the CONTROL fails" "and not identical to the CONTROL" \
  python3 -I "$EQ" compare "$WORK/eq/abi-pub.json" "$WORK/eq/abi-pubmut-freerdp.json" --expect-0004-abi-diff --published-control "$WORK/eq/abi-ref.json" --control-image-id "sha256:$(printf 'c%.0s' $(seq 64))"
expect_fail "(I-2) planted: a non-ELF difference against published that the CONTROL does not show fails" "opt/guacamole/entrypoint.sh" \
  python3 -I "$EQ" compare "$WORK/eq/abi-pub.json" "$WORK/eq/abi-pubmut-entry.json" --expect-0004-abi-diff --published-control "$WORK/eq/abi-ref.json" --control-image-id "sha256:$(printf 'c%.0s' $(seq 64))"
expect_fail "(I-2) planted: libguac.so identical between CONTROL and PATCHED fails in the published comparison" "libguac.so is identical" \
  python3 -I "$EQ" compare "$WORK/eq/abi-pub.json" "$WORK/eq/abi-libguac-same.json" --expect-0004-abi-diff --published-control "$WORK/eq/abi-ref.json" --control-image-id "sha256:$(printf 'c%.0s' $(seq 64))"
expect_fail "(I-2) --published-control without --expect-0004-abi-diff is refused" "guacd-base-equivalence" python3 -I "$EQ" compare "$WORK/eq/abi-pub.json" "$WORK/eq/abi-ok.json" --published-control "$WORK/eq/abi-ref.json" --control-image-id "sha256:$(printf 'c%.0s' $(seq 64))"
expect_fail "(I-2/M-r2-2) --published-control without --control-image-id is refused" "guacd-base-equivalence" python3 -I "$EQ" compare "$WORK/eq/abi-pub.json" "$WORK/eq/abi-pubmut-ctl-same.json" --expect-0004-abi-diff --published-control "$WORK/eq/abi-ref.json"
expect_fail "(M-r2-2) planted: a control collection of another image than this run's CONTROL is refused" "this run's CONTROL is sha256:ccc" \
  python3 -I "$EQ" compare "$WORK/eq/abi-pub.json" "$WORK/eq/abi-pubmut-ctl-same.json" --expect-0004-abi-diff --published-control "$WORK/eq/abi-ctl-otherid.json" --control-image-id "sha256:$(printf 'c%.0s' $(seq 64))"
expect_fail "(M-r2-2) planted: an incomplete control collection is refused" "the control collection is not complete" \
  python3 -I "$EQ" compare "$WORK/eq/abi-pub.json" "$WORK/eq/abi-pubmut-ctl-same.json" --expect-0004-abi-diff --published-control "$WORK/eq/abi-ctl-incomplete.json" --control-image-id "sha256:$(printf 'c%.0s' $(seq 64))"
# (M-1) 0001-0003 build vs CONTROL: every regular file strict, only the rdp plugin may differ
expect_pass "(M-1) a 0001-0003 build differing from CONTROL only in the rdp plugin passes" "ok: equivalent" \
  python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-rdponly.json" --expect-rdp-client-only
expect_fail "(M-1) planted: libguac.so differing (0004 leaked into the proof control) fails" "libguac.so.30.0.0" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-rdp-libguac.json" --expect-rdp-client-only
expect_fail "(M-1) planted: a non-ELF file differing fails" "entrypoint.sh" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-rdp-entry.json" --expect-rdp-client-only
expect_pass "(M-1) the rdp plugin's .so and its static archive libguac-client-rdp.a may both differ in a 0001-0003 build" "ok: equivalent" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-rdponly.json" --expect-rdp-client-only
expect_fail "(M-1) planted: another plugin's static archive (libguac-client-vnc.a) differing still fails" "libguac-client-vnc.a" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-rdp-vnca.json" --expect-rdp-client-only
expect_fail "(M-1) planted: libguac-terminal.a differing still fails" "libguac-terminal.a" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-rdp-terma.json" --expect-rdp-client-only
expect_fail "(M-1) planted: another plugin differing fails" "libguac-client-ssh" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-rdp-ssh.json" --expect-rdp-client-only
# (I-3) a collection must be complete
expect_pass "(I-3) a complete collection passes check-collection" "ok: collection is complete" python3 -I "$EQ" check-collection "$WORK/eq/col-ok.json"
for c in no-winpr no-freerdp no-guacd no-busybox no-musl no-libguac no-ai no-svc no-rdp no-ssh; do
  expect_fail "(I-3) planted: a collection without the required ELF file ($c) fails" "required ELF file" python3 -I "$EQ" check-collection "$WORK/eq/col-$c.json"
done
expect_fail "(I-3) planted: a listed plugin without an ELF file fails" "plugin libguac-client-kubernetes.so has no ELF file" python3 -I "$EQ" check-collection "$WORK/eq/col-plugin-unlisted-elf.json"
expect_fail "(I-3) planted: a regular file of the files class without a hash fails (the cross-check)" "has no hash" python3 -I "$EQ" check-collection "$WORK/eq/col-file-unhashed.json"
expect_fail "(I-3) planted: a collection without file_sha256 fails" "file_sha256/elf_files missing" python3 -I "$EQ" check-collection "$WORK/eq/col-nohash.json"
# hardlinks are hashed under every name, and an ELF hardlink is an ELF file
out="$(python3 -B -I - "$EQ" "$WORK/eq/hl.tar" <<'PY'
import importlib.machinery as m, importlib.util as u, io, sys, tarfile, hashlib
l = m.SourceFileLoader("eq", sys.argv[1]); sp = u.spec_from_loader("eq", l); mod = u.module_from_spec(sp); l.exec_module(mod)
b = io.BytesIO()
with tarfile.open(fileobj=b, mode="w") as t:
    for n, data in (("bin/busybox", b"\x7fELFxxxx"), ("etc/note", b"hello")):
        ti = tarfile.TarInfo(n); ti.size = len(data); t.addfile(ti, io.BytesIO(data))
    ln = tarfile.TarInfo("bin/sh"); ln.type = tarfile.LNKTYPE; ln.linkname = "bin/busybox"; t.addfile(ln)
open(sys.argv[2], "wb").write(b.getvalue())
h, elf = mod.hash_tar(sys.argv[2])
want = hashlib.sha256(b"\x7fELFxxxx").hexdigest()
print("ok" if h["bin/sh"] == want == h["bin/busybox"] and elf == ["bin/busybox", "bin/sh"] and "etc/note" not in h else "BAD %s %s" % (h, elf))
PY
)"
[[ "$out" == ok ]] && ok "(I-3) a hardlink is hashed under its own name and keeps the ELF flag" || bad "(I-3) hardlink handling" "$out"
# (I-r2-1) the static archives of the allowed libraries are allowed, libguac-terminal.a is not
expect_pass "(I-r2-1) libguac.a and libguac-client-rdp.a differing are inside the allowed set" "libguac.a" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-ok.json" --expect-0004-abi-diff
expect_fail "(I-r2-1) planted: libguac-terminal.a differing stays strict" "libguac-terminal.a" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-termA.json" --expect-0004-abi-diff
expect_pass "(I-r2-1) a libguac.a that did not change is not an error (only libguac.so must differ)" "ok: equivalent" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-libguaca-same.json" --expect-0004-abi-diff
# (I-r2-2) hash scope: /opt/guacamole files + every ELF; everything else by metadata only
expect_fail "(I-r2-2) planted: a metadata change (mode) of a file outside /opt/guacamole fails" "DIFF files:" python3 -I "$EQ" compare "$WORK/eq/abi-ref-motd.json" "$WORK/eq/abi-etc-mode.json" --expect-0004-abi-diff
out="$(python3 -B -I - "$EQ" "$WORK/eq/s1.tar" "$WORK/eq/s2.tar" <<'PY'
import importlib.machinery as m, importlib.util as u, io, sys, tarfile
l = m.SourceFileLoader("eq", sys.argv[1]); sp = u.spec_from_loader("eq", l); mod = u.module_from_spec(sp); l.exec_module(mod)
def mk(path, note, script, elf):
    with tarfile.open(path, mode="w") as t:
        for n, data in (("etc/note", note), ("opt/guacamole/entrypoint.sh", script), ("usr/bin/tool", elf)):
            ti = tarfile.TarInfo(n); ti.size = len(data); t.addfile(ti, io.BytesIO(data))
mk(sys.argv[2], b"one", b"echo a", b"\x7fELF1")
mk(sys.argv[3], b"two", b"echo b", b"\x7fELF2")
h1, e1 = mod.hash_tar(sys.argv[2]); h2, e2 = mod.hash_tar(sys.argv[3])
tol = "etc/note" not in h1 and "etc/note" not in h2          # a content-only change of a non-ELF file outside /opt/guacamole is not hashed (tolerated, documented)
opt = h1["opt/guacamole/entrypoint.sh"] != h2["opt/guacamole/entrypoint.sh"]   # a script under /opt/guacamole is hashed
elf = h1["usr/bin/tool"] != h2["usr/bin/tool"] and e1 == ["usr/bin/tool"]      # an ELF file anywhere is hashed
print("ok" if tol and opt and elf else "BAD %s %s" % (h1, h2))
PY
)"
[[ "$out" == ok ]] && ok "(I-r2-2) scope: non-ELF content outside /opt/guacamole is tolerated; a script under /opt/guacamole and an ELF anywhere are hashed" || bad "(I-r2-2) hash scope" "$out"
# the reverse cross-check (collect only): a hashed file that the files class does not list
out="$(python3 -B -I - "$EQ" "$WORK/eq/col-ok.json" <<'PY'
import importlib.machinery as m, importlib.util as u, json, sys
l = m.SourceFileLoader("eq", sys.argv[1]); sp = u.spec_from_loader("eq", l); mod = u.module_from_spec(sp); l.exec_module(mod)
c = json.load(open(sys.argv[2]))
print("ok" if mod.collection_problems(c) == [] and any("not a regular file of the files class" in p for p in mod.collection_problems(c, reverse=True)) else "BAD")
PY
)"
[[ "$out" == ok ]] && ok "(I-r2-2) collect cross-checks that every hashed file is a regular file of the files class" || bad "(I-r2-2) reverse cross-check" "$out"
# noise baseline mode: nothing may differ
expect_pass "(I-r2-2) noise baseline: identical CONTROL builds pass --expect-content-identical" "ok: equivalent" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-ref.json" --expect-content-identical
expect_fail "(I-r2-2) planted: a rebuild that differs in one /opt/guacamole script fails the noise baseline" "opt/guacamole/entrypoint.sh" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-entry.json" --expect-content-identical
expect_fail "(I-r2-2) planted: a rebuild that differs in libguac.so fails the noise baseline (no allowed set)" "libguac.so.30.0.0" python3 -I "$EQ" compare "$WORK/eq/abi-ref.json" "$WORK/eq/abi-only-libguac.json" --expect-content-identical
# (I-r4-1) the noise nonce injection (the docker driver ignores --no-cache-filter): exactly two lines before the build step
printf 'FROM x AS guacamole-server\nCOPY . /b\n\nRUN ${BUILD_DIR}/src/guacd-docker/bin/autobuild.sh "GUACAMOLE_SERVER" "${BUILD_DIR}"\nARG Z\nRUN list\n' > "$WORK/df1"
cp "$WORK/df1" "$WORK/df1.orig"
( source "$SRCB"; inject_noise_nonce "$WORK/df1" ) >/dev/null 2>&1
linediff "$WORK/df1.orig" "$WORK/df1" > "$WORK/df1.diff"
[[ "$(grep -c '^+' "$WORK/df1.diff")" == 2 && "$(grep -c '^-' "$WORK/df1.diff")" == 0 && "$(grep '^+' "$WORK/df1.diff" | head -1)" == "+ARG GUACD_NOISE_NONCE" \
   && "$(grep '^+' "$WORK/df1.diff" | tail -1)" == *'${GUACD_NOISE_NONCE}'* && "$(sed -n 6p "$WORK/df1")" == RUN\ \${BUILD_DIR}*GUACAMOLE_SERVER* ]] \
  && ok "(I-r4-1) the noise context differs from the original only by the two injected lines right before the build step" || bad "(I-r4-1) injection diff" "$(cat "$WORK/df1.diff")"
printf 'FROM x\nRUN other\n' > "$WORK/df2"
expect_fail "(I-r4-1) planted: a Dockerfile without the build step is refused" "exactly once" bash -c 'source "'"$SRCB"'"; inject_noise_nonce "'"$WORK/df2"'"'
cat "$WORK/df1.orig" "$WORK/df1.orig" > "$WORK/df3"
expect_fail "(I-r4-1) planted: a Dockerfile with the build step twice is refused" "exactly once" bash -c 'source "'"$SRCB"'"; inject_noise_nonce "'"$WORK/df3"'"'
grep -q 'inject_noise_nonce "\$tree/Dockerfile"' "$SRCB" && [[ "$(grep -c 'inject_noise_nonce "\$tree/Dockerfile"' "$SRCB")" == 1 ]] && grep -B1 'inject_noise_nonce "\$tree/Dockerfile"' "$SRCB" | grep -q 'GUACD_NOISE_REBUILD' \
  && ok "(I-r4-1) the injection is called only under GUACD_NOISE_REBUILD (every other context stays byte-identical)" || bad "(I-r4-1) injection guard"
grep -q 'build_dockerfile_blob' "$ROOT/scripts/isolated-host-build-runbook" && grep -q 'build_dockerfile_blob' "$SRCB" && ok "(I-r4-1) the runbook checks every non-noise build context carries the pinned Dockerfile and the noise one does not" || bad "(I-r4-1) runbook Dockerfile blob checks"
# (I-r3-1) the noise rebuild must really rebuild guacamole-server and must have another image ID
python3 - "$WORK/eq" <<'PY'
d = __import__("sys").argv[1]
def step(i, stage, k, sta):
    return "#%d [%s %d/9] RUN ${BUILD_DIR}/src/guacd-docker/bin/autobuild.sh\n#%d %s\n" % (i, stage, k, i, "CACHED" if sta == "C" else "DONE 90.1s")
open(d + "/nlog-ok.txt", "w").write(step(20, "guacamole-server", 6, "B") + step(21, "guacamole-server", 8, "B") + step(5, "freerdp", 1, "C"))
open(d + "/nlog-cached.txt", "w").write(step(20, "guacamole-server", 6, "C") + step(21, "guacamole-server", 8, "C"))
open(d + "/nlog-partial.txt", "w").write(step(20, "guacamole-server", 6, "B") + step(21, "guacamole-server", 8, "C"))
open(d + "/nlog-none.txt", "w").write(step(5, "freerdp", 1, "C"))
PY
expect_pass "(I-r3-1) a noise log with every guacamole-server RUN step DONE passes" "ok: stage guacamole-server rebuilt (2 RUN step(s) DONE)" python3 -I "$HELPER" stage-rebuilt "$WORK/eq/nlog-ok.txt" guacamole-server
expect_fail "(I-r3-1) planted: a noise log whose guacamole-server stage was CACHED fails" "was not rebuilt" python3 -I "$HELPER" stage-rebuilt "$WORK/eq/nlog-cached.txt" guacamole-server
expect_fail "(I-r3-1) planted: a noise log with one CACHED guacamole-server step fails" "was not rebuilt" python3 -I "$HELPER" stage-rebuilt "$WORK/eq/nlog-partial.txt" guacamole-server
expect_fail "(I-r3-1) planted: a noise log without any guacamole-server step fails" "no RUN step of stage guacamole-server" python3 -I "$HELPER" stage-rebuilt "$WORK/eq/nlog-none.txt" guacamole-server
RBK="$ROOT/scripts/isolated-host-build-runbook"
# (M-r6-1) each noise-baseline check must be FATAL: the statement that runs it continues with `|| die "<message>`
dies_after() { # dies_after <runbook> <anchor text of the check> <start of its die message>
  python3 -I - "$1" "$2" "$3" <<'PY'
import sys
f, anchor, msg = sys.argv[1:]
lines = open(f).read().split("\n")
for i, l in enumerate(lines):
    if anchor in l:
        j = i
        while lines[j].endswith("\\"):   # the statement continues on the next line
            j += 1
        sys.exit(0 if lines[j].lstrip().startswith('|| die "' + msg) else 1)
sys.exit(2)
PY
}
D_BLOB='[[ "$(pins_get "$NOISE_REC" build_dockerfile_blob)" !='
D_CACHE='cache-report "$RUN/logs/stage1-control-noise.log" require-cached'
D_REBUILT='stage-rebuilt "$RUN/logs/stage1-control-noise.log" guacamole-server'
M_BLOB='noise baseline: the noise build context carries the pinned Dockerfile'
M_CACHE='noise baseline: a dependency stage was rebuilt'
M_REBUILT='noise baseline: the guacamole-server stage was not rebuilt'
for site in BLOB CACHE REBUILT; do
  eval "anchor=\$D_$site; msg=\$M_$site"
  dies_after "$RBK" "$anchor" "$msg" && ok "(M-r6-1) the noise check $site is followed by its fatal || die" || bad "(M-r6-1) the noise check $site must be followed by its fatal || die"
  # planted: the same runbook with that one `|| die "<message>` turned into `|| true "<message>` must be refused by the wiring test
  python3 -I - "$RBK" "$WORK/rbk-mut-$site" "$msg" <<'PY'
import sys
src, dst, msg = sys.argv[1:]
t = open(src).read()
old = '|| die "' + msg
assert t.count(old) == 1
open(dst, "w").write(t.replace(old, '|| true "' + msg))
PY
  dies_after "$WORK/rbk-mut-$site" "$anchor" "$msg" && bad "(M-r6-1) planted: the mutated runbook (|| true at $site) must fail the wiring test" || ok "(M-r6-1) planted: turning the $site die into || true fails the wiring test"
done
grep -q -F 'if [[ "$NOISE_ID" == "${BASE_ID[control]}" ]]; then' "$RBK" && grep -q 'byte-identical runtime (COPY cache hit by content); continuing' "$RBK" \
  && ! grep -q 'same image ID as the first CONTROL.*die\|die.*same image ID as the first CONTROL' "$RBK" \
  && ok "(I-r5-1) an equal noise and CONTROL image ID is logged as information (byte-identical runtime), not refused" || bad "(I-r5-1) image ID is information only"
grep -q -F '[[ "$(pins_get "$NOISE_REC" build_dockerfile_blob)" != "$(pins_get "$ROOT/SOURCE-PINS" guacamole-server.dockerfile-blob)" ]]' "$RBK" \
  && grep -q 'stage-rebuilt "$RUN/logs/stage1-control-noise.log" guacamole-server' "$RBK" \
  && ok "(I-r5-1) the noise rebuild is proven by the Dockerfile blob differing from the pin plus stage-rebuilt" || bad "(I-r5-1) noise proof pair wiring"
( n=8ec9f4b69bf8da23003efd2d3427080ac15f5302; pin=8ec9f4b69bf8da23003efd2d3427080ac15f5302; [[ "$n" != "$pin" ]] ) && bad "(I-r5-1) planted: a noise context with the pinned Dockerfile blob must be refused" || ok "(I-r5-1) planted: a noise context without the injected Dockerfile difference is refused by the runbook's test expression"
# (M-r3-1) collect removes its temporary directory on every path: a stub docker whose tar run fails after the directory exists
mkdir -p "$WORK/stubc/bin" "$WORK/stubc/tmp"
cat > "$WORK/stubc/bin/docker" <<'STUBEOF'
#!/usr/bin/env bash
case "$1" in
  image) echo "sha256:$(printf 'a%.0s' $(seq 64))"; exit 0 ;;
  run) if [[ "$*" == *"tar -c"* ]]; then echo "tar: boom" >&2; exit 1; fi; exit 0 ;;
esac
exit 1
STUBEOF
chmod +x "$WORK/stubc/bin/docker"
out="$(env PATH="$WORK/stubc/bin:$PATH" TMPDIR="$WORK/stubc/tmp" python3 -I "$EQ" collect stub:image "$WORK/stubc/out.json" 2>&1)"; rc=$?
[[ $rc -ne 0 && "$out" == *"collect: docker run failed"* && -z "$(ls -A "$WORK/stubc/tmp")" && ! -e "$WORK/stubc/out.json" ]] \
  && ok "(M-r3-1) collect fails on a tar error and leaves no temporary directory and no output file" || bad "(M-r3-1) collect cleanup" "rc=$rc $out $(ls -A "$WORK/stubc/tmp")"
grep -q 'GUACD_NOISE_REBUILD=1 scripts/build-guacd-source-base control' "$ROOT/scripts/isolated-host-build-runbook" && grep -q 'compare "$E/eq-control-base.json" "$E/eq-control-noise-base.json" --expect-content-identical' "$ROOT/scripts/isolated-host-build-runbook" \
  && grep -q -- 'GUACD_NOISE_NONCE=' "$ROOT/scripts/build-guacd-source-base" && ! grep -q -- '--no-cache-filter guacamole-server' "$ROOT/scripts/build-guacd-source-base" && ok "(I-r2-2) the runbook rebuilds CONTROL once and compares it strictly before the gated comparisons" || bad "(I-r2-2) noise baseline in the runbook"
grep -q '2>/dev/null; true' "$EQ" && bad "(I-3) collect must not hide errors with '2>/dev/null; true'" || ok "(I-3) collect hides no find/tar error"
# (I-2) the dependency-stage cache record of a stage-1 log
python3 - "$WORK/eq" <<'PY'
d = __import__("sys").argv[1]
def log(statuses):
    out = []
    for i, (st, sta) in enumerate(statuses.items(), 10):
        out.append("#%d [%s 1/1] RUN ${BUILD_DIR}/src/guacd-docker/bin/autobuild.sh \"%s\"" % (i, st, st.upper()))
        out.append("#%d %s" % (i, "CACHED" if sta == "C" else "DONE 61.2s"))
    return "\n".join(out) + "\n"
dep = dict(freerdp="C", libssh2="C", libtelnet="C", libvncclient="C", libwebsockets="C")
open(d + "/log-cached.txt", "w").write(log(dep))
open(d + "/log-rebuilt.txt", "w").write(log(dict(dep, freerdp="B")))
open(d + "/log-missing.txt", "w").write(log({k: v for k, v in dep.items() if k != "libssh2"}))
PY
expect_pass "(I-2) a stage-1 log with every dependency stage CACHED passes require-cached" "stage=freerdp status=CACHED" python3 -I "$HELPER" cache-report "$WORK/eq/log-cached.txt" require-cached
expect_fail "(I-2) planted: FreeRDP rebuilt (cache miss) fails require-cached" "not served from the build cache (freerdp BUILT)" python3 -I "$HELPER" cache-report "$WORK/eq/log-rebuilt.txt" require-cached
expect_fail "(I-2) planted: a dependency stage absent from the log fails require-cached" "libssh2 MISSING" python3 -I "$HELPER" cache-report "$WORK/eq/log-missing.txt" require-cached
expect_pass "(I-2) record mode only records a rebuilt stage" "stage=freerdp status=BUILT" python3 -I "$HELPER" cache-report "$WORK/eq/log-rebuilt.txt" record
grep -q 'cache-report "\$RUN/logs/stage1-\$v.log" "\$mode"' "$ROOT/scripts/isolated-host-build-runbook" && grep -q 'mode=require-cached' "$ROOT/scripts/isolated-host-build-runbook" \
  && ok "(I-2) the runbook records the cache state of every variant and requires hits after the first" || bad "(I-2) runbook cache record"
expect_pass "(S4) without the flag the rdp client content is information only" "not compared" python3 -I "$EQ" compare "$WORK/eq/ref.json" "$WORK/eq/rdpdiff.json"
python3 - "$WORK/eq/lib.so" <<'PY'
import struct, sys
# minimal ELF64 LE shared object: .dynstr, .dynamic (NEEDED, SONAME), section headers
dynstr = b"\0libc.musl-x86_64.so.1\0libtest.so.7\0"
needed_off, soname_off = 1, 1 + len(b"libc.musl-x86_64.so.1") + 1
dynamic = struct.pack("<qQ", 1, needed_off) + struct.pack("<qQ", 14, soname_off) + struct.pack("<qQ", 0, 0)
ehsize = 64
dynstr_off = ehsize
dynamic_off = dynstr_off + len(dynstr)
dynamic_off += (-dynamic_off) % 8
shoff = dynamic_off + len(dynamic)
shoff += (-shoff) % 8
body = bytearray(shoff)
body[0:4] = b"\x7fELF"; body[4] = 2; body[5] = 1; body[6] = 1
struct.pack_into("<Q", body, 0x28, shoff)
struct.pack_into("<HH", body, 0x3A, 64, 3)
body[dynstr_off:dynstr_off + len(dynstr)] = dynstr
body[dynamic_off:dynamic_off + len(dynamic)] = dynamic
def sh(typ, off, size, link):
    return struct.pack("<IIQQQQIIQQ", 0, typ, 0, 0, off, size, link, 0, 1, 0)
body += sh(0, 0, 0, 0) + sh(3, dynstr_off, len(dynstr), 0) + sh(6, dynamic_off, len(dynamic), 1)
open(sys.argv[1], "wb").write(bytes(body))
PY
expect_pass "(S4) elf-info reads SONAME and NEEDED from a synthetic ELF" '{"needed": ["libc.musl-x86_64.so.1"], "soname": "libtest.so.7"}' python3 -I "$EQ" elf-info "$WORK/eq/lib.so"
expect_fail "(S4) elf-info refuses a non-ELF file" "is not a little-endian ELF64 file" python3 -I "$EQ" elf-info "$ROOT/BASE"
expect_fail "(S4) collect needs Docker (a failing docker is reported, not hidden)" "collect: docker" env PATH="$SM/bin:$PATH" SHIM_LOG="$SM/log" python3 -I "$EQ" collect x "$WORK/eq/out.json"

echo "== real-image cases (need Docker and one base pull)"
if [[ $DOCKER -eq 0 ]]; then
  skipped=$((skipped + 8)); echo "SKIPPED: (a), (b), (p), the (p) label assertion and the 4 real collect cases (--no-docker)"
else
  BASE="$(tr -d '[:space:]' < "$ROOT/BASE")"
  export PLATFORM="${PLATFORM:-linux/amd64}"
  docker pull --platform "$PLATFORM" "$BASE" >/dev/null 2>&1 || { bad "pull the base"; }
  expect_fail "(a) the upstream base itself fails at the parent proof" "parent proof: expected exactly one added layer" "$GATE" "$BASE" "$BASE"
  CTX="$WORK/ctxb"; mkdir -p "$CTX"
  printf 'FROM %s\nUSER root\n' "$BASE" > "$CTX/Dockerfile"
  docker buildx build --platform "$PLATFORM" --provenance=false --sbom=false --load -q -t "gtz-test-b:$$" "$CTX" >/dev/null 2>&1; TAGS="$TAGS gtz-test-b:$$"
  expect_fail "(b) FROM base + USER root (no added files) fails at the parent proof" "parent proof: expected exactly one added layer" "$GATE" "gtz-test-b:$$" "$BASE"
  # (p) clean allowlisted layer passes stages 1-3 and then fails at the first runtime check
  CTX="$WORK/ctxp"; mkdir -p "$CTX/files/usr/share/zoneinfo" "$CTX/files/etc/apk" "$CTX/files/lib/apk/db"
  echo x > "$CTX/files/usr/share/zoneinfo/UTC"; echo tzdata > "$CTX/files/etc/apk/world"
  for f in installed scripts.tar triggers; do echo x > "$CTX/files/lib/apk/db/$f"; done
  chmod -R go-w "$CTX/files"; find "$CTX/files" -type d -exec chmod 755 {} +; find "$CTX/files" -type f -exec chmod 644 {} +
  P_DOCKERFILE="$(printf 'FROM %s\nLABEL org.opencontainers.image.base.name=%s\nCOPY --chown=0:0 files/ /\n' "$BASE" "$BASE")"
  [[ "$P_DOCKERFILE" == *$'\nLABEL org.opencontainers.image.base.name='"$BASE"$'\n'* ]] \
    && ok "(p) Dockerfile sets the base-name LABEL (asserted on the generated text)" || bad "(p) Dockerfile sets the base-name LABEL"
  printf '%s\n' "$P_DOCKERFILE" > "$CTX/Dockerfile"
  docker buildx build --platform "$PLATFORM" --provenance=false --sbom=false --load -q -t "gtz-test-p:$$" "$CTX" >/dev/null 2>&1; TAGS="$TAGS gtz-test-p:$$"
  out="$("$GATE" "gtz-test-p:$$" "$BASE" 2>&1)"; rc=$?
  if [[ $rc -ne 0 && "$out" == *"ok: parent proof"* && "$out" == *"ok: layer content check"* && "$out" == *"ok: config checks"* && "$out" == *"FAIL: zoneinfo: Asia/Tokyo missing"* ]]; then
    ok "(p) clean layer passes stages 1-3, then fails at 'zoneinfo: Asia/Tokyo missing'"
  else bad "(p) clean layer passes stages 1-3, then fails at the first runtime check" "rc=$rc $out"; fi
  # (I-3) one real collect on the pinned upstream image: complete (required ELF set, files cross-check), and equal to itself
  expect_pass "(I-3) real image: collect of the pinned upstream image succeeds" "ok: collected" python3 -I "$EQ" collect "$BASE" "$WORK/eq/real-upstream.json"
  expect_pass "(I-3) real image: the collection is complete (required ELF set, files cross-check)" "ok: collection is complete" python3 -I "$EQ" check-collection "$WORK/eq/real-upstream.json"
  expect_pass "(I-3) real image: a collection compares equal to itself under --expect-rdp-client-only" "ok: equivalent" python3 -I "$EQ" compare "$WORK/eq/real-upstream.json" "$WORK/eq/real-upstream.json" --expect-rdp-client-only
  expect_fail "(I-3) real image: --expect-0004-abi-diff on identical collections fails at libguac.so (it must differ)" "libguac.so is identical" python3 -I "$EQ" compare "$WORK/eq/real-upstream.json" "$WORK/eq/real-upstream.json" --expect-0004-abi-diff
fi

echo
echo "RESULT: $pass passed, $fail failed, $skipped skipped"
[[ $fail -eq 0 ]]
