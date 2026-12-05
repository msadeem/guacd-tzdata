# shellcheck shell=bash
# guacd-source-lib.sh -- shared helpers for the source-built guacd base. Sourced, never run.
#
# Used by scripts/build-guacd-source-base, scripts/build-guacd-image (source mode), scripts/guacd-image-gate
# and scripts/isolated-host-build-runbook.
# Functions print a "FAIL: ..." line on stderr and return non-zero; callers decide to exit.

sha256_file() { # sha256_file <file>
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# pins_get <pins-file> <key>: the value of the one line "key=value"; fails when absent or repeated.
pins_get() {
  local n v
  n="$(grep -c -E "^${2//./\\.}=" "$1" || true)"
  if [[ "$n" != 1 ]]; then echo "FAIL: $1 must hold exactly one '$2=' line, found $n" >&2; return 1; fi
  v="$(grep -E "^${2//./\\.}=" "$1")"
  printf '%s\n' "${v#*=}"
}

# pins_patch_count <pins-file>: number of patch.N.file lines; N must be 1..count without gaps.
pins_patch_count() {
  local count i
  count="$(grep -c -E '^patch\.[0-9]+\.file=' "$1" || true)"
  for ((i = 1; i <= count; i++)); do
    grep -q -E "^patch\.$i\.file=" "$1" || { echo "FAIL: $1 patch numbering has a gap at $i" >&2; return 1; }
  done
  printf '%s\n' "$count"
}

# pins_patches_label <pins-file> <variant>: the value of the guacd-tzdata.source.patches label
# (patched: every pinned patch SHA-256; patched3: the first three, the proof control for 0004).
pins_patches_label() {
  local variant="$2" count i out=""
  case "$variant" in
    control) printf 'none\n'; return 0 ;;
    patched | patched3) ;;
    *) echo "FAIL: variant must be patched, patched3 or control, got '$variant'" >&2; return 1 ;;
  esac
  count="$(pins_patch_count "$1")" || return 1
  [[ "$variant" == patched3 && "$count" -ge 3 ]] && count=3
  [[ "$count" -ge 1 ]] || { echo "FAIL: variant patched needs a patch list, $1 has none" >&2; return 1; }
  for ((i = 1; i <= count; i++)); do
    out+="${out:+ }$(pins_get "$1" "patch.$i.sha256")" || return 1
  done
  printf '%s\n' "$out"
}

# pins_patch_set <pins-file> <variant>: the patch-set id for the guacd-tzdata.patch-set label: the numbers of the
# applied patches joined by "+" (patched: 0001+0002+0003+0004, patched3: the first three, control: none).
pins_patch_set() {
  local variant="$2" count i f out=""
  case "$variant" in
    control) printf 'none\n'; return 0 ;;
    patched | patched3) ;;
    *) echo "FAIL: variant must be patched, patched3 or control, got '$variant'" >&2; return 1 ;;
  esac
  count="$(pins_patch_count "$1")" || return 1
  [[ "$variant" == patched3 && "$count" -ge 3 ]] && count=3
  for ((i = 1; i <= count; i++)); do
    f="$(pins_get "$1" "patch.$i.file")" || return 1
    f="${f##*/}"
    out+="${out:+ +}${f%%-*}"
  done
  printf '%s\n' "${out// /}"
}

# source_tag <pins-file> <variant>: local-source-build:<sha256 of the pins file>[-control|-patched3]
source_tag() {
  local h
  h="$(sha256_file "$1")"
  case "$2" in
    patched) printf 'local-source-build:%s\n' "$h" ;;
    control) printf 'local-source-build:%s-control\n' "$h" ;;
    patched3) printf 'local-source-build:%s-patched3\n' "$h" ;;
    *) echo "FAIL: variant must be patched, patched3 or control, got '$2'" >&2; return 1 ;;
  esac
}

# check_buildx_driver_text <text of 'docker buildx inspect'>: the driver must be exactly "docker".
check_buildx_driver_text() {
  local d
  d="$(printf '%s\n' "$1" | sed -n 's/^Driver:[[:space:]]*//p' | head -n1 | tr -d '[:space:]')"
  if [[ "$d" != "docker" ]]; then
    echo "FAIL: the buildx builder driver is '${d:-unknown}', source mode needs the 'docker' driver (--builder default)" >&2
    return 1
  fi
}

# check_classic_store_text <text of 'docker info --format {{.DriverStatus}}'>: the classic (graphdriver)
# image store is required, because only there the image ID equals the config digest that the
# archive carries and the test kit checks after `docker load`.
check_classic_store_text() {
  if [[ -z "${1//[[:space:]]/}" ]]; then
    echo "FAIL: docker info printed no DriverStatus, so the image store cannot be proven classic" >&2
    return 1
  fi
  if grep -q 'io.containerd.snapshotter' <<<"$1"; then
    echo "FAIL: this Docker uses the containerd image store (image IDs are manifest digests); use the classic store on this host" >&2
    return 1
  fi
}

# check_classic_store: runs `docker info` itself and FAILS when it fails (a failing docker is never "classic").
check_classic_store() {
  local text
  text="$(docker info --format '{{.DriverStatus}}' 2>&1)" || { echo "FAIL: docker info failed: $text" >&2; return 1; }
  check_classic_store_text "$text"
}

# check_apk_list <what> <actual-file> <pinned-file> <expected sha256 of the pinned file>
# The package set of the built image is a pinned input: the pinned file must hash to the value recorded in
# SOURCE-PINS (and in the script constants), and the actual `apk info -v` list, compared in C-locale sorted order,
# must equal it exactly. Any added, removed or re-versioned package is fatal and printed.
check_apk_list() {
  local what="$1" actual="$2" pinned="$3" want="$4" got d
  [[ -f "$pinned" ]] || { echo "FAIL: pinned $what package list $pinned is missing" >&2; return 1; }
  got="$(sha256_file "$pinned")"
  [[ "$got" == "$want" ]] || { echo "FAIL: pinned $what package list $pinned has SHA-256 $got, expected $want" >&2; return 1; }
  d="$(diff <(LC_ALL=C sort "$pinned") <(LC_ALL=C sort "$actual") 2>&1)" && return 0
  echo "FAIL: the $what apk package list differs from the pinned list (< pinned, > built):" >&2
  printf '%s\n' "$d" | head -n 40 >&2
  return 1
}

# check_first_layer_id <actual diff-id> <expected diff-id>: the built base starts with the pinned Alpine layer.
check_first_layer_id() {
  if [[ "$1" != "$2" ]]; then
    echo "FAIL: the first layer of the built image is '$1', SOURCE-PINS alpine.first-layer-diff-id is '$2'" >&2
    return 1
  fi
}

# check_id_equals_config_digest <image id> <config digest>
check_id_equals_config_digest() {
  if [[ "$1" != "$2" ]]; then
    echo "FAIL: the image ID $1 is not the archive config digest $2" >&2
    return 1
  fi
}

# harden_git: ignore refs/replace of a supplied clone, so a replaced object cannot change what is archived.
harden_git() { export GIT_NO_REPLACE_OBJECTS=1; }

# context_modes <src-repo> <commit> <tree> <fix|check>
# The build context must carry git's modes exactly: 100755 -> 755, 100644 -> 644, directories 755.
# `git archive` does NOT: its tar.umask defaults to 0002, so it writes 775/664 (and 775 directories).
# fix  : chmod every file and directory of <tree> to the mode git records.
# check: refuse (non-zero) when any mode, or the set of paths, differs from `git ls-tree -r <commit>`.
# On success it prints "context-modes: <n> entries sha256=<hash of the sorted '<mode> <path>' manifest>".
context_modes() {
  local lst rc
  lst="$(mktemp)"
  git -C "$1" ls-tree -r -z "$2" > "$lst" || { rm -f "$lst"; echo "FAIL: cannot list the tree of $2" >&2; return 1; }
  python3 -I - "$3" "$lst" "$4" <<'PY'
import hashlib, os, stat, sys
tree, lst, mode = sys.argv[1:]
want = {}
for ent in open(lst, "rb").read().split(b"\0"):
    if not ent:
        continue
    meta, path = ent.split(b"\t", 1)
    m, typ, _ = meta.decode().split()
    path = path.decode()
    if m == "100755":
        want[path] = ("f", 0o755)
    elif m == "100644":
        want[path] = ("f", 0o644)
    elif m == "120000":
        want[path] = ("l", None)
    else:
        print("FAIL: context: %s has git mode %s, which the build does not support" % (path, m)); sys.exit(1)
have = {}
dirs = {""}
for root, ds, fs in os.walk(tree):
    rel = os.path.relpath(root, tree)
    rel = "" if rel == "." else rel
    dirs.add(rel)
    for n in fs + [d for d in ds if os.path.islink(os.path.join(root, d))]:
        p = os.path.join(rel, n) if rel else n
        full = os.path.join(tree, p)
        have[p] = ("l", None) if os.path.islink(full) else ("f", stat.S_IMODE(os.lstat(full).st_mode))
    ds[:] = [d for d in ds if not os.path.islink(os.path.join(root, d))]
want_dirs = {""}
for p in want:
    d = os.path.dirname(p)
    while d:
        want_dirs.add(d); d = os.path.dirname(d)
if mode == "fix":
    for p, (k, m) in want.items():
        if k == "f" and os.path.isfile(os.path.join(tree, p)) and not os.path.islink(os.path.join(tree, p)):
            os.chmod(os.path.join(tree, p), m)
    for d in dirs:
        os.chmod(os.path.join(tree, d) if d else tree, 0o755)
    for p in list(have):
        if p in want and want[p][0] == "f":
            have[p] = ("f", want[p][1])
errs = []
for p in sorted(set(want) | set(have)):
    if p not in have:
        errs.append("%s is in git but missing from the build context" % p)
    elif p not in want:
        errs.append("%s is in the build context but not in git" % p)
    elif have[p] != want[p]:
        errs.append("%s has mode %o in the build context, git says %o" % (p, have[p][1], want[p][1]))
for d in sorted(dirs):
    m = stat.S_IMODE(os.stat(os.path.join(tree, d) if d else tree).st_mode)
    if m != 0o755:
        errs.append("directory %s has mode %o in the build context, expected 755" % (d or ".", m))
if dirs != want_dirs:
    errs.append("directory set differs from git (%s)" % sorted(dirs ^ want_dirs)[:3])
if errs:
    print("FAIL: build context mode check: " + "; ".join(errs[:5]) + (" (+%d more)" % (len(errs) - 5) if len(errs) > 5 else ""))
    sys.exit(1)
lines = sorted(["%o %s" % (v[1], p) if v[0] == "f" else "120000 %s" % p for p, v in want.items()] + ["755 %s/" % d for d in dirs if d])
print("context-modes: %d entries sha256=%s" % (len(lines), hashlib.sha256("\n".join(lines).encode()).hexdigest()))
PY
  rc=$?
  rm -f "$lst"
  return $rc
}
