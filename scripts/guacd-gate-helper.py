#!/usr/bin/env python3
"""Helper for scripts/guacd-image-gate. Not meant to be run on its own.

Subcommands (each exits non-zero with one "<stage>: ..." line on failure):
  layer   <added-layer.tar> <base-parents.tsv> <allowlist>   stage 2
  config  <config.json> <base-ref> <base-config.json> [<base-digest>]   stage 3
  unpack  <docker-save.tar> <outdir> [arch]                   helper for stage 1/2
  parent  <image-outdir> <base-outdir>                        stage 1
  source-base <image-id> <SOURCE-PINS> <record-dir> <inspect.json>   source mode: the local base
"""
import hashlib
import json
import os
import posixpath
import re
import shutil
import sys
import tarfile

ZONEINFO = "usr/share/zoneinfo"
ALLOW_HINT = (
    "; if tzdata changed, re-measure (command in the file header) and review the diff"
)


def fail(msg):
    print(msg)
    sys.exit(1)


def norm(name):
    """Canonical form of a tar member name: no empty or '.' components, no leading or trailing
    slash. Returns None for names that can never be allowed (absolute, or with '..')."""
    n = name
    if n.startswith("/"):
        return None
    parts = n.split("/")
    if ".." in parts:
        return None
    return "/".join(p for p in parts if p not in ("", "."))


def spelled_canonically(raw, canonical):
    """True when the raw name is the canonical one, allowing a leading './' and a trailing '/'."""
    r = raw
    while r.startswith("./"):
        r = r[2:]
    return r.rstrip("/") == canonical


def inside(path, root):
    return path == root or path.startswith(root + "/")


def read_allowlist(path):
    zone, book, extra = None, {}, {}
    with open(path) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if parts[0] == "zoneinfo" and len(parts) == 2:
                zone = parts[1]
            elif parts[0] == "bookkeeping" and len(parts) in (2, 3) and (len(parts) == 2 or parts[2] == "size=0"):
                book[parts[1]] = 0 if len(parts) == 3 else None
            elif parts[0] == "extra" and len(parts) == 3:
                extra[parts[1]] = parts[2]
            else:
                fail("layer content check: unreadable allowlist line: %s" % line)
    if zone != ZONEINFO:
        fail("layer content check: allowlist has no 'zoneinfo %s' line" % ZONEINFO)
    return book, extra


def read_parents(path):
    d = {}
    with open(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            p, mode, uid, gid = line.split("\t")
            d[p] = (int(mode, 8), int(uid), int(gid))
    return d


MAX_HOPS = 40
MAX_REPORTED = 50


class Reject(Exception):
    pass


def reject(msg):
    raise Reject(msg)


class Unresolvable(Exception):
    pass


def resolve(path, links, start=None):
    """Resolve `path` physically, one component at a time, with the layer's own symlink map.

    Returns the resolved path (no leading slash). Every intermediate position must stay inside
    the zoneinfo tree or be one of its parent directories; otherwise Unresolvable is raised.
    `start` is the list of components to begin from (default: the root).
    """
    ancestors = {"/".join(ZONEINFO.split("/")[:i]) for i in range(0, len(ZONEINFO.split("/")))}
    cur = list(start or [])
    pending = path.split("/")
    hops = 0
    while pending:
        c = pending.pop(0)
        if c in ("", "."):
            continue
        if c == "..":
            if cur:
                cur.pop()
        else:
            cur.append(c)
            p = "/".join(cur)
            if p in links:
                hops += 1
                if hops > MAX_HOPS:
                    raise Unresolvable("symlink loop (more than %d hops)" % MAX_HOPS)
                tgt = links[p]
                cur.pop()
                if tgt.startswith("/"):
                    cur = []
                pending = tgt.split("/") + pending
        p = "/".join(cur)
        if not (inside(p, ZONEINFO) or p in ancestors):
            raise Unresolvable("passes through /%s" % p)
    return "/".join(cur)


def cmd_layer(layer, tsv, allow):
    book, extra = read_allowlist(allow)
    parents = read_parents(tsv)
    anc = {ZONEINFO}
    for p in list(book) + list(extra):
        anc.add(p)
    ancestors = set()
    for p in anc:
        parts = p.split("/")
        for i in range(1, len(parts)):
            ancestors.add("/".join(parts[:i]))
    try:
        t = tarfile.open(layer, "r:*")
        members = list(t)
    except Exception as e:  # noqa: BLE001
        fail("layer content check: cannot read the layer tar (%s)" % e.__class__.__name__)
    # pass 1: the layer's own symlink map (the base ships no zoneinfo, so every link that matters is here)
    links = {}
    for m in members:
        n = norm(m.name)
        if n and m.issym():
            links[n] = m.linkname
    def check(m):
        raw = m.name
        n = norm(raw)
        if n == "":
            reject("layer content check: the layer root entry %r is not allowed (it would change / itself)" % raw)
        if n is None:
            reject("layer content check: %s is not in scripts/guacd-layer-allowlist%s" % (raw, ALLOW_HINT))
        for key in m.pax_headers:
            if "xattr" in key.lower():
                reject("layer content check: %s carries an extended attribute (%s); not allowed" % (n, key.split(".")[-1]))
        if not spelled_canonically(raw, n):
            reject("layer content check: member name %r is not canonical (empty or '.' components); refused" % raw)
        if posixpath.basename(n).startswith(".wh."):
            reject("layer content check: %s is a whiteout entry (deleting a base file); not allowed" % n)
        if inside(n, ZONEINFO):
            parent = posixpath.dirname(n)
            try:
                if resolve(parent, links) != parent:
                    reject("layer content check: %s is under a symlinked directory" % n)
            except Unresolvable as e:
                reject("layer content check: %s is under a symlinked directory that cannot be resolved inside %s/ (%s)" % (n, ZONEINFO, e))
            if m.uid != 0 or m.gid != 0:
                reject("layer content check: %s is not owned by root (uid %d, gid %d)" % (n, m.uid, m.gid))
            if (m.isdir() or m.isreg() or m.islnk()) and m.mode & 0o022:
                reject("layer content check: %s is group/world-writable" % n)
            if m.isdir():
                if m.mode & 0o6000:
                    reject("layer content check: %s is a directory with setuid or setgid bits" % n)
            elif m.isreg():
                if m.mode & 0o7111:
                    reject("layer content check: %s has setuid, setgid or executable bits" % n)
            elif m.issym():
                base = parent.split("/")
                try:
                    res = resolve(m.linkname, links, None if m.linkname.startswith("/") else base)
                except Unresolvable as e:
                    reject("layer content check: %s is a symlink to %s, outside %s/ (%s)" % (n, m.linkname, ZONEINFO, e))
                if not inside(res, ZONEINFO):
                    reject("layer content check: %s is a symlink to %s, outside %s/ (resolves to /%s)" % (n, m.linkname, ZONEINFO, res))
            elif m.islnk():
                tgt = norm(m.linkname)
                if tgt is None:
                    reject("layer content check: %s is a hard link to %s, outside %s/" % (n, m.linkname, ZONEINFO))
                try:
                    res = resolve(posixpath.dirname(tgt), links)
                except Unresolvable as e:
                    reject("layer content check: %s is a hard link to %s, outside %s/ (%s)" % (n, m.linkname, ZONEINFO, e))
                full = posixpath.join(res, posixpath.basename(tgt))
                if res != posixpath.dirname(tgt) and inside(full, ZONEINFO):
                    reject("layer content check: %s is a hard link to %s through a symlinked directory" % (n, m.linkname))
                if not inside(full, ZONEINFO):
                    reject("layer content check: %s is a hard link to %s, outside %s/" % (n, m.linkname, ZONEINFO))
                if tgt in links:
                    reject("layer content check: %s is a hard link to the symlink %s; not allowed" % (n, m.linkname))
            else:
                reject("layer content check: %s has an unsupported entry type" % n)
            return
        if n in book or n in extra:
            if not m.isreg():
                reject("layer content check: %s must be a regular file" % n)
            if m.uid != 0 or m.gid != 0:
                reject("layer content check: %s is not owned by root (uid %d, gid %d)" % (n, m.uid, m.gid))
            if m.mode & 0o022:
                reject("layer content check: %s is group/world-writable" % n)
            if n in book and book[n] == 0 and m.size != 0:
                reject("layer content check: %s must be an empty file (size 0), found %d bytes" % (n, m.size))
            if m.mode & 0o7111:
                reject("layer content check: %s has setuid, setgid or executable bits" % n)
            if n in extra:
                h = hashlib.sha256(t.extractfile(m).read()).hexdigest()
                if h != extra[n]:
                    reject("layer content check: %s does not match the sha256 pinned in scripts/guacd-layer-allowlist" % n)
            return
        if n in ancestors:
            if not m.isdir():
                reject("layer content check: %s must be a directory" % n)
            if n not in parents:
                reject("layer content check: parent directory %s does not exist in the base" % n)
            want = parents[n]
            got = (m.mode & 0o7777, m.uid, m.gid)
            if got != want:
                reject("layer content check: parent directory %s changed mode/uid/gid compared with the base (got %o %d:%d, base %o %d:%d)"
                     % (n, got[0], got[1], got[2], want[0], want[1], want[2]))
            return
        reject("layer content check: %s is not in scripts/guacd-layer-allowlist%s" % (n, ALLOW_HINT))

    errors = []
    for m in members:
        try:
            check(m)
        except Reject as e:
            errors.append(str(e))
    if errors:
        errors = sorted(set(errors))
        shown = errors[:MAX_REPORTED]
        more = len(errors) - len(shown)
        fail("\n".join(shown) + ("\nlayer content check: ... and %d more disallowed entries not shown" % more if more else "")
             + "\nlayer content check: %d disallowed entr%s in total" % (len(errors), "y" if len(errors) == 1 else "ies"))
    print("ok: layer content check")


def load_config(path):
    j = json.load(open(path))
    if isinstance(j, list):
        j = j[0]
    return j.get("Config") or j.get("config") or {}


OWN_LABELS = {
    "org.opencontainers.image.source", "org.opencontainers.image.revision",
    "org.opencontainers.image.created", "org.opencontainers.image.base.name",
    "org.opencontainers.image.base.digest", "guacd-tzdata.tzdata-version",
    "guacd-tzdata.workflow-run-id", "guacd-tzdata.mode", "guacd-tzdata.patch-set",
}


# The config fields a container takes from an image (this fixed list of 11 keys) must equal
# the base's; only Labels may differ. Fields the daemon ignores when creating a container
# (Hostname, Tty, Image, ArgsEscaped and the like) are not compared.
COMPARED_KEYS = ["Env", "Cmd", "Entrypoint", "User", "Volumes", "WorkingDir", "ExposedPorts",
                 "StopSignal", "Healthcheck", "OnBuild", "Shell"]


def base_labels(path):
    return (load_config(path).get("Labels") or {}).keys()


def cmd_config(cfgpath, base_ref, basecfgpath, base_digest=None):
    cfg, base = load_config(cfgpath), load_config(basecfgpath)
    if cfg.get("User") != "guacd":
        fail("config check: Config.User is %s, expected guacd" % (cfg.get("User") or "empty"))
    if cfg.get("Entrypoint") != base.get("Entrypoint") or not cfg.get("Entrypoint"):
        fail("config check: Config.Entrypoint %s differs from the base's %s"
             % (json.dumps(cfg.get("Entrypoint")), json.dumps(base.get("Entrypoint"))))
    got = (cfg.get("Labels") or {}).get("org.opencontainers.image.base.name")
    if got != base_ref:
        fail("config check: label org.opencontainers.image.base.name is %s, expected %s" % (got, base_ref))
    if base_digest is not None:
        gotd = (cfg.get("Labels") or {}).get("org.opencontainers.image.base.digest")
        if gotd != base_digest:
            fail("config check: label org.opencontainers.image.base.digest is %s, expected %s" % (gotd, base_digest))
    allowed = set(base_labels(basecfgpath)) | OWN_LABELS
    for k in sorted(cfg.get("Labels") or {}):
        if k not in allowed:
            fail("config check: unexpected label key %s (only the base's labels and the guacd-tzdata ones are allowed)" % k)
    for e in cfg.get("Env") or []:
        if e.split("=", 1)[0] == "TZ":
            fail("config check: Config.Env sets TZ (the image must not set a default time zone)")
    for k in COMPARED_KEYS:
        a, b = cfg.get(k) or None, base.get(k) or None
        if a != b:
            fail("config check: Config.%s %s differs from the base's %s" % (k, json.dumps(a), json.dumps(b)))
    print("ok: config checks")


def cmd_unpack(save, outdir, arch="amd64"):
    os.makedirs(outdir, exist_ok=True)
    t = tarfile.open(save, "r:*")
    names = {m.name: m for m in t}
    if "manifest.json" not in names:
        fail("unpack: the saved archive has no manifest.json")
    manifest = json.load(t.extractfile(names["manifest.json"]))
    pick = None
    for e in manifest:
        cfg = json.load(t.extractfile(names[e["Config"]]))
        if cfg.get("architecture") == arch:
            pick = (e, cfg)
            break
    if pick is None:
        fail("unpack: no %s image in the saved archive" % arch)
    e, cfg = pick
    json.dump(cfg, open(os.path.join(outdir, "config.json"), "w"))
    m = re.search(r"([0-9a-f]{64})", e["Config"])
    if not m:
        fail("unpack: cannot read the config digest from %s" % e["Config"])
    open(os.path.join(outdir, "config-digest"), "w").write("sha256:" + m.group(1) + "\n")
    ids = cfg["rootfs"]["diff_ids"]
    open(os.path.join(outdir, "diff_ids"), "w").write("\n".join(ids) + "\n")
    if len(e["Layers"]) != len(ids):
        fail("unpack: %d layer blobs but %d diff_ids" % (len(e["Layers"]), len(ids)))
    dirs = {}
    for blob in e["Layers"]:
        lt = tarfile.open(fileobj=t.extractfile(names[blob]), mode="r|*")
        for m in lt:
            n = norm(m.name)
            if not n:
                continue
            if m.isdir():
                dirs[n] = (m.mode & 0o7777, m.uid, m.gid)
    with open(os.path.join(outdir, "dirs.tsv"), "w") as f:
        for p in sorted(dirs):
            f.write("%s\t%o\t%d\t%d\n" % (p, *dirs[p]))
    last = e["Layers"][-1]
    with open(os.path.join(outdir, "last-layer.tar"), "wb") as f:
        shutil.copyfileobj(t.extractfile(names[last]), f)
    print("ok: unpacked %d layers" % len(ids))


def cmd_parent(imgdir, basedir):
    img = open(os.path.join(imgdir, "diff_ids")).read().split()
    base = open(os.path.join(basedir, "diff_ids")).read().split()
    if img[: len(base)] != base:
        fail("parent proof: the image's layers do not start with the base's layers")
    added = len(img) - len(base)
    if added != 1:
        fail("parent proof: expected exactly one added layer, found %d" % added)
    print("ok: parent proof (base layers + exactly one)")


def read_kv(path):
    d = {}
    with open(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            d[k] = v
    return d


def pins_patches_label(pins, variant):
    if variant == "control":
        return "none"
    out, i = [], 1
    while "patch.%d.file" % i in pins and not (variant == "patched3" and i > 3):
        out.append(pins.get("patch.%d.sha256" % i, ""))
        i += 1
    if not out:
        fail("source base: SOURCE-PINS has no patch list for variant patched")
    return " ".join(out)


def cmd_source_base(image_id, pins_path, record_dir, inspect_path):
    """Source mode: the base is a local stage-1 image, accepted only when it is exactly the one
    recorded by scripts/build-guacd-source-base and its labels equal SOURCE-PINS. Prints the base
    name label the final image must carry (base-name=<tag>)."""
    if not re.match(r"^sha256:[0-9a-f]{64}$", image_id):
        fail("source base: '%s' is not sha256:<64 hex>" % image_id)
    pins = read_kv(pins_path)
    pinsha = hashlib.sha256(open(pins_path, "rb").read()).hexdigest()
    recs = []
    if os.path.isdir(record_dir):
        for name in sorted(os.listdir(record_dir)):
            if re.match(r"^source-base-(patched|control|patched3)\.record$", name):
                r = read_kv(os.path.join(record_dir, name))
                if r.get("image_id") == image_id:
                    recs.append(r)
    if len(recs) != 1:
        fail("source base: %d stage-1 record(s) for %s in %s, expected exactly one" % (len(recs), image_id, record_dir))
    rec = recs[0]
    variant = rec.get("variant")
    if variant not in ("patched", "control", "patched3"):
        fail("source base: the record has variant %r" % variant)
    tag = "local-source-build:%s%s" % (pinsha, {"control": "-control", "patched3": "-patched3"}.get(variant, ""))
    if rec.get("tag") != tag:
        fail("source base: record tag %s is not %s (SOURCE-PINS changed since the stage-1 build?)" % (rec.get("tag"), tag))
    want = {
        "guacd-tzdata.source.commit": pins.get("guacamole-server.commit", ""),
        "guacd-tzdata.source.patches": pins_patches_label(pins, variant),
        "guacd-tzdata.source.pins": pinsha,
    }
    for k, key in (("source_commit", "guacd-tzdata.source.commit"), ("patches", "guacd-tzdata.source.patches"), ("pins", "guacd-tzdata.source.pins")):
        if rec.get(k) != want[key]:
            fail("source base: record %s is %s, SOURCE-PINS says %s" % (k, rec.get(k), want[key]))
    j = json.load(open(inspect_path))
    if isinstance(j, list):
        j = j[0]
    if j.get("Id") != image_id:
        fail("source base: the local image is %s, expected the recorded %s" % (j.get("Id"), image_id))
    labels = (j.get("Config") or {}).get("Labels") or {}
    for k, v in want.items():
        if labels.get(k) != v:
            fail("source base: label %s is %r, SOURCE-PINS says %r" % (k, labels.get(k), v))
    print("ok: source base (%s) base-name=%s" % (variant, tag))


DEP_STAGES = ("freerdp", "libssh2", "libtelnet", "libvncclient", "libwebsockets")


def cmd_cache_report(log_path, mode):
    """The dependency-stage build-cache record of a stage-1 build log (docker buildx --progress=plain).
    Prints one 'stage=<name> status=<CACHED|BUILT|MISSING>' line per dependency stage. mode 'record' only
    prints; 'require-cached' exits 1 when any stage is not CACHED (a rebuilt FreeRDP embeds a new __DATE__/__TIME__,
    so a same-run strict comparison against an earlier variant would be invalid)."""
    if mode not in ("record", "require-cached"):
        fail("cache-report: mode must be record or require-cached")
    text = open(log_path, errors="replace").read()
    ids = {}
    for m in re.finditer(r"^#(\d+) \[(%s) \d+/\d+\] RUN" % "|".join(DEP_STAGES), text, re.M):
        ids.setdefault(m.group(2), m.group(1))
    bad = []
    for st in DEP_STAGES:
        sid = ids.get(st)
        if sid is None:
            status = "MISSING"
        elif re.search(r"^#%s CACHED\b" % sid, text, re.M):
            status = "CACHED"
        elif re.search(r"^#%s DONE\b" % sid, text, re.M):
            status = "BUILT"
        else:
            status = "MISSING"
        print("stage=%s status=%s" % (st, status))
        if status != "CACHED":
            bad.append("%s %s" % (st, status))
    if bad and mode == "require-cached":
        fail("cache-report: dependency stage(s) not served from the build cache (%s); the same-run strict ELF comparison would be invalid" % ", ".join(bad))


def cmd_stage_rebuilt(log_path, stage):
    """Noise baseline proof: every RUN step of <stage> in a stage-1 build log (--progress=plain) must be DONE, none CACHED,
    and there must be at least one. A noise rebuild whose guacamole-server stage came from the cache proves nothing."""
    text = open(log_path, errors="replace").read()
    ids = [m.group(1) for m in re.finditer(r"^#(\d+) \[%s \d+/\d+\] RUN" % re.escape(stage), text, re.M)]
    if not ids:
        fail("stage-rebuilt: no RUN step of stage %s in %s" % (stage, log_path))
    for sid in ids:
        if re.search(r"^#%s CACHED\b" % sid, text, re.M) or not re.search(r"^#%s DONE\b" % sid, text, re.M):
            fail("stage-rebuilt: the RUN step #%s of stage %s was not rebuilt (CACHED or unfinished); the noise baseline is invalid" % (sid, stage))
    print("ok: stage %s rebuilt (%d RUN step(s) DONE)" % (stage, len(ids)))


def main():
    a = sys.argv[1:]
    cmds = {"layer": (cmd_layer, 3), "config": (cmd_config, 3), "unpack": (cmd_unpack, None), "parent": (cmd_parent, 2),
            "source-base": (cmd_source_base, 4), "cache-report": (cmd_cache_report, 2), "stage-rebuilt": (cmd_stage_rebuilt, 2)}
    if not a or a[0] not in cmds:
        print(__doc__)
        sys.exit(2)
    fn, n = cmds[a[0]]
    if a and a[0] == "config" and len(a) == 5:
        n = 4
    if n is not None and len(a) - 1 != n:
        print(__doc__)
        sys.exit(2)
    fn(*a[1:])


if __name__ == "__main__":
    main()
