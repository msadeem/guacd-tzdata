# guacd-tzdata

A small container image: Apache Guacamole's `guacd` 1.6.0, built from source with a short,
pinned patch list, plus the Alpine `tzdata` package.

## Why

The upstream [`guacamole/guacd`](https://hub.docker.com/r/guacamole/guacd) image ships no
time-zone database (no `/usr/share/zoneinfo`), so a requested time zone cannot be applied
and every session runs as UTC. This image adds the `tzdata` package in one layer on top of a base. It
also carries these fixes that upstream made to guacd after the 1.6.0 release:

- the RDP client loop could keep running after a session ended (GUACAMOLE-2221, GUACAMOLE-2255, plus one small
  local change that keeps the disconnect-reason mapping);
- the guacd parent ran out of thread-specific-data keys as live connections accumulated, because every
  read-write lock created one key (GUACAMOLE-1998);
- the display code is brought up to later upstream fixes (GUACAMOLE-2270, -2241, -2118, -2083, -2234).

It also carries four local changes (drive exposure, SSH host key preference, early VNC input, users joining or leaving
during a broadcast instruction), described below.

The base is therefore not the upstream image but the same upstream Dockerfile, run at the 1.6.0 commit
with the FreeRDP 2.11.7 and the other library commits of `SOURCE-PINS` (what is pinned is listed below), with patches `0001` to `0014`
applied by a strict apply (no offset, no fuzz). The user, entrypoint and configuration are the upstream ones. When
upstream ships a release with these fixes and a time-zone database, this image is no longer needed.

The image is labelled `guacd-tzdata.mode=patched-source` and `guacd-tzdata.patch-set=0001+0002+0003+0004+0005+0006+0007+0008+0009+0010+0011+0012+0013+0014`. The base
labels `guacd-tzdata.source.commit`, `.patches` and `.pins` record the upstream commit, the patch file hashes and the
hash of `SOURCE-PINS`. The earlier upstream-plus-tzdata mode still exists in the scripts (labelled
`upstream-tzdata`, patch set `none`); the workflows no longer use it.

## What is pinned and what is only verified

Pinned, and checked by the build before an image is used (`SOURCE-PINS`, again as constants of
`scripts/build-guacd-source-base`; a mismatch stops the build):

- the guacamole-server 1.6.0 commit and tree, the upstream Dockerfile and the files the patches touch (git blobs);
- the fourteen patch files (SHA-256) and the file contents after each patch;
- the commit of each library built from source (FreeRDP 2.11.7, libssh2, libtelnet, libvncclient, libwebsockets);
- the Alpine 3.25 base image (index digest) and its first layer;
- the complete Alpine package set of the build stage and of the runtime stage (`pins/apk-builder.txt`,
  `pins/apk-runtime.txt`; raw `apk info -v` output, sorted in the C locale): any added, removed or re-versioned
  package fails the build. Regenerate them only on purpose, with the commands in `SOURCE-PINS`, and update the
  SHA-256 values there and in the build script;
- the tzdata version of the final layer, and the actions of the workflows (full commit SHAs).

Verified, not reproduced: the Alpine 3.25 package index is still served and still changes (it already replaced one
package), so the package lists above are a tripwire: when the mirror serves other versions the build fails and the lists
must be re-qualified and re-pinned; the build never silently takes the new ones. Every publish is a fresh rebuild, not a
copy of an earlier build: FreeRDP embeds `__DATE__`/`__TIME__`, so two builds of the same inputs differ in
`libfreerdp2` and `libwinpr2` (five bytes each) and have different digests. What the gate proves about a publish is the
structure of the image against the base built in the same run (one added layer holding only the allowlisted tzdata
paths, an unchanged config, the mode and patch-set labels, a working zone database), not that the bytes equal an earlier
qualified build.

## What is in the repository

- `SOURCE-PINS`, `patches/`, `pins/`, `scripts/build-guacd-source-base`: stage 1, the source-built guacd base (see below).
- `BASE`: the pinned upstream reference of the earlier upstream-plus-tzdata mode, the only place it is written.
- `Dockerfile`, `scripts/build-guacd-image`: stage 2, add the tzdata layer on the stage-1 base (`linux/amd64` only).
  `GUACD_SOURCE_BASE_ID` selects source mode; unset, the script builds on `BASE`.
- `scripts/guacd-image-gate`, `scripts/guacd-layer-allowlist`: a gate that reads the
  built image, not the build log: the layers are the base's layers plus one, the added
  layer holds only allowlisted paths, the image config equals the base's in 11 fixed config fields (env, cmd,
  entrypoint, user, volumes, working directory, exposed ports, stop signal, healthcheck,
  onbuild, shell; only labels may differ), the mode label is as expected, and a container
  shows the zone database working. In source mode the base must be the recorded stage-1 image whose labels equal
  `SOURCE-PINS`; nothing is pulled.
- `scripts/guacd-base-equivalence`, `scripts/isolated-host-build-runbook`: the equivalence checks and the build
  procedure used to qualify the patched base (see below).
- `tests/guacd-image-gate-test.sh`: the gate's tests (hand-made layers and configs,
  plus a few real-image cases).
- `tests/hostkey-pref-test.sh`, `tests/hostkey/`: behavioural test of patch 0006 against libssh2 and a real OpenSSH server
  (negotiated key type and host key check with and without the preference). Limit: it runs against the libssh2 of Alpine 3.25
  (1.11.1 (Alpine 3.25) vs pinned 1.11.1; the test requires 1.11 or newer), not the exact libssh2 commit pinned in `SOURCE-PINS` that the image build uses.
- `tests/broadcast-join-race-test.sh`, `tests/broadcast/`: behavioural test of patch 0014. It builds libguac from the pinned
  source without and with the patch and joins and removes users while a broadcast instruction is half written. It does not
  run the image and does not cover load.
- `scripts/check-public-hygiene`, `scripts/deny-patterns`: a scan for content that
  must not appear in a public repository.
- `.github/workflows/ci.yml`: tests, then the same source-mode build and gate as the publish workflow. It never pushes.
- `.github/workflows/publish.yml`: manual only, `main` only. Builds the patched source image (stage 1, then stage 2),
  runs the gate, pushes `ghcr.io/<owner>/guacd-tzdata:sha-<commit>` (never twice for one commit) and
  attests the digest. A second, read-only job then runs a report-only vulnerability scan.
  The build compiles guacd and FreeRDP, so a run takes much longer than the earlier tzdata-only build.

## Using the image

Pin it by digest, never by tag:

    image: ghcr.io/<owner>/guacd-tzdata@sha256:<digest>

Verify where a digest came from (needs the `gh` CLI; no authentication to the
registry is needed for a public package):

    gh attestation verify oci://ghcr.io/<owner>/guacd-tzdata@sha256:<digest> \
      --bundle-from-oci --repo <owner>/guacd-tzdata \
      --signer-workflow <owner>/guacd-tzdata/.github/workflows/publish.yml \
      --source-ref refs/heads/main

## Local build

The patched source image (needs Docker with the classic image store and the buildx builder `default` with the
`docker` driver; see "Building in an isolated Docker host" below):

    export GUACD_SOURCE_RECORD_DIR="$(mktemp -d)"
    scripts/build-guacd-source-base patched
    export GUACD_SOURCE_BASE_ID="$(sed -n 's/^image_id=//p' "$GUACD_SOURCE_RECORD_DIR/source-base-patched.record")"
    scripts/build-guacd-image guacd-tzdata:local
    GUACD_EXPECT_MODE=patched-source scripts/guacd-image-gate guacd-tzdata:local "$GUACD_SOURCE_BASE_ID"

The earlier upstream-plus-tzdata mode (unset `GUACD_SOURCE_BASE_ID`):

    scripts/build-guacd-image guacd-tzdata:local
    scripts/guacd-image-gate guacd-tzdata:local "$(cat BASE)"

Tests:

    tests/guacd-image-gate-test.sh
    tests/hostkey-pref-test.sh      # patch 0006: Docker, an OpenSSH server offering ed25519, ecdsa and rsa host keys
    tests/broadcast-join-race-test.sh  # patch 0014: Docker, libguac built without and with the patch

## Source-built guacd base (patches 0001-0014)

`SOURCE-PINS`, `patches/` and `scripts/build-guacd-source-base` build guacd 1.6.0 from source with upstream's own
Dockerfile. The product variant `patched` applies, in order and with a strict apply (no offset, no fuzz):

1. `0001` GUACAMOLE-2221 loop exit (upstream bf1b62d3, hunk 2 only), `0002` upstream 22e01934, `0003` local
   disconnect mapping: all three touch `src/protocols/rdp/rdp.c` only.
2. `0004` upstream commit b8e4a4df (GUACAMOLE-1998, `git diff b8e4a4df^ b8e4a4df` verbatim): `src/libguac/rwlock.c` and
   `src/libguac/guacamole/rwlock.h` only. It stops `guac_rwlock_init` from creating one thread-specific-data key per
   lock, so the guacd parent no longer runs out of keys with the number of live connections. No other upstream change is
   included (not ae18aaa5, which only touches Coverity annotations) and nothing is upgraded.
3. `0005` local (not upstream), `src/protocols/rdp/rdp.c` only: upstream 1.6.0 `guac_client_add_user` runs the join
   handler (which starts the RDP thread) before it assigns the connection owner, so the thread's one-shot
   `guac_client_for_owner(..., guac_rdp_fs_expose, ...)` often saw no owner and the `filesystem` instruction was never sent.
   `0005` retries the exposure (5 ms steps, at most 5 s, stops early if the client is no longer running) until an owner
   is present, and logs at debug level if none appeared. libguac owner semantics are unchanged.
4. `0006` local (not upstream), `src/common-ssh/ssh.c` only: when a host key was supplied (the SSH `host-key` parameter, a
   known_hosts-style line), `guac_common_ssh_create_session` restricts libssh2's host key method preference
   (`libssh2_session_method_pref(..., LIBSSH2_METHOD_HOSTKEY, ...)`) to the type of that key before the handshake:
   `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, or `ssh-rsa` (offered as `rsa-sha2-512,rsa-sha2-256,ssh-rsa`). Without it
   libssh2 negotiates its own default among the server's offers, so a key of another type than that default was reported
   as a host key mismatch although the server also offers the supplied type. Any other type or a line that cannot be
   parsed leaves the defaults unchanged; if setting the preference fails a warning is logged and the connection continues.
   `common-ssh` is compiled into the ssh plugin and also into the rdp and vnc plugins (their SFTP `sftp-host-key`), so all
   three plugins change. The post-handshake host key check is unchanged (a key that does not match is still refused), and nothing changes when
   no host key is supplied.
5. `0007` local (not upstream), `src/protocols/vnc` only (`client.c`, `clipboard.c`, `display.c`, `display.h`, `input.c`, `user.c`, `vnc.c`,
   `vnc.h`): in guacd 1.6.0 (and upstream main) a `size` or mouse instruction that arrives right after the join runs while
   `vnc_client->rfb_client` (and the render thread) is still NULL, because they are set only once the VNC thread has
   connected. `guac_vnc_user_size_handler` passed the NULL client to `rfbClientGetClientData` and the mouse handler used
   the NULL render thread; the forked guacd child died with a segfault (roughly one session start in six to twelve with
   the web client; backlog item 56, not a libvncclient defect). `0007` makes the handlers return while `rfb_client` is
   NULL, stores the requested size (atomically) and sends the newest stored size once, under `message_lock`, from the
   connection thread with the initial size or from the handler once connected; publishes `rfb_client` only after the
   recording, display and render thread exist; and destroys the render thread under a new `input_lock` that the mouse
   handler also takes, so input at disconnect cannot use it after free; a user size arriving before the initial size is kept for the connection thread and sent after the owner's handshake size; and the free handler joins the client thread whenever it was started (also when `rfb_client` was never published).
6. `0008` upstream commit 6f4b4516 (GUACAMOLE-2270), `src/libguac/display.c` only: `guac_display_dup()` takes a layer's size
   from the last frame instead of the pending frame.
7. `0009` to `0013`, upstream commits 9baabb43, 704fdc48, 3dffb6c4, 89cff7b7 and 1221b59f, in this order (GUACAMOLE-2241,
   -2118, -2083, -2234, -2118), `src/libguac/display*` only. `0013` needs the three before it.
8. `0014` local (not upstream), `src/libguac/socket-broadcast.c` only: a joining user is moved from the pending list to the
   user list by a timer thread. In guacd 1.6.0 (and upstream main) this could happen between two pieces of one broadcast
   instruction, so the new user received only its tail, which is broken protocol framing, and was disconnected. The
   broadcast socket now holds the user list's read lock from the start to the end of each instruction, so users join and
   leave only between instructions. Limit: an instruction sent while a new user is being synchronised, before the move, is
   still not received by that user.

Pins: each patch has its file SHA-256 and the rdp.c blob after it; the after-apply blobs of `rwlock.c` and `rwlock.h` are
pinned in `SOURCE-PINS` and again as constants of the build script, as are the `ssh.c` blobs before and after `0006` and the patched blobs of the seven vnc files of `0007` (0006
changes no rdp.c, so its pinned rdp.c blob is the one after 0005). The build refuses a missing or altered `0004` or `0006`.

Because `struct guac_client` and `struct guac_rdp_client` embed `guac_rwlock` by value, shrinking it moves later fields.
Every user of the changed header is therefore recompiled: `libguac.so`, the `libguac-client-*.so` plugins,
`/opt/guacamole/lib/freerdp2/libguacai-client.so` (it includes `rdp.h`) and `/opt/guacamole/sbin/guacd`, plus the installed
`include/guacamole/rwlock.h` that 0004 itself changes. These recompiled files are expected; they are the consequence of
0004, not a broader change. Never mix this image's `libguac.so` with plugins or binaries from another build (no SONAME
bump); the stage-1 source build satisfies that.

Variants: `patched` (0001-0014, the product), `control` (no patch, upstream-equivalent) and `patched3` (0001-0003). `patched3`
is the same-pipeline proof CONTROL for 0004 (it also lacks 0005, which touches only `libguac-client-rdp`, 0006, which touches only `src/common-ssh` (compiled into the ssh, rdp and vnc plugins), 0007, which touches only `src/protocols/vnc`, 0008 to 0013, which touch only the display code of `libguac`, and 0014, which touches only its broadcast socket; the plugin `.so` files are already in the allowed set). It is selected explicitly
(`scripts/build-guacd-source-base patched3`, or `scripts/isolated-host-build-runbook <run-dir> --proof-control`), is labelled
`patched3` in its tag, record and archives, and is never the product.

Equivalence (`scripts/guacd-base-equivalence`). Hash scope (an explicit, reviewed limit): every regular file under
`/opt/guacamole` (entrypoint, scripts, headers, configs, libraries) plus every ELF file anywhere is content-hashed; all other
files are compared by metadata only (name, type, mode, owner). A content-only change of a non-ELF file outside
`/opt/guacamole` is therefore NOT detected; a metadata change there is. `collect` streams the rootfs tar to a temporary file,
hides no docker, find or tar error, and fails if the image lacks a required ELF file (guacd, libguac, each plugin,
`libguacai-client`, `libguac-common-svc-client`, busybox, the musl loader, libfreerdp2, libwinpr2), if a regular file under
`/opt/guacamole` has no hash, or if a hashed file is not a regular file of the file list.

With `--expect-0004-abi-diff` content may differ only at `libguac.so.*`, `libguac-client-*.so.*`,
`freerdp2/libguacai-client.so*`, `/opt/guacamole/sbin/guacd`, the installed `rwlock.h`, and the static archives `libguac.a` and
`libguac-client-*.a` (same compiled code as the allowed `.so` files). `libguac.so.*` must differ (identical means 0004 is not in
the image). Everything else, including `libguac-common-svc-client`, `libguac-terminal` (and `libguac-terminal.a`), FreeRDP and
every script, is strict. Allowing the `.a` files relies on a deterministic Alpine `ar`, which the real collect on an isolated Docker host confirms.

Noise baseline: before any gated comparison the runbook rebuilds the CONTROL stage 1 once (the `guacamole-server` stage forced
to rebuild through a nonce build argument; the docker driver ignores `--no-cache-filter`) and compares it with the first CONTROL under the same content rule with no allowed set
(`--expect-content-identical`). Any difference there stops the run and is reported; nothing is excluded silently.

PATCHED vs the published image: the published image is a different build of the dependencies (FreeRDP embeds
`__DATE__`/`__TIME__`), so its content is never compared with ours directly. The rule (`--published-control`, which needs
`--control-image-id` and a complete control collection of exactly this run's CONTROL image) is: every content difference outside
the 0004 allowed set must be a file where PATCHED is byte-identical to this run's CONTROL, so `differences(PATCHED, published)`
is a subset of `differences(CONTROL, published)` plus the allowed set. Same-run comparisons stay strict, which needs the
dependency stages to come from the build cache for every variant after the first; the runbook records CACHED or BUILT per
dependency stage in `records/cache-<variant>.txt` and stops on a miss. `--proof-control` also compares the 0001-0003 build with
CONTROL on every hashed file (`--expect-rdp-client-only`: only `libguac-client-rdp.so.*` and its static archive `libguac-client-rdp.a` may differ).

### Building in an isolated Docker host (classic image store, DinD)

The build needs the classic (graphdriver) Docker image store, because only there the image ID equals the config digest
of the saved archive, and the buildx builder `default` with the `docker` driver. It is run on an isolated Docker host, inside
an isolated Docker-in-Docker container and never on a shared host Docker. Inside that container, on a clean checkout of this
branch:

    scripts/isolated-host-build-runbook /abs/run-dir/outside/the/repo --proof-control

It never pushes and never publishes (publishing is a separate owner approval). It writes archives, SHA-256 values and
image IDs under the run directory (`RESULT.txt`). Use `--dry-checks` first to run only the static checks.

## Release notes

- Base moved from Alpine 3.18 (end of life) to Alpine 3.25. FreeRDP, libssh2 and libwebsockets are now built against
  OpenSSL 3 instead of the 1.1 compatibility package. Consequence: OpenSSL 3 refuses TLS 1.0 and 1.1 at FreeRDP's default
  security level, so Windows hosts that only offer TLS 1.0/1.1 (for example an unpatched Windows 7 or Server 2008 R2) can no
  longer connect over TLS or NLA. Hosts with TLS 1.2 are unaffected. NLA's MD4 needs the OpenSSL legacy provider, which the
  image ships (`/usr/lib/ossl-modules/legacy.so`).

## Support

This is published as is. There is no support promise.

## License

Apache License 2.0 for the files in this repository (`LICENSE`). See `NOTICE` for the
licenses of what the image contains.
