# Deploying `ocx-spec`

`ocx-spec` is a single Rust binary with no server, database, runtime, or
network dependency. Deploying it means putting one executable on a machine
(or in an image) and calling it from a shell or CI step.

Crate: `crates/spec` — `opencoordex-spec` 0.3.0, Apache-2.0, MSRV 1.92.

## Supported platforms

| Platform | Target triple | Prebuilt archive |
|---|---|---|
| Linux x86_64 (glibc) | `x86_64-unknown-linux-gnu` | yes |
| Linux arm64 (glibc) | `aarch64-unknown-linux-gnu` | yes |
| macOS Intel | `x86_64-apple-darwin` | yes |
| macOS Apple silicon | `aarch64-apple-darwin` | yes |

Linux archives are built on Ubuntu 24.04; the exact minimum glibc version has
not been measured (see [Not verified yet](#not-verified-yet)). For older
distributions, build the Docker image (Debian 12 / glibc 2.36) or compile from
source on the target host.

## Option 1 — `scripts/install.sh`

Downloads the archive for the current platform from GitHub Releases, verifies
its SHA-256, and installs to `~/.local/bin`:

```bash
curl -fsSL https://raw.githubusercontent.com/wqswing/OpenCoordex/main/scripts/install.sh | bash
```

Pin a release and/or choose the destination:

```bash
curl -fsSL https://raw.githubusercontent.com/wqswing/OpenCoordex/main/scripts/install.sh \
  | OCX_VERSION=0.3.0 OCX_INSTALL_DIR="$HOME/bin" bash
```

| Variable | Default | Meaning |
|---|---|---|
| `OCX_VERSION` | latest release | `0.3.0` or `v0.3.0` |
| `OCX_INSTALL_DIR` | `$HOME/.local/bin` | destination directory (created if missing) |
| `OCX_DOWNLOAD_BASE` | `https://github.com/wqswing/OpenCoordex/releases` | mirror with GitHub's layout |

Behaviour on failure (all exit non-zero, nothing is installed):

- unknown OS/CPU: lists the supported platforms and points at a source build;
- missing asset (e.g. no release yet): prints the URL and the releases page;
- checksum file missing or mismatch: refuses to install, prints both hashes;
- destination not creatable/writable: says which variable to change.

The installed binary is executed once (`--help`) to prove it runs on the host,
and its version banner is printed. Asset names are unversioned
(`ocx-spec-x86_64-unknown-linux-gnu.tar.gz`), so
`releases/latest/download/<asset>` works without a GitHub API call; each
archive carries a `VERSION` file.

## Option 2 — Docker

The `Dockerfile` at the repository root is a two-stage build:
`rust:1.92-bookworm` compiles and strips the binary, then
`gcr.io/distroless/cc-debian12:nonroot` runs it as UID 65532 with no shell and
no package manager.

```bash
docker build -t ocx-spec:0.3.0 .

docker run --rm ocx-spec:0.3.0 --help
```

The image's entrypoint is `/usr/local/bin/ocx-spec`, so every argument is
passed straight to the binary. `/work` is the working directory and is meant
to be a mount point.

Generate an evidence bundle (writable mount for the output, read-only mount
for the workflow):

```bash
mkdir -p evidence
docker run --rm \
  -v "$PWD/evidence:/work" \
  -v "$PWD/docs/spec/examples:/spec:ro" \
  ocx-spec:0.3.0 \
  run /spec/vendor-onboarding.yaml --seed 2 --key demo --out /work/demo
```

Verify a bundle that already exists on the host:

```bash
docker run --rm -v "$PWD/evidence:/work:ro" ocx-spec:0.3.0 \
  verify /work/demo/events.jsonl /work/demo/head.txt

# The bundle above was signed with `--key demo`; derive that key's public half.
docker run --rm -v "$PWD/evidence:/work:ro" ocx-spec:0.3.0 \
  verify /work/demo/events.jsonl /work/demo/head.txt \
          --pubkey "$(docker run --rm ocx-spec:0.3.0 pubkey demo)"
```

`prove` writes a self-contained directory (`events.jsonl`, `head.txt`,
`public_key.txt`, `proof.json`, `README.txt`) so a reviewer can verify without
being told the key separately.

Notes:

- The container runs as UID 65532. A bind mount must be readable by that UID;
  use `:ro` for evidence and `chmod`/ownership on the host for output dirs.
- There is no shell in the image (`docker run ... sh` fails by design). Debug
  by mounting the binary out or by building a `debian:bookworm-slim` variant
  yourself.
- `LICENSE`, `NOTICE`, and `LICENSING.md` are baked into `/licenses/` so the
  image carries the Apache-2.0 notices it is required to redistribute.
- No image is published to a registry yet; build it locally from the tag.
- `docker buildx build --platform linux/arm64` works because the official
  `rust` image is multi-arch, but cross-arch builds run the compiler under
  emulation and are slow.

## Option 3 — from source with Cargo

```bash
git clone --depth 1 --branch v0.3.0 https://github.com/wqswing/OpenCoordex.git
cargo install --path OpenCoordex/crates/spec
```

Installs `ocx-spec` into `~/.cargo/bin`. Requires Rust 1.92 or newer.

`cargo install --git https://github.com/wqswing/OpenCoordex` does **not** work
for this repository: there is no `Cargo.toml` at the repository root (the crate
lives in `crates/spec`), and Cargo rejects combining `--git` with `--path`:

```text
error: the argument '--git <URL>' cannot be used with '--path <PATH>'
```

Clone first, then use `--path`, as shown above. Publishing the crate to
crates.io would enable `cargo install opencoordex-spec`; it is not published
today.

## Verify an evidence bundle

`run` writes `events.jsonl` and `head.txt`; `prove` additionally writes
`public_key.txt`, `proof.json`, and a `README.txt` with the exact commands.

```bash
# Chain only: proves internal consistency. Truncation is invisible here.
ocx-spec verify evidence/events.jsonl

# Chain + sealed head: proves the file was not truncated.
ocx-spec verify evidence/events.jsonl evidence/head.txt

# Strongest: chain + head + signature. Here the bundle came from `prove`,
# which writes public_key.txt next to the events.
ocx-spec verify evidence/proof/events.jsonl evidence/proof/head.txt \
  --pubkey "$(cat evidence/proof/public_key.txt)"
```

Exit codes: `0` verified, `1` verification failed (broken chain, head
mismatch, bad signature), `2` usage error. Any non-zero value should fail a
pipeline.

## Use as a CI gate

Install a pinned release, then make `verify` a required step. The snippet is a
template: it only works once a matching release exists.

```yaml
- uses: actions/checkout@v4

- name: Install ocx-spec
  run: |
    curl -fsSL https://raw.githubusercontent.com/wqswing/OpenCoordex/main/scripts/install.sh \
      | OCX_VERSION=0.3.0 bash
    echo "$HOME/.local/bin" >> "$GITHUB_PATH"

- name: Verify audit chain
  run: |
    ocx-spec verify evidence/events.jsonl evidence/head.txt \
      --pubkey "$(cat evidence/public_key.txt)"
```

With the container image (once published):

```yaml
- run: |
    docker run --rm -v "$PWD/evidence:/work:ro" \
      ghcr.io/wqswing/opencoordex-spec:0.3.0 \
      verify /work/events.jsonl /work/head.txt
```

`verify` fails closed: a corrupted body, a truncated file that disagrees with
`head.txt`, an unknown key, or an unsatisfied `--anchors` requirement all exit
`1`.

## Publishing a release

1. Set the version in `crates/spec/Cargo.toml`.
2. Commit, then tag with the same version: `git tag v0.3.0 && git push origin v0.3.0`.
3. `.github/workflows/release.yml` runs `cargo test` as a gate, builds the four
   targets, packages `ocx-spec`, `LICENSE`, `NOTICE`, `LICENSING.md`, and
   `VERSION`, writes a `.sha256` per archive, and attaches everything to the
   GitHub Release.

The workflow refuses to build when the tag does not match the crate version.

## Not verified yet

These are claims this document does **not** make, because they were not
executed in this environment:

- `docker build` / `docker run` with Docker Engine — no Docker daemon was
  installed. The same Dockerfile was built and exercised with podman 5.4.0
  (buildah, Docker-compatible OCI build): `--help`, `verify` on a read-only
  mounted bundle, and `run` writing to a writable mount all succeeded.
- The image was only built for linux/arm64 (the host's architecture); an
  amd64 image build was not attempted.
- The image is not published anywhere, and its distroless tag is not pinned by
  digest.
- Neither GitHub Actions workflow has run on GitHub (no tag has been pushed,
  and the repository had no releases at the time of writing). They were checked
  with actionlint and hadolint, and every shell command they invoke was run
  locally where possible.
- `scripts/install.sh` has not downloaded from a real GitHub Release (none
  exists); it was tested end-to-end against a local `file://` mirror with the
  same archive layout. The `wget` fallback (used only when `curl` is absent)
  was not exercised.
- Minimum glibc of the Linux release artifacts is unmeasured; the archives
  were not run on a Linux host.
- The `macos-15-intel`, `macos-15`, and `ubuntu-24.04-arm` runner labels are
  taken from GitHub's published runner image table, but no job using them was
  executed.
- `cargo install --path` was exercised locally on macOS; the `git clone`
  variant of that command was not.
- The macOS binaries are not code-signed or notarized; Gatekeeper behaviour on
  a downloaded archive was not tested.
