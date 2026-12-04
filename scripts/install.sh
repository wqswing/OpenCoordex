#!/usr/bin/env bash
#
# Install the `ocx-spec` binary from GitHub Releases.
#
#   curl -fsSL https://raw.githubusercontent.com/wqswing/OpenCoordex/main/scripts/install.sh | bash
#
# Environment variables:
#   OCX_VERSION        Release to install, e.g. "0.3.0" or "v0.3.0".
#                      Default: the latest release.
#   OCX_INSTALL_DIR    Directory for the binary. Default: $HOME/.local/bin
#   OCX_DOWNLOAD_BASE  Base URL for release assets. Default: GitHub Releases.
#                      Override this for an internal mirror; the layout must
#                      match GitHub's:
#                        <base>/latest/download/<asset>
#                        <base>/download/v<version>/<asset>
#
# The archive is checked against its published SHA-256 before anything is
# installed, and the script never writes outside OCX_INSTALL_DIR.

set -eu

REPO="wqswing/OpenCoordex"
BIN="ocx-spec"

die() {
    printf 'install: error: %s\n' "$*" >&2
    exit 1
}

say() {
    printf 'install: %s\n' "$*"
}

# --- platform detection ----------------------------------------------------

os="$(uname -s)"
arch="$(uname -m)"

case "$arch" in
    x86_64 | amd64) arch="x86_64" ;;
    arm64 | aarch64) arch="aarch64" ;;
    *)
        die "unsupported CPU architecture '$arch'. Prebuilt binaries exist for x86_64 and arm64 only.
       Build from source instead: git clone https://github.com/$REPO && cargo install --path OpenCoordex/crates/spec"
        ;;
esac

case "$os" in
    Linux) os_part="unknown-linux-gnu" ;;
    Darwin) os_part="apple-darwin" ;;
    *)
        die "unsupported operating system '$os'. Prebuilt binaries exist for Linux and macOS only.
       On Windows, use Docker or build from source."
        ;;
esac

target="${arch}-${os_part}"

case "$target" in
    x86_64-unknown-linux-gnu | aarch64-unknown-linux-gnu | x86_64-apple-darwin | aarch64-apple-darwin) ;;
    *) die "no prebuilt binary for '$target'" ;;
esac

# --- prerequisites ---------------------------------------------------------

if command -v curl >/dev/null 2>&1; then
    download() { curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
    download() { wget -q -O "$2" "$1"; }
else
    die "neither curl nor wget is installed; one of them is required to download the release"
fi

command -v tar >/dev/null 2>&1 || die "tar is required to unpack the release archive"

# --- release URL -----------------------------------------------------------

base="${OCX_DOWNLOAD_BASE:-https://github.com/$REPO/releases}"
version="${OCX_VERSION:-}"
asset="${BIN}-${target}.tar.gz"

if [ -z "$version" ]; then
    asset_url="$base/latest/download/$asset"
else
    version="${version#v}"
    [ -n "$version" ] || die "OCX_VERSION is empty after removing the 'v' prefix"
    asset_url="$base/download/v${version}/$asset"
fi

# --- download --------------------------------------------------------------

tmp="$(mktemp -d "${TMPDIR:-/tmp}/ocx-spec-install.XXXXXX")" \
    || die "could not create a temporary directory"
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

say "downloading $asset_url"
if ! download "$asset_url" "$tmp/$asset"; then
    die "download failed: $asset_url
       Is there a release with a '$target' asset? See https://github.com/$REPO/releases"
fi

if ! download "$asset_url.sha256" "$tmp/$asset.sha256"; then
    die "could not download the checksum file: $asset_url.sha256
       Refusing to install an unverified binary."
fi

# --- verify ----------------------------------------------------------------

expected="$(awk 'NR == 1 { print $1 }' "$tmp/$asset.sha256")"
case "$expected" in
    "" | *[!0-9a-fA-F]*)
        die "malformed checksum file: $asset_url.sha256"
        ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$tmp/$asset" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$tmp/$asset" | awk '{ print $1 }')"
else
    die "neither sha256sum nor shasum is available; cannot verify the download"
fi

expected="$(printf '%s' "$expected" | tr 'A-F' 'a-f')"
actual="$(printf '%s' "$actual" | tr 'A-F' 'a-f')"

if [ "$expected" != "$actual" ]; then
    die "checksum mismatch for $asset
       expected: $expected
       actual:   $actual
       The download is corrupt or has been tampered with; nothing was installed."
fi

# --- unpack ----------------------------------------------------------------

tar -xzf "$tmp/$asset" -C "$tmp" || die "could not extract $asset"
[ -f "$tmp/$BIN" ] || die "archive $asset does not contain '$BIN'"

# --- install ---------------------------------------------------------------

install_dir="${OCX_INSTALL_DIR:-$HOME/.local/bin}"

mkdir -p "$install_dir" 2>/dev/null \
    || die "cannot create '$install_dir' (set OCX_INSTALL_DIR to a writable directory)"
[ -d "$install_dir" ] || die "'$install_dir' exists but is not a directory"
[ -w "$install_dir" ] || die "'$install_dir' is not writable (set OCX_INSTALL_DIR or fix its permissions)"

cp "$tmp/$BIN" "$install_dir/$BIN" || die "could not write '$install_dir/$BIN'"
chmod 0755 "$install_dir/$BIN" || die "could not make '$install_dir/$BIN' executable"

# --- report ----------------------------------------------------------------

if ! help_output="$("$install_dir/$BIN" --help 2>&1)"; then
    die "installed binary at '$install_dir/$BIN' does not run.
       Linux builds are produced on Ubuntu 24.04; older distributions may need a source build or the Docker image."
fi
banner="$(printf '%s\n' "$help_output" | head -n 1)"

say "installed $install_dir/$BIN"
say "version: $banner"

case ":${PATH:-}:" in
    *":$install_dir:"*) ;;
    *)
        printf 'install: note: %s is not on PATH. Add it with:\n  export PATH="%s:%s"\n' \
            "$install_dir" "$install_dir" "\$PATH" >&2
        ;;
esac
