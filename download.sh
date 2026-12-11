#!/bin/sh
# Box release downloader.
#
# Downloads a prebuilt box tarball from strands-agents/box GitHub Releases for
# macOS on Apple silicon or Linux on ARM64 or x86-64. Verifies it against
# SHA256SUMS.txt (and on macOS, its Apple signature, Team ID, Gatekeeper
# assessment, launcher, and helper links) before unpacking its files into a
# local directory (./box-core by default).
#
# It does not install anything: nothing is copied to a system directory, your
# PATH is not changed, and no shell startup file is edited. To run the box,
# call the downloaded binary by path.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/strands-agents/box/main/download.sh | sh
#
# Environment overrides:
#   BOX_VERSION         Release tag to download (e.g. v0.1.0). Default: latest.
#   BOX_DOWNLOAD_DIR    Directory to unpack into. Default: ./box-core.
#   BOX_REPO            GitHub owner/name. Default: strands-agents/box.
#   BOX_ALLOW_UNSIGNED  Set to 1 to skip macOS Apple signature and Gatekeeper
#                       checks. Default: 0.

set -eu
LC_ALL=C
export LC_ALL

# Publisher Team ID and signing identifier for signed macOS releases.
readonly BOX_TEAM_ID='94KV3E626L'
readonly BOX_IDENTIFIER='com.amazon.strands.box'

REPO="${BOX_REPO:-strands-agents/box}"
VERSION="${BOX_VERSION:-}"
DOWNLOAD_DIR="${BOX_DOWNLOAD_DIR:-./box-core}"
ALLOW_UNSIGNED="${BOX_ALLOW_UNSIGNED-0}"

log() { printf '%s\n' "$*" >&2; }
die() { log "download.sh: error: $*"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"; }

case "$ALLOW_UNSIGNED" in
    0|1) ;;
    *) die "BOX_ALLOW_UNSIGNED must be 0 or 1" ;;
esac

host_os="$(uname -s)"
host_arch="$(uname -m)"
case "$host_os:$host_arch" in
    Darwin:arm64|Darwin:aarch64) package="aarch64-apple-darwin"; platform="macOS ARM64" ;;
    Linux:arm64|Linux:aarch64) package="linux-arm64"; platform="Linux ARM64" ;;
    Linux:x86_64|Linux:amd64) package="linux-x86_64"; platform="Linux x86-64" ;;
    *) die "unsupported platform: ${host_os}/${host_arch}. Downloads support macOS on Apple silicon and Linux on ARM64 or x86-64." ;;
esac

if command -v curl >/dev/null 2>&1; then
    fetch() { curl -fsSL "$1" -o "$2"; }
    latest_url() { curl -fsSIL -o /dev/null -w '%{url_effective}\n' "$1"; }
elif command -v wget >/dev/null 2>&1; then
    fetch() { wget -qO "$2" "$1"; }
    latest_url() {
        wget --max-redirect=5 --server-response --spider "$1" 2>&1 \
            | awk '/^  Location:/ {loc=$2} END {print loc}'
    }
else
    die "need curl or wget"
fi

if command -v sha256sum >/dev/null 2>&1; then
    sha256_of() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null 2>&1; then
    sha256_of() { shasum -a 256 "$1" | awk '{print $1}'; }
else
    die "need sha256sum or shasum"
fi

need tar
need awk
need cat
need mktemp
need find
need dirname
if [ "$host_os" = Darwin ]; then
    need readlink
    if [ "$ALLOW_UNSIGNED" -eq 0 ]; then
        [ -n "$BOX_TEAM_ID" ] ||
            die "the release publisher must configure the signing Team ID, or set BOX_ALLOW_UNSIGNED=1 for an unsigned release"
        case "$BOX_TEAM_ID" in *[!A-Z0-9]*) die "invalid publisher Team ID" ;; esac
        [ "${#BOX_TEAM_ID}" -eq 10 ] || die "invalid publisher Team ID"
        need cmp
        need codesign
        need spctl
    fi
fi

if [ -z "$VERSION" ]; then
    log "Resolving latest release from ${REPO}..."
    resolved="$(latest_url "https://github.com/${REPO}/releases/latest")"
    VERSION="${resolved##*/}"
    [ -n "$VERSION" ] || die "could not resolve latest release version"
fi
case "$VERSION" in
    v*) ;;
    *) die "version '$VERSION' must start with 'v' (e.g. v0.1.0)" ;;
esac

asset="box-${VERSION}-${package}.tar.gz"
base_url="https://github.com/${REPO}/releases/download/${VERSION}"

staged=""
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"; if [ -n "$staged" ]; then rm -rf "$staged"; fi' EXIT
trap 'exit 130' INT
trap 'exit 129' HUP
trap 'exit 143' TERM

log "Downloading SHA256SUMS.txt..."
fetch "${base_url}/SHA256SUMS.txt" "${tmp}/SHA256SUMS.txt" \
    || die "failed to download SHA256SUMS.txt.
Check connectivity and whether this release is published:
https://github.com/${REPO}/releases/tag/${VERSION}
To select another release, set BOX_VERSION=vX.Y.Z."

checksum_for() {
    awk -v a="$1" '{n=$2; sub(/^\*/, "", n); if (n==a) print $1}' "${tmp}/SHA256SUMS.txt"
}
expected="$(checksum_for "$asset")"
# Older releases use the Rust target name for the Linux ARM64 archive.
if [ -z "$expected" ] && [ "$package" = linux-arm64 ]; then
    legacy_asset="box-${VERSION}-aarch64-unknown-linux-gnu.tar.gz"
    expected="$(checksum_for "$legacy_asset")"
    if [ -n "$expected" ]; then
        asset="$legacy_asset"
    fi
fi
[ -n "$expected" ] || die "no SHA256SUMS.txt entry for ${asset}.
Check whether this release includes ${platform}:
https://github.com/${REPO}/releases/tag/${VERSION}
To select another release, set BOX_VERSION=vX.Y.Z."

log "Downloading ${asset}..."
fetch "${base_url}/${asset}" "${tmp}/${asset}" \
    || die "could not download ${asset}.
Check connectivity and whether this release includes the asset:
https://github.com/${REPO}/releases/tag/${VERSION}
To select another release, set BOX_VERSION=vX.Y.Z."

actual="$(sha256_of "${tmp}/${asset}")"
[ "$expected" = "$actual" ] || die "checksum mismatch for ${asset} (expected ${expected}, got ${actual})"
log "Checksum verified."

# Validate the extracted payload before replacing destination files.
if [ "$host_os" = Linux ]; then
    if [ -d "$DOWNLOAD_DIR" ]; then
        staging_parent="$DOWNLOAD_DIR"
    else
        staging_parent="$(dirname "$DOWNLOAD_DIR")"
        mkdir -p "$staging_parent"
    fi
    staged="$(mktemp -d "${staging_parent}/.box-download.XXXXXX")" \
        || die "cannot create temporary package storage in ${staging_parent}; check write permissions"
else
    staged="${tmp}/unpacked"
    mkdir "$staged"
fi
umask 022
tar -C "$staged" -xzf "${tmp}/${asset}" \
    || die "could not unpack ${asset}"
# File modes remain readable even when temporary storage prohibits execution.
has_execute_mode() {
    [ -n "$(find -L "$1" -prune -type f \( -perm -100 -o -perm -010 -o -perm -001 \) -print)" ]
}
has_execute_mode "${staged}/box" \
    || die "${asset} did not unpack an executable 'box'"
if [ "$host_os" = Linux ]; then
    for name in box strands-box-sock-alias strands-box-contain-trampoline; do
        file="${staged}/${name}"
        [ ! -L "$file" ] && has_execute_mode "$file" && [ -x "$file" ] \
            || die "${asset} is missing a regular executable: ${name}"
    done
    "${staged}/box" --version >/dev/null \
        || die "cannot run the Linux package. It requires glibc 2.34 or newer,
the GCC runtime library, and execution permission in the destination (or its parent when creating a new destination).
The existing destination files were not changed. See the error above."
elif [ "$host_os" = Darwin ]; then
    if [ -L "${staged}/Box.app" ]; then
        die "${asset} contains an invalid Box.app symlink"
    fi
    if [ -d "${staged}/Box.app" ]; then
        for part in Box.app/Contents Box.app/Contents/MacOS; do
            [ ! -L "${staged}/${part}" ] \
                || die "${asset} contains an invalid ${part} symlink"
        done
        for name in box strands-box-sock-alias strands-box-contain-trampoline; do
            file="${staged}/Box.app/Contents/MacOS/${name}"
            [ ! -L "$file" ] && has_execute_mode "$file" \
                || die "${asset} is missing a regular executable: Box.app/Contents/MacOS/${name}"
        done
        [ ! -L "${staged}/box" ] && has_execute_mode "${staged}/box" \
            || die "${asset} is missing a regular executable launcher: box"
        for name in strands-box-sock-alias strands-box-contain-trampoline; do
            helper="${staged}/${name}"
            target="Box.app/Contents/MacOS/${name}"
            [ -L "$helper" ] && [ "$(readlink "$helper")" = "$target" ] && has_execute_mode "$helper" \
                || die "${asset} is missing an executable helper link: ${name}"
        done
        if [ "$ALLOW_UNSIGNED" -eq 1 ]; then
            log "Allowing unsigned release; Apple signature and Gatekeeper checks are skipped."
        else
            cat > "${tmp}/launcher" <<'BOX_CORE_LAUNCHER'
#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$root/Box.app/Contents/MacOS/box" "$@"
BOX_CORE_LAUNCHER
            cmp -s "${tmp}/launcher" "${staged}/box" \
                || die "${asset} has an unexpected macOS launcher: box"
            requirement="=identifier \"${BOX_IDENTIFIER}\" and anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"${BOX_TEAM_ID}\""
            for target in Box.app Box.app/Contents/MacOS/strands-box-sock-alias Box.app/Contents/MacOS/strands-box-contain-trampoline; do
                codesign --display --verbose=4 -r- "${staged}/${target}" > "${tmp}/signature" 2>&1 \
                    || die "cannot read signing identity: ${target}"
                awk -v identifier="$BOX_IDENTIFIER" -v team="$BOX_TEAM_ID" '
                    /^Identifier=/ { identities++; if ($0 != "Identifier=" identifier) bad = 1 }
                    /^Authority=/ { authorities++; if (authorities == 1 && $0 !~ /^Authority=Developer ID Application: /) bad = 1 }
                    /^Authority=Developer ID Application: / { developers++ }
                    /^TeamIdentifier=/ { teams++; if ($0 != "TeamIdentifier=" team) bad = 1 }
                    /^CodeDirectory / {
                        directories++
                        if ($0 !~ /flags=0x[0-9a-fA-F]+\(.*runtime.*\)/ || $0 ~ /adhoc/) bad = 1
                    }
                    /^Timestamp=/ { timestamps++; if ($0 !~ /^Timestamp=./) bad = 1 }
                    /^designated => / { requirements++ }
                    /^Signature=adhoc/ { bad = 1 }
                    END { exit (bad || identities != 1 || developers != 1 || teams != 1 ||
                                directories != 1 || timestamps != 1 || requirements != 1) }
                ' "${tmp}/signature" || die "unexpected publisher or signing options: ${target}"
                codesign --verify --strict --verbose=2 --test-requirement "$requirement" "${staged}/${target}" > "${tmp}/verify" 2>&1 \
                    || { cat "${tmp}/verify" >&2; die "signature verification failed: ${target}"; }
                assessment=install
                [ "$target" != Box.app ] || assessment=execute
                spctl --assess --type "$assessment" "${staged}/${target}" > "${tmp}/gatekeeper" 2>&1 \
                    || { cat "${tmp}/gatekeeper" >&2; die "Gatekeeper assessment failed: ${target}"; }
            done
            log "Apple signature verified."
        fi
    else
        if [ "$ALLOW_UNSIGNED" -eq 0 ]; then
            die "${asset} predates signed macOS releases; set BOX_ALLOW_UNSIGNED=1 to download it"
        fi
        for name in box strands-box-sock-alias strands-box-contain-trampoline; do
            file="${staged}/${name}"
            [ ! -L "$file" ] && has_execute_mode "$file" \
                || die "${asset} is missing a regular executable: ${name}"
        done
        log "Allowing unsigned release; Apple signature and Gatekeeper checks are skipped."
    fi
fi

mkdir -p "$DOWNLOAD_DIR"
# Extract the verified archive to preserve the macOS bundle and its links.
tar -C "$DOWNLOAD_DIR" -xzf "${tmp}/${asset}" \
    || die "could not unpack ${asset} into ${DOWNLOAD_DIR}; files may be partially updated"

if [ "$host_os" = Linux ]; then
    "${DOWNLOAD_DIR}/box" --version \
        || die "cannot run box from ${DOWNLOAD_DIR}. Check library availability and execution permissions.
Destination files have been extracted; use a fresh BOX_DOWNLOAD_DIR to retain a previous installation."
fi

log ""
log "Downloaded box ${VERSION} (${platform}) into ${DOWNLOAD_DIR}."
log "Nothing was installed: your PATH and system directories are untouched."
log ""
log "Write a box.toml and a policy, then run the box by path:"
log "  ${DOWNLOAD_DIR}/box run --config ./box.toml"

if [ "$host_os" = Darwin ]; then
    "${DOWNLOAD_DIR}/box" --version 2>/dev/null || true
fi
