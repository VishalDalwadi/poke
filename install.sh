#!/bin/sh
# Install poke from a GitHub release.
#
#   curl -fsSL https://raw.githubusercontent.com/VishalDalwadi/poke/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/VishalDalwadi/poke/main/install.sh | sudo sh
#
# Works on Linux and macOS, and on Windows in Git Bash, MSYS2 or Cygwin.
# It downloads the binary for this OS and CPU, checks it against the
# release's checksums.txt, and runs "poke install", which copies it onto
# your PATH. Arguments after "sh -s --" go to poke install, for example:
#
#   curl -fsSL .../install.sh | sh -s -- --dir /opt/bin --no-path
#
# Environment:
#   POKE_VERSION   release tag to install, such as v1.0.0 (default: latest)
#   POKE_REPO      GitHub repository (default: VishalDalwadi/poke)
#   POKE_BASE_URL  download from here instead of GitHub releases; must hold
#                  poke-<os>-<arch>[.exe] and checksums.txt

set -eu

repo=${POKE_REPO:-VishalDalwadi/poke}
version=${POKE_VERSION:-latest}

say() { printf 'poke-install: %s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

detect_os() {
	case $(uname -s) in
	Linux) echo linux ;;
	Darwin) echo darwin ;;
	MINGW* | MSYS* | CYGWIN*) echo windows ;;
	*) die "unsupported OS $(uname -s); poke has builds for Linux, macOS and Windows" ;;
	esac
}

detect_arch() {
	m=$(uname -m)
	case $m in
	x86_64 | amd64)
		# A shell under Rosetta reports x86_64 on Apple silicon; take the
		# native build.
		if [ "$1" = darwin ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" = 1 ]; then
			echo arm64
		else
			echo amd64
		fi
		;;
	aarch64 | arm64) echo arm64 ;;
	*) die "unsupported CPU $m; poke has builds for amd64 and arm64" ;;
	esac
}

fetch() { # url dest
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$2" "$1"
	else
		die "need curl or wget to download poke"
	fi
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d' ' -f1
	elif command -v openssl >/dev/null 2>&1; then
		openssl dgst -sha256 "$1" | sed 's/.*= *//'
	else
		die "need sha256sum, shasum or openssl to verify the download"
	fi
}

os=$(detect_os)
arch=$(detect_arch "$os")
asset="poke-$os-$arch"
[ "$os" = windows ] && asset="$asset.exe"

if [ -n "${POKE_BASE_URL:-}" ]; then
	base=${POKE_BASE_URL%/}
elif [ "$version" = latest ]; then
	base="https://github.com/$repo/releases/latest/download"
else
	base="https://github.com/$repo/releases/download/$version"
fi

tmp=$(mktemp -d 2>/dev/null || mktemp -d -t poke)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "downloading $asset ($version) from $base"
fetch "$base/$asset" "$tmp/$asset" || die "could not download $base/$asset (is there a release for $os/$arch?)"
fetch "$base/checksums.txt" "$tmp/checksums.txt" || die "could not download $base/checksums.txt"

want=$(awk -v f="$asset" '{ n = $2; sub(/^\*/, "", n) } n == f { print $1; exit }' "$tmp/checksums.txt")
[ -n "$want" ] || die "checksums.txt has no entry for $asset"
got=$(sha256 "$tmp/$asset")
[ "$got" = "$want" ] || die "checksum mismatch for $asset: got $got, want $want"
say "checksum ok"

chmod +x "$tmp/$asset"
"$tmp/$asset" install "$@"

if [ "$os" != windows ] && [ "$(id -u)" != 0 ]; then
	say "installed for this user. poke needs root (or CAP_NET_RAW and CAP_NET_ADMIN) for most checks;"
	say "run the installer with sudo to install system-wide and grant those capabilities on Linux."
fi
