#!/bin/sh
# Verify a downloaded OpenWrt 24.10 release before installing it with opkg.
set -eu
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
if [ "$#" -ne 3 ]; then
 fail 'Usage: install-24.10.sh PACKAGE.ipk release-24.10.json release-24.10.json.sig'
fi
[ "$(id -u)" = 0 ] || fail 'Run this installer as root.'
distribution=$(sed -n "s/^DISTRIB_RELEASE='\([^']*\)'$/\1/p" /etc/openwrt_release)
case "$distribution" in 24.10.*) ;; *) fail 'This package requires OpenWrt 24.10.' ;; esac
command -v opkg >/dev/null && command -v jsonfilter >/dev/null || fail 'OpenWrt opkg and jsonfilter are required.'
command -v openssl >/dev/null || fail 'Install signature verification first: opkg update && opkg install openssl-util'

work=$(mktemp -d /tmp/xroute-ipk.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
copy_bounded() {
 [ -f "$1" ] && [ ! -L "$1" ] || fail 'Invalid local release file.'
 local size
 size=$(wc -c < "$1")
 [ "$size" -gt 0 ] && [ "$size" -le "$3" ] || fail 'Release file exceeds its size limit.'
 cp -- "$1" "$2"
 [ "$(wc -c < "$2")" -eq "$size" ] || fail 'Release file changed while being read.'
}
copy_bounded "$2" "$work/manifest.json" 16384
copy_bounded "$3" "$work/manifest.sig" 256

# Ed25519 SubjectPublicKeyInfo for the same key pinned in resproxyd.
cat > "$work/key.pem" <<'KEY'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAE+higkBrMbMcXhMyeoS7Ho5YjTCnNel9Vdu/YTeC5Qw=
-----END PUBLIC KEY-----
KEY
tr -d '\r\n' < "$work/manifest.sig" | openssl base64 -A -d > "$work/signature"
[ "$(wc -c < "$work/signature")" -eq 64 ] &&
 openssl pkeyutl -verify -pubin -inkey "$work/key.pem" -rawin -in "$work/manifest.json" -sigfile "$work/signature" >/dev/null ||
 fail 'Release signature verification failed.'

manifest() { jsonfilter -i "$work/manifest.json" -e "$1"; }
version=$(manifest '@.version')
[ "$(manifest '@.schema')" = 1 ] || fail 'Unsupported release manifest schema.'
printf '%s\n' "$version" | grep -Eq '^[0-9][A-Za-z0-9._+~-]{0,79}$' || fail 'Invalid release version.'
arch=$(opkg print-architecture | awk '$1 == "arch" && $3 > priority { name=$2; priority=$3 } END { print name }')
case "$arch" in x86_64|aarch64_generic|aarch64_cortex-a53) ;; *) fail 'Unsupported OpenWrt architecture.' ;; esac
asset="@.assets[@.arch=\"$arch\"]"
name=$(manifest "$asset.name")
[ "$name" = "xroute-openwrt-$version-$arch.ipk" ] || fail 'No matching signed IPK for this architecture.'
size=$(manifest "$asset.size")
sha=$(manifest "$asset.sha256")
printf '%s\n' "$sha" | grep -Eq '^[a-f0-9]{64}$' || fail 'Invalid package checksum.'
printf '%s\n' "$size" | grep -Eq '^[1-9][0-9]{0,7}$' || fail 'Invalid package size.'
[ "$size" -le 67108864 ] || fail 'Invalid package size.'
copy_bounded "$1" "$work/package.ipk" "$size"
[ "$(wc -c < "$work/package.ipk")" -eq "$size" ] || fail 'IPK size differs from the signed release.'
printf '%s  %s\n' "$sha" "$work/package.ipk" | sha256sum -c - || fail 'IPK checksum differs from the signed release.'

if opkg status xroute-openwrt | grep -Eq '^Status: [^ ]+ [^ ]+ installed$'; then
 fail 'Use Update from GitHub in LuCI to upgrade an installed XRoute and protect its routing policy.'
fi
opkg update
opkg --noaction install "$work/package.ipk"
opkg install "$work/package.ipk"
