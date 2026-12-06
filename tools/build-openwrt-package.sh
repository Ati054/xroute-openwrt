#!/bin/sh
set -eu
[ "$#" -ge 1 ] && [ "$#" -le 2 ] || exit 2
case "$1" in
 generic) target=armsr-armv8; arch=aarch64_generic;;
 filogic) target=mediatek-filogic; arch=aarch64_cortex-a53;;
 x86_64) target=x86-64; arch=x86_64;;
 *) exit 2;;
esac
case "${2:-25.12}" in
 25.12) firmware=25.12.5; compiler=14.3.0; format=apk;;
 24.10) firmware=24.10.8; compiler=13.3.0; format=ipk;;
 *) exit 2;;
esac
sdk=${XROUTE_SDK_ROOT:-/root/sdk}/openwrt-sdk-${firmware}-${target}_gcc-${compiler}_musl.Linux-x86_64
# Serialize SDK source replacement and package database writes.
exec 8>"$sdk/package/.resproxy-build.lock"
flock -x 8
source=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
[ -f "$sdk/rules.mk" ];[ -f "$source/vendor/modules.txt" ];[ -f "$source/third_party/xray-core/core/xray.go" ]
version=$(sed -n 's/^PKG_VERSION:=\([0-9][A-Za-z0-9._+~-]*\)$/\1/p' "$source/Makefile")
[ -n "$version" ]
release=$(sed -n 's/^PKG_RELEASE:=\([0-9][0-9]*\)$/\1/p' "$source/Makefile")
if [ "$format" = ipk ]; then release=1; fi
if [ -n "$release" ]; then version=$version-r$release; fi
# Keep the transaction on the SDK volume and outside OpenWrt's package scan.
stage=$(mktemp -d "$sdk/.resproxy-stage-XXXXXX")
incoming=$stage/incoming
previous=$stage/previous
installed=$sdk/package/resproxy
delivery=
staged=0
delivered=0
cleanup() {
 status=$?
 trap - EXIT HUP INT TERM
 if [ -n "$delivery" ]; then
  rm -rf -- "$delivery" || status=1
 fi
 if [ "$delivered" -eq 0 ] && [ "$staged" -eq 1 ]; then
  # A missing incoming directory means it was moved into the SDK.
  if [ ! -d "$incoming" ] && ! mv -T -- "$installed" "$incoming"; then
   printf 'Could not move failed source aside. Preserved %s\n' "$stage" >&2
   exit 1
  fi
  if [ -d "$previous" ] && ! mv -T -- "$previous" "$installed"; then
   printf 'Could not restore SDK source. Preserved %s\n' "$stage" >&2
   exit 1
  fi
 fi
 rm -rf -- "$stage" || status=1
 exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$incoming"
cd "$source"
tar -cf - Makefile go.mod go.sum cmd internal LICENSE files htdocs vendor third_party tools/check-xray-vendor.py | tar -xf - -C "$incoming"
staged=1
if [ -e "$installed" ] || [ -L "$installed" ]; then
 [ -d "$installed" ] && [ ! -L "$installed" ] || exit 1
 mv -T -- "$installed" "$previous"
fi
mv -T -- "$incoming" "$installed"
# A fresh SDK has no package selection for a newly staged feed entry.
# Regenerate metadata before compiling so a disabled package cannot turn the
# compile target into a successful no-op.
if ! grep -Eq '^CONFIG_PACKAGE_xroute-openwrt=[ym]$' "$sdk/.config"; then
 sed -i '/^# CONFIG_PACKAGE_xroute-openwrt is not set$/d; /^CONFIG_PACKAGE_xroute-openwrt=/d' "$sdk/.config"
 printf '\nCONFIG_PACKAGE_xroute-openwrt=m\n' >> "$sdk/.config"
fi
make -C "$sdk" defconfig V=s
make -C "$sdk/package/resproxy" TOPDIR="$sdk" clean V=s
make -C "$sdk/package/resproxy" TOPDIR="$sdk" compile V=s
mkdir -p "$source/dist"
delivery=$(mktemp -d "$source/dist/.xroute-build-XXXXXX")
name=xroute-openwrt-$version-$arch.$format
if [ "$format" = apk ]; then
 cp "$sdk/bin/packages/$arch/base/xroute-openwrt-$version.apk" "$delivery/$name"
else
 cp "$sdk/bin/packages/$arch/base/xroute-openwrt_${version}_${arch}.ipk" "$delivery/$name"
fi
# Release keys stay outside the source stage and are provided by the maintainer.
sign_key=${XROUTE_SIGN_KEY:-${SB_GATEWAY_SIGN_KEY:-}}
if [ "$format" = apk ] && [ -n "$sign_key" ]; then
 "$sdk/staging_dir/host/bin/apk" --allow-untrusted adbsign --reset-signatures --sign-key "$sign_key" "$delivery/$name"
 "$sdk/staging_dir/host/bin/apk" --keys-dir "$source/files" verify "$delivery/$name"
fi
mv -T -- "$delivery/$name" "$source/dist/$name"
delivered=1
