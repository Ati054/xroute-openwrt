# OpenWrt 24.10 and 25.12 source package. Install this repository as a local package
# feed entry or symlink it into package/resproxy in the matching SDK.
include $(TOPDIR)/rules.mk

PKG_NAME:=xroute-openwrt
PKG_VERSION:=0.1.43
PKG_RELEASE:=
ifeq ($(CONFIG_USE_APK),)
  PKG_RELEASE:=1
endif
PKG_LICENSE:=AGPL-3.0-only AND MPL-2.0 AND MIT AND Apache-2.0 AND BSD-3-Clause
PKG_LICENSE_FILES:=LICENSE XRAY-LICENSE DOMAIN-LIST-LICENSE
PKG_BUILD_PARALLEL:=1
PKG_BUILD_FLAGS:=no-mips16
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
# LuCI caches class URLs. Load a matched set of JS and CSS after an APK upgrade.
XROUTE_LUCI_NAMESPACE:=resproxy_$(subst .,_,$(subst -,_,$(PKG_VERSION)))
XROUTE_PACKAGE_FORMAT:=$(if $(CONFIG_USE_APK),apk,ipk)
XROUTE_VERSION:=$(PKG_VERSION)$(if $(and $(CONFIG_USE_APK),$(PKG_RELEASE)),-r$(PKG_RELEASE))

# Bounded local DNS diagnostics are included in release packages.
# A build-time override of 0 remains available for controlled comparisons.
XROUTE_DNS_ORIGIN?=$(if $(SB_GATEWAY_DNS_ORIGIN),$(SB_GATEWAY_DNS_ORIGIN),1)
# Keep legacy build overrides working for existing build automation.
XROUTE_URLTEST_DEFAULT?=$(if $(SB_GATEWAY_URLTEST_DEFAULT),$(SB_GATEWAY_URLTEST_DEFAULT),route-paired)

include $(INCLUDE_DIR)/package.mk

# Go's -s -w already strips debug symbols. SDK sstrip truncates the section
# table's referenced data and prevents buildinfo/security inspection.
RSTRIP:=:

define Package/xroute-openwrt
  SECTION:=net
  CATEGORY:=Network
  TITLE:=XRoute
  PROVIDES:=sb-gateway-openwrt
  CONFLICTS:=sb-gateway-openwrt
  DEPENDS:=+ca-bundle +firewall4 +nftables-json +ip-full +ubus +kmod-nft-tproxy +kmod-nft-socket +kmod-nf-conntrack-netlink +luci-base +ucode-mod-fs +ucode-mod-uci
endef

define Package/xroute-openwrt/description
  Independent OpenWrt client proxy using one Xray core, live subscription
  generations, and the XRoute best/priority health policy controller.
endef

define Package/xroute-openwrt/conffiles
/etc/config/resproxy
/etc/resproxy/firewall.nft
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(CURDIR)/go.mod $(CURDIR)/go.sum $(PKG_BUILD_DIR)/
	$(CP) $(CURDIR)/tools/check-xray-vendor.py $(PKG_BUILD_DIR)/
	$(CP) $(CURDIR)/files/resproxy-route-receipt.c $(PKG_BUILD_DIR)/
	$(CP) $(CURDIR)/cmd $(CURDIR)/internal $(CURDIR)/vendor $(CURDIR)/third_party $(PKG_BUILD_DIR)/
	$(CP) $(CURDIR)/LICENSE $(PKG_BUILD_DIR)/
	$(CP) $(CURDIR)/files/domain-list-community.LICENSE $(PKG_BUILD_DIR)/DOMAIN-LIST-LICENSE
	$(CP) $(CURDIR)/files/xray.LICENSE $(PKG_BUILD_DIR)/XRAY-LICENSE
endef

# Build for the selected OpenWrt ARM64 or x86_64 SDK target. The
# vendored dependencies allow offline builds without CGO or module downloads.
# A Linux Go 1.27.4 host toolchain is required by the SDK build host.
ifeq ($(ARCH),aarch64)
  RESPROXY_GOARCH:=arm64
else ifeq ($(ARCH),x86_64)
  RESPROXY_GOARCH:=amd64
else ifeq ($(DUMP),)
  $(error Unsupported XRoute target architecture: $(ARCH))
endif
define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -Os -s -static -o $(PKG_BUILD_DIR)/resproxy-route-receipt $(PKG_BUILD_DIR)/resproxy-route-receipt.c $(TARGET_LDFLAGS)
	python3 $(PKG_BUILD_DIR)/check-xray-vendor.py --root $(PKG_BUILD_DIR)
	cd $(PKG_BUILD_DIR) && GOTOOLCHAIN=go1.27.4 GOOS= GOARCH= CGO_ENABLED=0 \
		go run -mod=vendor ./cmd/luci-ruleset-catalog > $(PKG_BUILD_DIR)/service-catalog.json
	cd $(PKG_BUILD_DIR) && GOTOOLCHAIN=go1.27.4 GOMAXPROCS=2 \
		GOOS=linux GOARCH=$(RESPROXY_GOARCH) CGO_ENABLED=0 go build -p=2 -mod=vendor -trimpath -gcflags=all=-l=4 -buildvcs=false -ldflags='-s -w -X main.version=$(XROUTE_VERSION) -X github.com/Ati054/xroute-openwrt/internal/releaseupdate.packageFormat=$(XROUTE_PACKAGE_FORMAT) -X github.com/Ati054/xroute-openwrt/internal/daemon.urlTestPlanningDefault=$(XROUTE_URLTEST_DEFAULT) -buildid= -X github.com/xtls/xray-core/core.build=676eaf66f8f05d4d558ee7a74b4736623d3feeb9$(if $(filter 1,$(XROUTE_DNS_ORIGIN)), -X github.com/xtls/xray-core/common/session.dnsOriginDefault=1)' \
		-o $(PKG_BUILD_DIR)/resproxyd ./cmd/resproxyd
endef

define InstallXRouteAPKHelpers
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/usr/libexec/resproxy/apk-proxy
	$(INSTALL_BIN) ./files/resproxy-apk $(1)/usr/sbin/apk
	ln -s ../../../bin/resproxyd $(1)/usr/libexec/resproxy/apk-proxy/wget
	$(INSTALL_DIR) $(1)/usr/share/resproxy/update-keys $(1)/etc/apk/keys
	$(INSTALL_DATA) ./files/update-key.pub $(1)/usr/share/resproxy/update-keys/sb-gateway.rsa.pub
	$(INSTALL_DATA) ./files/update-key.pub $(1)/etc/apk/keys/ati054-sb-gateway.rsa.pub
endef

define Package/xroute-openwrt/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/resproxyd $(1)/usr/bin/resproxyd
	$(if $(CONFIG_USE_APK),$(call InstallXRouteAPKHelpers,$(1)))
	$(INSTALL_DIR) $(1)/usr/libexec/resproxy
	printf '%s\n' '$(XROUTE_PACKAGE_FORMAT)' > $(1)/usr/libexec/resproxy/package-format
	ln -s ../../bin/resproxyd $(1)/usr/libexec/resproxy/xray
	$(INSTALL_DIR) $(1)/usr/share/licenses/resproxy-xray
	$(INSTALL_DATA) ./files/xray.LICENSE $(1)/usr/share/licenses/resproxy-xray/LICENSE
	$(INSTALL_DIR) $(1)/usr/share/licenses/resproxy-domain-list-community
	$(INSTALL_DATA) ./files/domain-list-community.LICENSE $(1)/usr/share/licenses/resproxy-domain-list-community/LICENSE
	$(INSTALL_DIR) $(1)/usr/share/licenses/resproxy-go
	$(INSTALL_DATA) ./files/go-dependency-licenses/* $(1)/usr/share/licenses/resproxy-go/
	$(INSTALL_DIR) $(1)/etc/config $(1)/etc/init.d $(1)/etc/resproxy
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_DIR) $(1)/usr/share/resproxy $(1)/etc/uci-defaults
	$(INSTALL_DATA) ./files/resproxy-dns-boot-recover $(1)/usr/share/resproxy/dns-boot-recover
	$(INSTALL_DIR) $(1)/lib/upgrade/keep.d
	$(INSTALL_DATA) ./files/resproxy-upgrade-keep $(1)/lib/upgrade/keep.d/xroute-openwrt
	$(INSTALL_CONF) ./files/resproxy.config $(1)/etc/config/resproxy
	$(INSTALL_BIN) ./files/resproxy.init $(1)/etc/init.d/resproxy
	$(INSTALL_BIN) ./files/resproxy-guard.init $(1)/etc/init.d/resproxy-guard
	$(INSTALL_BIN) ./files/resproxy-firewall $(1)/usr/libexec/resproxy-firewall
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/resproxy-hotplug $(1)/etc/hotplug.d/iface/95-resproxy
	$(INSTALL_CONF) ./files/firewall.nft $(1)/etc/resproxy/firewall.nft
	$(INSTALL_DIR) $(1)/usr/share/nftables.d/ruleset-post
	$(INSTALL_DATA) ./files/resproxy-fw4.nft $(1)/usr/share/nftables.d/ruleset-post/50-resproxy.nft
	$(INSTALL_BIN) ./files/resproxy-status $(1)/usr/libexec/resproxy-status
	$(INSTALL_BIN) ./files/resproxy-health $(1)/usr/libexec/resproxy-health
	$(INSTALL_BIN) ./files/resproxy-locations $(1)/usr/libexec/resproxy-locations
	$(INSTALL_BIN) ./files/resproxy-plugins $(1)/usr/libexec/resproxy-plugins
	$(INSTALL_BIN) ./files/resproxy-refresh $(1)/usr/libexec/resproxy-refresh
	$(INSTALL_BIN) ./files/resproxy-source-session $(1)/usr/libexec/resproxy-source-session
	$(INSTALL_DATA) ./files/resproxy-session-state $(1)/usr/libexec/resproxy-session-state
	$(INSTALL_BIN) ./files/resproxy-route-session $(1)/usr/libexec/resproxy-route-session
	$(INSTALL_DATA) ./files/resproxy-route-projection.uc $(1)/usr/libexec/resproxy-route-projection.uc
	$(INSTALL_BIN) ./files/resproxy-overview-reload $(1)/usr/libexec/resproxy-overview-reload
	$(INSTALL_BIN) ./files/resproxy-route-apply $(1)/usr/libexec/resproxy-route-apply
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/resproxy-route-receipt $(1)/usr/libexec/resproxy/route-receipt
	$(INSTALL_BIN) ./files/resproxy-warp $(1)/usr/libexec/resproxy-warp
	$(INSTALL_BIN) ./files/resproxy-input $(1)/usr/libexec/resproxy-input
	$(INSTALL_BIN) ./files/resproxy-log $(1)/usr/libexec/resproxy-log
	$(INSTALL_BIN) ./files/resproxy-route-test $(1)/usr/libexec/resproxy-route-test
	$(INSTALL_BIN) ./files/resproxy-backup $(1)/usr/libexec/resproxy-backup
	$(INSTALL_BIN) ./files/resproxy-rule-feed $(1)/usr/libexec/resproxy-rule-feed
	$(INSTALL_BIN) ./files/resproxy-rulesets $(1)/usr/libexec/resproxy-rulesets
	$(INSTALL_BIN) ./files/resproxy-validate-rule $(1)/usr/libexec/resproxy-validate-rule
	$(INSTALL_BIN) ./files/resproxy-rulesets-refresh $(1)/usr/libexec/resproxy-rulesets-refresh
	$(INSTALL_BIN) ./files/sb-gateway-upgrade $(1)/usr/libexec/sb-gateway-upgrade
	$(INSTALL_BIN) ./files/resproxy-migrate-dns-hotfix $(1)/usr/libexec/resproxy-migrate-dns-hotfix
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./files/luci-app-resproxy.json $(1)/usr/share/luci/menu.d/luci-app-resproxy.json
	$(INSTALL_DIR) $(1)/usr/share/ucode/luci/template
	sed 's|@XROUTE_LUCI_NAMESPACE@|$(XROUTE_LUCI_NAMESPACE)|g' ./files/xroute-view.ut > $(1)/usr/share/ucode/luci/template/xroute-view.ut
	sed 's|@XROUTE_LUCI_NAMESPACE@|$(XROUTE_LUCI_NAMESPACE)|g' ./files/xroute-translations.ut > $(1)/usr/share/ucode/luci/template/xroute-translations.ut
	$(INSTALL_DATA) ./files/xroute-session.ut $(1)/usr/share/ucode/luci/template/xroute-session.ut
	$(INSTALL_DATA) ./files/luci-app-resproxy-acl.json $(1)/usr/share/rpcd/acl.d/luci-app-resproxy.json
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/resproxy
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/resproxy/*.js $(1)/www/luci-static/resources/view/resproxy/
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/resproxy/*.css $(1)/www/luci-static/resources/view/resproxy/
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/resproxy/*.svg $(1)/www/luci-static/resources/view/resproxy/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/service-catalog.json $(1)/www/luci-static/resources/view/resproxy/
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/$(XROUTE_LUCI_NAMESPACE)
	for source in ./htdocs/luci-static/resources/view/resproxy/*.js; do \
		sed -e 's@view\.resproxy\.@view.$(XROUTE_LUCI_NAMESPACE).@g' -e 's@view/resproxy/@view/$(XROUTE_LUCI_NAMESPACE)/@g' "$$$$source" \
			> "$(1)/www/luci-static/resources/view/$(XROUTE_LUCI_NAMESPACE)/$$$${source##*/}" || exit 1; \
	done
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/resproxy/*.css ./htdocs/luci-static/resources/view/resproxy/*.svg $(1)/www/luci-static/resources/view/$(XROUTE_LUCI_NAMESPACE)/
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/service-catalog.json $(1)/www/luci-static/resources/view/$(XROUTE_LUCI_NAMESPACE)/
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/i18n
	$(INSTALL_DATA) ./files/resproxy.*.lmo $(1)/usr/lib/lua/luci/i18n/
endef

define Package/xroute-openwrt/postinst
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
/etc/init.d/resproxy-guard enable
/usr/libexec/resproxy-migrate-dns-hotfix || logger -t resproxy 'private DNS workaround migration failed; init retained'
/usr/bin/resproxyd migrate-routes || logger -t resproxy 'route migration deferred; configuration retained'
# Register bundled LuCI catalogues without replacing existing language names.
register_language() {
	uci -q get "luci.languages.$$1" >/dev/null && return 0
	uci -q set "luci.languages.$$1=$$2"
}
register_language en 'English'
register_language ru 'Русский (Russian)'
register_language zh_cn '简体中文 (Simplified Chinese)'
register_language zh_tw '正體中文 (Traditional Chinese)'
register_language fa 'فارسی (Persian)'
uci -q commit luci
# Remove LuCI's hashed page-tree cache when package menu entries change.
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*.json
# Refresh existing LuCI sessions when the package adds status-file permissions.
if [ -x /etc/init.d/rpcd ]; then
	/etc/init.d/rpcd reload >/dev/null 2>&1 || logger -t resproxy 'LuCI access rules reload failed'
fi
if [ "$${PKG_UPGRADE:-0}" = 1 ]; then
	/etc/init.d/resproxy activate_package_upgrade || exit 1
fi
# An r11 guarded update leaves its supervisor running. Wait for that one
# transition to activate before releasing the old on-flash recovery cache.
if [ -d /etc/sb-gateway-upgrade ]; then
	/usr/libexec/sb-gateway-upgrade migrate-legacy >/dev/null 2>&1 </dev/null &
fi
exit 0
endef

define Package/xroute-openwrt/prerm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
[ "$${RESPROXY_KEEP_CAPTURE:-0}" = 1 ] && exit 0
if [ -x /usr/bin/resproxyd ]; then
	/usr/bin/resproxyd dns-uninstall || logger -t resproxy 'DNS recovery remains pending; recovery helper retained'
fi
exit 0
endef

define Package/xroute-openwrt/postrm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] && exit 0
rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*.json
if [ -x /etc/init.d/rpcd ]; then
	/etc/init.d/rpcd reload >/dev/null 2>&1 || logger -t resproxy 'LuCI cache cleanup failed after package removal'
fi
exit 0
endef

$(eval $(call BuildPackage,xroute-openwrt))
