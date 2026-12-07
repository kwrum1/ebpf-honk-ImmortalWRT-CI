# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-dpd-wan
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only
PKG_MAINTAINER:=kwrum1

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-dpd-wan
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=DPD multi-WAN (balance / failover)
  DEPENDS:=+luci-base +luci-compat +dpd-wan
  PKGARCH:=all
endef

define Package/luci-app-dpd-wan/description
  One page to turn on DPD multi-WAN: pick existing WAN interfaces, choose
  balance or failover, apply.  No mwan3 and no per-uplink routing tables to
  configure by hand.
endef

define Build/Compile
endef

define Package/luci-app-dpd-wan/install
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view/dpd-wan
	$(INSTALL_DATA) ./htdocs/luci-static/resources/view/dpd-wan/overview.js $(1)/www/luci-static/resources/view/dpd-wan/overview.js
	$(INSTALL_DIR) $(1)/usr/share/luci/menu.d
	$(INSTALL_DATA) ./root/usr/share/luci/menu.d/luci-app-dpd-wan.json $(1)/usr/share/luci/menu.d/luci-app-dpd-wan.json
	$(INSTALL_DIR) $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./root/usr/share/rpcd/acl.d/luci-app-dpd-wan.json $(1)/usr/share/rpcd/acl.d/luci-app-dpd-wan.json
endef

$(eval $(call BuildPackage,luci-app-dpd-wan))
