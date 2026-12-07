# SPDX-License-Identifier: GPL-2.0-only
include $(TOPDIR)/rules.mk

PKG_NAME:=dpd-wan
PKG_VERSION:=0.1.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only
PKG_MAINTAINER:=kwrum1

include $(INCLUDE_DIR)/package.mk

define Package/dpd-wan
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=DPD
  TITLE:=DPD multi-WAN load balancing / failover
  DEPENDS:=+dpd-ctl +ip-full +jsonfilter
  PKGARCH:=all
endef

define Package/dpd-wan/description
  One-click multi-WAN for the DPD kernel dataplane: weighted per-flow
  multipath (balance) or priority failover over existing netifd WANs.
  Keeps the fw4 wan zone and dpd_kmod's wan_ifname2 in sync.
endef

define Package/dpd-wan/conffiles
/etc/config/dpd_wan
endef

define Build/Compile
endef

define Package/dpd-wan/install
	$(INSTALL_DIR) $(1)/usr/libexec
	$(INSTALL_BIN) ./files/dpd-wan $(1)/usr/libexec/dpd-wan
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/dpd-wan.init $(1)/etc/init.d/dpd-wan
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_DATA) ./files/dpd_wan.config $(1)/etc/config/dpd_wan
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/30-dpd-wan $(1)/etc/hotplug.d/iface/30-dpd-wan
	$(INSTALL_DIR) $(1)/etc/rc.d
	ln -sf ../init.d/dpd-wan $(1)/etc/rc.d/S97dpd-wan
endef

$(eval $(call BuildPackage,dpd-wan))
