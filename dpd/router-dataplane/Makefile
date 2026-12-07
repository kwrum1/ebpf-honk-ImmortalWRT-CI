# SPDX-License-Identifier: GPL-2.0-only
#
# ebpf / router-dataplane : dpd-ctl
#
# The DPD dataplane is the out-of-tree kernel module (kmod-dpd-kmod).  This
# package ships the userspace control CLI (dpdctl) and the boot/hotplug glue
# that loads the module on the LAN ports and the WAN L3 device.  The old TC/eBPF
# fastpath and its BPF object are gone: no libbpf, no tc filters, no maps.

include $(TOPDIR)/rules.mk

PKG_NAME:=dpd-ctl
PKG_VERSION:=0.2.0
PKG_RELEASE:=1
PKG_LICENSE:=GPL-2.0-only
PKG_MAINTAINER:=ebpf

include $(INCLUDE_DIR)/package.mk

define Package/dpd-ctl
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=DPD
  TITLE:=DPD kernel fast path control (dpdctl + kmod init)
  DEPENDS:=+kmod-dpd-kmod +ubus +jsonfilter
endef

define Package/dpd-ctl/description
  Control plane for the DPD kernel module: dpdctl (status/flush/delete), an
  init script that loads dpd_kmod with the LAN ports and WAN device resolved
  from netifd, and an iface hotplug hook that reloads it when PPPoE or a bridge
  port comes and goes.
endef

define Package/dpd-ctl/conffiles
/etc/config/dpd_kmod
endef

define Build/Prepare
	$(CP) ./src $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) \
		-o $(PKG_BUILD_DIR)/dpdctl $(PKG_BUILD_DIR)/src/dpdctl.c
endef

define Package/dpd-ctl/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_DIR) $(1)/etc/hotplug.d/iface
	$(INSTALL_DIR) $(1)/etc/rc.d

	$(INSTALL_BIN) $(PKG_BUILD_DIR)/dpdctl $(1)/usr/sbin/dpdctl
	$(INSTALL_BIN) ./files/dpd-kmod.init $(1)/etc/init.d/dpd-kmod
	$(INSTALL_DATA) ./files/dpd_kmod.config $(1)/etc/config/dpd_kmod
	$(INSTALL_BIN) ./files/30-dpd-kmod $(1)/etc/hotplug.d/iface/30-dpd-kmod
	# Ship the rc.d link: uci-defaults run after the boot scan of /etc/rc.d, so
	# a service enabled there would not start until the second boot.
	ln -sf ../init.d/dpd-kmod $(1)/etc/rc.d/S95dpd-kmod
endef

$(eval $(call BuildPackage,dpd-ctl))
