# SPDX-License-Identifier: GPL-2.0-only
#
# dpd-kmod: DPD universal kernel fast path.
#
# The universal alternative to the TC/eBPF fastpath: a kernel module that
# learns flows from conntrack after the first packet (fw4 still owns policy and
# NAT setup) and forwards established flows from a per-CPU flow table, applying
# the NAT tuple inline and calling dev_queue_xmit directly. No XDP, no special
# NIC, no fw4 flowtable fast path.
#
# Phase 2: per-CPU flow table, conntrack-driven NAT learning and an
# NF_NETDEV_INGRESS forwarding hook that returns NF_STOLEN.  Loaded by the DPD
# benchmark harness (benchset.sh kmod); not auto-probed because it depends on
# the deployment's LAN port / WAN device names.

include $(TOPDIR)/rules.mk
include $(INCLUDE_DIR)/kernel.mk

PKG_NAME:=dpd-kmod
PKG_VERSION:=0.1.0
PKG_RELEASE:=7

include $(INCLUDE_DIR)/package.mk

define KernelPackage/dpd-kmod
  SUBMENU:=Network Support
  TITLE:=DPD universal kernel fast path
  DEPENDS:=+kmod-nf-conntrack +kmod-nf-nat
  FILES:=$(PKG_BUILD_DIR)/dpd_kmod.ko
  # Loaded by /etc/init.d/dpd-kmod with the real device names; the default
  # parameters (veth0/pppoe-wan) only produce a noisy boot failure.
  AUTOLOAD:=
endef

define KernelPackage/dpd-kmod/description
  Flow-offload fast path in the kernel: per-CPU flow table, inline NAT from
  the conntrack tuple, direct xmit. Universal across NICs; no XDP/DPDK/driver
  dependency. Loaded explicitly when the DPD dataplane is enabled.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(MAKE) -C "$(LINUX_DIR)" \
		$(KERNEL_MAKE_FLAGS) \
		M="$(PKG_BUILD_DIR)" \
		modules
endef

$(eval $(call KernelPackage,dpd-kmod))
