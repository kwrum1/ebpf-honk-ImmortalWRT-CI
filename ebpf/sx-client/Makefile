# SPDX-License-Identifier: MIT
#
# ebpf / sx-client: the SX (Shoes-X) private proxy client as a prebuilt package.
#
# The client is the same `shoes` binary that runs on the server; this package
# only ships the x86_64 musl build plus a procd wrapper and an example config.
# The real PSK is never baked into the image: `/etc/sx/client.yaml` is a
# conffile created from the example by the operator (or by the lab harness).
#
# Why a prebuilt binary: the SX source lives in a private Gitea repository that
# the firmware builder cannot read. The DPD firmware only needs the client
# runtime, and the binary is static-pie, so there is no runtime dependency.

include $(TOPDIR)/rules.mk

PKG_NAME:=sx-client
PKG_VERSION:=0.3.8
PKG_RELEASE:=1

PKG_LICENSE:=MIT
PKG_MAINTAINER:=kurumi

include $(INCLUDE_DIR)/package.mk

define Package/sx-client
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Web Servers/Proxies
  TITLE:=SX private proxy client (shoes)
  URL:=http://10.1.18.100:10000/kurumi/sx
  DEPENDS:=@(x86_64||aarch64)
endef

define Package/sx-client/description
  Shoes-X client: SXP over TLS with RAW/splice and multiplexed streams.
  It exposes a SOCKS5 inbound; the example config is a full-tunnel chain.
  Disabled by default because it needs an operator-supplied PSK.
endef

define Package/sx-client/conffiles
/etc/config/sx-client
/etc/sx/client.yaml
endef

# No source archive: the binary is shipped in ./files/.
define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Compile
	true
endef

define Package/sx-client/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) ./files/shoes $(1)/usr/bin/shoes

	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/sx-client.init $(1)/etc/init.d/sx-client

	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./files/sx-client.config $(1)/etc/config/sx-client

	$(INSTALL_DIR) $(1)/etc/sx
	$(INSTALL_CONF) ./files/client.yaml.example $(1)/etc/sx/client.yaml.example
endef

$(eval $(call BuildPackage,sx-client))
