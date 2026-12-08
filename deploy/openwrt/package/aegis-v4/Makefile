include $(TOPDIR)/rules.mk

PKG_NAME:=aegis-v4
PKG_VERSION:=4.0.0
PKG_RELEASE:=1
PKG_LICENSE:=Proprietary
PKG_MAINTAINER:=Aegis

include $(INCLUDE_DIR)/package.mk

define Package/aegis-v4
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Aegis v4 home networking agent
  DEPENDS:=+ca-bundle +kmod-tun +nftables +ip-full
  USERID:=aegis=300:aegis=300
end

define Package/aegis-v4/description
 Experimental Aegis v4 home agent. This package requires an operator-
 supplied signed binary and explicit UCI acknowledgement.
end

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
end

define Build/Compile
	test -x $(CURDIR)/aegis-v4
	test -x $(CURDIR)/aegis-v4-linux-home
end

define Package/aegis-v4/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/config $(1)/etc/init.d $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) $(CURDIR)/aegis-v4 $(1)/usr/sbin/aegis-v4
	$(INSTALL_BIN) $(CURDIR)/aegis-v4-linux-home $(1)/usr/sbin/aegis-v4-linux-home
	$(INSTALL_BIN) $(CURDIR)/aegis-v4-fw4 $(1)/usr/sbin/aegis-v4-fw4
	$(INSTALL_BIN) $(CURDIR)/aegis-v4.init $(1)/etc/init.d/aegis-v4
	$(INSTALL_CONF) $(CURDIR)/aegis-v4.config $(1)/etc/config/aegis-v4
	$(INSTALL_BIN) $(CURDIR)/aegis-v4-hotplug $(1)/etc/hotplug.d/iface/90-aegis-v4
end

define Package/aegis-v4/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
/sbin/uci set aegis-v4.home.enabled=0
/sbin/uci set aegis-v4.home.acknowledge_incomplete=0
/sbin/uci commit aegis-v4
/etc/init.d/aegis-v4 stop >/dev/null 2>&1 || true
/etc/init.d/aegis-v4 enable
exit 0
end

define Package/aegis-v4/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
/sbin/uci set aegis-v4.home.enabled=0
/sbin/uci commit aegis-v4
/etc/init.d/aegis-v4 disable >/dev/null 2>&1 || true
/etc/init.d/aegis-v4 stop >/dev/null 2>&1 || true
exit 0
end

$(eval $(call BuildPackage,aegis-v4))
