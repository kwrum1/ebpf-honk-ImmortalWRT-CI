#!/bin/bash


# skb 回收
function enable_skb_recycler() {
  if [ -f "$1" ]; then
    cat >> "$1" <<EOF

CONFIG_KERNEL_SKB_RECYCLER=y
CONFIG_KERNEL_SKB_RECYCLER_MULTI_CPU=y
EOF
  fi
}

########################################
# 固定 kernel 6.18 新增 perf 选项
########################################

function pin_arm_perf_kernel_config() {
  local target
  target=$(grep -m 1 -oP '^CONFIG_TARGET_qualcommax_\K[[:alnum:]_]+(?=\=y)' "$GITHUB_WORKSPACE/Config/${WRT_CONFIG}.txt")

  local kernel_config="target/linux/qualcommax/${target}/config-default"
  if [ ! -f "$kernel_config" ]; then
    echo "skip kernel perf config: $kernel_config not found"
    return 0
  fi

  cat >> "$kernel_config" <<'EOF'

# Kernel 6.18 eBPF/BTF perf dependencies
# CONFIG_ARM64_BRBE is not set
# CONFIG_ARM_CCI_PMU is not set
# CONFIG_ARM_CCN is not set
# CONFIG_ARM_CMN is not set
# CONFIG_ARM_NI is not set
# CONFIG_ARM_SMMU_V3_PMU is not set
# CONFIG_ARM_DSU_PMU is not set
# CONFIG_ARM_SPE_PMU is not set
EOF
}

########################################
# 修改内核大小
########################################

function set_kernel_size() {

  # 只有 qualcommax 有这些 image/*.mk；x86/rockchip 上直接跳过，避免无谓的
  # sed 报错（glob 不展开时 sed 会拿到字面量路径）。
  [ -d target/linux/qualcommax/image ] || return 0

  for file in target/linux/qualcommax/image/*.mk; do
    sed -i 's/KERNEL_SIZE := [0-9]*k/KERNEL_SIZE := 12288k/g' "$file"
  done

}

########################################
# 生成最终 .config
########################################

function generate_config() {

  config_file=".config"

  # 配置来源按目标分开：
  #   X86 / ROCKCHIP -> GENERAL.txt（ebpf 栈 + UI/DNS）
  #   其它           -> GENERAL-STOCK.txt（原版包集，IPQ/MTK 纯 PPE/flowtable）
  if [[ "${WRT_CONFIG,,}" == *"test"* ]]; then
    cat "$GITHUB_WORKSPACE/Config/${WRT_CONFIG}.txt" > "$config_file"
  elif [[ "${WRT_CONFIG}" == "X86" || "${WRT_CONFIG}" == "ROCKCHIP" ]]; then
    cat "$GITHUB_WORKSPACE/Config/${WRT_CONFIG}.txt" \
        "$GITHUB_WORKSPACE/Config/GENERAL.txt" > "$config_file"

  else
    cat "$GITHUB_WORKSPACE/Config/${WRT_CONFIG}.txt" \
        "$GITHUB_WORKSPACE/Config/GENERAL-STOCK.txt" > "$config_file"
  fi

  # skb recycler
  enable_skb_recycler "$config_file"

  # 内核大小
  set_kernel_size

  # kernel 6.18 perf config
  pin_arm_perf_kernel_config

}

########################################
# 执行生成 config
########################################

generate_config

########################################
# Luci / 系统修改
########################################

#移除luci-app-attendedsysupgrade
find ./feeds/luci/collections/ -type f -name "Makefile" -exec sed -i "/attendedsysupgrade/d" {} +
#修改默认主题
sed -i "s/luci-theme-bootstrap/luci-theme-$WRT_THEME/g" $(find ./feeds/luci/collections/ -type f -name "Makefile")
# 默认 IP。WRT_IP 为空时**不能**让这个 sed 把地址替换成空串：
#   sed "s/192\.168\.[0-9]*\.[0-9]*/$WRT_IP/g"
# 在 WRT_IP 为空时是「删掉地址」——LAN 就没有 IPv4，br-lan 起不来，
# 路由器完全无法访问；而且不可逆：下一次再跑时行里已经没有
# 192.168.x.y 可以匹配，坏状态会永久留在树里。
# 实测踩过：同一批里 ROCKCHIP 拿到 192.168.10.1，X86 拿到空串，
# 于是 x86 镜像启动后 network.interface.lan 报 INVALID_ADDRESS "/24"。
# 语义定为：WRT_IP 为空 = 保留上游默认；否则替换为 WRT_IP。
LAN_IP="${WRT_IP:-192.168.1.1}"
#修改immortalwrt.lan关联IP
sed -i "s/192\.168\.[0-9]*\.[0-9]*/$LAN_IP/g" $(find ./feeds/luci/modules/luci-mod-system/ -type f -name "flash.js")
#添加编译日期标识
find ./feeds/luci/modules/luci-mod-status/ -type f -name "10_system.js" -exec sed -i "s/(\(luciversion || ''\))/(\1) + (' \/ $WRT_MARK-$WRT_DATE')/g" {} +

#修改默认WIFI账号密码
WIFI_UC="./package/network/config/wifi-scripts/files/lib/wifi/mac80211.uc"
ROUTER_TOOL="./package/emortal/luci-app-router-tool/root/etc/config/router-tool"
for file in "$ROUTER_TOOL" "$WIFI_UC"; do
	[ -f "$file" ] && sed -i "s/ssid '.*'/ssid '$WRT_SSID'/g; s/key '.*'/key '$WRT_WORD'/g" "$file"
done

CFG_FILE="./package/base-files/files/bin/config_generate"
#修改默认IP地址
# 先把被清空的 lan 默认值修回来：字面匹配，不依赖正则转义。
# 少了这一步，下面那个全局替换在坏树里永远匹配不到，LAN 会一直没地址。
grep -q 'lan) ipad=${ipaddr:-""}' "$CFG_FILE" &&
	sed -i 's#lan) ipad=${ipaddr:-""}#lan) ipad=${ipaddr:-"192.168.1.1"}#' "$CFG_FILE"
sed -i "s/192\.168\.[0-9]*\.[0-9]*/$LAN_IP/g" "$CFG_FILE"
# 兜底断言：LAN 默认地址绝不允许为空。空地址 = 镜像能启动但**路由器访问不到**
# （br-lan 没有 IPv4、netifd 报 INVALID_ADDRESS、dpd 也挂不上 LAN），
# 而且要到开机后才暴露。宁可在这里直接失败。
if grep -q 'lan) ipad=${ipaddr:-""}' "$CFG_FILE"; then
	echo "ERROR: config_generate 的 LAN 默认地址为空（WRT_IP='${WRT_IP:-<未设置>}'）" >&2
	echo "       LAN 会没有 IPv4，设备无法访问；检查 WRT_IP 与上面的 sed。" >&2
	exit 1
fi
#修改默认主机名
sed -i "s/hostname='.*'/hostname='$WRT_NAME'/g" $CFG_FILE

#配置文件修改
echo "CONFIG_PACKAGE_luci=y" >> ./.config
echo "CONFIG_LUCI_LANG_zh_Hans=y" >> ./.config
echo "CONFIG_PACKAGE_luci-theme-$WRT_THEME=y" >> ./.config
echo "CONFIG_PACKAGE_luci-app-$WRT_THEME=y" >> ./.config
echo "CONFIG_PACKAGE_luci-app-$WRT_THEME-config=y" >> ./.config

#手动调整的插件
if [ -n "$WRT_PACKAGE" ]; then
	echo -e "$WRT_PACKAGE" >> ./.config
fi

#高通平台调整
DTS_PATH="./target/linux/qualcommax/dts/"
if [[ "${WRT_TARGET^^}" == *"QUALCOMMAX"* ]]; then
	#无WIFI配置调整Q6大小
	if [[ "$WRT_WIFI" == "WIFI-NO" ]]; then
		find $DTS_PATH -type f ! -iname '*nowifi*' -exec sed -i 's/ipq\(6018\|8074\).dtsi/ipq\1-nowifi.dtsi/g' {} +
		echo "qualcommax set up nowifi successfully!"
	fi
fi

# X86/ROCKCHIP: make the fw4 software flowtable modules available. The DPD
# baseline keeps flow_offloading=0 by default, but the lab comparison and the
# operator fallback path enable it at runtime. Handles.sh keeps the package
# dependencies for these targets; add the kernel symbols the kmod package
# checks and pin the package in .config after the profile snippets.
case "${WRT_CONFIG:-}" in
X86|ROCKCHIP)
	for f in target/linux/x86/config-* target/linux/rockchip/config-*; do
		[ -f "$f" ] || continue
		grep -q '^CONFIG_NF_FLOW_TABLE=' "$f" && continue
		cat >> "$f" <<'KCONF'

# fw4 software flow offload (X86/ROCKCHIP fallback path)
CONFIG_NF_FLOW_TABLE=m
CONFIG_NF_FLOW_TABLE_INET=m
CONFIG_NFT_FLOW_OFFLOAD=m
KCONF
	done
	echo "CONFIG_PACKAGE_kmod-nf-flow=y" >> ./.config
	echo "CONFIG_PACKAGE_kmod-nft-offload=y" >> ./.config
	;;
esac
