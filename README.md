# DPD-FW-WRT

在 [VIKINGYFY/OpenWRT-CI](https://github.com/VIKINGYFY/OpenWRT-CI) 基础上做的
ImmortalWrt 云编译：**固件源码始终是上游 `VIKINGYFY/immortalwrt`**，本仓库只加
eBPF 数据面（`ebpf/`）、少量构建期改动和 X86/RK 的专属 UI/插件。

数据面本身（DPD、einat、honk p1 core）在 **[kwrum1/dpd-fw](https://github.com/kwrum1/dpd-fw)**
编译发布，本仓库只下载产物。

## 型号

| 工作流 | 配置 | 源码分支 | 数据面 | 说明 |
|---|---|---|---|---|
| `EBPF-WRT-ALL` | `X86` / `ROCKCHIP` | `owrt` | DPD TC/eBPF + einat + honk p1 core | 专属 UI（`luci-app-ebpf`）、ACL/QoS/多 WAN 等插件 |
| `QCA-PPE` | `IPQ60XX` / `IPQ807X`（WIFI-YES/NO） | `owrt` | 内核 flowtable / PPE | 原版包、原版 honk |
| `QCA-NSS` | 同上四个配置 | `main` | `qca-nss-drv` / ECM | 原版包、原版 honk |
| `MTK-ALL` | `MEDIATEK`（WIFI-YES/NO） | `owrt` | 原版 | 原版包、原版 honk |
| `WRT-TEST` | 任选 | 任选 | 按配置 | 手动单型号/只出 `.config` |

IPQ53XX / IPQ95XX 的配置保留但不在矩阵里：上游 `kmod-ath12k` 的依赖在
`owrt`/`main` 上都未满足，镜像组装会失败。

## 发布形式

- 每个平台一个 release，tag 为 `dpd-fw-wrt-<CONFIG>-<构建时间>`，例如
  `dpd-fw-wrt-X86-26.11.10-06.12.01`。
- 固件文件名同样以 `dpd-fw-wrt-` 开头，带目标、wifi 变体和时间：
  `dpd-fw-wrt-immortalwrt-x86-64-generic-squashfs-combined-none-26.11.10-06.12.01.img.gz`。
- 每个 release 附带 `provenance-<CONFIG>.txt`：源码提交、配置、内核、clang/libbpf；
  X86/ROCKCHIP 另含 eBPF ABI、BPF 对象哈希与源码树哈希、einat 资产名。

## 触发

| 方式 | 行为 |
|---|---|
| 定时 | `Auto-Clean` 每天 04:00（北京时间）清空旧 release/tag/artifacts/运行记录，完成后通过 `workflow_run` 同时触发四个构建 |
| 手动 | Actions → 选工作流 → Run workflow；`WRT-TEST` 可只出配置（`TEST=true`） |
| 检查类 CI | 全部在 `kwrum1/dpd-fw`：`ci`（编译 BPF/dpdctl）、`upstream`（补丁锚点）、`sdk`（出四个 apk）、`einat`、`honk-core` |

## 目录

```
Config/              各型号的 defconfig 片段
ebpf/                数据面包（X86/ROCKCHIP 专用）：router-dataplane、einat-ebpf、LuCI
patches/honk/        X86/RK 的 honk 包源码补丁（core 由 dpd-fw 构建）
Scripts/             Packages.sh / Handles.sh / Settings.sh
.github/workflows/   薄工作流 + 公用核心 WRT-CORE.yml
```

## 最近更新（2026-12-05）

### DPD + PPPoE：ESXi 实验室复验

- 新镜像（`router-dns 0.1.0-r2`）冷启动后，PPPoE 拨号/重拨、DHCP（odhcpd）、
  DNS、NAT、大包上传全部正常；PPPoE 建立后 DPD 自动从 `observe` 回到
  `stateful`。
- 单流实测下行 **1392 Mbit/s**、上行 **819 Mbit/s**；短连接（50 次新建
  HTTPS）平均 **11.6 ms**，与 DPD 关闭时一致。
- `accel_after_pkts` 保持 **8 + auto_tune 1**：降到 2/0 没有吞吐收益，CPU 也
  不比 8 低；8 还能让 fw4 先给 SYN 做 MSS clamp，PPPoE（MTU 1492）上更稳。
- ppp/veth 路径由 `bpf_redirect_neigh()` 发包，计数表现为 `neigh` 与
  `flow_hit` 同步增长、`redirect=0`；`dpd_flows` 中长流为 `state=bind`，
  不是没接管。详见 `ebpf/router-dataplane/README.md` §2.7。
- 发现并修复 `router-dns` 把 LAN DNS `redirect to :0` 的真实 debuff
  （`dnsmasq port=0` + 上游 `dns_redirect=1`），详见
  `ebpf/router-dns/README.md`。

### honk 上游冲突

- `Scripts/Packages.sh` 把 `kenzok8/openwrt-honk` 固定到 **v2026.11.18.1**，
  与 `patches/honk/honk-x86rk.patch`、`core-p1` 对齐。
- `patch -p1 --dry-run` 对 pristine tag **0 rejects**，`apply-makefile.sh`
  锚点全部通过；2026-12-05 的 `EBPF-WRT-ALL` 中 X86/ROCKCHIP 的
  `Custom Packages` 步骤已通过。

## 维护

- honk：`X86/ROCKCHIP` 用上游包（固定 `v2026.11.18.1`）+
  `patches/honk/honk-x86rk.patch` + `kwrum1/dpd-fw` 的 `core-p1`；`IPQ/MTK`
  用原版。补丁只带本项目改动的那部分，上游漂移会在 `Packages.sh` 直接报错。
- einat：二进制来自 `kwrum1/dpd-fw` 的 `einat-p2` release，哈希写死在
  `ebpf/einat-ebpf/Makefile`；返回码/回归由 dpd-fw 的 `einat` 工作流保证。
- 构建缓存包含 `.ccache`、`staging_dir/host*`、`staging_dir/tool*`；离线/弱网环境
  可把 `dl/` 里已有的源码包保留下来，`make download` 会直接复用、不再下载。
