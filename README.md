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

## 最近更新（2026-12-06）

### 三种转发路径对比（不上 DPD / fw4 flow offload / DPD）

测试床：ESXi 两台 x86 VM（DUT 4 vCPU、PPPoE AC 4 vCPU），netns 客户端，
单流 TCP，PPPoE MTU 1492，`fq_codel`，`dpd-napi`/IRQ 设置三模式一致；每模式
3 轮取中位数。

| 指标 | 不开 DPD（纯 fw4） | fw4 flow offload | DPD stateful |
|---|---:|---:|---:|
| TCP 下行 | 1416 Mbit/s | 1401 | 1399 |
| TCP 上行 | 967 | 1055 | 1032 |
| 路由器 busy | 31.6% | 29.9% | 36.6% |
| 路由器 softirq | 29.1% | 27.8% | 30.7% |
| 空闲 ping avg | 0.6 ms | 0.6 | 0.6 |
| 满载 ping avg / max | 1.7 / 3.2 ms | 1.9 / 3.7 | 2.0 / 4.9 |
| 短 HTTPS avg / p95 | 10.97 / 11.77 ms | 10.88 / 11.79 | 11.09 / 12.26 |

- 下行三者等价（受单流/单队列 e1000 与 AC 端限制）；fw4/DPD 把上行从
  ~967 提到 ~1030-1055 Mbit/s。
- **CPU 上 fw4 flow offload 最优**：比纯 fw4 低 ~1.7 点 busy，比 DPD 低
  ~6.7 点。DPD 的 einat TCX + ppp `redirect_neigh` 每包成本高于内核
  flowtable，满载尾延迟也略高。
- DPD 下载方向走 L2 `bpf_redirect`（`cls=l2`），上传方向走
  `bpf_redirect_neigh`（`cls=neigh`），后者是主要成本。
- 已尝试把 ppp 上传改成 `bpf_skb_adjust_room(-ETH_HLEN)` +
  `bpf_redirect` 去掉每包 neigh 查找：TCP 上传 0 字节（ppp 头/偏移语义不对），
  已回滚。下一步要么把 plain forwarding 交给内核 flowtable、DPD 只保留
  策略/遥测，要么继续做 ppp 的缓存 L2 头 + `bpf_redirect`。

镜像现在带 `kmod-nf-flow` / `kmod-nft-offload`；`ebpf-posture` 仍默认
`flow_offloading=0`（DPD 与 flowtable 二选一，开启 flowtable 后 DPD gate
会降为 observe）。需要对比或回退时可直接开 fw4 offload。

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

- fw4 flow offload：镜像带 `kmod-nf-flow` / `kmod-nft-offload`，默认
  `flow_offloading=0`。开启后 DPD gate 会降为 `observe`（两者是二选一；
  flowtable 的每包成本在本实验室低于当前 DPD+einat 路径）。
- honk：`X86/ROCKCHIP` 用上游包（固定 `v2026.11.18.1`）+
  `patches/honk/honk-x86rk.patch` + `kwrum1/dpd-fw` 的 `core-p1`；`IPQ/MTK`
  用原版。补丁只带本项目改动的那部分，上游漂移会在 `Packages.sh` 直接报错。
- einat：二进制来自 `kwrum1/dpd-fw` 的 `einat-p2` release，哈希写死在
  `ebpf/einat-ebpf/Makefile`；返回码/回归由 dpd-fw 的 `einat` 工作流保证。
- 构建缓存包含 `.ccache`、`staging_dir/host*`、`staging_dir/tool*`；离线/弱网环境
  可把 `dl/` 里已有的源码包保留下来，`make download` 会直接复用、不再下载。
