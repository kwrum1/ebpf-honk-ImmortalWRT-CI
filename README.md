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

### VMXNET3 三模式复测（2026-12-06）

测试床：ESXi 两台 x86 VM，VMXNET3（DUT 6 vCPU / 6 queues，AC 4 vCPU / 4
queues），netns 客户端，单流 TCP，PPPoE MTU 1492，`fq_codel`，
`dpd-napi`/IRQ 三模式一致；每模式 3 轮中位数。早期 e1000/4vCPU 数据已废弃：
它把 DUT 差异掩盖在网卡/AC 上限里。

| 指标 | 不开 DPD（纯 fw4） | fw4 flow offload | DPD stateful（r12） |
|---|---:|---:|---:|
| TCP 下行 | 1936 Mbit/s | **2357** | 2084 |
| TCP 上行 | 2269 | **2713** | 2597 |
| busy 下行/上行 | 19.2% / 18.0% | 20.3% / 19.1% | 21.5% / 23.6% |
| busy / Gbps 下行/上行 | 9.9 / 7.9 | **8.6 / 7.0** | 10.3 / 9.1 |
| softirq 下行/上行 | 16.9% / 15.2% | 18.2% / 16.3% | 18.2% / 16.7% |
| 空闲 ping avg | 0.5 ms | 0.5 | 0.5 |
| 满载 ping avg / max | 1.1 / 3.8 ms | 1.1 / 3.6 | 1.0 / 2.4 ms |
| 短 HTTPS avg / p95 | 10.81 / 11.97 ms | **10.39 / 11.30** | 10.86 / 11.71 ms |

- fw4 offload 下行/上行都领先：比纯 fw4 **+21.7% / +19.6%**，比 DPD
  **+13.1% / +4.5%**。
- DPD 比纯 fw4 快 **+7.6% / +14.5%**，但 CPU/Gbps 最高；einat TCX + TC 的
  每包成本在 VMXNET3 多队列下更明显。DPD 满载 ping max 最低（2.4 ms），
  但吞吐和 CPU 效率都落后 fw4 offload。
- **结论：如果只按转发性能，当前 DPD+einat 架构在 x86/VMXNET3 上打不过
  fw4 flow offload。** DPD 要继续有意义，只有两条路：
  1. plain forwarding 交给内核 flowtable，DPD 只做策略/遥测/代理接管
     （性能 = fw4，DPD 不再做加速）；
  2. 做 flowtable-backed DPD，或去掉 einat TCX 的每包成本（架构重构）。
  否则应默认 fw4 offload，DPD 仅 observe。
- ppp 上传的 `bpf_skb_pull_data` + `bpf_redirect` 优化已在 `dpd-fastpath
  0.1.0-r12`；它去掉了每包邻居查找，但没有改变与 fw4 offload 的吞吐/CPU
  差距。

### dpd-kmod：通用内核快路径（2026-12-06）

`ebpf/dpd-kmod` 是第三条路线：不依赖 XDP/DPDK/驱动，也不使用 fw4
flowtable。`NF_INET_POST_ROUTING` 从 conntrack 学习 original/reply 五元组与
NAT 绑定，`NF_NETDEV_INGRESS` 对已建立流做 inline SNAT/DNAT + TTL/checksum，
然后 `dev_queue_xmit()` 并返回 `NF_STOLEN`。前 8 个包仍走完整栈，让
conntrack/fw4 完成首包策略。

实验室（VMXNET3/6 vCPU，PPPoE，单流，3 轮中位数 + 交替 A/B）结果：

| 指标 | stock fw4 | fw4 offload | dpd-kmod |
|---|---:|---:|---:|
| TCP 下行 | 1947 | 2371 | 2370 |
| TCP 上行 | 2249 | 2685 | **2778** |
| 上行 10 s A/B | - | 2661–2672 | **2730–2739（+2.5%）** |
| 下行 10 s A/B | - | 2323–2372 | **2382–2394（+0.9%）** |

上行是路由器真正控制的方向，模块最慢一轮（2762）仍高于 fw4 最快一轮
（2726）；4 流上行 kmod 3071–3137 对 fw4 2938–2954（+4.5–6.2%）。下行与
fw4 逐轮同步，瓶颈在外部发送端/AC。

10G 夹具（DUT 6 vCPU + 打流机 6 vCPU，VMXNET3，内部 vSwitch，MTU 9000）：
TCP 9.0–9.6 Gbit/s，kmod 单次最佳上行 9546 / 下行 9106 Mbit/s，命中率
99.99%。

**1G 小包软件夹具（10.1.18.131，64 核，独立 netns，不影响容器）**：
QEMU DUT 16 vCPU + 8 LAN tap + WAN 8 队列，64B，offered ~1.2–1.5M pps。
之前“vSwitch 聚合 ~200k pps 封顶”的结论是错的：真正瓶颈是生产默认的
`cake` 单队列 qdisc（dropped 15M+），所有模式都被卡在 ~388k。

| qdisc | stock fw4 | fw4 offload | dpd-kmod r6 |
|---|---:|---:|---:|
| cake（1 队列） | 200.7k pps | 173.1k pps | **337k pps（+68% / +95%）** |
| mq（8 个 fq 叶子） | 670.6k pps | 612.5k pps | **1.177M pps（+75.6% / +92%）** |

### 性能提升总览（最终发布，2026-12-07）

| 场景 | 基线 | dpd-kmod | 提升 |
|---|---:|---:|---:|
| 1G/64B，cake（生产默认 qdisc） | fw4 offload 173.1k pps | 337k pps | **+95%** |
| 1G/64B，mq（8 个 fq 叶子） | fw4 offload 612.5k pps | 1.177M pps | **+92%** |
| 1G/64B，mq vs stock fw4 | stock 670.6k pps | 1.177M pps | **+75.6%** |
| 10G/9000 MTU 单流 | fw4 9258 Mbit/s | 9365 Mbit/s | +1.2% |
| PPPoE（最终镜像，20MB） | — | 355 MB/s，hits=2497 | — |
| 第二 WAN（`wan_ifname2`，20MB） | — | 1.64 GB/s，hits=787 | — |

- 快路径命中率 99.95%（4.07M hits / 2.06k miss）；mq 下 DUT 仅 16.3% CPU；
- r7 起流表按 RAM 自适应并带硬上限/最老淘汰/学习限速：2GB/16CPU -> 21110 条/shard；SYN/UDP 洪水下 Slab 有界、不 OOM；
- 测量为软件夹具（QEMU/virtio，10.1.18.131 独立 netns），绝对线速仍需硬件打流仪；表中均为同负载/同 CPU 的相对值。

mq 下 DUT 仅 16.3% CPU，命中 4.07M / miss 2.06k（99.95%）。关键修复是
WAN TX 队列映射（`skb_get_hash` + `queue_mapping`），否则 8 队列只用一个、
出口卡在 185k。**+30% 目标在该夹具上已达成**；物理线速的绝对数字仍需
硬件打流仪。RPS/RFS、IRQ 亲和、backlog、双 LAN/双 WAN vNIC 都试过；
kernel pktgen 在 in-tree `CONFIG_NET_PKTGEN=m` 下 modprobe 会让打流机重启，
已放弃，改用 AF_PACKET 发生器。

r7（`kmod-dpd-kmod 6.18.60.0.1.0-r7`，最终发布）在 r6 基础上加了流表内存上限/自适应、最老条目淘汰与学习限速；最终 X86 发布镜像 `dpd-fw-wrt-X86-26.12.07-03.52.34` / ROCKCHIP `dpd-fw-wrt-ROCKCHIP-26.12.07-03.53.02` 均只含 kmod 数据面，PPPoE/WAN2/防火墙/DNS/honk 已验收。r6 在 r5 基础上加了：按 5 元组记录真实
LAN ingress ifindex（br-lan 下不再依赖 `skb_iif`/FDB/`mac_header`）、
`/proc/net/dpd_kmod` 的 `flush`/`delete`、WAN down 的 netdevice notifier、
`dpd_slow_mark` 慢路径门控。生产 PPPoE（`.242` AC + `.241` 拨号 + 真实
LAN 口）已验证 DNS/HTTPS/延迟/2.66 Gbit/s，LAN+WAN 命中 262k/miss 4；
kmod 与无 kmod 的上传吞吐一致（1G 链路饱和，无 debuff）。注意 netns 里
跨 veth 的客户端会被 `skb_scrub_packet()` 置 `tc_skip_classify`，内核对
TC ingress 和 `nf_ingress()` 一起跳过，因此 LAN 侧加速必须在真实 NIC 上验。

模块已加入 `Config/X86.txt`（`CONFIG_PACKAGE_kmod-dpd-kmod=y`）和
`Config/ROCKCHIP.txt`，不自动加载，由实验室 harness 的 `benchset.sh kmod`
显式加载。同一份代码同时支持 PPPoE 和普通路由 WAN。两个早期关键修复：
`NF_NETDEV_INGRESS` 在 `eth_type_trans()` 之后运行（data 已在 L3，不能按
以太头解析），以及流表改为 `this_cpu_ptr`（消除跨核 cache/spinlock）。
模块已加入 `Config/X86.txt`（`CONFIG_PACKAGE_kmod-dpd-kmod=y`），不自动
加载，由实验室 harness 的 `benchset.sh kmod` 显式加载。详见
`ebpf/dpd-kmod/README.md`。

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
