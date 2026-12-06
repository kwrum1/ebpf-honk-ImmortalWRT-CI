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
99.99%；64B UDP 在 2 vCPU/4 vCPU 配置下 kmod 159k pps 对 fw4 offload 135k
（+18%）。9G 时 DUT 只用 8–9% CPU，64B 时打流机/vSwitch 在 ~180k pps 封顶，
**1G 小包软件夹具（10.1.18.131，64 核，独立 netns，不影响容器）**：
QEMU DUT 16 vCPU + 8 LAN tap + WAN 8 队列，固定 offered ~1.2M pps（64B）。
fw4 offload 189.4k vs dpd-kmod **387.9k pps（+104.8%，2.05×）**，DUT CPU
同为 ~38.5%。关键修复是 WAN TX 队列映射（`skb_get_hash` + `queue_mapping`），
否则 8 队列只用一个、出口卡在 185k。**+30% 目标在 1G 小包软件夹具上已达成。**
物理线速的绝对数字仍需硬件打流仪。RPS/RFS、IRQ 亲和、backlog、第二块 LAN vNIC、第二块 WAN vNIC 都试过：
双 LAN + 双 WAN 时 WAN0 84k + WAN1 98k = **182k pps**，kmod 与 fw4off
打平；瓶颈是宿主 vSwitch 的**聚合** ~200k pps，不是单 WAN 口。kernel
pktgen 在 in-tree `CONFIG_NET_PKTGEN=m` 下 modprobe 会让打流机重启，已放弃；
主机 I210 无 SR-IOV、无 10G 物理口。r3 X86 manifest 已核验含
`kmod-dpd-kmod 6.18.60.0.1.0-r3`，r4 `-r4` 仍在 CI。模块新增以太网 WAN（邻居表取网关 MAC）与 all-CPU 流安装，同一
份代码同时支持 PPPoE 和普通路由 WAN。两个关键修复：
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
