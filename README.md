# DPD-FW-WRT

面向 X86 / ROCKCHIP 的 DPD 固件构建仓。数据面是通用内核模块 `dpd_kmod`
（按流加速，不依赖 XDP/AF_XDP/DPDK，不挂 TC 快路径）；控制面、LuCI、
honk 透明代理、CAKE/SmartDNS/调优随镜像发布。厂商源码为
[VIKINGYFY/immortalwrt@owrt](https://github.com/VIKINGYFY/immortalwrt)，
本仓库只携带 `ebpf/` 数据面/插件包、构建期配置与脚本。

## 型号与矩阵

| Workflow | 配置 | 源码分支 | 数据面 |
|---|---|---|---|
| `DPD-WRT-ALL` | `X86` / `ROCKCHIP` | `owrt` | `kmod-dpd-kmod` + `dpd-ctl` |
| 其他（IPQ/MTK） | — | — | 原厂 NSS/PPE，不包含本仓库数据面 |

X86/ROCKCHIP 镜像只包含 DPD 数据面。

## 镜像内容

保留：

| 包 | 作用 |
|---|---|
| `kmod-dpd-kmod` | 内核按流快路径（`dpd_kmod.ko`） |
| `dpd-ctl` | `dpdctl` + `/etc/init.d/dpd-kmod` + iface hotplug |
| `honk` / `dpd-honk` | 透明代理与编排（默认关闭） |
| `dpd-wan` / `luci-app-dpd-wan` | 一键多 WAN（负载均衡 / 主备） |
| `router-qos` / `router-dns` / `router-tuning` | CAKE、SmartDNS、系统调优 |

NAT/防火墙归 fw4（fullcone 默认开启）；多 WAN 由 `dpd-wan`/LuCI 一键配置（balance/failover），DPD 用 `wan_ifname2` 跟随。

多 WAN 已做端到端分流验证：两条 WAN 都健康时，22 条客户端流在 1:1 权重下 11 条走 pppoe-wan、11 条走 eth2；2:1 权重下 22:14（主机侧按源地址归属）。ECMP 为 L4 哈希，DPD 以 `wan_ifname2=eth2` 跟随；failover 下 wan 断开默认路由切到 eth2，恢复后切回。

全锥已做行为验证（不只是规则存在）：LAN 客户机 `192.168.10.254:40000` 经 PPPoE WAN 访问 `10.1.18.1:9000`，ISP 侧看到的映射是 `10.1.18.240:40000`（端口保持）；同源回复可达，**从未通信过的 `10.1.18.2:9100` 主动发包也能到达客户机**。把 `fullcone=0` 后重启防火墙、换新端口再测：同源回复仍在，异源探测超时。

## 当前基线（2026-12-07）

- 数据面只保留 `kmod-dpd-kmod`（r8：每 CPU 256 项热流缓存，RCU + generation/dead）
  与 `dpd-ctl`；旧 TC/eBPF、einat、napi、router-acl、dpd-mwan 等包已从仓库和镜像移除。
- 多 WAN：`dpd-wan` + `luci-app-dpd-wan` 一键 balance/failover，ECMP 为 L4 哈希，
  `dpd_kmod.wan_ifname2` 跟随第二 WAN；全锥用 `fullconenat-sonic` + fw4 `fullcone=1`。
- 完整打流数据：`docs/performance-2026-12-07.md`（同时作为附件挂在两个 release 上）。

## 发布镜像验收（2026-12-07）

发布：`dpd-fw-wrt-X86-26.12.07-12.43.23`、`dpd-fw-wrt-ROCKCHIP-26.12.07-12.43.46`（provenance：immortalwrt 5df3093e，kernel 6.18.60，datapath dpd_kmod+dpdctl）。

| 检查 | X86 发布镜像结果 |
|---|---|
| manifest（412 包）闸门 | **PASSED**：kmod-dpd-kmod / dpd-ctl / dpd-wan / luci-app-dpd-wan / fullconenat-sonic 全部在 |
| 旧包回归 | 无 luci-app-dpd / dpd-observe / dpd-mwan / dpd-fastpath / einat |
| 旧 UI 残留 | `/www/.../view/dpd`、`luci-app-dpd.json` **均不存在**（手工镜像的残留没有带进发布） |
| apk 包 | dpd-wan / luci-app-dpd-wan / fullconenat-sonic 均安装 |
| 数据面 | `/proc/net/dpd_kmod` 有 `cache_hit=`；20 MB 下载后 **0 → 126603** |
| 全锥 | fw4 fullcone 规则在；异源 `10.1.18.2:9100` 主动探测可达，关 fullcone 后超时；端口保持 |
| PPPoE | 真实拨号 10.1.18.242 / .243，MTU 1492，1464B DF 通、1465B 不通 |
| 客户端 NAT | ping 0% loss，HTTP 204 |
| 一键 UI（真实浏览器） | balance 2:1 生成加权多路径；failover 单默认 |
| 主备切换 | `ifdown wan` 后默认切到 eth2，客户端仍 204；`ifup` 后新租约 .243 切回 |
| 分流 | 24 条流在 2:1 权重下 **18 : 10**（pppoe-wan : eth2） |

ROCKCHIP 无目标硬件，只做 manifest 核验：376 包、闸门 **PASSED**，必备包齐全、旧包不在。

## 性能提升（最终发布，2026-12-07）

| 场景 | 基线 | dpd-kmod | 提升 |
|---|---:|---:|---:|
| 1G/64B，cake（生产默认 qdisc） | fw4 offload 173.1k pps | 337k pps | **+95%** |
| 1G/64B，mq（8 个 fq 叶子） | fw4 offload 612.5k pps | 1.177M pps | **+92%** |
| 1G/64B，mq vs stock fw4 | stock 670.6k pps | 1.177M pps | **+75.6%** |
| 1G/64B，mq + r8 热流缓存 | fw4 offload 612.5k pps | **1.10–1.14M pps @ 9.7–11.7% CPU** | +80–86% |
| 1G/64B，mq + per-queue cake | 单 cake 337k pps | **1.02–1.07M pps @ 19.5% CPU** | ~3x（保留 AQM） |
| 10G/9000 MTU 单流 | fw4 9258 Mbit/s | 9365 Mbit/s | +1.2% |
| PPPoE（发布镜像，20MB） | — | 355 MB/s，hits=2497 | — |
| 真实 PPPoE 拨号（10.1.18.0/24 池） | — | **10.1.18.240/.241，MTU 1492，1464B DF 通、1465B 不通，MSS 1440，30MB TCP 536 Mbit/s** | — |
| 第二 WAN（`wan_ifname2`，20MB） | — | 1.64 GB/s，hits=787 | — |

完整打流数据（含 qdisc 延迟、低端 2/4 核、r8 真实路径）：`docs/performance-2026-12-07.md`（同时作为附件挂在两个 release 上）。

- 命中率 99.95%（4.07M hits / 2.06k miss）；r7 在 mq 下 16.3% CPU，r8 热流缓存把它降到 **9.7–11.7%**（同 pps）；
- 流表按 RAM 自适应（2GB/16CPU → 21110 条/shard）+ 硬上限/最老淘汰/学习限速，
  SYN/UDP 洪水下 Slab 有界、不 OOM；
- 16 vCPU 的 pps 已被夹具 WAN tap/vhost 出口卡住（qdisc dropped 12M+），r8 的收益是 CPU 余量；真实 NIC 的绝对线速仍需硬件打流仪；
- 低端 2/4 核（J1900/D525/RK3568 级）：`mq` 下 2 vCPU 1.035M pps vs stock 386k；4 vCPU 跑满 1G/64B **1.488M pps @36% CPU**；默认单 cake 是 64B 瓶颈，低端请用 `router_qos.profile=mq` 或 `mqcake`。
- 软件夹具（10.1.18.131，QEMU/virtio，独立 netns）同负载/同 CPU 对比；
  绝对线速仍需硬件打流仪。

## 构建与发布

1. 触发 `DPD-WRT-ALL`（`workflow_dispatch` 或 Auto-Clean 完成）。
2. `Scripts/Packages.sh` 把仓库 `ebpf/` 拷入 `package/ebpf/`；`Scripts/Fetch-DPD.sh`
   从 `kwrum1/dpd-fw` 的 `arm` 分支拉取 `packaging/router-dataplane/{src,files}`
   （dpdctl 源码与 kmod init/hotplug）。
3. 配置来自 `Config/GENERAL.txt` + `Config/X86.txt` / `Config/ROCKCHIP.txt`。
4. 每个 release 附带 manifest 与 `provenance-<CONFIG>.txt`（记录
   `datapath dpd_kmod`、`dpd_abi`、`dpd_src_tree`），Tag 形如
   `dpd-fw-wrt-X86-26.12.07-03.52.34`。

最新发布：

- X86：`dpd-fw-wrt-X86-26.12.07-03.52.34`
- ROCKCHIP：`dpd-fw-wrt-ROCKCHIP-26.12.07-03.53.02`

## 目录

```
ebpf/            数据面/插件包：dpd-kmod、router-dataplane(dpd-ctl)、dpd-honk、
                 dpd-wan、dpd-qos、luci-app-dpd-wan、luci-front 等
Config/          GENERAL/X86/ROCKCHIP 构建配置
Scripts/         Packages.sh、Fetch-DPD.sh、verify-packages.sh、Handles.sh
patches/         honk 等上游补丁
```

## 运行时与运维

- 配置：`/etc/config/dpd_kmod`（enabled、lan_ifnames=auto、wan_ifname=auto、
  wan_ifname2、prime、slow_mark、shard_max、learn_rate）；
- 状态：`dpdctl status [-j]` 或 `/proc/net/dpd_kmod`（hits/miss/flows/evict/limited）；
- 失效：`dpdctl kmod flush` / `dpdctl kmod delete <proto> <saddr> <sport> <daddr> <dport>`；
- 日志：`logread | grep dpd-kmod`。

## 验证范围

- X86 发布镜像：开机自动加载、UI 登录（302→dashboard）、WAN1/WAN2/PPPoE、
  NAT/加速、防火墙、DNS、honk 启动与管理可达全部通过；
- ROCKCHIP：构建与 manifest 核验通过，实验室无目标硬件，未做实机启动；
- honk 默认关闭：启用时代理接管流量，kmod 不加速这些流（预期取舍）。
