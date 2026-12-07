# DPD 打流与性能数据（2026-12-07）

所有数据来自同一台实验宿主（10.1.18.131）上的 QEMU/virtio 夹具与真实 PPPoE 链路。
绝对线速仍以硬件打流仪为准；这里给出的是同负载/同 CPU 的可复现对比。

## 1. 夹具说明

- 8-tap 夹具：QEMU 16 vCPU，8 个 LAN tap + WAN 8 队列，1G/64B。
  宿主 tap/vhost 出口在约 1.1 Mpps 处先饱和（`tc -s qdisc` dropped 12M+），
  所以 16 vCPU 的 pps 是夹具上限，不是 DPD 上限；r8 的收益体现在同 pps 的 CPU。
- 低端：把 DUT 限制到 2/4 vCPU（J1900/D525/RK3568 级别）；这些是 Xeon vCPU，
  单核性能优于真实低端 SoC，因此结果是偏乐观的上界。
- 真实 PPPoE：ISP netns 跑 rp-pppoe（10.1.18.1，池 10.1.18.240-250，mtu/mru 1492），
  再 NAT 到宿主公网。ISP 侧 pppd 是用户态，约 460 Mbit 下行 / 310 Mbit 上行即饱和。

## 2. 数据面（8-tap，1G/64B）

| 配置 | 结果 | DUT CPU |
|---|---:|---:|
| stock fw4 | 670.6k pps | — |
| fw4 offload | 612.5k pps | — |
| dpd-kmod，单 cake | 337k pps | — |
| dpd-kmod，mq + fq | 1.177M pps | 16.3% |
| dpd-kmod，mq + r8 缓存 | **1.10–1.14M pps** | **9.7–11.7%** |
| dpd-kmod，mq + 每队列 cake | 1.02–1.07M pps | 19.5% |

r8 热流缓存（256 项/CPU，直接映射 + generation/dead + RCU）：

| 场景 | r7 | r8 |
|---|---:|---:|
| 16 vCPU mq | 1.04–1.18M pps @16–23% | 1.10–1.14M pps @**9.7–11.7%** |
| 2 vCPU，600k pps | 10.6% | **2.6–4.0%** |

真实 PPPoE/NAT 路径（发布镜像，120 MB 下载）：
`cache_hit=129057 cache_miss=64`（99.95%）；4 vCPU 下 87% idle，
因为瓶颈在 ISP 用户态 pppd，而不是 DUT。

低端（mq）：

| 核数 | stock fw4 | fw4 offload | dpd-kmod |
|---|---:|---:|---:|
| 2 vCPU | 386k pps | 261k pps | **1.035M pps** |
| 4 vCPU | 1.104M pps | 643k pps | **1.488M pps（跑满 offered）@36% CPU** |
| 2 vCPU，单 cake | 237k | 210k | 352k |
| 4 vCPU，单 cake | ~500k | ~500k | ~528k |

## 3. qdisc 与延迟（真实 PPPoE，300 MB 上传，全程 ping）

| WAN egress qdisc | 300 MB 上传 | 负载 RTT | 丢包 |
|---|---:|---:|---:|
| `pfifo`（无 AQM） | **59 s = 41 Mbit/s** | 32 ms | 0% |
| `cake unlimited`（产品默认） | **8.1 s = 310 Mbit/s** | 35.6 ms | 0% |
| `cake bandwidth 450Mbit` | 8.0 s = 298 Mbit/s | 35.1 ms | 0% |

无 AQM 时突发打爆较慢的上游，ISP 尾丢包让 TCP 崩到 41 Mbit/s；cake 的 codel
把队列压住，直接跑到 310 Mbit/s 且延迟只多约 3 ms。手填 450 Mbit 不比
unlimited 快，所以默认保持“不猜上行速率”。

下载方向不由 egress qdisc 覆盖；460 Mbit 下载时客户端看到 36–52% ICMP 丢包、
+14–17 ms RTT，全部发生在 DUT 上游（ISP）。IFB ingress 会截断 cls_bpf 链，
因此有意不使用。`mq` 在 `pppoe-wan` 上无法创建（单 TX 队列）。

## 4. PPPoE / MTU / NAT（真实拨号）

- 池内租约：10.1.18.240 / .241 / .242 / .243（重拨会换地址）；
- MTU 1492；ICMP DF 1464B（1492）通过，1465B / 1472B（1493/1500）失败；
- fw4 两侧 MSS clamp；实测两端 MSS **1440** = 1492 − 40 − 12（时间戳选项）；
- 30 MB TCP 下载 md5 一致，~536 Mbit/s；
- 下载期间 DPD 查找增加约 3.9 万次，命中 99.6%。

## 5. 多 WAN

| 权重（wan:wan2） | pppoe-wan 流 | eth2 流 |
|---|---:|---:|
| 1:1（手工镜像，22 条） | 11 | 11 |
| 2:1（手工镜像，36 条） | 22 | 14 |
| 2:1（发布镜像，24 条） | 18 | 10 |

failover（发布镜像）：`ifdown wan` 后默认切到 eth2，客户端仍 ping 0% / HTTP 204；
`ifup wan` 后新租约 10.1.18.243 并切回。ECMP 为 L4 哈希，
`dpd_kmod.wan_ifname2=eth2` 跟随。

## 6. 发布镜像验收（附带）

- manifest 闸门：X86 412 包 / ROCKCHIP 376 包，均 PASSED；
- X86 启动：apk 包齐全、旧 UI/菜单不存在、r8 `cache_hit` 0 → 126603、
  fullcone 异源探测 A/B 通过、PPPoE MTU/NAT/MSS 全部通过；
- 完整记录见仓库 `README.md` 的“发布镜像验收”一节。
