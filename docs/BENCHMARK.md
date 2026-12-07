# DPD 数据面实测（最终发布）

测试日期 2026-12-07 ｜ 数据面：`dpd_kmod`（kmod）｜ 控制面：`dpdctl`

## 1. 结论

| 场景 | 基线 | dpd-kmod | 提升 |
|---|---:|---:|---:|
| 1G/64B，cake（生产默认 qdisc） | fw4 offload 173.1k pps | 337k pps | **+95%** |
| 1G/64B，mq（8 个 fq 叶子） | fw4 offload 612.5k pps | 1.177M pps | **+92%** |
| 1G/64B，mq vs stock fw4 | stock 670.6k pps | 1.177M pps | **+75.6%** |
| 10G/9000 MTU 单流 | fw4 9258 Mbit/s | 9365 Mbit/s | +1.2% |
| PPPoE（发布镜像，20MB） | — | 355 MB/s，hits=2497 | — |
| 第二 WAN（`wan_ifname2`，20MB） | — | 1.64 GB/s，hits=787 | — |

- 快路径命中率 99.95%（4.07M hits / 2.06k miss）；mq 下 DUT 仅 16.3% CPU；
- r7 起流表按 RAM 自适应（2GB/16CPU → 21110 条/shard），带硬上限、最老条目
  淘汰与学习限速；SYN/UDP 洪水下 Slab 有界、不 OOM。

## 2. 方法

- 1G 小包：10.1.18.131（64 核宿主）上的 QEMU DUT，16 vCPU，8 个 LAN virtio
  tap + 1 个 8 队列 WAN；8 个 AF_PACKET 发生器，64B，offered ~1.2–1.5 Mpps；
  同负载、同 CPU 比较 stock fw4 / fw4 offload / dpd-kmod。
- 10G：VMXNET3，MTU 9000，单 TCP 流，iperf3。
- PPPoE / 第二 WAN：最终 X86 发布镜像，20MB HTTP 下载，读取
  `/proc/net/dpd_kmod` 的 hits/flows。
- 所有实验在独立 netns 内完成，不影响宿主机容器。

## 3. 说明

- `cake` 是生产默认 qdisc，单队列在 64B 下先成为瓶颈（dropped 15M+），
  因此同时给出 `mq`（8 队列）数据；`mq` 更能反映数据面本身的上限。
- 数据是软件夹具（QEMU/virtio）同负载/同 CPU 的相对值；绝对线速与硬件
  时间戳延迟仍需物理打流仪/目标硬件。
- 多 WAN 与 PPPoE 的命中数据来自最终发布镜像（`03.52.34`）的实测。
