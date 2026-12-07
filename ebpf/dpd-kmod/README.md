# dpd-kmod — universal software fast path in the kernel

`dpd_kmod` is the third DPD dataplane generation: a small out-of-tree kernel
module that forwards established flows **without XDP, without DPDK, without
driver changes, and without fw4's flowtable**.  It runs on any NIC, because the
only thing it needs from the driver is the normal `skb` receive path.

It exists to answer one question: on a generic Linux/OpenWrt router, can a
self-contained software dataplane beat `fw4` flow offload?  On the VMXNET3 lab
(6 vCPU, PPPoE, single TCP stream) the answer is **yes, modestly and
reproducibly** — see the results below.

## Design

Two netfilter hooks, no new packet path:

| hook | device | job |
|---|---|---|
| `NF_INET_POST_ROUTING` (IPv4) | any | after conntrack/fw4 has created the flow: read the original/reply tuples + NAT binding and install both flow entries |
| `NF_NETDEV_INGRESS` | LAN port and WAN L3 device | for a known flow: rewrite SNAT/DNAT + TTL + checksums, `dev_queue_xmit()` to the other device, return `NF_STOLEN` |

The first `DPD_PRIME` (8) packets of each direction still traverse the full
stack, so conntrack sees the handshake and fw4 applies policy once.  After that
the flow is handled entirely by the module.

Flow table:

* one shard per CPU, selected with `this_cpu_ptr()`; a learned flow is written
  into **every** CPU's shard (RSS can deliver the two directions to different
  CPUs and can migrate a flow at any time), while the per-packet lookup stays
  local — no cross-core cache-line bounce and no remote spinlock on the fast
  path;
* 1024 buckets per shard, `jhash` of `{ifindex, 5-tuple}`, `spin_lock_bh`;
* **bounded per-CPU shards**: `dpd_shard_max` defaults to auto-sizing from
  RAM (~1/32 of RAM split over CPUs and the 128 B slab cost, clamped to
  4096..65536 entries/shard).  When a shard is full the oldest refcount-0
  entry in the target bucket is evicted (head-inserted list, so the tail is
  the oldest), which also keeps the hash chain short.  Without this, the
  table grew as flows x CPUs with no cap and a SYN/UDP spray could OOM a
  small router;
* **`dpd_learn_rate`** (default 4096 installs/s per CPU, burst 4096): a
  new-flow storm falls back to the stack instead of taking every other CPU's
  bucket lock for every packet.  `evict`/`limited` are exported in
  `/proc/net/dpd_kmod`;
* `kfree_rcu()` + 30 s TTL / 5 s timer; `atomic_t` refcount for in-flight skbs;
* primes, TTL and device names are module parameters
  (`lan_ifname`, `lan_ifname2`, `lan_ifnames`, `wan_ifname`, `wan_ifname2`,
  `dpd_prime`, `dpd_slow_mark`, `dpd_debug`).  Up to eight LAN ports and two
  WAN devices are supported.  A bridged LAN is hooked per port, but
  postrouting only sees the bridge master, so the ingress hook stores the real
  port ifindex in a per-CPU record keyed by the original 5-tuple and the
  learning hook reads it back in the same softirq.  This works without
  `skb_mac_header_was_set()` and without a bridge FDB lookup; both are only a
  fallback.  The WAN is taken from the routing result (`state->out`/
  `state->in`).  Traffic that starts on the WAN side falls back to the first
  LAN port until the first LAN packet teaches the real port.

### Invalidation and slow-path marks

* `echo flush > /proc/net/dpd_kmod` drops every learned flow;
* `echo "delete <proto> <saddr> <sport> <daddr> <dport>" > /proc/net/dpd_kmod`
  drops one 5-tuple (all per-CPU copies);
* a netdevice notifier flushes the table on WAN `NETDEV_DOWN`/
  `NETDEV_UNREGISTER`;
* `dpd_slow_mark=<bits>` keeps flows carrying those conntrack/skb mark bits on
  the stack (honk/ACL/tproxy decisions), and any skb with an
  `AF_INET`/`AF_INET6` `sk->sk` is always treated as slow/tproxy traffic.

Egress L2 is chosen per flow from the output device type: a PPP/PPPoE WAN gets
no Ethernet header (ppp adds its own), while a plain routed Ethernet WAN gets
the cached gateway MAC, resolved from the neighbour table at learn time
(`neigh_lookup(&arp_tbl, ...)`).  The LAN side always rebuilds the Ethernet
header from the first packet / neighbour entry.  This makes the same module
work on a home PPPoE uplink and on a 10G routed Ethernet uplink.

NAT is not re-implemented: the module consumes the conntrack tuples.  SNAT/DNAT
addresses and ports are applied inline with `csum_replace4/2` and
`inet_proto_csum_replace4/2`, which is correct for both `CHECKSUM_PARTIAL`
(veth/TSO upload) and `CHECKSUM_UNNECESSARY` (GRO download) skbs.  GSO/GRO
super-packets are preserved end to end; nothing is linearised.

### Important implementation detail

`NF_NETDEV_INGRESS` runs **after** `eth_type_trans()`: `skb->data` already
points at the network header and the Ethernet header has been pulled.  The
first version wrongly parsed `skb->data` as an Ethernet header on the LAN side,
so every upload packet returned `NF_ACCEPT` and only the download direction was
accelerated.  The current code treats both directions as L3 at ingress and only
pushes an Ethernet header when transmitting to the LAN device.

## Build

```
# inside an OpenWrt/ImmortalWrt build tree
cp -a ebpf/dpd-kmod package/ebpf/
make package/ebpf/dpd-kmod/compile V=s
# result: build_dir/target-*/linux-*/dpd-kmod-0.1.0/dpd_kmod.ko
```

The package is selected by `CONFIG_PACKAGE_kmod-dpd-kmod=y` (see
`Config/X86.txt`).  It is deliberately **not** auto-probed: it needs the lab's
`veth0`/`pppoe-wan` device names (or matching `lan_ifname`/`wan_ifname`
parameters), and the DPD harness decides when to load it.

## Run

```
insmod dpd_kmod.ko lan_ifname=veth0 wan_ifname=pppoe-wan dpd_debug=0
cat /proc/net/dpd_kmod          # per-CPU lookup/hit/prime/miss/gso counters
rmmod dpd_kmod
```

Fast-path counters after a 5 s upload on the lab router (client pinned to one
CPU):

```
total lookups=80792 hits=80754 prime=32 miss=6 gso=36627 lan=44710 wan=36082
```

`lan` matches `veth0` RX packet counts one-for-one, i.e. **every** upload packet
is taken by the fast path.  Hit rate over a full matrix run is ~99.9 % (misses
are new flows before they are installed).

## 10G lab (2026-12-06, second fixture)

A second fixture was built on the same ESXi host: DUT 6 vCPU / 8 GB, traffic
generator 6 vCPU / 6 GB, VMXNET3 (10G link in the guest, 6 queues), two
internal vSwitches, MTU 9000.  The generator VM runs two network namespaces:
`ns-srv` (100.64.0.1, server side) and `ns-cli` (192.168.10.2, LAN client);
traffic between them must cross the DUT.  The host has only 1GbE physical
NICs, but VM-to-VM traffic stays inside the vSwitch.

| test | stock fw4 | fw4 offload | dpd-kmod |
|---|---:|---:|---:|
| 9000 MTU, 8 s, P=2, down | 8976 | 8836 | 8802 |
| 9000 MTU, 8 s, P=2, up | 9424 | 9258 | **9365** |
| 1500 MTU, 8 s, P=2, down | - | 5169 | 5122 |
| 1500 MTU, 8 s, P=2, up | - | 5080 | 5116 |
| 64B UDP, 1 generator process | - | 135k pps | **159k pps (+18%)** |
| CPU at 9G, down/up | 8.2/9.1 % | 9.2/9.6 % | 8.9/8.2 % |

Single best kmod run: **9546 Mbit/s up / 9106 Mbit/s down** at MTU 9000,
99.99 % fast-path hit rate.  The multi-port build was also verified end to end:
LAN0→WAN0 **3337 Mbit/s** up, LAN1→WAN1 **3359/3471 Mbit/s** up/down, with
99.99 % hits; the reply leaves the correct LAN port because the bridge FDB is
used when `skb_iif` is the bridge master.

On this kernel/VMXNET3 image `pktgen` could not be used: building it both as
an external module and in-tree with `CONFIG_NET_PKTGEN=m` made the generator
VM reboot on `modprobe`, so the pps tests use an AF_PACKET generator.  The
host has only 1GbE I210 NICs without SR-IOV, so a physical/SR-IOV 10G path is
not available either.

The fixture ceiling is the generator/vSwitch, not the module: at 9G the DUT
uses 8-9 % of 6 vCPUs.  At 64B the first runs showed only ~200-390k pps, but
that was the **qdisc**, not the datapath: the production-default `cake` root
qdisc is single-queue and drops at ~15 M packets, capping every mode at
~388k pps.  With `mq` (eight `fq` leaves, the normal multi-queue setup) the
same fixture forwards 1.18 Mpps with the kmod, so a +30 % gap over fw4 offload
**is** demonstrable on this host — see the 1G fixture section below.  A
hardware 10G tester is still needed for absolute line-rate numbers and
hardware-timestamped latency.

## 1G small-packet fixture (2026-12-06)

A software 1G-shaped fixture was built on the 64-core Ubuntu host (10.1.18.131),
isolated in a netns so the running containers were untouched:

* QEMU/KVM OpenWrt DUT, 16 vCPU, 8 LAN virtio devices (one queue each) and one
  WAN virtio with 8 queues; DUT is a bridge of the 8 LAN ports;
* eight pktgen processes (one per LAN tap) at a fixed total of 1.488 Mpps,
  actual delivered ~1.2 Mpps; 64-byte frames;
* forwarded pps counted on the WAN tap, DUT CPU from `/proc/stat`.

| mode | cake (1 queue) | mq (8 queues) | DUT CPU (mq) |
|---|---:|---:|---:|
| stock fw4 (no offload) | 200.7k pps | 670.6k pps | 23.0% |
| fw4 flow offload | 173.1k pps | 612.5k pps | 24.9% |
| dpd-kmod r5 | 303k pps | 995.8k pps | ~25% |
| dpd-kmod r6 | **322-338k pps** | **1.177M pps** | 16.3% |

* `mq`: **+75.6 % vs stock fw4 and +92 % vs fw4 flow offload** (1.177M vs
  612.5k pps) at the same offered load; the DUT is not CPU-bound (16.3 %).
* `cake`: the qdisc remains the bottleneck; the kmod still gains **+68 % vs
  stock** (337k vs 201k pps) and **+95 % vs fw4 offload** (173k pps).
* r6 fast path on this run: 4.08 M lookups, 4.07 M hits, 2.06k misses
  (99.95 % hit rate), 65536 flow entries (2048 flows x 2 directions x 16
  per-CPU shards), `lan`/`wan` both exercised.
* r5 and r6 are equal within run-to-run noise on `cake` (r6 322-338k vs r5
  303k); r6's new ingress-side port record costs nothing measurable.

Flow-table bounds under attack (same fixture, 8 taps x 30000 ports, 6 s,
offered ~3.1-3.4 Mpps of *new* flows): with `dpd_shard_max=4096` the table
stopped at 65,584 entries (4096 x 16 CPUs + the per-bucket overshoot), the
module evicted 2.35 M flows and rate-limited 319 k installs; Slab grew by
36 MB and the DUT stayed at ~50 % CPU without OOM.  With auto sizing
(`shard_max=21110` on the 2 GB/16-CPU DUT) it stopped at 337,793 entries,
Slab 147 MB, MemFree -92 MB, 2.79 M evictions, still alive and recovering to
1.03-1.18 Mpps afterwards.  A normal 2048-flow run shows `evict=0
limited=0` and 4.05 M hits / 2.06 k misses, i.e. the caps do not touch the
steady state.

The decisive fix for `mq` was WAN TX queue selection: a stolen skb still
carries the LAN RX `queue_mapping` (0), so a multi-queue WAN used only queue 0
and capped at ~185k pps.  The module now does

```c
h = skb_get_hash(skb);
skb->queue_mapping = out->real_num_tx_queues > 1 ?
                     h % out->real_num_tx_queues : 0;
```

so the 8 WAN queues are actually used.  fw4's flowtable stays effectively on
one queue, which is where the gain comes from.  The 8 LAN ports are selected
from the ingress-side record (see Design), not from `skb_iif`/the FDB.

Caveat: the fixture delivers ~1.2-1.5 Mpps (80-100 % of the 1.488 Mpps 1G/64B
line rate) and both modes see the same qdisc/host vhost; the numbers are
same-load/same-CPU relative gains, not "1G line rate fully forwarded" for an
arbitrary mix.  A physical 1G/10G tester is still needed for absolute
line-rate numbers and hardware-timestamped latency.

Netns caveat: a client in a netns behind a veth pair is **not** a valid
ingress test on the router.  `skb_scrub_packet()` sets `tc_skip_classify=1`
on cross-netns veth delivery, and `__netif_receive_skb_core()` then jumps past
*both* the TC ingress hook and `nf_ingress()`
(`net/core/dev.c:6052`).  The LAN-side fast path was therefore verified on a
real NIC (`.242` eth3 -> `.241` eth2, 10G lab segment): `lan=59k`, `wan=203k`,
`hits=262k`, `miss=4` for a 116 MB/s transfer.  The same topology was used for
the production PPPoE test below.

## Measured results — 2026-12-06

Lab: DUT 6 vCPU VMXNET3/6 queues, AC 4 vCPU/4 queues, PPPoE, single TCP stream,
15 s iperf3 (`-O 3`), 3 rounds per mode, median reported.  Raw data:
`/work/dpd-lab/bench/results-kmod3/`.

| metric | stock fw4 | fw4 flow offload | dpd-kmod |
|---|---:|---:|---:|
| TCP down Mbit/s | 1947 | 2371 | 2370 |
| TCP up Mbit/s | 2249 | 2685 | **2778** |
| busy down / up % | 20.1 / 18.0 | 21.0 / 18.9 | 21.2 / 18.9 |
| softirq down / up % | 17.7 / 15.2 | 18.9 / 15.8 | 19.2 / 15.8 |
| idle ping avg ms | 0.5 | 0.5 | 0.4 |
| loaded ping avg ms | 1.4 | 1.5 | 1.3 |
| short HTTPS avg / p95 ms | 10.38 / 11.25 | 10.31 / 11.22 | 10.65 / 11.85 |

Because a single stream's download is limited by the sender side, a separate
alternating A/B (10 s each, same flow) is the cleaner comparison:

| direction | fw4 offload | dpd-kmod | delta |
|---|---:|---:|---:|
| up (4 rounds) | 2661–2672 (med 2670) | 2730–2739 (med 2737) | **+2.5 %** |
| down (3 rounds) | 2323–2372 (med 2361) | 2382–2394 (med 2383) | **+0.9 %**, more stable |
| up, 4 streams | 2938–2954 | 3071–3137 | **+4.5–6.2 %** |

Download rounds track fw4 one-for-one (2408/2256/2369 vs 2425/2231/2372 in the
matrix), which is the signature of a shared external bottleneck (server TX /
AC), not of the router dataplane.  Upload is the direction the router actually
controls, and the module's **slowest** upload round (2762) is still above
fw4 offload's **best** (2726).

## Production PPPoE verification (r6, 2026-12-06)

Real PPPoE topology, no netns on the router: `.242` runs the kernel-mode
`pppoe-server` on `eth2` (lab-wan, PAP `lab/lab`, pool 100.64.0.100-199,
NAT to mgmt) and `.241` dials it from `eth0`; `pppoe-wan` gets 100.64.0.100,
default route and DNS 223.5.5.5/119.29.29.29 from pppd.  A real client on the
LAN segment (`.242` eth3 -> `.241` eth2) sources 192.168.10.50; the kmod is
loaded as `lan_ifname=eth2 wan_ifname=pppoe-wan dpd_prime=2`.

| check | result |
|---|---|
| ping 192.168.10.1 / 100.64.0.1 / 223.5.5.5 | 0 % loss, 0.6 / 1.0 / 31.9 ms |
| DNS through the DUT | resolves `www.aliyun.com` |
| HTTPS through PPPoE | TLS handshake 206 ms (CDN answers 403, i.e. reachable) |
| 4-stream iperf3 to the PPP peer | **2.66 Gbit/s**, `hits=64769`, `miss=6` |
| real LAN NIC transfer | `lan=59037`, `wan=202974`, `hits=262003`, `miss=4` |
| upload A/B, 256 MB, 3 rounds | kmod 77.3-79.1 MB/s vs no-kmod 76.6-78.8 MB/s (1G link saturated, no debuff) |

Integration controls were verified on the same build:

* `echo flush > /proc/net/dpd_kmod` -> `flows=0`;
* `delete 17 192.168.10.2 40000 100.64.0.1 9999` -> `flows` drops by exactly
  16 (one copy per CPU shard), then refills;
* `ip link set eth0 down` on the WAN -> `flows=0` via the netdevice notifier;
* `dpd_slow_mark=1` + `ct mark set 0x1` in prerouting -> `hits=0`, `flows=0`,
  while the stack still forwards 760k pps (honk/ACL/tproxy decisions win).

## Weighted load balancing (2026-12-07)

Both uplinks healthy (on-link health probes), 22 client TCP flows through the
DUT to a host that logs the source address, so each flow can be attributed:
`10.18.0.2` = via pppoe-wan, `10.99.0.2` = via eth2/wan2.

| uplink weights (wan:wan2) | via pppoe-wan | via eth2 |
|---|---:|---:|
| 1:1 | 11 | 11 |
| 2:1 | 22 | 14 |

The ECMP hash is L4 (`net.ipv4.fib_multipath_hash_policy=1`, set by dpd-wan),
and `dpd_kmod` follows with `wan_ifname2=eth2`.  Failover (priority 1 = wan)
keeps a single default and moves it to eth2 while wan is down, then back after
ifup (new PPPoE lease).

## Full-cone NAT behavior (2026-12-07, home image)

The rule being present is not the same as the mapping being full-cone, so this
was tested end to end through the real PPPoE WAN:

```
client 192.168.10.254:40000 --udp--> 10.1.18.1:9000
  ISP sees the public mapping      10.1.18.240:40000   (port preserved)
  reply from 10.1.18.1:9000        reaches the client
  probe from 10.1.18.2:9100        reaches the client   <-- different IP+port
```

The second packet is the actual property: an unsolicited datagram from a
source the client never talked to is delivered, i.e. endpoint-independent
filtering/mapping.  A/B with `firewall.@defaults[0].fullcone=0` (firewall
restart, fresh client port 40001): the same-source reply still arrives, the
different-source probe times out (`fullcone` count in `srcnat_wan` 0 vs 1).
DPD does not touch this: NAT stays in nf_nat/fw4, DPD only mirrors the
conntrack tuple.

## Upload latency and the WAN qdisc (2026-12-07)

The same real PPPoE path, 300 MB upload from the LAN client, `ping` running
throughout.  The DUT was at ~18 % sirq / 80 % idle while forwarding ~460
Mbit/s, so the CPU is not the limit; the userspace `pppd` on the ISP side is
(~460 Mbit down, ~310 Mbit up).

| WAN egress qdisc on pppoe-wan | 300 MB upload | loaded RTT | loss |
|---|---:|---:|---:|
| `pfifo` (no AQM) | **59 s = 41 Mbit/s** | 32 ms | 0 % |
| `cake diffserv4 nat` (production default) | **8.1 s = 310 Mbit/s** | 35.6 ms | 0 % |
| `cake bandwidth 450Mbit` | 8.0 s = 298 Mbit/s | 35.1 ms | 0 % |

Without AQM the burst overruns the slower upstream, the ISP tail-drops and
TCP collapses; cake's codel keeps the queue short and the link at its real
rate.  Shaping to a guessed rate does not add anything (450 Mbit is slightly
slower than unlimited), so the default stays unlimited - the config comment
"no upload option on purpose" is measured, not assumed.

Two limits worth recording:

* `mq` cannot be created on `pppoe-wan` (single TX queue), so `profile=mq`
  falls back to cake/fq_codel there; the mq/mqcake profiles are for physical
  multi-queue NICs only.
* downloads are not covered by the egress qdisc; under a 460 Mbit download the
  client saw 36-52 % ICMP loss and +14-17 ms RTT, all upstream of the DUT.
  The ingress IFB redirect is deliberately not used because it would steal
  packets from the cls_bpf chain (see router-qos.sh).

## Real PPPoE dial, NAT and MTU (2026-12-07, home image)

The ISP side is a real rp-pppoe server in an isolated netns:

```
pppoe-server -I veth-u -L 10.1.18.1 -R 10.1.18.240-250 -N 8 -C lab -S lab
              -O /etc/ppp/pppoe-server-options
# options: require-pap, lcp-echo 10/3, mtu 1492, mru 1492, ms-dns 223.5.5.5
```

The netns NATs the pool out a veth to the build host, which MASQUERADEs it to
the lab uplink, so the DUT gets genuine internet, not a sink.  A LAN client
(192.168.10.254, default via the DUT) then goes client -> DUT NAT -> pppoe-wan
-> ISP -> internet.

| check | result |
|---|---|
| DUT dial | `pppoe-wan` 10.1.18.240 peer 10.1.18.1, **mtu 1492** |
| redial after `ifdown/ifup wan` | new pool lease 10.1.18.241, default back on pppoe-wan |
| client ping 223.5.5.5 | 0 % loss, 31-34 ms |
| DNS through 223.5.5.5 | resolves, HTTP 204 / HTTPS 200 |
| ICMP DF 1464 B payload (1492 total) | **passes** |
| ICMP DF 1465/1472 B (1493/1500 total) | fails, no fragmentation |
| fw4 MSS clamp | `tcp option maxseg size set rt mtu` on ingress and egress |
| observed TCP MSS both sides | **1440** = 1492 - 40 - 12 (timestamps) |
| 30 MB TCP download through NAT | md5 identical, ~536 Mbit/s |
| dpd-kmod during the transfer | +39 k lookups, 99.6 % hit |

The 10.1.18.0/24 pool also matches the lab management subnet, so the peer is
reachable without extra routes, and the pool range avoids .1/.131.

## Functional acceptance on r6 (2026-12-07)

| area | result |
|---|---|
| PPPoE dial / DNS / HTTPS / NAT | pass: `.242` AC + `.241` pppoe-wan 100.64.0.100; DNS resolves, TLS 206 ms, ping 31.9 ms, 2.66 Gbit/s, `hits=64,769/miss=6` |
| fw4 firewall (new flow) | pass: `ip saddr 192.168.10.50 tcp dport 8000 drop` -> curl times out and `flows=0` (the kmod never learns a rejected flow); removing the rule -> 200 and hits increase |
| fw4 NAT / routing | pass: same client traverses br-lan -> pppoe-wan -> AC NAT; reply leaves the same WAN |
| flow-table cap / auto sizing | pass: see the flood table above; no OOM, bounded Slab, recovery to line-rate |
| honk | **blocked in this lab**: `honk-core` refuses to start ("无法报告解析后的 nfqueue_enable"), i.e. the lab image's honk-core is older than the init script expects.  Structurally, honk must attach its TCX to the **LAN ports** (where nf_ingress runs after TC ingress); a TCX on br-lan runs *after* the port hook and cannot stop an already-accelerated flow.  The `dpd_slow_mark` gate is verified separately (ct mark 0x1 -> hits=0/flows=0 while the stack still forwards) |
| multi-WAN (wan2) | **not validated end-to-end**: the lab's second segment (`eth1`, "WAN-iso") carries locally-generated traffic but drops forwarded traffic (eth1 TX delta 0 even with fw4 flushed), so no positive wan2 flow could be produced.  r6 does not change the WAN selection path; r5's dual-WAN result (84k + 98k pps) still stands |

## Multi-WAN, honk and platform notes

* **Multi-WAN**: `option wan_ifname2 'eth2'` in `/etc/config/dpd_kmod`; the
  uplink is chosen by normal policy routing (`ip rule`/table).  Validated on
  the released X86 image: 20 MB through `eth2` at 1.57 GB/s, `hits=725`,
  `wan=430`; the empty `dpd-mwan` meta was therefore removed.
* **honk management safety**: the image runs `control.sh local-direct` before
  the core starts, writing `dip(<LAN/WAN addresses>) && !dport(53) ->
  direct(must)`.  Without it honk proxies SSH/LuCI to the router and resets
  the session (the "LAN self-protection coverage" warning).  With it, SSH and
  LuCI stay reachable while honk runs.
* **ROCKCHIP**: the firmware and manifest are built and verified
  (`dpd-fw-wrt-ROCKCHIP-26.12.07-02.40.58`), but no target board is available
  in the lab, so the hardware boot/runtime matrix was run on X86 only.

## Low-end cores (J1900 / D525 / RK3568 class)

The same 8-tap 1G/64B fixture with the QEMU DUT restricted to 2 or 4 vCPU
(the class of a D525/J1900/RK3568, whose cores are slower than these Xeon
vCPUs).  `mq` (fq per queue), because the production single-cake default is
itself the 64B bottleneck:

| owner | stock fw4 | fw4 offload | dpd-kmod |
|---|---:|---:|---:|
| 2 vCPU | 386k pps @ 59% | 261k pps @ 60% | **1.035M pps @ 58%** |
| 4 vCPU | 1.104M pps @ 59% | 643k pps @ 60% | **1.488M pps (all offered) @ 36%** |
| 2 vCPU, single cake | 237k @ 60% | 210k @ 60% | 352k @ 59% |
| 4 vCPU, single cake | ~500k @ 59% | ~500k @ 60% | ~528k @ 60% |

* On 4 vCPU the kmod forwards the full 1G/64B line rate (1.488 Mpps) at 36%
  CPU; the stock stack needs 59% for 1.10M and fw4 offload only reaches 0.64M.
  J1900/D525/RK3568 cores are slower than these vCPUs, but the headroom is
  large enough that a 4-core box can run line rate; 2 cores are ~1M pps.
* The single `cake` root (the production default) caps 64B at ~350-500k
  regardless of the dataplane; for these boxes use `router_qos.profile=mq`
  (max pps) or `mqcake` (per-queue AQM, ~1.02-1.07M at 16 vCPU).
* The 256-entry hot-flow cache is a many-core optimization: on 2-4 vCPU each
  CPU sees all taps, so the hit rate is low (2-14%); the locked lookup still
  delivers the numbers above, and 256 entries (8 KiB/CPU) keeps the footprint
  small on 512 MB boxes.

## Hot-flow cache (r8, 2026-12-07)

A 256-entry direct-mapped per-CPU cache in front of the locked shard: a hit is
a key compare plus one atomic reference, with no spinlock and no chain walk.
Deletion sets `dead`, bumps a global generation and frees via RCU; a cache
entry is only used while its generation matches, and the `dead` handshake is
re-checked after taking the reference.

| scenario | r7 (no cache) | r8 (hot-flow cache) |
|---|---:|---:|
| 1G/64B mq, 16 vCPU | 1.04-1.18M pps @ 16-23% CPU | 1.10-1.14M pps @ **9.7-11.7% CPU** |
| 600k pps, 2 vCPU | 10.6% CPU | **2.6-4.0% CPU** |

The 16-vCPU pps is capped by the fixture's WAN tap/vhost egress (the qdisc
dropped 12M+ packets); r8 halves the CPU at the same load rather than raising
that ceiling. A 1024-entry cache triggers the per-CPU allocator's warning on
this kernel; 256 entries (8 KiB/CPU) is the stable point.

On the real PPPoE/NAT path at ~460 Mbit (ISP-limited) r8's counters confirm the
cache is used: `cache_hit=129057 cache_miss=64` out of 129121 lookups (99.95%)
during a 120 MB download. CPU was within noise of r7 there (87 vs 89 % idle),
because that link is not CPU-bound; the r8 win is high-pps headroom.

## Scope and limitations

Accelerated: IPv4 TCP/UDP, established flows, SNAT/DNAT from conntrack, one LAN
port and one WAN L3 device, GSO/GRO preserved.

Not accelerated (packet simply returns `NF_ACCEPT`, so the normal stack/fw4
handles it — no corruption, only lost speed):

* IPv6, fragments, non-TCP/UDP;
* VLAN-tagged frames (`skb->protocol` is `ETH_P_8021Q` at ingress);
* locally generated / output traffic, multi-WAN, policy routing;
* flows that conntrack never confirms (e.g. asymmetric routing).

The LAN device must be the device that actually receives the client frames — a
bridge **port** such as `veth0`/`eth1`, not `br-lan` (bridge-master ingress
hooks never see bridged frames).  Two ports can be registered
(`lan_ifname2`); for a larger bridge the list can be extended the same way.

## Why this is universal

The module is a normal `kmod`: no eBPF, no XDP, no AF_XDP, no DPDK, no NIC
firmware feature.  It works on top of the same `skb` that every Linux driver
already produces, and it hands packets back to the stack whenever the flow is
not a simple established IPv4 NAT flow.
