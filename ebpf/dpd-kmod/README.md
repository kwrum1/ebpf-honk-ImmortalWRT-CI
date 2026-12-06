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

* one shard per CPU, selected with `this_cpu_ptr()` — learning and the ingress
  lookup run in the same softirq context, so there is no cross-core cache-line
  bounce and no remote spinlock on the per-packet path;
* 256 buckets per shard, `jhash` of `{ifindex, 5-tuple}`, `spin_lock_bh`;
* `kfree_rcu()` + 30 s TTL / 5 s timer; `atomic_t` refcount for in-flight skbs;
* primes, TTL and device names are module parameters
  (`lan_ifname`, `wan_ifname`, `dpd_debug`).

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
hooks never see bridged frames).

## Why this is universal

The module is a normal `kmod`: no eBPF, no XDP, no AF_XDP, no DPDK, no NIC
firmware feature.  It works on top of the same `skb` that every Linux driver
already produces, and it hands packets back to the stack whenever the flow is
not a simple established IPv4 NAT flow.
