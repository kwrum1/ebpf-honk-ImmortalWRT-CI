// SPDX-License-Identifier: GPL-2.0-only
/*
 * dpd_kmod - DPD universal kernel fast path (Phase 2a).
 *
 * Hooks
 *   NF_INET_POST_ROUTING (IPv4): learn the conntrack original/reply tuples and
 *       the NAT binding after the first packet has gone through fw4.
 *   NF_NETDEV_INGRESS on the LAN and WAN devices: for established flows,
 *       rewrite NAT/TTL/checksums and dev_queue_xmit from a flow-sharded
 *       (per-CPU) hash table, returning NF_STOLEN.
 *
 * The first DPD_PRIME packets of each direction still go through the stack and
 * fw4, exactly like accel_after_pkts: conntrack sees the handshake, firewall
 * policy is applied once, then the fast path takes over. fw4's flowtable is
 * not used; the fast path is this module.
 *
 * Scope: IPv4 TCP/UDP, LAN port(s) <-> WAN (pppoe-wan or a routed Ethernet
 * WAN), SNAT/DNAT from the conntrack tuples.  Multi-WAN is selected by the
 * routing result (state->out) and mirrored per flow; no VLAN/fragments/IPv6.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/skbuff.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/jhash.h>
#include <linux/percpu.h>
#include <linux/spinlock.h>
#include <linux/timer.h>
#include <linux/rcupdate.h>
#include <net/checksum.h>
#include <net/ip.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/arp.h>
#include <net/neighbour.h>
#include <net/route.h>
#include <linux/if_bridge.h>
#include <linux/uaccess.h>
#include <linux/inet.h>
#include <net/sock.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/mm.h>

#define DPD_BUCKETS	1024
#define DPD_PRIME	8
static int dpd_prime = DPD_PRIME;
module_param(dpd_prime, int, 0644);
MODULE_PARM_DESC(dpd_prime, "Packets per flow that still traverse the stack (default 8)");
static uint dpd_slow_mark = 0;
module_param(dpd_slow_mark, uint, 0644);
MODULE_PARM_DESC(dpd_slow_mark, "skb/ct mark bits that force the slow path (0 disables)");
/* Hard ceilings.  Each flow is installed into every CPU's shard, so an
 * uncapped table grows as flows x CPUs; a SYN/UDP spray could exhaust a
 * small router in seconds.  The bucket tail (oldest entry) is evicted once
 * a shard is full, which also keeps the hash chains short. */
static uint dpd_shard_max;	/* 0 = size from RAM at load time */
module_param(dpd_shard_max, uint, 0644);
MODULE_PARM_DESC(dpd_shard_max, "max flow entries per CPU shard (0 = auto from RAM)");
static uint dpd_learn_rate = 4096;
module_param(dpd_learn_rate, uint, 0644);
MODULE_PARM_DESC(dpd_learn_rate, "new flows installed per second per CPU (0 = unlimited)");
#define DPD_RATE_BURST	4096
#define DPD_TTL		(30 * HZ)
#define DPD_TIMER	(5 * HZ)

#define DPD_NAT_SNAT	0x01
#define DPD_NAT_DNAT	0x02

struct dpd_key {
	u32 ifindex;
	__be32 saddr, daddr;
	__be16 sport, dport;
	u8 proto;
} __packed;

struct dpd_flow {
	struct hlist_node node;
	struct dpd_key key;
	struct net_device *out;
	u8 dmac[ETH_ALEN];
	u8 smac[ETH_ALEN];
	u8 nat;
	u8 l2_out;
	__be32 saddr, daddr;
	__be16 sport, dport;
	u16 prime;
	unsigned long last;
	atomic_t ref;
	atomic_t dead;
	struct rcu_head rcu;
};

struct dpd_ing {
	struct dpd_key key;
	int ifindex;
};

struct dpd_shard {
	struct hlist_head buckets[DPD_BUCKETS];
	spinlock_t locks[DPD_BUCKETS];
	atomic_t nflows;	/* protected by the bucket locks; read lockless */
};

/* Direct-mapped per-CPU hot-flow cache in front of the locked shard.  The
 * global generation is bumped whenever a flow is removed; a cache entry is
 * only used while its generation matches, and the RCU read side plus the
 * per-flow ref/dead handshake keep a concurrently deleted flow alive. */
#define DPD_CACHE_SIZE	256
struct dpd_cache_ent {
	struct dpd_key key;
	struct dpd_flow *f;
	u32 gen;
};
struct dpd_cache {
	struct dpd_cache_ent e[DPD_CACHE_SIZE];
};

/* One token bucket per CPU: a new-flow storm must not turn every packet
 * into a fan-out install that takes every other CPU's bucket lock. */
struct dpd_rate {
	unsigned long last;
	u32 tokens;
};

struct dpd_stats {
	u64 lookups, hits, prime, fast, miss, gso;
	u64 lan, wan, big, small;
	u64 r_dev, r_proto, r_pull, r_ver, r_frag, r_l4, r_l4pull, r_th, r_slow;
	u64 evict, limited, cache_hit, cache_miss;
};

#define DPD_RET(st, why) do { if (dpd_stats_pcpu) this_cpu_ptr(dpd_stats_pcpu)->why++; } while (0)

static struct dpd_shard __percpu *dpd_tbl;
static struct dpd_stats __percpu *dpd_stats_pcpu;
static struct dpd_ing __percpu *dpd_ing_tbl;
static struct dpd_rate __percpu *dpd_rate_pcpu;
static struct dpd_cache __percpu *dpd_cache_pcpu;
static atomic_t dpd_gen = ATOMIC_INIT(1);
static struct proc_dir_entry *dpd_proc;
static struct timer_list dpd_timer;

#define DPD_MAX_LAN 8
#define DPD_MAX_WAN 2
static char *lan_ifname = "veth0";
static char *lan_ifname2;
static char *lan_ifnames;
static char *wan_ifname = "pppoe-wan";
static char *wan_ifname2;
module_param(lan_ifname, charp, 0644);
module_param(lan_ifname2, charp, 0644);
module_param(lan_ifnames, charp, 0644);
MODULE_PARM_DESC(lan_ifnames, "Comma-separated LAN ports (up to 8), overrides lan_ifname/lan_ifname2");
module_param(wan_ifname, charp, 0644);
module_param(wan_ifname2, charp, 0644);
static bool dpd_debug;
module_param(dpd_debug, bool, 0644);

static struct net_device *dpd_lans[DPD_MAX_LAN];
static struct net_device *dpd_wans[DPD_MAX_WAN];

static inline bool dpd_is_lan(const struct net_device *dev)
{
	int i;

	if (!dev)
		return false;
	for (i = 0; i < DPD_MAX_LAN; i++)
		if (dev == dpd_lans[i])
			return true;
	return false;
}

static inline bool dpd_is_wan(const struct net_device *dev)
{
	int i;

	if (!dev)
		return false;
	for (i = 0; i < DPD_MAX_WAN; i++)
		if (dev == dpd_wans[i])
			return true;
	return false;
}

static struct net_device *dpd_lan_by_ifindex(int ifindex)
{
	int i;

	for (i = 0; i < DPD_MAX_LAN; i++)
		if (dpd_lans[i] && dpd_lans[i]->ifindex == ifindex)
			return dpd_lans[i];
	return dpd_lans[0];
}

/* skb_iif is the bridge master for bridged traffic, not the port.  Use the
 * client MAC (only known after the original frame is parsed) to find the
 * real port in the bridge FDB. */
static struct net_device *dpd_lan_for_skb(struct sk_buff *skb,
					  const struct nf_hook_state *state,
					  const u8 *mac)
{
	struct net_device *port, *lan;
	int ifindex = skb->skb_iif;

	lan = dpd_lan_by_ifindex(ifindex);
	if (lan->ifindex == ifindex)
		return lan;
	if (mac && state->in && netif_is_bridge_master(state->in)) {
		rcu_read_lock();
		port = br_fdb_find_port(state->in, mac, 0);
		if (port)
			ifindex = port->ifindex;
		rcu_read_unlock();
		lan = dpd_lan_by_ifindex(ifindex);
		if (lan->ifindex == ifindex)
			return lan;
	}
	return dpd_lans[0];
}

static inline u32 dpd_hash(const struct dpd_key *k)
{
	return jhash(k, sizeof(*k), 0x9e3779b9);
}

static inline __be16 dpd_sport(const struct nf_conntrack_tuple *t)
{
	return t->dst.protonum == IPPROTO_TCP ? t->src.u.tcp.port : t->src.u.udp.port;
}

static inline __be16 dpd_dport(const struct nf_conntrack_tuple *t)
{
	return t->dst.protonum == IPPROTO_TCP ? t->dst.u.tcp.port : t->dst.u.udp.port;
}

static void dpd_ing_save(const struct dpd_key *k, int ifindex)
{
	struct dpd_ing *e = this_cpu_ptr(dpd_ing_tbl);
	struct dpd_key t = *k;

	t.ifindex = 0;
	e->key = t;
	e->ifindex = ifindex;
}

static int dpd_ing_load(const struct dpd_key *k)
{
	struct dpd_ing *e = this_cpu_ptr(dpd_ing_tbl);
	struct dpd_key t = *k;

	t.ifindex = 0;
	if (!memcmp(&e->key, &t, sizeof(t)))
		return e->ifindex;
	return 0;
}

static struct dpd_flow *dpd_lookup(const struct dpd_key *k, u32 h)
{
	/* Learning and the ingress lookup run in the same softirq context, so
	 * keep the table CPU-local: no cross-core cache-line bouncing and no
	 * remote spinlock contention on the per-packet path. */
	struct dpd_shard *s = this_cpu_ptr(dpd_tbl);
	struct dpd_cache *c = this_cpu_ptr(dpd_cache_pcpu);
	struct dpd_cache_ent *ce = &c->e[h & (DPD_CACHE_SIZE - 1)];
	struct dpd_flow *f;
	u32 gen;

	rcu_read_lock();
	gen = atomic_read(&dpd_gen);
	f = ce->f;
	if (f && ce->gen == gen && !memcmp(&ce->key, k, sizeof(*k))) {
		if (!atomic_read(&f->dead)) {
			atomic_inc(&f->ref);
			smp_mb();
			if (!atomic_read(&f->dead)) {
				f->last = jiffies;
				rcu_read_unlock();
				DPD_RET(dpd_stats_pcpu, cache_hit);
				return f;
			}
			atomic_dec(&f->ref);
		}
	}
	rcu_read_unlock();
	DPD_RET(dpd_stats_pcpu, cache_miss);

	spin_lock_bh(&s->locks[h & (DPD_BUCKETS - 1)]);
	hlist_for_each_entry(f, &s->buckets[h & (DPD_BUCKETS - 1)], node) {
		if (atomic_read(&f->dead))
			continue;
		if (!memcmp(&f->key, k, sizeof(*k))) {
			atomic_inc(&f->ref);
			f->last = jiffies;
			spin_unlock_bh(&s->locks[h & (DPD_BUCKETS - 1)]);
			ce->key = *k;
			ce->f = f;
			ce->gen = atomic_read(&dpd_gen);
			return f;
		}
	}
	spin_unlock_bh(&s->locks[h & (DPD_BUCKETS - 1)]);
	return NULL;
}

static void dpd_put(struct dpd_flow *f)
{
	atomic_dec(&f->ref);
}

static bool dpd_learn_allowed(void)
{
	struct dpd_rate *r;
	unsigned long now;
	u64 add;
	u32 cap;

	if (!dpd_learn_rate || !dpd_rate_pcpu)
		return true;
	r = this_cpu_ptr(dpd_rate_pcpu);
	now = jiffies;
	cap = min_t(u32, dpd_learn_rate, DPD_RATE_BURST);
	if (!r->last) {
		r->last = now;
		r->tokens = cap;
	}
	add = (u64)(now - r->last) * dpd_learn_rate / HZ;
	if (add) {
		r->tokens = min_t(u32, cap, r->tokens + (u32)add);
		r->last = now;
	}
	if (!r->tokens) {
		DPD_RET(dpd_stats_pcpu, limited);
		return false;
	}
	r->tokens--;
	return true;
}

/* Caller holds the bucket lock.  Entries are head-inserted, so the last
 * refcount-0 entry walked is the oldest one in this chain. */
static bool dpd_evict_locked(struct dpd_shard *s, u32 b)
{
	struct hlist_node *n, *victim = NULL;
	struct dpd_flow *f;

	hlist_for_each(n, &s->buckets[b]) {
		f = hlist_entry(n, struct dpd_flow, node);
		if (atomic_read(&f->ref) == 0)
			victim = n;
	}
	if (!victim)
		return false;
	f = hlist_entry(victim, struct dpd_flow, node);
	atomic_set(&f->dead, 1);
	smp_mb();
	if (atomic_read(&f->ref) != 0)
		return false;
	hlist_del(victim);
	dev_put(f->out);
	kfree_rcu(f, rcu);
	atomic_inc(&dpd_gen);
	atomic_dec(&s->nflows);
	DPD_RET(dpd_stats_pcpu, evict);
	return true;
}

static void dpd_install_one(struct dpd_shard *s, const struct dpd_key *k,
			    struct net_device *out, u8 nat,
			    __be32 saddr, __be16 sport, __be32 daddr, __be16 dport,
			    u8 l2_out, const u8 *dmac, const u8 *smac)
{
	u32 h = dpd_hash(k);
	u32 b = h & (DPD_BUCKETS - 1);
	struct dpd_flow *f;

	spin_lock_bh(&s->locks[b]);
	hlist_for_each_entry(f, &s->buckets[b], node) {
		if (!memcmp(&f->key, k, sizeof(*k))) {
			if (f->out != out) {
				dev_hold(out);
				dev_put(f->out);
				f->out = out;
			}
			f->nat = nat;
			f->l2_out = l2_out;
			f->saddr = saddr;
			f->sport = sport;
			f->daddr = daddr;
			f->dport = dport;
			if (dmac)
				memcpy(f->dmac, dmac, ETH_ALEN);
			if (smac)
				memcpy(f->smac, smac, ETH_ALEN);
			atomic_set(&f->dead, 0);
			f->last = jiffies;
			spin_unlock_bh(&s->locks[b]);
			return;
		}
	}
	f = kzalloc(sizeof(*f), GFP_ATOMIC);
	if (!f) {
		spin_unlock_bh(&s->locks[b]);
		return;
	}
	if (dpd_shard_max && atomic_read(&s->nflows) >= (int)dpd_shard_max &&
	    !dpd_evict_locked(s, b)) {
		kfree(f);
		spin_unlock_bh(&s->locks[b]);
		return;
	}
	f->key = *k;
	f->out = out;
	dev_hold(out);
	f->nat = nat;
	f->l2_out = l2_out;
	f->saddr = saddr;
	f->sport = sport;
	f->daddr = daddr;
	f->dport = dport;
	if (dmac)
		memcpy(f->dmac, dmac, ETH_ALEN);
	if (smac)
		memcpy(f->smac, smac, ETH_ALEN);
	f->prime = dpd_prime;
	f->last = jiffies;
	atomic_set(&f->ref, 0);
	atomic_set(&f->dead, 0);
	hlist_add_head(&f->node, &s->buckets[b]);
	atomic_inc(&s->nflows);
	spin_unlock_bh(&s->locks[b]);
}

static void dpd_install(const struct dpd_key *k, struct net_device *out, u8 nat,
			__be32 saddr, __be16 sport, __be32 daddr, __be16 dport,
			u8 l2_out, const u8 *dmac, const u8 *smac)
{
	int cpu;

	if (!dpd_learn_allowed())
		return;
	/* RSS may deliver the two directions of a flow to different CPUs and
	 * migrate a flow at any time.  Install every learned flow into every
	 * CPU's shard so the local lookup always hits; learning is rare, so the
	 * fan-out is cheap and the per-packet path stays CPU-local. */
	for_each_possible_cpu(cpu)
		dpd_install_one(per_cpu_ptr(dpd_tbl, cpu), k, out, nat,
				saddr, sport, daddr, dport,
				l2_out, dmac, smac);
}

static void dpd_timer_fn(struct timer_list *t)
{
	int cpu;
	u32 b;

	for_each_possible_cpu(cpu) {
		struct dpd_shard *s = per_cpu_ptr(dpd_tbl, cpu);

		for (b = 0; b < DPD_BUCKETS; b++) {
			struct dpd_flow *f;
			struct hlist_node *tmp;

			spin_lock_bh(&s->locks[b]);
			hlist_for_each_entry_safe(f, tmp, &s->buckets[b], node) {
				if (time_after(jiffies, f->last + DPD_TTL) &&
				    !atomic_read(&f->dead)) {
					atomic_set(&f->dead, 1);
					smp_mb();
					if (atomic_read(&f->ref) != 0)
						continue;
					hlist_del(&f->node);
					dev_put(f->out);
					kfree_rcu(f, rcu);
					atomic_inc(&dpd_gen);
					atomic_dec(&s->nflows);
				}
			}
			spin_unlock_bh(&s->locks[b]);
		}
	}
	mod_timer(&dpd_timer, jiffies + DPD_TIMER);
}

static bool dpd_neigh_mac(struct net_device *dev, __be32 dst, u8 *mac)
{
	struct neighbour *n;

	if (dev->type != ARPHRD_ETHER)
		return false;
	n = neigh_lookup(&arp_tbl, &dst, dev);
	if (!n)
		return false;
	if (!(n->nud_state & NUD_VALID)) {
		neigh_release(n);
		return false;
	}
	memcpy(mac, n->ha, ETH_ALEN);
	neigh_release(n);
	return true;
}

/* ---- learning from conntrack after the first packet -------------------- */

static unsigned int dpd_learn(void *priv, struct sk_buff *skb,
			      const struct nf_hook_state *state)
{
	struct nf_conn *ct;
	enum ip_conntrack_info ctinfo;
	const struct nf_conntrack_tuple *o, *r;
	struct dpd_key ok, rk;
	struct net_device *oi, *oo, *ri, *ro;
	struct ethhdr *eth;
	u8 cmac[ETH_ALEN] = {}, rmac[ETH_ALEN] = {};
	u8 wdmac[ETH_ALEN] = {}, wsmac[ETH_ALEN] = {};
	bool have_mac = false, have_wan = false;
	u8 nat_o = 0, nat_r = 0;
	__be32 os, od, rs, rd;
	__be16 osp, odp, rsp, rdp;

	if (!state->in || !state->out)
		return NF_ACCEPT;

	/* The postrouting state->in/out may name the bridge master (br-lan)
	 * while the ingress fast path is attached to a bridge port / veth.
	 * Use the configured devices for the flow keys and egress. */
	/* A bridged LAN has one ingress hook per port; skb_iif is the port the
	 * packet actually arrived on, so the reply leaves the same port.  On a
	 * multi-WAN box state->out/state->in choose the WAN that routing used. */
	if (dpd_is_wan(state->out)) {
		oi = NULL;			/* resolved from the LAN frame/FDB */
		oo = state->out;
		ri = state->out;
		ro = NULL;
	} else if (dpd_is_wan(state->in)) {
		oi = state->in;
		oo = dpd_lans[0];
		ri = dpd_lans[0];
		ro = state->in;
	} else {
		return NF_ACCEPT;
	}

	ct = nf_ct_get(skb, &ctinfo);
	if (dpd_debug)
		pr_info_ratelimited("dpd-kmod: learn-entry iif=%d in=%s out=%s\n",
				    skb->skb_iif,
				    state->in ? state->in->name : "-",
				    state->out ? state->out->name : "-");
	if (!ct || !nf_ct_is_confirmed(ct))
		return NF_ACCEPT;
	if (dpd_slow_mark && (ct->mark & dpd_slow_mark))
		return NF_ACCEPT;

	o = &ct->tuplehash[IP_CT_DIR_ORIGINAL].tuple;
	r = &ct->tuplehash[IP_CT_DIR_REPLY].tuple;
	if (o->dst.protonum != IPPROTO_TCP && o->dst.protonum != IPPROTO_UDP)
		return NF_ACCEPT;

	/* LAN-side L2 header: only when the packet came from the LAN.  The
	 * postrouting skb still carries the original Ethernet frame. */
	if (!dpd_is_wan(state->in) && state->in->type == ARPHRD_ETHER) {
		/* A stolen/forwarded skb may no longer have mac_header set (the
		 * old eBPF TC used to set it).  The L2 header still sits right
		 * before skb->data on this path, so fall back to it. */
		if (skb_mac_header_was_set(skb))
			eth = eth_hdr(skb);
		else if (skb->data >= skb->head + ETH_HLEN)
			eth = (struct ethhdr *)(skb->data - ETH_HLEN);
		else
			eth = NULL;
		if (eth && (void *)(eth + 1) <= (void *)skb_end_pointer(skb)) {
			memcpy(cmac, eth->h_source, ETH_ALEN);
			memcpy(rmac, eth->h_dest, ETH_ALEN);
			have_mac = true;
		}
	}

	os = o->src.u3.ip;
	od = o->dst.u3.ip;
	osp = dpd_sport(o);
	odp = dpd_dport(o);
	rs = r->src.u3.ip;
	rd = r->dst.u3.ip;
	rsp = dpd_sport(r);
	rdp = dpd_dport(r);

	/* Resolve the LAN port from the ingress-side record now that the
	 * original tuple is known.  This must run after os/od/osp/odp are
	 * filled in; postrouting only sees the bridge master (br-lan) as
	 * state->in, so skb_iif is useless here. */
	if (!oi) {
		struct dpd_key ik = {};
		int ing_if;

		ik.saddr = os;
		ik.daddr = od;
		ik.sport = osp;
		ik.dport = odp;
		ik.proto = o->dst.protonum;
		ing_if = dpd_ing_load(&ik);
		oi = ing_if ? dpd_lan_by_ifindex(ing_if) : NULL;
		if (!oi || oi->ifindex != ing_if)
			oi = dpd_lan_for_skb(skb, state, have_mac ? cmac : NULL);
		ro = oi;
	}

	/* original direction: the first packet's ingress/egress */
	memset(&ok, 0, sizeof(ok));
	ok.ifindex = oi->ifindex;
	ok.saddr = os;
	ok.daddr = od;
	ok.sport = osp;
	ok.dport = odp;
	ok.proto = o->dst.protonum;
	/* Ethernet WAN egress needs the gateway MAC.  The upload packet is
	 * the only one whose rtable is the WAN route, so resolve here and let
	 * the all-CPU install carry it to the download CPUs.  If ARP is still
	 * incomplete, skip this packet and retry on the next one. */
	if (dpd_is_wan(oo) && oo->type == ARPHRD_ETHER) {
		struct rtable *rt = skb_rtable(skb);
		__be32 nh = rt ? rt_nexthop(rt, od) : od;

		if (dpd_neigh_mac(oo, nh, wdmac)) {
			memcpy(wsmac, oo->dev_addr, ETH_ALEN);
			have_wan = true;
		}
	}

	if (os != rd || osp != rdp) {
		nat_o |= DPD_NAT_SNAT;
	}
	if (od != rs || odp != rsp) {
		nat_o |= DPD_NAT_DNAT;
	}
	if (dpd_debug)
		pr_info_ratelimited("dpd-kmod: learn %pI4:%u -> %pI4:%u proto=%u nat=%u\n",
				    &os, ntohs(osp), &od, ntohs(odp),
				    o->dst.protonum, nat_o);
	{
		bool o_l2 = (oo->type == ARPHRD_ETHER);
		const u8 *odmac = NULL, *osmac = NULL;

		if (o_l2) {
			if (dpd_is_wan(oo)) {
				if (have_wan) { odmac = wdmac; osmac = wsmac; }
			} else if (have_mac) {
				odmac = cmac; osmac = rmac;
			}
		}
		if (!o_l2 || odmac)
			dpd_install(&ok, oo, nat_o,
				    (nat_o & DPD_NAT_SNAT) ? rd : 0,
				    (nat_o & DPD_NAT_SNAT) ? rdp : 0,
				    (nat_o & DPD_NAT_DNAT) ? rs : 0,
				    (nat_o & DPD_NAT_DNAT) ? rsp : 0,
				    o_l2, odmac, osmac);
	}

	/* reply direction: the first packet's egress/ingress */
	memset(&rk, 0, sizeof(rk));
	rk.ifindex = ri->ifindex;
	rk.saddr = rs;
	rk.daddr = rd;
	rk.sport = rsp;
	rk.dport = rdp;
	rk.proto = r->dst.protonum;
	if (rs != od || rsp != odp)
		nat_r |= DPD_NAT_SNAT;
	if (rd != os || rdp != osp)
		nat_r |= DPD_NAT_DNAT;
	{
		bool r_l2 = (ro->type == ARPHRD_ETHER);
		const u8 *rdmac = NULL, *rsmac = NULL;

		if (r_l2) {
			if (dpd_is_wan(ro)) {
				if (have_wan) { rdmac = wdmac; rsmac = wsmac; }
			} else if (have_mac) {
				rdmac = cmac; rsmac = rmac;
			}
		}
		if (!r_l2 || rdmac)
			dpd_install(&rk, ro, nat_r,
				    (nat_r & DPD_NAT_SNAT) ? od : 0,
				    (nat_r & DPD_NAT_SNAT) ? odp : 0,
				    (nat_r & DPD_NAT_DNAT) ? os : 0,
				    (nat_r & DPD_NAT_DNAT) ? osp : 0,
				    r_l2, rdmac, rsmac);
	}

	return NF_ACCEPT;
}

/* ---- fast path ---------------------------------------------------------- */

static inline void dpd_nat4(struct sk_buff *skb, struct iphdr *iph,
			    struct tcphdr *th, struct udphdr *uh,
			    struct dpd_flow *f)
{
	__be32 olds = iph->saddr, oldd = iph->daddr;
	__be16 oldsp = 0, olddp = 0;
	__sum16 *l4sum = th ? &th->check : (uh ? &uh->check : NULL);
	bool udp_nosum = uh && uh->check == 0;

	if (th) {
		oldsp = th->source;
		olddp = th->dest;
	} else if (uh) {
		oldsp = uh->source;
		olddp = uh->dest;
	}

	if (f->nat & DPD_NAT_SNAT) {
		csum_replace4(&iph->check, olds, f->saddr);
		if (l4sum && !udp_nosum) {
			inet_proto_csum_replace4(l4sum, skb, olds, f->saddr, true);
			inet_proto_csum_replace2(l4sum, skb, oldsp, f->sport, false);
		}
		iph->saddr = f->saddr;
		if (th)
			th->source = f->sport;
		else if (uh)
			uh->source = f->sport;
	}
	if (f->nat & DPD_NAT_DNAT) {
		csum_replace4(&iph->check, oldd, f->daddr);
		if (l4sum && !udp_nosum) {
			inet_proto_csum_replace4(l4sum, skb, oldd, f->daddr, true);
			inet_proto_csum_replace2(l4sum, skb, olddp, f->dport, false);
		}
		iph->daddr = f->daddr;
		if (th)
			th->dest = f->dport;
		else if (uh)
			uh->dest = f->dport;
	}
}

static unsigned int dpd_ingress(void *priv, struct sk_buff *skb,
				const struct nf_hook_state *state)
{
	struct net_device *in = state->in;
	struct dpd_key k = {};
	struct dpd_flow *f;
	struct ethhdr *eth;
	struct iphdr *iph;
	struct tcphdr *th = NULL;
	struct udphdr *uh = NULL;
	void *data, *data_end;
	u32 l3off, l4off, need;
	__be16 sport, dport;

	if (!skb || !in || (!dpd_is_lan(in) && !dpd_is_wan(in))) {
		DPD_RET(dpd_stats_pcpu, r_dev);
		return NF_ACCEPT;
	}
	if (skb->protocol != htons(ETH_P_IP)) {
		DPD_RET(dpd_stats_pcpu, r_proto);
		return NF_ACCEPT;
	}
	/* tproxy/sk_assign and honk/ACL marks must stay on the stack.  A
	 * proxied flow is delivered locally; accelerating it would bypass the
	 * proxy and leak the connection. */
	if ((skb->sk && skb->sk->sk_family == AF_INET) ||
	    (skb->sk && skb->sk->sk_family == AF_INET6) ||
	    (dpd_slow_mark && (skb->mark & dpd_slow_mark))) {
		DPD_RET(dpd_stats_pcpu, r_slow);
		return NF_ACCEPT;
	}
	if (dpd_debug)
		pr_info_ratelimited("dpd-kmod: ing %s len=%u\n", in->name, skb->len);

	/* NF_NETDEV_INGRESS runs after eth_type_trans(): skb->data already
	 * points at the network header on both the Ethernet and the PPP WAN
	 * device, so there is no link header to parse or pull here. */
	l3off = 0;
	if (!pskb_may_pull(skb, sizeof(struct iphdr))) {
		DPD_RET(dpd_stats_pcpu, r_pull);
		return NF_ACCEPT;
	}
	data = skb->data;
	data_end = data + skb->len;
	iph = data;
	if ((void *)(iph + 1) > data_end) {
		DPD_RET(dpd_stats_pcpu, r_ver);
		return NF_ACCEPT;
	}
	if (iph->version != 4 || iph->ihl < 5) {
		DPD_RET(dpd_stats_pcpu, r_ver);
		return NF_ACCEPT;
	}
	if (iph->frag_off & htons(IP_MF | IP_OFFSET)) {
		DPD_RET(dpd_stats_pcpu, r_frag);
		return NF_ACCEPT;
	}
	if (iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP) {
		DPD_RET(dpd_stats_pcpu, r_l4);
		return NF_ACCEPT;
	}
	l4off = l3off + (u32)iph->ihl * 4;
	need = l4off + (iph->protocol == IPPROTO_TCP ?
			(u32)sizeof(struct tcphdr) : (u32)sizeof(struct udphdr));
	if (!pskb_may_pull(skb, need)) {
		DPD_RET(dpd_stats_pcpu, r_l4pull);
		return NF_ACCEPT;
	}
	data = skb->data;
	data_end = data + skb->len;
	iph = data + l3off;
	if (iph->protocol == IPPROTO_TCP) {
		th = data + l4off;
		if ((void *)(th + 1) > data_end) {
			DPD_RET(dpd_stats_pcpu, r_th);
			return NF_ACCEPT;
		}
		sport = th->source;
		dport = th->dest;
	} else {
		uh = data + l4off;
		if ((void *)(uh + 1) > data_end) {
			DPD_RET(dpd_stats_pcpu, r_th);
			return NF_ACCEPT;
		}
		sport = uh->source;
		dport = uh->dest;
	}

	if (dpd_stats_pcpu) {
		struct dpd_stats *st = this_cpu_ptr(dpd_stats_pcpu);
		st->lookups++;
		if (dpd_is_lan(in))
			st->lan++;
		else
			st->wan++;
		if (skb_is_gso(skb))
			st->gso++;
		if (skb->len >= 3000)
			st->big++;
		else
			st->small++;
	}
	k.ifindex = in->ifindex;
	k.saddr = iph->saddr;
	k.daddr = iph->daddr;
	k.sport = sport;
	k.dport = dport;
	k.proto = iph->protocol;
	dpd_ing_save(&k, in->ifindex);

	f = dpd_lookup(&k, dpd_hash(&k));
	if (!f) {
		if (dpd_stats_pcpu)
			this_cpu_ptr(dpd_stats_pcpu)->miss++;
		if (dpd_debug)
			pr_info_ratelimited("dpd-kmod: miss %s %pI4:%u -> %pI4:%u proto=%u\n",
					    in->name, &k.saddr, ntohs(k.sport),
					    &k.daddr, ntohs(k.dport), k.proto);
		return NF_ACCEPT;
	}
	if (dpd_debug)
		pr_info_ratelimited("dpd-kmod: hit %pI4:%u -> %pI4:%u proto=%u prime=%u\n",
				    &k.saddr, ntohs(k.sport), &k.daddr,
				    ntohs(k.dport), k.proto, f->prime);
	if (f->prime) {
		if (dpd_stats_pcpu)
			this_cpu_ptr(dpd_stats_pcpu)->prime++;
		f->prime--;
		dpd_put(f);
		return NF_ACCEPT;
	}
	if (iph->ttl <= 1) {
		dpd_put(f);
		return NF_ACCEPT;
	}

	if (dpd_stats_pcpu) {
		struct dpd_stats *st = this_cpu_ptr(dpd_stats_pcpu);
		st->hits++;
		st->fast++;
	}
	dpd_nat4(skb, iph, th, uh, f);
	ip_decrease_ttl(iph);

	if (f->l2_out) {
		/* Ethernet egress (plain routed WAN or LAN): rebuild the L2
		 * header cached from the first packet / neighbour table. */
		if (skb_cow_head(skb, ETH_HLEN)) {
			dpd_put(f);
			kfree_skb(skb);
			return NF_STOLEN;
		}
		eth = (struct ethhdr *)skb_push(skb, ETH_HLEN);
		memcpy(eth->h_dest, f->dmac, ETH_ALEN);
		memcpy(eth->h_source, f->smac, ETH_ALEN);
		eth->h_proto = htons(ETH_P_IP);
		skb_reset_mac_header(skb);
		skb_set_network_header(skb, ETH_HLEN);
		skb->mac_len = ETH_HLEN;
		skb->protocol = htons(ETH_P_IP);
	} else {
		/* PPP/PPPoE egress: ppp adds its own L2, keep the skb at L3. */
		skb_reset_network_header(skb);
		skb->mac_len = 0;
		skb->protocol = htons(ETH_P_IP);
	}

	skb->dev = f->out;
	skb_dst_drop(skb);
	/* A stolen skb still carries the LAN RX queue_mapping and never got an
	 * output flow hash.  Pick the WAN TX queue from the 5-tuple hash so a
	 * multi-queue WAN (8 queues here, 10G NICs in general) actually uses all
	 * queues; otherwise the egress collapses to queue 0 and caps at one
	 * queue's pps. */
	{
		u32 h = skb_get_hash(skb);

		if (f->out->real_num_tx_queues > 1)
			skb->queue_mapping = h % f->out->real_num_tx_queues;
		else
			skb->queue_mapping = 0;
	}
	dpd_put(f);
	dev_queue_xmit(skb);
	return NF_STOLEN;
}

static struct nf_hook_ops dpd_learn_ops = {
	.hook		= dpd_learn,
	.pf		= NFPROTO_IPV4,
	.hooknum	= NF_INET_POST_ROUTING,
	.priority	= NF_IP_PRI_LAST,
};

static struct nf_hook_ops dpd_ing_ops[DPD_MAX_LAN + DPD_MAX_WAN];
static int dpd_n_ing_ops;


static int dpd_flows_count(void)
{
	int cpu, n = 0;

	for_each_possible_cpu(cpu)
		n += atomic_read(&per_cpu_ptr(dpd_tbl, cpu)->nflows);
	return n;
}

static int dpd_stats_show(struct seq_file *m, void *v)
{
	struct dpd_stats tot = {};
	int cpu;

	for_each_possible_cpu(cpu) {
		struct dpd_stats *st = per_cpu_ptr(dpd_stats_pcpu, cpu);

		tot.lookups += st->lookups;
		tot.hits += st->hits;
		tot.prime += st->prime;
		tot.fast += st->fast;
		tot.miss += st->miss;
		tot.gso += st->gso;
		tot.lan += st->lan;
		tot.wan += st->wan;
		tot.big += st->big;
		tot.small += st->small;
		tot.evict += st->evict;
		tot.limited += st->limited;
		tot.cache_hit += st->cache_hit;
		tot.cache_miss += st->cache_miss;
		seq_printf(m, "cpu%d lookups=%llu hits=%llu prime=%llu fast=%llu miss=%llu gso=%llu lan=%llu wan=%llu big=%llu small=%llu evict=%llu limited=%llu\n",
			   cpu, st->lookups, st->hits, st->prime, st->fast,
			   st->miss, st->gso, st->lan, st->wan, st->big, st->small,
			   st->evict, st->limited);
		seq_printf(m, "  ret dev=%llu proto=%llu pull=%llu ver=%llu frag=%llu l4=%llu l4pull=%llu th=%llu slow=%llu\n",
			   st->r_dev, st->r_proto, st->r_pull, st->r_ver, st->r_frag,
			   st->r_l4, st->r_l4pull, st->r_th, st->r_slow);
	}
	seq_printf(m, "total lookups=%llu hits=%llu prime=%llu fast=%llu miss=%llu gso=%llu lan=%llu wan=%llu big=%llu small=%llu cache_hit=%llu cache_miss=%llu\n",
		   tot.lookups, tot.hits, tot.prime, tot.fast, tot.miss, tot.gso,
		   tot.lan, tot.wan, tot.big, tot.small, tot.cache_hit, tot.cache_miss);
	seq_printf(m, "flows=%d shard_max=%u learn_rate=%u evict=%llu limited=%llu\n",
		   dpd_flows_count(), dpd_shard_max, dpd_learn_rate,
		   tot.evict, tot.limited);
	return 0;
}

static int dpd_stats_open(struct inode *inode, struct file *file)
{
	return single_open(file, dpd_stats_show, NULL);
}

static void dpd_flush(void);

static void dpd_delete_tuple(u8 proto, __be32 saddr, __be16 sport,
			     __be32 daddr, __be16 dport)
{
	int cpu;
	u32 b;

	for_each_possible_cpu(cpu) {
		struct dpd_shard *s = per_cpu_ptr(dpd_tbl, cpu);

		for (b = 0; b < DPD_BUCKETS; b++) {
			struct dpd_flow *f;
			struct hlist_node *tmp;

			spin_lock_bh(&s->locks[b]);
			hlist_for_each_entry_safe(f, tmp, &s->buckets[b], node) {
				if (f->key.proto != proto ||
				    f->key.saddr != saddr || f->key.sport != sport ||
				    f->key.daddr != daddr || f->key.dport != dport)
					continue;
				atomic_set(&f->dead, 1);
				smp_mb();
				if (atomic_read(&f->ref) != 0)
					continue;
				hlist_del(&f->node);
				dev_put(f->out);
				kfree_rcu(f, rcu);
				atomic_inc(&dpd_gen);
				atomic_dec(&s->nflows);
			}
			spin_unlock_bh(&s->locks[b]);
		}
	}
}

static ssize_t dpd_stats_write(struct file *file, const char __user *ubuf,
			       size_t len, loff_t *ppos)
{
	char buf[160];
	unsigned int proto, sport, dport;
	char sa[32], da[32];

	if (len == 0 || len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = 0;

	if (!strncmp(buf, "flush", 5)) {
		dpd_flush();
		return len;
	}
	if (sscanf(buf, "delete %u %31s %u %31s %u",
		   &proto, sa, &sport, da, &dport) == 5) {
		dpd_delete_tuple((u8)proto, in_aton(sa), htons(sport),
				 in_aton(da), htons(dport));
		return len;
	}
	return -EINVAL;
}

static const struct proc_ops dpd_stats_fops = {
	.proc_open	= dpd_stats_open,
	.proc_read	= seq_read,
	.proc_write	= dpd_stats_write,
	.proc_lseek	= seq_lseek,
	.proc_release	= single_release,
};

static void dpd_flush(void)
{
	int cpu;
	u32 b;

	for_each_possible_cpu(cpu) {
		struct dpd_shard *s = per_cpu_ptr(dpd_tbl, cpu);

		for (b = 0; b < DPD_BUCKETS; b++) {
			struct dpd_flow *f;
			struct hlist_node *tmp;

			spin_lock_bh(&s->locks[b]);
			hlist_for_each_entry_safe(f, tmp, &s->buckets[b], node) {
				atomic_set(&f->dead, 1);
				smp_mb();
				if (atomic_read(&f->ref) != 0)
					continue;
				hlist_del(&f->node);
				dev_put(f->out);
				kfree_rcu(f, rcu);
				atomic_inc(&dpd_gen);
				atomic_dec(&s->nflows);
			}
			spin_unlock_bh(&s->locks[b]);
		}
	}
}

static int dpd_netdev_event(struct notifier_block *nb, unsigned long event,
			    void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);

	if (dev && dpd_is_wan(dev) &&
	    (event == NETDEV_DOWN || event == NETDEV_UNREGISTER))
		dpd_flush();
	return NOTIFY_DONE;
}

static struct notifier_block dpd_netdev_nb = {
	.notifier_call = dpd_netdev_event,
};

/* Size the per-CPU shard from the machine instead of a fixed guess: each
 * flow costs one entry per CPU, so the total table is bounded to roughly
 * 1/32 of RAM, split across CPUs and rounded by the slab cost of an entry.
 * A 2 GB/16-CPU box gets ~26k entries/shard (~54 MB total); a 256 MB/4-CPU
 * box gets the 4096 floor (~2 MB).  The floor/ceiling keep both the chain
 * length and the memory footprint sane. */
static unsigned int dpd_auto_shard_max(void)
{
	u64 ram = (u64)totalram_pages() << PAGE_SHIFT;
	u64 budget = ram / 32;
	u64 per = budget / max_t(u32, num_possible_cpus(), 1) / 192;

	return (unsigned int)clamp_t(u64, per, 4096, 65536);
}

static int __init dpd_init(void)
{
	struct net_device *devs[DPD_MAX_LAN + DPD_MAX_WAN];
	int ret, cpu, i, n, nl;
	u32 b;

	if (!dpd_shard_max) {
		dpd_shard_max = dpd_auto_shard_max();
		pr_info("dpd-kmod: shard_max=%u (auto: %llu MB RAM, %u CPUs)\n",
			dpd_shard_max,
			((u64)totalram_pages() << PAGE_SHIFT) >> 20,
			num_possible_cpus());
	}
	dpd_tbl = alloc_percpu(struct dpd_shard);
	if (!dpd_tbl)
		return -ENOMEM;
	dpd_ing_tbl = alloc_percpu(struct dpd_ing);
	if (!dpd_ing_tbl) {
		free_percpu(dpd_tbl);
		return -ENOMEM;
	}
	dpd_rate_pcpu = alloc_percpu(struct dpd_rate);
	if (!dpd_rate_pcpu) {
		free_percpu(dpd_ing_tbl);
		free_percpu(dpd_tbl);
		return -ENOMEM;
	}
	dpd_cache_pcpu = alloc_percpu(struct dpd_cache);
	if (!dpd_cache_pcpu) {
		free_percpu(dpd_rate_pcpu);
		free_percpu(dpd_cache_pcpu);
		free_percpu(dpd_ing_tbl);
		free_percpu(dpd_tbl);
		return -ENOMEM;
	}
	dpd_stats_pcpu = alloc_percpu(struct dpd_stats);
	if (!dpd_stats_pcpu) {
		free_percpu(dpd_tbl);
		free_percpu(dpd_ing_tbl);
		free_percpu(dpd_rate_pcpu);
		return -ENOMEM;
	}
	dpd_proc = proc_create("dpd_kmod", 0444, init_net.proc_net,
			       &dpd_stats_fops);
	for_each_possible_cpu(cpu) {
		struct dpd_shard *s = per_cpu_ptr(dpd_tbl, cpu);

		for (b = 0; b < DPD_BUCKETS; b++) {
			INIT_HLIST_HEAD(&s->buckets[b]);
			spin_lock_init(&s->locks[b]);
		}
	}

	timer_setup(&dpd_timer, dpd_timer_fn, 0);
	mod_timer(&dpd_timer, jiffies + DPD_TIMER);

	ret = nf_register_net_hook(&init_net, &dpd_learn_ops);
	if (ret) {
		pr_err("dpd-kmod: learn hook failed: %d\n", ret);
		goto err_timer;
	}

	if (lan_ifnames && *lan_ifnames) {
		char *p = lan_ifnames, *tok;

		for (i = 0; i < DPD_MAX_LAN && (tok = strsep(&p, ",")); ) {
			if (!*tok)
				continue;
			dpd_lans[i] = dev_get_by_name(&init_net, tok);
			if (!dpd_lans[i]) {
				pr_err("dpd-kmod: missing lan %s\n", tok);
				ret = -ENODEV;
				goto err_learn;
			}
			i++;
		}
	} else {
		dpd_lans[0] = dev_get_by_name(&init_net, lan_ifname);
		if (lan_ifname2 && *lan_ifname2)
			dpd_lans[1] = dev_get_by_name(&init_net, lan_ifname2);
	}
	dpd_wans[0] = dev_get_by_name(&init_net, wan_ifname);
	if (wan_ifname2 && *wan_ifname2)
		dpd_wans[1] = dev_get_by_name(&init_net, wan_ifname2);
	if (!dpd_lans[0] || !dpd_wans[0]) {
		pr_err("dpd-kmod: missing lan %s / wan %s\n",
		       lan_ifnames ? lan_ifnames : lan_ifname, wan_ifname);
		ret = -ENODEV;
		goto err_learn;
	}

	n = 0;
	for (i = 0; i < DPD_MAX_LAN; i++)
		if (dpd_lans[i])
			devs[n++] = dpd_lans[i];
	for (i = 0; i < DPD_MAX_WAN; i++)
		if (dpd_wans[i])
			devs[n++] = dpd_wans[i];
	for (i = 0; i < n; i++) {
		struct nf_hook_ops *ops = &dpd_ing_ops[dpd_n_ing_ops];

		ops->hook = dpd_ingress;
		ops->pf = NFPROTO_NETDEV;
		ops->hooknum = NF_NETDEV_INGRESS;
		ops->priority = NF_IP_PRI_FIRST;
		ops->dev = devs[i];
		ret = nf_register_net_hook(&init_net, ops);
		if (ret) {
			pr_err("dpd-kmod: ingress hook %s failed: %d\n",
			       devs[i]->name, ret);
			goto err_ing;
		}
		dpd_n_ing_ops++;
	}

	ret = register_netdevice_notifier(&dpd_netdev_nb);
	if (ret) {
		pr_err("dpd-kmod: netdev notifier failed: %d\n", ret);
		goto err_ing;
	}

	if (dpd_prime < 0)
		dpd_prime = 0;
	else if (dpd_prime > 64)
		dpd_prime = 64;
	nl = 0;
	for (i = 0; i < DPD_MAX_LAN; i++)
		if (dpd_lans[i])
			nl++;
	pr_info("dpd-kmod: loaded (lan0 %s, %d LAN, wan0 %s, prime=%d)\n",
		dpd_lans[0]->name, nl, dpd_wans[0]->name, dpd_prime);
	return 0;

err_ing:
	while (dpd_n_ing_ops > 0) {
		dpd_n_ing_ops--;
		nf_unregister_net_hook(&init_net, &dpd_ing_ops[dpd_n_ing_ops]);
	}
err_learn:
	nf_unregister_net_hook(&init_net, &dpd_learn_ops);
	for (i = 0; i < DPD_MAX_LAN; i++)
		if (dpd_lans[i])
			dev_put(dpd_lans[i]);
	for (i = 0; i < DPD_MAX_WAN; i++)
		if (dpd_wans[i])
			dev_put(dpd_wans[i]);
err_timer:
	timer_shutdown_sync(&dpd_timer);
	remove_proc_entry("dpd_kmod", init_net.proc_net);
	free_percpu(dpd_stats_pcpu);
	free_percpu(dpd_rate_pcpu);
	free_percpu(dpd_cache_pcpu);
	free_percpu(dpd_ing_tbl);
	free_percpu(dpd_tbl);
	return ret;
}

static void __exit dpd_exit(void)
{
	int i;

	while (dpd_n_ing_ops > 0) {
		dpd_n_ing_ops--;
		nf_unregister_net_hook(&init_net, &dpd_ing_ops[dpd_n_ing_ops]);
	}
	unregister_netdevice_notifier(&dpd_netdev_nb);
	nf_unregister_net_hook(&init_net, &dpd_learn_ops);
	timer_shutdown_sync(&dpd_timer);
	remove_proc_entry("dpd_kmod", init_net.proc_net);
	synchronize_rcu();
	dpd_flush();
	rcu_barrier();
	for (i = 0; i < DPD_MAX_LAN; i++)
		if (dpd_lans[i])
			dev_put(dpd_lans[i]);
	for (i = 0; i < DPD_MAX_WAN; i++)
		if (dpd_wans[i])
			dev_put(dpd_wans[i]);
	free_percpu(dpd_stats_pcpu);
	free_percpu(dpd_rate_pcpu);
	free_percpu(dpd_cache_pcpu);
	free_percpu(dpd_ing_tbl);
	free_percpu(dpd_tbl);
	pr_info("dpd-kmod: unloaded\n");
}

module_init(dpd_init);
module_exit(dpd_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("DPD universal kernel fast path (Phase 2a)");
MODULE_AUTHOR("kwrum1");
