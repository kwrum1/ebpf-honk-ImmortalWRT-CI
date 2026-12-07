# CI layout (this repository)

Last updated: 2026-10-28

## Where the code comes from

| Layer | Source | Notes |
|---|---|---|
| Firmware | `VIKINGYFY/immortalwrt` | the upstream tree, unchanged. Branch decides the flavour (see below). |
| DPD datapath | **this repository, `ebpf/`** | `dpd_kmod` + `dpd-ctl`, copied into `wrt/package/ebpf/` by `Scripts/Packages.sh`, for X86/ROCKCHIP only. |
| Third-party packages | cloned by `Scripts/Packages.sh` | aurora theme, honk (upstream `kenzok8/openwrt-honk@main`; x86/RK additionally receive `patches/honk/honk-x86rk.patch`), v2ray-geodata, partexp. Only what actually lands in the image. |

The kernel module source lives here (`ebpf/dpd-kmod/`).  The userspace
`dpdctl` and the kmod init/hotplug files live in **kwrum1/dpd-fw**
(`packaging/router-dataplane/`), fetched before the build by
`Scripts/Fetch-DPD.sh`: X86 uses `main`, ROCKCHIP uses `arm`.

**kwrum1/dpd-fw** keeps the two DPD baselines: `main` for X86, `arm` for ARM.
`Scripts/Fetch-DPD.sh` selects the branch from `WRT_CONFIG` and copies
`packaging/router-dataplane/{src,files}` into `ebpf/router-dataplane/`; a build
can pin a sha with `DPD_REF`.

## Branches and what they mean

| Branch | Meaning | Built by |
|---|---|---|
| `owrt` | mainline tree, **PPE** flow offload (kernel flowtable) | DPD-WRT-ALL, MTK-ALL, QCA-PPE |
| `main` | Qualcomm **NSS firmware** variant (`qca-nss-drv`) | QCA-NSS |

## Workflows

| Workflow | Configs | Source | Purpose |
|---|---|---|---|
| `DPD-WRT-ALL` | X86, ROCKCHIP | `@owrt` | the eBPF images (datapath from `ebpf/`) |
| `QCA-PPE` | IPQ60XX / IPQ807X (wifi yes/no) | `@owrt` | **PPE** variant |
| `QCA-NSS` | IPQ60XX / IPQ807X (same four configs) | `@main` | **NSS firmware** variant |
| `MTK-ALL` | MEDIATEK-WIFI-YES/NO | `@owrt` | MediaTek |
| `WRT-TEST` | one config, by hand | `owrt` or `main` | reproduce a single build |

Automation, restored to the upstream shape:

| Workflow | When | What |
|---|---|---|
| `Auto-Clean` | daily 22:00 UTC, or manual | delete yesterday's releases/tags/runs, then **trigger every build pipeline** |
| `Cache-Clean` | Sundays 20:00 UTC, or manual | `gh cache delete --all` |
| `DPD-WRT-ALL` / `QCA-PPE` / `QCA-NSS` / `MTK-ALL` | on `Auto-Clean` completion, or manual | the images |
| `WRT-TEST` | manual only | one config |

A push alone never starts a build: a nightly build always pins the source commit
it cloned, and the release records it.

## What each build records

Every release carries `provenance-<CONFIG>.txt`:

```
config / source / branch / commit / commit_full / commit_date / target
kernel / dpd_abi / bpf_object sha256+size / dpd_src_tree sha256
clang / libbpf / built_at
```

That is what makes "which datapath is in this image" answerable without
rebuilding it.

## Housekeeping rules

* Do not re-add the `flow_offloading -> 0` edit outside the X86/ROCKCHIP block
  in `Scripts/Handles.sh`: IPQ/MTK acceleration *is* the flowtable. The script
  asserts this at build time and prints `offload: <CONFIG> keeps ...`.
* Do not point a workflow back at a fork of immortalwrt: the firmware source is
  upstream, the datapath is `ebpf/`.
* Third-party clones live in `Scripts/Packages.sh` and must be listed in
  `Scripts/verify-packages.sh` so a package that silently drops out is noticed.
