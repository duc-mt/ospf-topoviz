# Optional Self-Hosted Passive OSPF Sidecar (Linux)

For legacy routers that do not support **BGP-LS**, this optional Linux-only profile builds FRRouting (`ospfd`) with `python3`, `iproute2`, `iptables`, and a precompiled MIT-licensed `tc-bpf` listen-only egress filter via `passive/Dockerfile`.

## Safety Controls

- **Passive FRR template (`passive/frr/frr.conf.j2`):** sets `no ip forwarding`, `max-metric router-lsa administrative` (RFC 6987), `ip ospf priority 0`, and `route-map TO_KERNEL deny 200` so no OSPF routes enter the kernel RIB and the sidecar avoids DR/BDR election or transit attraction.
- **Fail-closed startup (`passive/entrypoint.sh`):** renders `frr.conf.j2` from `OSPF_PASSIVE_*` variables, verifies all safety directives are present, and attaches the L2/L3 `tc-BPF` egress filter *before* starting FRR. If filter attachment fails, it attempts `iptables -I OUTPUT -p 89 -j DROP` and exits non-zero so `ospfd` never runs unprotected.
- **L2/L3 `tc-BPF` filter (`passive/filter/announcement_filter.c`):** supports both L3 (`gre`/`tun`/`ipip`/`sit`, `classifier/l3`) and L2 Ethernet with up to two VLAN/QinQ tags (`classifier/l2`), pulls non-linear skbs, drops fragmented/malformed OSPF packets, and permits only Hello/DBD/LSR/LSAck or a single self-originated empty Type 1 Router-LSA.
- **Exporter deduplication (`passive/exporter.py`):** ignores volatile per-second `lsaAge` ticks while preserving MaxAge flush transitions, skips empty `router_lsas`, enforces a minimum `0.5s` poll interval, and pushes via `POST /api/ingest/lsdb` (`OSPF_MONITOR_INGEST_TOKEN`).

## Quick Start

1. Export the required passive sidecar environment variables and ingest token:
   ```bash
   export OSPF_MONITOR_INGEST_TOKEN="<secret>"
   export OSPF_PASSIVE_IFACE="gre1"
   export OSPF_PASSIVE_ROUTER_ID="192.0.2.254"
   export OSPF_PASSIVE_CIDR="192.0.2.0/30"
   export OSPF_PASSIVE_AREA="0.0.0.0"
   ```
2. Build and launch the sidecar profile:
   ```bash
   docker compose --profile passive -f docker-compose.passive.yml up -d --build
   ```
3. Optional: attach the listen-only BPF filter manually (auto-detects L2/L3 from sysfs, or pass `--mode l2|l3`):
   ```bash
   passive/filter/attach_filter.sh gre1
   ```
4. Diagnose GRE/MTU/firewall connectivity issues:
   ```bash
   python main.py --doctor-passive --passive-mode gre --iface gre1 --peer 192.0.2.2
   ```

> [!NOTE]
> When using the **BGP-LS** collector (`--bgpls`, `realtime.bgpls`) from non-loopback peers, list every allowed peer IP and `remote_as` under `realtime.bgpls.peers` in `settings.yaml`.
