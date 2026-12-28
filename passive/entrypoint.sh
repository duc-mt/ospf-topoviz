#!/usr/bin/env bash
set -euo pipefail

FRR_TEMPLATE="${FRR_TEMPLATE:-/etc/frr/frr.conf.j2}"
FRR_CONF_OUT="${FRR_CONF_OUT:-/etc/frr/frr.conf}"
ATTACH_FILTER_BIN="${ATTACH_FILTER_BIN:-/opt/filter/attach_filter.sh}"
FRR_START_BIN="${FRR_START_BIN:-/usr/lib/frr/docker-start}"

IFACE="${OSPF_PASSIVE_IFACE:-}"
ROUTER_ID="${OSPF_PASSIVE_ROUTER_ID:-}"
CIDR="${OSPF_PASSIVE_CIDR:-}"
AREA="${OSPF_PASSIVE_AREA:-0.0.0.0}"

for var_name in OSPF_PASSIVE_IFACE OSPF_PASSIVE_ROUTER_ID OSPF_PASSIVE_CIDR; do
  if [[ -z "${!var_name:-}" ]]; then
    echo "ERROR: ${var_name} must be set for passive FRR startup." >&2
    exit 1
  fi
done

if [[ ! -r "${FRR_TEMPLATE}" ]]; then
  echo "ERROR: FRR template not readable: ${FRR_TEMPLATE}" >&2
  exit 1
fi

python3 - "${FRR_TEMPLATE}" "${FRR_CONF_OUT}" "${IFACE}" "${ROUTER_ID}" "${CIDR}" "${AREA}" <<'PY'
import re
import sys
from pathlib import Path

tpl_path, out_path, iface, router_id, cidr, area = sys.argv[1:7]
text = Path(tpl_path).read_text(encoding="utf-8")
replacements = {
    "iface_name": iface,
    "router_id": router_id,
    "interface_cidr": cidr,
    "ospf_area": area,
}
for key, val in replacements.items():
    text = re.sub(r"\{\{\s*" + re.escape(key) + r"\s*\}\}", val, text)

if "{{" in text or "}}" in text:
    raise SystemExit("ERROR: Unresolved template placeholders remain in rendered frr.conf")

required = (
    "no ip forwarding",
    "max-metric router-lsa administrative",
    "ip ospf priority 0",
    "route-map TO_KERNEL deny 200",
)
missing = [line for line in required if line not in text]
if missing:
    raise SystemExit(f"ERROR: Rendered frr.conf missing safety directives: {missing}")

out = Path(out_path)
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(text, encoding="utf-8")
PY

sysctl -w net.ipv4.ip_forward=0 >/dev/null 2>&1 || true

if ! "${ATTACH_FILTER_BIN}" "${IFACE}"; then
  echo "ERROR: Failed to attach listen-only tc-BPF filter on ${IFACE}; blocking egress OSPF (proto 89) and refusing to start FRR." >&2
  iptables -I OUTPUT -p 89 -j DROP >/dev/null 2>&1 || true
  exit 1
fi

exec "${FRR_START_BIN}" "$@"
