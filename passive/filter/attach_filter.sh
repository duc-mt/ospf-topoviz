#!/usr/bin/env bash
set -euo pipefail

MODE="${OSPF_BPF_MODE:-}"
IFACE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --mode requires 'l2' or 'l3'." >&2
        exit 1
      fi
      MODE="$2"
      shift 2
      ;;
    --mode=*)
      MODE="${1#--mode=}"
      shift
      ;;
    -*)
      echo "ERROR: Unknown option: $1" >&2
      exit 1
      ;;
    *)
      if [[ -z "${IFACE}" ]]; then
        IFACE="$1"
      else
        echo "ERROR: Unexpected argument: $1" >&2
        exit 1
      fi
      shift
      ;;
  esac
done

IFACE="${IFACE:-gre1}"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SYS_NET_DIR="${SYS_NET_DIR:-/sys/class/net}"

if [[ -z "${MODE}" ]]; then
  TYPE_FILE="${SYS_NET_DIR}/${IFACE}/type"
  if [[ ! -r "${TYPE_FILE}" ]]; then
    echo "ERROR: Cannot determine link type for ${IFACE} (${TYPE_FILE} unreadable); pass --mode l2|l3." >&2
    exit 1
  fi
  IF_TYPE="$(tr -d '[:space:]' < "${TYPE_FILE}")"
  case "${IF_TYPE}" in
    1)
      MODE="l2"
      ;;
    768|776|778|65534)
      MODE="l3"
      ;;
    *)
      echo "ERROR: Unsupported interface ARPHRD type '${IF_TYPE}' for ${IFACE}; pass --mode l2|l3." >&2
      exit 1
      ;;
  esac
fi

case "${MODE}" in
  l2) SECTION="classifier/l2" ;;
  l3) SECTION="classifier/l3" ;;
  *)
    echo "ERROR: Invalid mode '${MODE}'; expected 'l2' or 'l3'." >&2
    exit 1
    ;;
esac

PREBUILT_OBJ="${PREBUILT_OBJ:-${SRC_DIR}/announcement_filter.o}"
if [[ -r "${PREBUILT_OBJ}" ]]; then
  OBJ="${PREBUILT_OBJ}"
else
  OBJ_DIR="${OBJ_DIR:-/tmp}"
  mkdir -p "${OBJ_DIR}"
  OBJ="${OBJ_DIR}/announcement_filter.o"
  CLANG_ARGS=(-O2 -g -target bpf -Wall -Werror)
  MULTIARCH_INC="/usr/include/$(uname -m)-linux-gnu"
  if [[ -d "${MULTIARCH_INC}" ]]; then
    CLANG_ARGS+=(-idirafter "${MULTIARCH_INC}")
  fi
  clang "${CLANG_ARGS[@]}" -c "${SRC_DIR}/announcement_filter.c" -o "${OBJ}"
fi

tc qdisc replace dev "${IFACE}" clsact
tc filter replace dev "${IFACE}" egress bpf da obj "${OBJ}" sec "${SECTION}"
if ! tc filter show dev "${IFACE}" egress | grep -q "announcement_filter"; then
  echo "ERROR: Failed to verify tc-BPF filter attachment on egress of ${IFACE}." >&2
  exit 1
fi
echo "Attached MIT listen-only OSPF eBPF filter (${SECTION}) on egress of ${IFACE}."
