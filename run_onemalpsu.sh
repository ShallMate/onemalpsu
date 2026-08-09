#!/usr/bin/env bash

set -euo pipefail

usage() {
  echo "Usage: $0 [--debug] [--security=semi-honest|malicious-sender-prototype|malicious-sender] [--ote-backend=kos|silent] [--okvs-backend=baxos|bandokvs] [--equality-tag-bits=64|80] [mqrpmt|ssmqrpmt|psu|psu_eqote|sh_psu|pso_cardinality|pso_intersection|pso_cardsum|pso_secret_share] [sender_log2 receiver_log2 party_threads]" >&2
  echo "   or: $0 [--debug] [--sender-size=N] [--receiver-size=N] [--party-threads=N] [--security=semi-honest|malicious-sender-prototype|malicious-sender] [--ote-backend=kos|silent] [--okvs-backend=baxos|bandokvs] [--equality-tag-bits=64|80] [mqrpmt|ssmqrpmt|psu|psu_eqote|sh_psu|pso_cardinality|pso_intersection|pso_cardsum|pso_secret_share]" >&2
}

debug_enabled=0
protocol="pso_cardinality"
size_args=()
extra_args=()
short_args=()

while [[ $# -gt 0 ]]; do
  arg="$1"
  case "$arg" in
    --debug)
      debug_enabled=1
      shift
      ;;
    mqrpmt|ssmqrpmt|psu|psu_eqote|sh_psu|semi_psu|pso_cardinality|pso_intersection|pso_cardsum|pso_secret_share)
      protocol="$arg"
      shift
      ;;
    --protocol=*)
      protocol="${arg#--protocol=}"
      shift
      ;;
    --protocol)
      if [[ $# -lt 2 ]]; then
        usage
        exit 1
      fi
      protocol="$2"
      shift 2
      ;;
    --sender-size=*|--receiver-size=*|--party-threads=*)
      size_args+=("$arg")
      shift
      ;;
    --sender-size|--receiver-size|--party-threads)
      if [[ $# -lt 2 ]]; then
        usage
        exit 1
      fi
      size_args+=("$arg" "$2")
      shift 2
      ;;
    --ote-backend=*)
      extra_args+=("$arg")
      shift
      ;;
    --ote-backend)
      if [[ $# -lt 2 ]]; then
        usage
        exit 1
      fi
      extra_args+=("$arg" "$2")
      shift 2
      ;;
    --okvs-backend=*)
      extra_args+=("$arg")
      shift
      ;;
    --okvs-backend)
      if [[ $# -lt 2 ]]; then
        usage
        exit 1
      fi
      extra_args+=("$arg" "$2")
      shift 2
      ;;
    --security=*)
      extra_args+=("$arg")
      shift
      ;;
    --security)
      if [[ $# -lt 2 ]]; then
        usage
        exit 1
      fi
      extra_args+=("$arg" "$2")
      shift 2
      ;;
    --equality-tag-bits=*)
      extra_args+=("$arg")
      shift
      ;;
    --equality-tag-bits)
      if [[ $# -lt 2 ]]; then
        usage
        exit 1
      fi
      extra_args+=("$arg" "$2")
      shift 2
      ;;
    *)
      if [[ "$arg" =~ ^[0-9]+$ ]]; then
        short_args+=("$arg")
        shift
      else
        usage
        exit 1
      fi
      ;;
  esac
done

case "$protocol" in
  semi_psu)
    protocol="sh_psu"
    ;;
esac

case "$protocol" in
  mqrpmt|ssmqrpmt|psu|psu_eqote|sh_psu|pso_cardinality|pso_intersection|pso_cardsum|pso_secret_share)
    ;;
  *)
    usage
    exit 1
    ;;
esac

if [[ ${#short_args[@]} -ne 0 && ${#short_args[@]} -ne 3 ]]; then
  usage
  exit 1
fi

if [[ ${#short_args[@]} -ne 0 && ${#size_args[@]} -ne 0 ]]; then
  echo "do not mix short positional sizes with --sender-size/--receiver-size/--party-threads" >&2
  exit 1
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/../.." && pwd)"

sender_bin="${ONEMALPSU_SENDER_BIN:-${repo_root}/bazel-bin/examples/onemalpsu/onemalpsu_sender}"
receiver_bin="${ONEMALPSU_RECEIVER_BIN:-${repo_root}/bazel-bin/examples/onemalpsu/onemalpsu_receiver}"

if [[ ! -x "${sender_bin}" ]]; then
  echo "sender binary not found or not executable: ${sender_bin}" >&2
  exit 1
fi

if [[ ! -x "${receiver_bin}" ]]; then
  echo "receiver binary not found or not executable: ${receiver_bin}" >&2
  exit 1
fi

sender_pid=""
receiver_pid=""

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  for pid in "${sender_pid}" "${receiver_pid}"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill "${pid}" 2>/dev/null || true
    fi
  done
  wait "${sender_pid}" 2>/dev/null || true
  wait "${receiver_pid}" 2>/dev/null || true
  exit "${status}"
}

trap cleanup EXIT INT TERM

run_with_prefix() {
  local __pid_var="$1"
  local prefix="$2"
  shift 2
  local cpu=""
  local -a command=("$@")

  if [[ "${prefix}" == "sender" ]]; then
    cpu="${ONEMALPSU_SENDER_CPU:-}"
  else
    cpu="${ONEMALPSU_RECEIVER_CPU:-}"
  fi
  if [[ -n "${cpu}" ]]; then
    command=(taskset -c "${cpu}" "${command[@]}")
  fi

  if command -v stdbuf >/dev/null 2>&1; then
    stdbuf -oL -eL "${command[@]}" > >(sed -u "s/^/[${prefix}] /") 2>&1 &
  else
    "${command[@]}" > >(sed -u "s/^/[${prefix}] /") 2>&1 &
  fi
  printf -v "${__pid_var}" '%s' "$!"
}

echo "protocol=${protocol}"
echo "sender_bin=${sender_bin}"
echo "receiver_bin=${receiver_bin}"
if [[ ${#size_args[@]} -gt 0 ]]; then
  echo "size_args=${size_args[*]}"
fi
if [[ ${#extra_args[@]} -gt 0 ]]; then
  echo "extra_args=${extra_args[*]}"
fi
if [[ ${#short_args[@]} -gt 0 ]]; then
  echo "short_args=${short_args[*]}"
fi
if [[ ${debug_enabled} -eq 1 ]]; then
  export ONEMALPSU_DEBUG="${ONEMALPSU_DEBUG:-1}"
  echo "ONEMALPSU_DEBUG=${ONEMALPSU_DEBUG}"
fi

run_with_prefix sender_pid sender "${sender_bin}" "--protocol=${protocol}" "${short_args[@]}" "${size_args[@]}" "${extra_args[@]}"
run_with_prefix receiver_pid receiver "${receiver_bin}" "--protocol=${protocol}" "${short_args[@]}" "${size_args[@]}" "${extra_args[@]}"

set +e
wait -n "${sender_pid}" "${receiver_pid}"
first_status=$?

if [[ ${first_status} -ne 0 ]]; then
  if kill -0 "${sender_pid}" 2>/dev/null; then
    kill "${sender_pid}" 2>/dev/null || true
  fi
  if kill -0 "${receiver_pid}" 2>/dev/null; then
    kill "${receiver_pid}" 2>/dev/null || true
  fi
fi

wait "${sender_pid}"
sender_status=$?
wait "${receiver_pid}"
receiver_status=$?
set -e

if [[ ${sender_status} -ne 0 || ${receiver_status} -ne 0 ]]; then
  echo "sender exit code: ${sender_status}" >&2
  echo "receiver exit code: ${receiver_status}" >&2
  exit 1
fi
