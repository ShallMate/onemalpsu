#!/usr/bin/env bash

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: bench_onemalpsu_pso_net_profiles_lo.sh [options]

Benchmark the 4 PSO protocols on loopback with fixed RTT and the following
default network profiles:
  - lan  : 20 Gbps
  - 200  : 200 Mbps
  - 100  : 100 Mbps

Default benchmark matrix:
  protocols      = pso_cardinality,pso_intersection,pso_cardsum,pso_secret_share
  profiles       = lan,200,100
  log_n_list     = 12,16,20
  rtt_ms         = 20
  party_threads  = 1
  runs           = 1
  interface      = lo

Options:
  --build                 Build onemalpsu sender/receiver binaries when missing.
  --protocols CSV         Comma-separated protocols to benchmark.
  --profiles CSV          Comma-separated profiles: lan or integer Mbps values.
  --log-n-list CSV        Comma-separated powers N for 2^N input sizes.
  --rtt-ms N              Fixed RTT in ms (default: 20).
  --party-threads N       Party thread count passed to onemalpsu (default: 1).
  --runs N                Repetitions per protocol/profile/size tuple (default: 1).
  --output-dir DIR        Output directory for logs and summary CSV.
  --interface IFACE       Interface to shape (default: lo).
  --help                  Show this help.

Notes:
  - The script expects the chosen interface to start with the default noqueue
    root qdisc.
  - RTT is approximated by applying one-way delay = RTT / 2 via netem on lo.
  - The lan profile is shaped to 20 Gbps instead of leaving the link unlimited.
EOF
}

protocols_csv="pso_cardinality,pso_intersection,pso_cardsum,pso_secret_share"
profiles_csv="lan,200,100"
log_n_list_csv="12,16,20"
rtt_ms=20
party_threads=1
runs=1
interface="lo"
build_if_missing=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build)
      build_if_missing=1
      shift
      ;;
    --protocols)
      if [[ $# -lt 2 ]]; then
        echo "missing value for --protocols" >&2
        exit 1
      fi
      protocols_csv="$2"
      shift 2
      ;;
    --profiles)
      if [[ $# -lt 2 ]]; then
        echo "missing value for --profiles" >&2
        exit 1
      fi
      profiles_csv="$2"
      shift 2
      ;;
    --log-n-list)
      if [[ $# -lt 2 ]]; then
        echo "missing value for --log-n-list" >&2
        exit 1
      fi
      log_n_list_csv="$2"
      shift 2
      ;;
    --rtt-ms)
      if [[ $# -lt 2 ]]; then
        echo "missing value for --rtt-ms" >&2
        exit 1
      fi
      rtt_ms="$2"
      shift 2
      ;;
    --party-threads)
      if [[ $# -lt 2 ]]; then
        echo "missing value for --party-threads" >&2
        exit 1
      fi
      party_threads="$2"
      shift 2
      ;;
    --runs)
      if [[ $# -lt 2 ]]; then
        echo "missing value for --runs" >&2
        exit 1
      fi
      runs="$2"
      shift 2
      ;;
    --output-dir)
      if [[ $# -lt 2 ]]; then
        echo "missing value for --output-dir" >&2
        exit 1
      fi
      output_dir="$2"
      shift 2
      ;;
    --interface)
      if [[ $# -lt 2 ]]; then
        echo "missing value for --interface" >&2
        exit 1
      fi
      interface="$2"
      shift 2
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if ! [[ "${rtt_ms}" =~ ^[1-9][0-9]*$ ]]; then
  echo "--rtt-ms must be a positive integer" >&2
  exit 1
fi

if ! [[ "${party_threads}" =~ ^[1-9][0-9]*$ ]]; then
  echo "--party-threads must be a positive integer" >&2
  exit 1
fi

if ! [[ "${runs}" =~ ^[1-9][0-9]*$ ]]; then
  echo "--runs must be a positive integer" >&2
  exit 1
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/../.." && pwd)"
runner="${script_dir}/run_onemalpsu.sh"
sender_bin="${ONEMALPSU_SENDER_BIN:-${repo_root}/bazel-bin/examples/onemalpsu/onemalpsu_sender}"
receiver_bin="${ONEMALPSU_RECEIVER_BIN:-${repo_root}/bazel-bin/examples/onemalpsu/onemalpsu_receiver}"

if [[ -z "${output_dir:-}" ]]; then
  output_dir="${script_dir}/results/onemalpsu_pso_net_profiles_lo_rtt${rtt_ms}_$(date +%Y%m%d-%H%M%S)"
fi

mkdir -p "${output_dir}"

summary_csv="${output_dir}/summary.csv"
need_cleanup=0

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "required command not found: $1" >&2
    exit 1
  fi
}

if [[ "${EUID}" -eq 0 ]]; then
  SUDO=()
else
  if ! command -v sudo >/dev/null 2>&1; then
    echo "required command not found: sudo" >&2
    exit 1
  fi
  SUDO=(sudo)
fi

tc_cmd() {
  "${SUDO[@]}" tc "$@"
}

require_binaries() {
  if [[ -x "${sender_bin}" && -x "${receiver_bin}" ]]; then
    return 0
  fi

  if [[ "${build_if_missing}" -ne 1 ]]; then
    echo "onemalpsu binaries are missing." >&2
    echo "Run bazel build //examples/onemalpsu:onemalpsu_sender //examples/onemalpsu:onemalpsu_receiver" >&2
    echo "or rerun this script with --build." >&2
    exit 1
  fi

  require_command bazel
  bazel build \
    //examples/onemalpsu:onemalpsu_sender \
    //examples/onemalpsu:onemalpsu_receiver
}

trim_spaces() {
  printf '%s' "$1" | awk '{ gsub(/^[[:space:]]+|[[:space:]]+$/, ""); print }'
}

format_half_ms() {
  awk -v rtt_value="$1" 'BEGIN {
    half = rtt_value / 2.0;
    if (half == int(half)) {
      printf "%d", int(half);
    } else {
      printf "%.1f", half;
    }
  }'
}

extract_metric() {
  local line="$1"
  local key="$2"

  printf '%s\n' "${line}" | awk -v key="${key}" '
    BEGIN { FS=", " }
    {
      for (i = 1; i <= NF; ++i) {
        pos = index($i, key "=");
        if (pos > 0) {
          print substr($i, pos + length(key) + 1);
          exit 0;
        }
      }
      exit 1;
    }'
}

must_extract_metric() {
  local line="$1"
  local key="$2"
  local value

  if ! value="$(extract_metric "${line}" "${key}")"; then
    echo "failed to extract ${key} from line:" >&2
    echo "${line}" >&2
    exit 1
  fi

  printf '%s' "${value}"
}

optional_extract_metric() {
  local line="$1"
  local key="$2"
  local value

  if value="$(extract_metric "${line}" "${key}" 2>/dev/null)"; then
    printf '%s' "${value}"
  fi
}

verify_default_qdisc() {
  local qdisc
  qdisc="$(tc_cmd qdisc show dev "${interface}")"
  if [[ "${qdisc}" == *" noqueue "* ]] || [[ "${qdisc}" == *" noqueue"* ]]; then
    return 0
  fi

  echo "refusing to change ${interface}: expected default noqueue root qdisc, found:" >&2
  echo "${qdisc}" >&2
  exit 1
}

reset_qdisc() {
  tc_cmd qdisc del dev "${interface}" root >/dev/null 2>&1 || true
  need_cleanup=0
}

cleanup() {
  if [[ "${need_cleanup}" -eq 1 ]]; then
    reset_qdisc
  fi
}

profile_to_name() {
  local profile="$1"

  if [[ "${profile}" == "lan" ]]; then
    printf 'lan20g'
  else
    printf '%smbps' "${profile}"
  fi
}

profile_to_rate_arg() {
  local profile="$1"

  if [[ "${profile}" == "lan" ]]; then
    printf '20gbit'
  else
    printf '%smbit' "${profile}"
  fi
}

profile_to_rate_label() {
  local profile="$1"

  if [[ "${profile}" == "lan" ]]; then
    printf '20gbit'
  else
    printf '%smbit' "${profile}"
  fi
}

install_qdisc_profile() {
  local profile="$1"
  local one_way_ms="$2"
  local rate_arg

  rate_arg="$(profile_to_rate_arg "${profile}")"
  reset_qdisc
  tc_cmd qdisc add dev "${interface}" root netem \
    rate "${rate_arg}" delay "${one_way_ms}ms"
  need_cleanup=1
}

parse_protocols() {
  local raw="$1"
  local item

  IFS=',' read -r -a protocols <<< "${raw}"
  if [[ "${#protocols[@]}" -eq 0 ]]; then
    echo "no protocols provided" >&2
    exit 1
  fi

  for item in "${protocols[@]}"; do
    item="$(trim_spaces "${item}")"
    case "${item}" in
      pso_cardinality|pso_intersection|pso_cardsum|pso_secret_share)
        ;;
      *)
        echo "unsupported protocol in --protocols: ${item}" >&2
        exit 1
        ;;
    esac
    parsed_protocols+=("${item}")
  done
}

parse_profiles() {
  local raw="$1"
  local item

  IFS=',' read -r -a profiles <<< "${raw}"
  if [[ "${#profiles[@]}" -eq 0 ]]; then
    echo "no profiles provided" >&2
    exit 1
  fi

  for item in "${profiles[@]}"; do
    item="$(trim_spaces "${item}")"
    case "${item}" in
      lan|20g|20gbps|20gbit)
        parsed_profiles+=("lan")
        ;;
      *)
        if ! [[ "${item}" =~ ^[1-9][0-9]*$ ]]; then
          echo "invalid profile in --profiles: ${item}" >&2
          exit 1
        fi
        parsed_profiles+=("${item}")
        ;;
    esac
  done
}

parse_log_n_list() {
  local raw="$1"
  local item

  IFS=',' read -r -a log_ns <<< "${raw}"
  if [[ "${#log_ns[@]}" -eq 0 ]]; then
    echo "no log-n values provided" >&2
    exit 1
  fi

  for item in "${log_ns[@]}"; do
    item="$(trim_spaces "${item}")"
    if ! [[ "${item}" =~ ^[1-9][0-9]*$ ]]; then
      echo "invalid value in --log-n-list: ${item}" >&2
      exit 1
    fi
    parsed_log_ns+=("${item}")
  done
}

extract_mqrpmt_time() {
  local line="$1"
  local value

  value="$(optional_extract_metric "${line}" "breakdown_mqrpmt_time_s")"
  if [[ -n "${value}" ]]; then
    printf '%s' "${value}"
    return 0
  fi
  optional_extract_metric "${line}" "mqrpmt_time_s"
}

extract_mqrpmt_comm() {
  local line="$1"
  local value

  value="$(optional_extract_metric "${line}" "breakdown_mqrpmt_comm_mb")"
  if [[ -n "${value}" ]]; then
    printf '%s' "${value}"
    return 0
  fi
  optional_extract_metric "${line}" "mqrpmt_comm_mb"
}

extract_final_stage_label() {
  local protocol="$1"
  case "${protocol}" in
    pso_cardinality)
      printf ''
      ;;
    pso_intersection|pso_secret_share)
      printf 'ote'
      ;;
    pso_cardsum)
      printf 'cardsum'
      ;;
  esac
}

extract_final_stage_time() {
  local line="$1"
  local protocol="$2"
  case "${protocol}" in
    pso_cardinality)
      printf ''
      ;;
    pso_intersection|pso_secret_share)
      optional_extract_metric "${line}" "breakdown_ote_time_s"
      ;;
    pso_cardsum)
      optional_extract_metric "${line}" "breakdown_cardsum_time_s"
      ;;
  esac
}

extract_final_stage_comm() {
  local line="$1"
  local protocol="$2"
  case "${protocol}" in
    pso_cardinality)
      printf ''
      ;;
    pso_intersection|pso_secret_share)
      optional_extract_metric "${line}" "breakdown_ote_comm_mb"
      ;;
    pso_cardsum)
      optional_extract_metric "${line}" "breakdown_cardsum_comm_mb"
      ;;
  esac
}

require_command awk
require_command date
require_command grep
require_command tee
require_command tc

if [[ ! -x "${runner}" ]]; then
  echo "runner script not found or not executable: ${runner}" >&2
  exit 1
fi

if [[ "${#SUDO[@]}" -ne 0 ]]; then
  "${SUDO[@]}" -v
fi

parsed_protocols=()
parsed_profiles=()
parsed_log_ns=()
parse_protocols "${protocols_csv}"
parse_profiles "${profiles_csv}"
parse_log_n_list "${log_n_list_csv}"

verify_default_qdisc
require_binaries

trap cleanup EXIT INT TERM

cat > "${summary_csv}" <<'EOF'
rtt_ms,one_way_delay_ms,run,network_profile,rate,protocol,log_n,sender_log_n,receiver_log_n,sender_total_time_s,sender_total_comm_mb,sender_mqrpmt_time_s,sender_mqrpmt_comm_mb,sender_final_stage_label,sender_final_stage_time_s,sender_final_stage_comm_mb,receiver_total_time_s,receiver_total_comm_mb,receiver_mqrpmt_time_s,receiver_mqrpmt_comm_mb,receiver_final_stage_label,receiver_final_stage_time_s,receiver_final_stage_comm_mb,log_path
EOF

one_way_ms="$(format_half_ms "${rtt_ms}")"

echo "protocols=${parsed_protocols[*]}"
echo "profiles=${parsed_profiles[*]}"
echo "log_n_list=${parsed_log_ns[*]}"
echo "party_threads=${party_threads}"
echo "runs_per_tuple=${runs}"
echo "interface=${interface}"
echo "rtt_ms=${rtt_ms}"
echo "one_way_delay_ms=${one_way_ms}"
echo "summary_csv=${summary_csv}"

for protocol in "${parsed_protocols[@]}"; do
  for profile in "${parsed_profiles[@]}"; do
    network_profile="$(profile_to_name "${profile}")"
    rate_label="$(profile_to_rate_label "${profile}")"

    for log_n in "${parsed_log_ns[@]}"; do
      for ((run_idx = 1; run_idx <= runs; ++run_idx)); do
        log_file="${output_dir}/${protocol}_${network_profile}_rtt${rtt_ms}ms_n${log_n}_run${run_idx}.log"

        echo
        echo "==> protocol=${protocol}, profile=${network_profile}, RTT=${rtt_ms}ms, size=2^${log_n}, run=${run_idx}/${runs}"
        install_qdisc_profile "${profile}" "${one_way_ms}"
        tc_cmd qdisc show dev "${interface}" | tee "${output_dir}/tc_${protocol}_${network_profile}_rtt${rtt_ms}ms_n${log_n}_run${run_idx}.txt"

        if ! "${runner}" --protocol="${protocol}" "${log_n}" "${log_n}" "${party_threads}" | tee "${log_file}"; then
          echo "benchmark failed for protocol=${protocol} profile=${network_profile} size=2^${log_n} run=${run_idx}" >&2
          exit 1
        fi

        sender_line="$(grep -F "sender finished" "${log_file}" | tail -n 1 || true)"
        receiver_line="$(grep -F "receiver finished" "${log_file}" | tail -n 1 || true)"

        if [[ -z "${sender_line}" || -z "${receiver_line}" ]]; then
          echo "failed to find sender/receiver summary lines in ${log_file}" >&2
          exit 1
        fi

        sender_total_time_s="$(must_extract_metric "${sender_line}" "total_time_s")"
        sender_total_comm_mb="$(must_extract_metric "${sender_line}" "total_comm_mb")"
        sender_mqrpmt_time_s="$(extract_mqrpmt_time "${sender_line}")"
        sender_mqrpmt_comm_mb="$(extract_mqrpmt_comm "${sender_line}")"
        sender_final_stage_label="$(extract_final_stage_label "${protocol}")"
        sender_final_stage_time_s="$(extract_final_stage_time "${sender_line}" "${protocol}")"
        sender_final_stage_comm_mb="$(extract_final_stage_comm "${sender_line}" "${protocol}")"

        receiver_total_time_s="$(must_extract_metric "${receiver_line}" "total_time_s")"
        receiver_total_comm_mb="$(must_extract_metric "${receiver_line}" "total_comm_mb")"
        receiver_mqrpmt_time_s="$(extract_mqrpmt_time "${receiver_line}")"
        receiver_mqrpmt_comm_mb="$(extract_mqrpmt_comm "${receiver_line}")"
        receiver_final_stage_label="$(extract_final_stage_label "${protocol}")"
        receiver_final_stage_time_s="$(extract_final_stage_time "${receiver_line}" "${protocol}")"
        receiver_final_stage_comm_mb="$(extract_final_stage_comm "${receiver_line}" "${protocol}")"

        printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
          "${rtt_ms}" \
          "${one_way_ms}" \
          "${run_idx}" \
          "${network_profile}" \
          "${rate_label}" \
          "${protocol}" \
          "${log_n}" \
          "${log_n}" \
          "${log_n}" \
          "${sender_total_time_s}" \
          "${sender_total_comm_mb}" \
          "${sender_mqrpmt_time_s}" \
          "${sender_mqrpmt_comm_mb}" \
          "${sender_final_stage_label}" \
          "${sender_final_stage_time_s}" \
          "${sender_final_stage_comm_mb}" \
          "${receiver_total_time_s}" \
          "${receiver_total_comm_mb}" \
          "${receiver_mqrpmt_time_s}" \
          "${receiver_mqrpmt_comm_mb}" \
          "${receiver_final_stage_label}" \
          "${receiver_final_stage_time_s}" \
          "${receiver_final_stage_comm_mb}" \
          "${log_file}" >> "${summary_csv}"

        echo "summary: protocol=${protocol} profile=${network_profile} size=2^${log_n} run=${run_idx} sender_total_time_s=${sender_total_time_s} receiver_total_time_s=${receiver_total_time_s}"

        reset_qdisc
        sleep 1
      done
    done
  done
done

echo
echo "All benchmarks finished."
echo "Summary CSV: ${summary_csv}"
