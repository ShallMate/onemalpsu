#!/usr/bin/env bash

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: bench_onemalpsu_loss_lo.sh [options]

Benchmark onemalpsu protocols on loopback with fixed bandwidth/RTT and varying
packet loss.

Defaults:
  protocols      = sh_psu
  rate_mbps      = 200
  rtt_ms         = 20
  loss_rates_pct = 0.25,0.5,0.75,1,1.25,1.5
  sender_log_n   = 20
  receiver_log_n = 20

Options:
  --build                 Build onemalpsu sender/receiver binaries when missing.
  --protocols CSV         Comma-separated protocols to benchmark.
  --rate-mbps N           Fixed bandwidth in Mbps (default: 200).
  --rtt-ms N              Fixed RTT in ms (default: 20).
  --loss-rates CSV        Comma-separated loss rates in percent.
  --log-n N               Use sender=receiver=2^N.
  --sender-log-n N        Sender input size as 2^N (default: 20).
  --receiver-log-n N      Receiver input size as 2^N (default: 20).
  --party-threads N       Party thread count passed to onemalpsu (default: 1).
  --runs N                Repetitions per protocol/loss pair (default: 1).
  --output-dir DIR        Output directory for logs and summary CSV.
  --interface IFACE       Interface to shape (default: lo).
  --help                  Show this help.

Notes:
  - The script expects the loopback interface to start with the default
    noqueue root qdisc.
  - RTT is approximated by applying one-way delay = RTT / 2 via netem on lo.
  - Packet loss is applied via netem on the shared loopback egress qdisc.
  - To change the default protocol without CLI args, edit protocols_csv below.
EOF
}

# Default protocol(s) for no-argument runs. Keep one item here if you only want
# to benchmark a single protocol by default, for example:
#   protocols_csv="psu_eqote"
#   protocols_csv="sh_psu"
protocols_csv="psu_eqote"
rate_mbps=200
rtt_ms=20
loss_rates_csv="0.25,0.5,0.75,1,1.25,1.5"
sender_log_n=20
receiver_log_n=20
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
    --rate-mbps)
      if [[ $# -lt 2 ]]; then
        echo "missing value for --rate-mbps" >&2
        exit 1
      fi
      rate_mbps="$2"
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
    --loss-rates)
      if [[ $# -lt 2 ]]; then
        echo "missing value for --loss-rates" >&2
        exit 1
      fi
      loss_rates_csv="$2"
      shift 2
      ;;
    --log-n)
      if [[ $# -lt 2 ]]; then
        echo "missing value for --log-n" >&2
        exit 1
      fi
      sender_log_n="$2"
      receiver_log_n="$2"
      shift 2
      ;;
    --sender-log-n)
      if [[ $# -lt 2 ]]; then
        echo "missing value for --sender-log-n" >&2
        exit 1
      fi
      sender_log_n="$2"
      shift 2
      ;;
    --receiver-log-n)
      if [[ $# -lt 2 ]]; then
        echo "missing value for --receiver-log-n" >&2
        exit 1
      fi
      receiver_log_n="$2"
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

if ! [[ "${rate_mbps}" =~ ^[1-9][0-9]*$ ]]; then
  echo "--rate-mbps must be a positive integer" >&2
  exit 1
fi

if ! [[ "${rtt_ms}" =~ ^[1-9][0-9]*$ ]]; then
  echo "--rtt-ms must be a positive integer" >&2
  exit 1
fi

if ! [[ "${sender_log_n}" =~ ^[1-9][0-9]*$ ]]; then
  echo "--sender-log-n must be a positive integer" >&2
  exit 1
fi

if ! [[ "${receiver_log_n}" =~ ^[1-9][0-9]*$ ]]; then
  echo "--receiver-log-n must be a positive integer" >&2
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
  output_dir="${script_dir}/results/onemalpsu_loss_lo_bw${rate_mbps}_rtt${rtt_ms}_s${sender_log_n}_r${receiver_log_n}_$(date +%Y%m%d-%H%M%S)"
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

sanitize_value() {
  local value="$1"
  value="${value//./p}"
  printf '%s' "${value}"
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

install_qdisc_profile() {
  local rate="$1"
  local one_way_ms="$2"
  local loss_rate="$3"

  reset_qdisc
  tc_cmd qdisc add dev "${interface}" root netem \
    rate "${rate}" delay "${one_way_ms}ms" loss "${loss_rate}%"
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
      semi_psu)
        item="sh_psu"
        ;;
      mqrpmt|ssmqrpmt|psu|psu_eqote|sh_psu)
        ;;
      *)
        echo "unsupported protocol in --protocols: ${item}" >&2
        exit 1
        ;;
    esac
    parsed_protocols+=("${item}")
  done
}

is_valid_percent() {
  awk -v v="$1" 'BEGIN {
    if (v ~ /^[0-9]+([.][0-9]+)?$/ && v + 0 >= 0 && v + 0 <= 100) {
      exit 0;
    }
    exit 1;
  }'
}

parse_loss_rates() {
  local raw="$1"
  local item

  IFS=',' read -r -a losses <<< "${raw}"
  if [[ "${#losses[@]}" -eq 0 ]]; then
    echo "no loss rates provided" >&2
    exit 1
  fi

  for item in "${losses[@]}"; do
    item="$(trim_spaces "${item}")"
    if ! is_valid_percent "${item}"; then
      echo "invalid loss rate in --loss-rates: ${item}" >&2
      exit 1
    fi
    parsed_loss_rates+=("${item}")
  done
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
parsed_loss_rates=()
parse_protocols "${protocols_csv}"
parse_loss_rates "${loss_rates_csv}"

verify_default_qdisc
require_binaries

trap cleanup EXIT INT TERM

cat > "${summary_csv}" <<'EOF'
rtt_ms,one_way_delay_ms,run,bandwidth_mbps,rate,loss_rate_pct,protocol,sender_log_n,receiver_log_n,sender_total_time_s,sender_total_comm_mb,sender_ssoprf_time_s,sender_ssoprf_comm_mb,sender_step2_time_s,sender_step2_comm_mb,sender_step2_ssoprf_comm_mb,sender_step2_link_comm_mb,sender_step2_peqt_comm_mb,sender_oprf_time_s,sender_oprf_comm_mb,sender_final_ot_label,sender_final_ot_time_s,sender_final_ot_comm_mb,receiver_total_time_s,receiver_total_comm_mb,receiver_ssoprf_time_s,receiver_ssoprf_comm_mb,receiver_step2_time_s,receiver_step2_comm_mb,receiver_step2_ssoprf_comm_mb,receiver_step2_link_comm_mb,receiver_step2_peqt_comm_mb,receiver_oprf_time_s,receiver_oprf_comm_mb,receiver_final_ot_label,receiver_final_ot_time_s,receiver_final_ot_comm_mb,log_path
EOF

rate="${rate_mbps}mbit"
one_way_ms="$(format_half_ms "${rtt_ms}")"

echo "protocols=${parsed_protocols[*]}"
echo "sender_size=2^${sender_log_n}"
echo "receiver_size=2^${receiver_log_n}"
echo "party_threads=${party_threads}"
echo "runs_per_pair=${runs}"
echo "interface=${interface}"
echo "rate=${rate}"
echo "rtt_ms=${rtt_ms}"
echo "one_way_delay_ms=${one_way_ms}"
echo "loss_rates_pct=${parsed_loss_rates[*]}"
echo "summary_csv=${summary_csv}"

for protocol in "${parsed_protocols[@]}"; do
  for loss_rate in "${parsed_loss_rates[@]}"; do
    loss_tag="$(sanitize_value "${loss_rate}")"

    for ((run_idx = 1; run_idx <= runs; ++run_idx)); do
      log_file="${output_dir}/${protocol}_loss${loss_tag}pct_bw${rate_mbps}mbit_rtt${rtt_ms}ms_run${run_idx}.log"

      echo
      echo "==> protocol=${protocol}, loss=${loss_rate}%, bandwidth=${rate_mbps}Mbps, RTT=${rtt_ms}ms, run=${run_idx}/${runs}"
      install_qdisc_profile "${rate}" "${one_way_ms}" "${loss_rate}"
      tc_cmd qdisc show dev "${interface}" | tee "${output_dir}/tc_${protocol}_loss${loss_tag}pct_run${run_idx}.txt"

      if ! "${runner}" --protocol="${protocol}" "${sender_log_n}" "${receiver_log_n}" "${party_threads}" | tee "${log_file}"; then
        echo "benchmark failed for protocol=${protocol} loss=${loss_rate}% run=${run_idx}" >&2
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
      receiver_total_time_s="$(must_extract_metric "${receiver_line}" "total_time_s")"
      receiver_total_comm_mb="$(must_extract_metric "${receiver_line}" "total_comm_mb")"

      sender_ssoprf_time_s=""
      sender_ssoprf_comm_mb=""
      sender_step2_time_s=""
      sender_step2_comm_mb=""
      sender_step2_ssoprf_comm_mb=""
      sender_step2_link_comm_mb=""
      sender_step2_peqt_comm_mb=""
      sender_oprf_time_s=""
      sender_oprf_comm_mb=""
      sender_final_ot_label=""
      sender_final_ot_time_s=""
      sender_final_ot_comm_mb=""

      receiver_ssoprf_time_s=""
      receiver_ssoprf_comm_mb=""
      receiver_step2_time_s=""
      receiver_step2_comm_mb=""
      receiver_step2_ssoprf_comm_mb=""
      receiver_step2_link_comm_mb=""
      receiver_step2_peqt_comm_mb=""
      receiver_oprf_time_s=""
      receiver_oprf_comm_mb=""
      receiver_final_ot_label=""
      receiver_final_ot_time_s=""
      receiver_final_ot_comm_mb=""

      case "${protocol}" in
        mqrpmt|ssmqrpmt)
          sender_ssoprf_time_s="$(optional_extract_metric "${sender_line}" "ssoprf_time_s")"
          sender_ssoprf_comm_mb="$(optional_extract_metric "${sender_line}" "ssoprf_comm_mb")"
          receiver_ssoprf_time_s="$(optional_extract_metric "${receiver_line}" "ssoprf_time_s")"
          receiver_ssoprf_comm_mb="$(optional_extract_metric "${receiver_line}" "ssoprf_comm_mb")"
          ;;
        psu|psu_eqote|sh_psu)
          sender_step2_time_s="$(optional_extract_metric "${sender_line}" "breakdown_step2_time_s")"
          sender_step2_comm_mb="$(optional_extract_metric "${sender_line}" "breakdown_step2_comm_mb")"
          sender_step2_ssoprf_comm_mb="$(optional_extract_metric "${sender_line}" "breakdown_step2_ssoprf_comm_mb")"
          sender_step2_link_comm_mb="$(optional_extract_metric "${sender_line}" "breakdown_step2_link_comm_mb")"
          sender_step2_peqt_comm_mb="$(optional_extract_metric "${sender_line}" "breakdown_step2_peqt_comm_mb")"
          receiver_step2_time_s="$(optional_extract_metric "${receiver_line}" "breakdown_step2_time_s")"
          receiver_step2_comm_mb="$(optional_extract_metric "${receiver_line}" "breakdown_step2_comm_mb")"
          receiver_step2_ssoprf_comm_mb="$(optional_extract_metric "${receiver_line}" "breakdown_step2_ssoprf_comm_mb")"
          receiver_step2_link_comm_mb="$(optional_extract_metric "${receiver_line}" "breakdown_step2_link_comm_mb")"
          receiver_step2_peqt_comm_mb="$(optional_extract_metric "${receiver_line}" "breakdown_step2_peqt_comm_mb")"

          if [[ "${protocol}" != "sh_psu" ]]; then
            sender_oprf_time_s="$(optional_extract_metric "${sender_line}" "breakdown_oprf_time_s")"
            sender_oprf_comm_mb="$(optional_extract_metric "${sender_line}" "breakdown_oprf_comm_mb")"
            receiver_oprf_time_s="$(optional_extract_metric "${receiver_line}" "breakdown_oprf_time_s")"
            receiver_oprf_comm_mb="$(optional_extract_metric "${receiver_line}" "breakdown_oprf_comm_mb")"
          fi

          if [[ "${protocol}" == "psu" ]]; then
            sender_final_ot_label="ote"
            receiver_final_ot_label="ote"
            sender_final_ot_time_s="$(optional_extract_metric "${sender_line}" "breakdown_ote_time_s")"
            sender_final_ot_comm_mb="$(optional_extract_metric "${sender_line}" "breakdown_ote_comm_mb")"
            receiver_final_ot_time_s="$(optional_extract_metric "${receiver_line}" "breakdown_ote_time_s")"
            receiver_final_ot_comm_mb="$(optional_extract_metric "${receiver_line}" "breakdown_ote_comm_mb")"
          else
            sender_final_ot_label="eqote"
            receiver_final_ot_label="eqote"
            sender_final_ot_time_s="$(optional_extract_metric "${sender_line}" "breakdown_eqote_time_s")"
            sender_final_ot_comm_mb="$(optional_extract_metric "${sender_line}" "breakdown_eqote_comm_mb")"
            receiver_final_ot_time_s="$(optional_extract_metric "${receiver_line}" "breakdown_eqote_time_s")"
            receiver_final_ot_comm_mb="$(optional_extract_metric "${receiver_line}" "breakdown_eqote_comm_mb")"
          fi
          ;;
      esac

      printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
        "${rtt_ms}" \
        "${one_way_ms}" \
        "${run_idx}" \
        "${rate_mbps}" \
        "${rate}" \
        "${loss_rate}" \
        "${protocol}" \
        "${sender_log_n}" \
        "${receiver_log_n}" \
        "${sender_total_time_s}" \
        "${sender_total_comm_mb}" \
        "${sender_ssoprf_time_s}" \
        "${sender_ssoprf_comm_mb}" \
        "${sender_step2_time_s}" \
        "${sender_step2_comm_mb}" \
        "${sender_step2_ssoprf_comm_mb}" \
        "${sender_step2_link_comm_mb}" \
        "${sender_step2_peqt_comm_mb}" \
        "${sender_oprf_time_s}" \
        "${sender_oprf_comm_mb}" \
        "${sender_final_ot_label}" \
        "${sender_final_ot_time_s}" \
        "${sender_final_ot_comm_mb}" \
        "${receiver_total_time_s}" \
        "${receiver_total_comm_mb}" \
        "${receiver_ssoprf_time_s}" \
        "${receiver_ssoprf_comm_mb}" \
        "${receiver_step2_time_s}" \
        "${receiver_step2_comm_mb}" \
        "${receiver_step2_ssoprf_comm_mb}" \
        "${receiver_step2_link_comm_mb}" \
        "${receiver_step2_peqt_comm_mb}" \
        "${receiver_oprf_time_s}" \
        "${receiver_oprf_comm_mb}" \
        "${receiver_final_ot_label}" \
        "${receiver_final_ot_time_s}" \
        "${receiver_final_ot_comm_mb}" \
        "${log_file}" >> "${summary_csv}"

      echo "summary: protocol=${protocol} loss=${loss_rate}% run=${run_idx} sender_total_time_s=${sender_total_time_s} receiver_total_time_s=${receiver_total_time_s}"

      reset_qdisc
      sleep 1
    done
  done
done

echo
echo "All benchmarks finished."
echo "Summary CSV: ${summary_csv}"
