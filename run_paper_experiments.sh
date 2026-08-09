#!/usr/bin/env bash

set -uo pipefail

usage() {
  cat <<'EOF'
Usage: ./run_paper_experiments.sh [options]

Run only the paper's Ours data and write one CSV per table/figure.

Options:
  --groups CSV            all or table2,table3,figure15,table4,...,table8
  --runs N                repetitions per time point (default: 3)
  --output-dir DIR        result directory (default: results/paper_rerun_TIMESTAMP)
  --sizes CSV             test-only global log2-size override
  --profiles CSV          test-only table profile override: lan,wan200,wan100
  --party-threads N       threads exposed to each party (default: 1)
  --sender-cpu N          CPU assigned to sender (default: 0)
  --receiver-cpu N        CPU assigned to receiver (default: 1)
  --ote-backend NAME      kos or silent (default: silent)
  --case-timeout SEC      timeout for one protocol execution (default: 1800)
  --pause SEC             pause after each execution (default: 1)
  --network-mode MODE     auto, namespace, host, or none (default: auto)
  --build                 build sender and receiver before running
  --dry-run               enumerate the matrix without executing protocols
  --fail-fast             stop after the first failed execution
  -h, --help              show this help

Default outputs: table2.csv, table3.csv, figure15.csv, table4.csv,
table5.csv, table6.csv, table7.csv, and table8.csv. Each time point occupies
one row; time and communication are the medians of its repetitions.
EOF
}

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/../.." && pwd)"
runner="${script_dir}/run_onemalpsu.sh"

groups_csv="all"
runs=3
output_dir="${script_dir}/results/paper_rerun_$(date +%Y%m%d_%H%M%S)"
sizes_override=""
profiles_csv="lan,wan200,wan100"
party_threads=1
sender_cpu=0
receiver_cpu=1
ote_backend="silent"
equality_batch_items=32768
case_timeout=1800
pause_seconds=1
network_mode="auto"
build_requested=0
dry_run=0
fail_fast=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --groups=*) groups_csv="${1#*=}"; shift ;;
    --groups) groups_csv="$2"; shift 2 ;;
    --runs=*) runs="${1#*=}"; shift ;;
    --runs) runs="$2"; shift 2 ;;
    --output-dir=*) output_dir="${1#*=}"; shift ;;
    --output-dir) output_dir="$2"; shift 2 ;;
    --sizes=*) sizes_override="${1#*=}"; shift ;;
    --sizes) sizes_override="$2"; shift 2 ;;
    --profiles=*) profiles_csv="${1#*=}"; shift ;;
    --profiles) profiles_csv="$2"; shift 2 ;;
    --party-threads=*) party_threads="${1#*=}"; shift ;;
    --party-threads) party_threads="$2"; shift 2 ;;
    --sender-cpu=*) sender_cpu="${1#*=}"; shift ;;
    --sender-cpu) sender_cpu="$2"; shift 2 ;;
    --receiver-cpu=*) receiver_cpu="${1#*=}"; shift ;;
    --receiver-cpu) receiver_cpu="$2"; shift 2 ;;
    --ote-backend=*) ote_backend="${1#*=}"; shift ;;
    --ote-backend) ote_backend="$2"; shift 2 ;;
    --case-timeout=*) case_timeout="${1#*=}"; shift ;;
    --case-timeout) case_timeout="$2"; shift 2 ;;
    --pause=*) pause_seconds="${1#*=}"; shift ;;
    --pause) pause_seconds="$2"; shift 2 ;;
    --network-mode=*) network_mode="${1#*=}"; shift ;;
    --network-mode) network_mode="$2"; shift 2 ;;
    --build) build_requested=1; shift ;;
    --dry-run) dry_run=1; shift ;;
    --fail-fast) fail_fast=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

is_uint() { [[ "$1" =~ ^[0-9]+$ ]]; }
for numeric in "${runs}" "${party_threads}" "${sender_cpu}" "${receiver_cpu}" "${case_timeout}"; do
  if ! is_uint "${numeric}"; then
    echo "expected a non-negative integer, got: ${numeric}" >&2
    exit 2
  fi
done
if [[ "${runs}" -eq 0 || "${party_threads}" -eq 0 || "${case_timeout}" -eq 0 ]]; then
  echo "--runs, --party-threads, and --case-timeout must be positive" >&2
  exit 2
fi
if [[ "${output_dir}" == *","* ]]; then
  echo "--output-dir must not contain commas" >&2
  exit 2
fi
case "${ote_backend}" in kos|silent) ;; *) echo "invalid OT backend: ${ote_backend}" >&2; exit 2 ;; esac
case "${network_mode}" in auto|namespace|host|none) ;; *) echo "invalid network mode: ${network_mode}" >&2; exit 2 ;; esac

all_groups=(table2 table3 figure15 table4 table5 table6 table7 table8)
selected_groups=()
if [[ "${groups_csv}" == "all" ]]; then
  selected_groups=("${all_groups[@]}")
else
  IFS=',' read -r -a selected_groups <<< "${groups_csv}"
fi
group_selected() {
  local wanted="$1" item
  for item in "${selected_groups[@]}"; do
    if [[ "${item}" == "${wanted}" ]]; then return 0; fi
  done
  return 1
}
for item in "${selected_groups[@]}"; do
  case "${item}" in table2|table3|figure15|table4|table5|table6|table7|table8) ;;
    *) echo "invalid group: ${item}" >&2; exit 2 ;;
  esac
done

table_sizes=(12 14 16 18 20)
extension_sizes=(12 16 20)
if [[ -n "${sizes_override}" ]]; then
  IFS=',' read -r -a table_sizes <<< "${sizes_override}"
  extension_sizes=("${table_sizes[@]}")
fi
for item in "${table_sizes[@]}"; do
  if ! is_uint "${item}"; then echo "invalid log2 size: ${item}" >&2; exit 2; fi
done

IFS=',' read -r -a profiles <<< "${profiles_csv}"
for item in "${profiles[@]}"; do
  case "${item}" in lan|wan200|wan100) ;; *) echo "invalid profile: ${item}" >&2; exit 2 ;; esac
done

sender_bin="${ONEMALPSU_SENDER_BIN:-${repo_root}/bazel-bin/examples/onemalpsu/onemalpsu_sender}"
receiver_bin="${ONEMALPSU_RECEIVER_BIN:-${repo_root}/bazel-bin/examples/onemalpsu/onemalpsu_receiver}"
if [[ "${build_requested}" -eq 1 && "${dry_run}" -eq 0 ]]; then
  (cd "${repo_root}" && bazel build --config=one //examples/onemalpsu:onemalpsu_sender //examples/onemalpsu:onemalpsu_receiver) || exit 1
fi
if [[ "${dry_run}" -eq 0 ]]; then
  for command in awk date grep ip sha256sum sort taskset tc timeout; do
    if ! command -v "${command}" >/dev/null 2>&1; then echo "missing command: ${command}" >&2; exit 1; fi
  done
  if [[ ! -x "${runner}" || ! -x "${sender_bin}" || ! -x "${receiver_bin}" ]]; then
    echo "runner or binaries missing; build with --build" >&2
    exit 1
  fi
fi

if [[ "${dry_run}" -eq 0 && "${network_mode}" != "none" && "${network_mode}" != "host" && "${ONEMALPSU_NETNS_ACTIVE:-0}" != "1" ]]; then
  if ! command -v unshare >/dev/null 2>&1; then echo "unshare is required for network-mode=${network_mode}" >&2; exit 1; fi
  reexec_args=(
    --groups "${groups_csv}" --runs "${runs}" --output-dir "${output_dir}"
    --profiles "${profiles_csv}" --party-threads "${party_threads}"
    --sender-cpu "${sender_cpu}" --receiver-cpu "${receiver_cpu}"
    --ote-backend "${ote_backend}" --case-timeout "${case_timeout}"
    --pause "${pause_seconds}" --network-mode namespace
  )
  if [[ -n "${sizes_override}" ]]; then reexec_args+=(--sizes "${sizes_override}"); fi
  if [[ "${fail_fast}" -eq 1 ]]; then reexec_args+=(--fail-fast); fi
  export ONEMALPSU_NETNS_ACTIVE=1
  exec unshare --user --map-root-user --net "${BASH_SOURCE[0]}" "${reexec_args[@]}"
fi
if [[ "${dry_run}" -eq 0 && "${network_mode}" == "host" && "${EUID}" -ne 0 ]]; then
  echo "--network-mode=host requires root; use the default rootless namespace" >&2
  exit 1
fi
if [[ "${dry_run}" -eq 0 && "${network_mode}" != "none" ]]; then
  ip link set lo up || exit 1
fi

header='variant,protocol,security,okvs,log_n,network,sweep,sweep_value,bandwidth_mbps,rtt_ms,loss_pct,time_s,communication_mb'
completed_file="${output_dir}/.completed.tsv"
if [[ "${dry_run}" -eq 0 ]]; then
  mkdir -p "${output_dir}/logs"
  for group in "${selected_groups[@]}"; do
    csv="${output_dir}/${group}.csv"
    if [[ ! -e "${csv}" ]]; then
      printf '%s\n' "${header}" > "${csv}"
    elif [[ "$(head -n 1 "${csv}")" != "${header}" ]]; then
      echo "CSV schema mismatch, use a new output directory: ${csv}" >&2
      exit 1
    fi
  done
  touch "${completed_file}"

  git_commit="$(git -C "${script_dir}" rev-parse HEAD 2>/dev/null || printf unknown)"
  if [[ ! -e "${output_dir}/environment.txt" ]]; then
    {
      echo "started_at=$(date --iso-8601=seconds)"
      echo "git_commit=${git_commit}"
      echo "git_dirty=$(git -C "${script_dir}" status --porcelain --untracked-files=no | grep -q . && printf true || printf false)"
      echo "main_sha256=$(sha256sum "${script_dir}/main.cc" | awk '{print $1}')"
      echo "runner_sha256=$(sha256sum "${runner}" | awk '{print $1}')"
      echo "harness_sha256=$(sha256sum "${BASH_SOURCE[0]}" | awk '{print $1}')"
      echo "kernel=$(uname -srmo)"
      echo "party_threads=${party_threads}"
      echo "sender_cpu=${sender_cpu}"
      echo "receiver_cpu=${receiver_cpu}"
      echo "ote_backend=${ote_backend}"
      echo "semi_honest_equality_batch_items=${equality_batch_items}"
      echo "active_equality_batch_items=${equality_batch_items}"
      echo "ote_cipher_batch_items=${equality_batch_items}"
      echo "runs_per_time_point=${runs}"
      echo "aggregation=median"
      echo "network_mode=${network_mode}"
      echo "tc_version=$(tc -V 2>/dev/null || true)"
      echo "cpu=$(lscpu 2>/dev/null | awk -F: '/Model name/{sub(/^[ \t]+/,"",$2); print $2; exit}')"
      echo "memory_kb=$(awk '/MemTotal/{print $2}' /proc/meminfo)"
      echo "figure15_malicious_figure13=Figure13/psu/RR22/Baxos"
      echo "figure15_malicious_figure14=Figure14/psu_eqote/RR22/Baxos"
      echo "figure15_semi_honest=Figure19/sh_psu/RR22/Baxos"
      echo "table8_okvs=RR22/Baxos"
    } > "${output_dir}/environment.txt"
  fi
fi

need_cleanup=0
cleanup_qdisc() {
  if [[ "${dry_run}" -eq 0 && "${network_mode}" != "none" && "${need_cleanup}" -eq 1 ]]; then
    tc qdisc del dev lo root >/dev/null 2>&1 || true
    need_cleanup=0
  fi
}
handle_signal() {
  cleanup_qdisc
  exit 130
}
trap cleanup_qdisc EXIT
trap handle_signal INT TERM

apply_network() {
  local bandwidth="$1" rtt="$2" loss="$3" profile="$4"
  cleanup_qdisc
  if [[ "${profile}" == "lan" ]]; then return 0; fi
  if [[ "${network_mode}" == "none" ]]; then echo "shaped profile requested with --network-mode=none" >&2; return 1; fi
  local delay
  delay="$(awk -v rtt="${rtt}" 'BEGIN { printf "%.3f", rtt / 2.0 }')"
  tc qdisc replace dev lo root netem rate "${bandwidth}mbit" delay "${delay}ms" loss "${loss}%" || return 1
  need_cleanup=1
}

extract_metric() {
  local line="$1" key="$2"
  awk -v key="${key}" 'BEGIN{FS=key "="} NF>1{split($2,a,","); gsub(/[[:space:]]/,"",a[1]); print a[1]}' <<< "${line}"
}

median_values() {
  printf '%s\n' "$@" | sort -n | awk '{v[NR]=$1} END {if (NR%2) print v[(NR+1)/2]; else print (v[NR/2]+v[NR/2+1])/2}'
}

point_count=0
execution_count=0
communication_item_count=0
failure_count=0
run_point() {
  local group="$1" paper_location="$2" variant="$3" protocol="$4" security="$5"
  local okvs_paper="$6" okvs_backend="$7" log_n="$8" network="$9"
  local sweep="${10}" sweep_value="${11}" bandwidth="${12}" rtt="${13}" loss="${14}"
  local case_stub case_id csv trial log_file rc trial_failed sender_line receiver_line
  local sender_time receiver_time sender_comm receiver_comm protocol_time total_comm
  local sender_start receiver_start sender_protocol receiver_protocol
  local sender_security receiver_security sender_okvs receiver_okvs
  local median_time median_comm output_comm
  local -a time_values=() comm_values=()
  case_stub="${group}_${variant}_${okvs_paper}_n${log_n}_${network}_${sweep}_${sweep_value}"
  case_id="${case_stub//./p}"
  csv="${output_dir}/${group}.csv"
  point_count=$((point_count + 1))
  execution_count=$((execution_count + runs))

  if [[ "${dry_run}" -eq 1 ]]; then
    printf '%s | %s | %s | %s | security=%s | n=2^%s | %s | trials=%s\n' \
      "${group}" "${variant}" "${okvs_paper}/${okvs_backend}" "${protocol}" "${security}" "${log_n}" "${network}" "${runs}"
    return 0
  fi

  if grep -Fxq "${case_id}" "${completed_file}"; then
    echo "skip completed ${case_id}"
    return 0
  fi

  trial_failed=0
  for ((trial=1; trial<=runs; ++trial)); do
    log_file="${output_dir}/logs/${case_id}_trial${trial}.log"
    echo "run ${case_id} trial=${trial}/${runs}"
    : > "${log_file}"
    rc=1
    if apply_network "${bandwidth}" "${rtt}" "${loss}" "${network}"; then
      ONEMALPSU_PEQT_BATCH_ITEMS="${equality_batch_items}" \
      ONEMALPSU_ACTIVE_PEQT_BATCH_ITEMS="${equality_batch_items}" \
      ONEMALPSU_OTE_BATCH_ITEMS="${equality_batch_items}" \
      ONEMALPSU_SILENT_OTE_BATCH_ITEMS="${equality_batch_items}" \
      OMP_NUM_THREADS="${party_threads}" OPENBLAS_NUM_THREADS="${party_threads}" \
      MKL_NUM_THREADS="${party_threads}" ONEMALPSU_SENDER_CPU="${sender_cpu}" \
      ONEMALPSU_RECEIVER_CPU="${receiver_cpu}" \
      timeout --signal=TERM --kill-after=10s "${case_timeout}s" \
        "${runner}" --protocol="${protocol}" --security="${security}" \
        --okvs-backend="${okvs_backend}" \
        --ote-backend="${ote_backend}" "${log_n}" "${log_n}" "${party_threads}" \
        > "${log_file}" 2>&1
      rc=$?
    fi
    sender_line="$(grep -F '[sender]' "${log_file}" 2>/dev/null | grep -F ' finished' | tail -n 1 || true)"
    receiver_line="$(grep -F '[receiver]' "${log_file}" 2>/dev/null | grep -F ' finished' | tail -n 1 || true)"
    sender_start="$(grep -F 'onemalpsu role=sender' "${log_file}" 2>/dev/null | tail -n 1 || true)"
    receiver_start="$(grep -F 'onemalpsu role=receiver' "${log_file}" 2>/dev/null | tail -n 1 || true)"
    sender_time="$(extract_metric "${sender_line}" total_time_s)"
    receiver_time="$(extract_metric "${receiver_line}" total_time_s)"
    sender_comm="$(extract_metric "${sender_line}" total_comm_mb)"
    receiver_comm="$(extract_metric "${receiver_line}" total_comm_mb)"
    sender_protocol="$(extract_metric "${sender_start}" protocol)"
    receiver_protocol="$(extract_metric "${receiver_start}" protocol)"
    sender_security="$(extract_metric "${sender_start}" security_profile)"
    receiver_security="$(extract_metric "${receiver_start}" security_profile)"
    sender_okvs="$(extract_metric "${sender_start}" okvs_backend)"
    receiver_okvs="$(extract_metric "${receiver_start}" okvs_backend)"
    if [[ "${rc}" -eq 0 && "${sender_protocol}" == "${protocol}" && \
          "${receiver_protocol}" == "${protocol}" && \
          "${sender_security}" == "${security}" && \
          "${receiver_security}" == "${security}" && \
          "${sender_okvs}" == "${okvs_backend}" && \
          "${receiver_okvs}" == "${okvs_backend}" && \
          -n "${sender_time}" && -n "${receiver_time}" && \
          -n "${sender_comm}" && -n "${receiver_comm}" ]]; then
      protocol_time="$(awk -v a="${sender_time}" -v b="${receiver_time}" 'BEGIN{print (a>b)?a:b}')"
      total_comm="$(awk -v a="${sender_comm}" -v b="${receiver_comm}" 'BEGIN{print (a>b)?a:b}')"
      time_values+=("${protocol_time}")
      comm_values+=("${total_comm}")
    else
      trial_failed=1
      failure_count=$((failure_count + 1))
      if [[ "${sender_security}" != "${security}" || "${receiver_security}" != "${security}" ]]; then
        echo "security profile mismatch for ${case_id}: expected=${security}, sender=${sender_security:-missing}, receiver=${receiver_security:-missing}" >&2
      fi
    fi
    cleanup_qdisc
    if [[ "${rc}" -ne 0 || -z "${sender_time}" || -z "${receiver_time}" || -z "${sender_comm}" || -z "${receiver_comm}" ]]; then
      echo "failed ${case_id} trial=${trial}; see ${log_file}" >&2
      if [[ "${fail_fast}" -eq 1 ]]; then exit 1; fi
    fi
    sleep "${pause_seconds}"
  done

  if [[ "${trial_failed}" -ne 0 || "${#time_values[@]}" -ne "${runs}" ]]; then
    printf '%s\t%s\n' "$(date --iso-8601=seconds)" "${case_id}" >> "${output_dir}/failures.log"
    return 0
  fi
  median_time="$(median_values "${time_values[@]}")"
  median_comm="$(median_values "${comm_values[@]}")"
  output_comm="${median_comm}"
  if [[ "${group}" == "figure15" || "${network}" != "lan" ]]; then output_comm=""; fi
  printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
    "${variant}" "${protocol}" "${security}" "${okvs_paper}" "${log_n}" \
    "${network}" "${sweep}" "${sweep_value}" "${bandwidth}" "${rtt}" "${loss}" \
    "${median_time}" "${output_comm}" >> "${csv}"
  printf '%s\n' "${case_id}" >> "${completed_file}"
  echo "recorded ${case_id}: median_time_s=${median_time} median_comm_mb=${output_comm:-not-required}"
}

run_table_profiles() {
  local group="$1" paper="$2" variant="$3" protocol="$4" security="$5" okvs_paper="$6" okvs_backend="$7"
  shift 7
  local -a sizes=("$@")
  local n profile bw rtt loss
  communication_item_count=$((communication_item_count + ${#sizes[@]}))
  for n in "${sizes[@]}"; do
    for profile in "${profiles[@]}"; do
      case "${profile}" in
        lan) bw=0; rtt=0; loss=0 ;;
        wan200) bw=200; rtt=20; loss=0 ;;
        wan100) bw=100; rtt=20; loss=0 ;;
      esac
      run_point "${group}" "${paper}" "${variant}" "${protocol}" "${security}" \
        "${okvs_paper}" "${okvs_backend}" "${n}" "${profile}" profile "${profile}" "${bw}" "${rtt}" "${loss}"
    done
  done
}

if group_selected table2; then
  for mapping in 'Figure13:psu' 'Figure14:psu_eqote'; do
    IFS=: read -r variant protocol <<< "${mapping}"
    run_table_profiles table2 Table2 "${variant}" "${protocol}" malicious-sender RR22 baxos "${table_sizes[@]}"
    run_table_profiles table2 Table2 "${variant}" "${protocol}" malicious-sender BPSY23 bandokvs "${table_sizes[@]}"
  done
fi
if group_selected table3; then
  run_table_profiles table3 Table3 Figure19 sh_psu semi-honest RR22 baxos "${table_sizes[@]}"
  run_table_profiles table3 Table3 Figure19 sh_psu semi-honest BPSY23 bandokvs "${table_sizes[@]}"
fi
if group_selected figure15; then
  for mapping in 'malicious-sender:Figure13:psu' 'malicious-sender:Figure14:psu_eqote' 'semi-honest:Figure19:sh_psu'; do
    IFS=: read -r security variant protocol <<< "${mapping}"
    for value in 10 20 40 80 160 320; do
      run_point figure15 Figure15 "${variant}" "${protocol}" "${security}" RR22 baxos 20 wan rtt "${value}" 200 "${value}" 0
    done
    for value in 50 100 150 200 250 300; do
      run_point figure15 Figure15 "${variant}" "${protocol}" "${security}" RR22 baxos 20 wan bandwidth "${value}" "${value}" 20 0
    done
    for value in 0.25 0.5 0.75 1.0 1.25 1.5; do
      run_point figure15 Figure15 "${variant}" "${protocol}" "${security}" RR22 baxos 20 wan loss "${value}" 200 20 "${value}"
    done
  done
fi
if group_selected table4; then run_table_profiles table4 Table4 PSI-CA pso_cardinality semi-honest RR22 baxos "${extension_sizes[@]}"; fi
if group_selected table5; then run_table_profiles table5 Table5 PSI pso_intersection semi-honest RR22 baxos "${extension_sizes[@]}"; fi
if group_selected table6; then run_table_profiles table6 Table6 Card-sum pso_cardsum semi-honest RR22 baxos "${extension_sizes[@]}"; fi
if group_selected table7; then run_table_profiles table7 Table7 Card-secret-sharing pso_secret_share semi-honest RR22 baxos "${extension_sizes[@]}"; fi
if group_selected table8; then
  run_table_profiles table8 Table8 EMQRPMT mqrpmt malicious-sender RR22 baxos "${table_sizes[@]}"
  run_table_profiles table8 Table8 ESSMQRPMT ssmqrpmt malicious-sender RR22 baxos "${table_sizes[@]}"
fi

cleanup_qdisc
echo "time_points=${point_count} communication_items=${communication_item_count} executions=${execution_count} failures=${failure_count} output_dir=${output_dir}"
if [[ "${groups_csv}" == "all" && -z "${sizes_override}" && "${profiles_csv}" == "lan,wan200,wan100" ]]; then
  if [[ "${point_count}" -ne 210 ]]; then echo "internal matrix error: expected 210 time points" >&2; exit 1; fi
  if [[ "${execution_count}" -ne $((210 * runs)) ]]; then echo "internal matrix error: execution count mismatch" >&2; exit 1; fi
  if [[ "${communication_item_count}" -ne 52 ]]; then echo "internal matrix error: expected 52 communication items" >&2; exit 1; fi
fi
if [[ "${failure_count}" -ne 0 ]]; then exit 1; fi
