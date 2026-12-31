#!/vendor/bin/sh
# SM8250 (Kona 4+3+1) Linux 5.15 post-boot scheduling script.
# Works across both Snapdragon 865 (OnePlus 8T, prime max 2.841 GHz) and
# Snapdragon 870 (OPPO Find X3, prime max 3.187 GHz) by clamping frequencies
# against cpuinfo_max_freq / scaling_available_frequencies.
#
# Usage: init.kernel.post_boot-kona.sh [A|B|C|UAG] [RT_CLAMP 1024] [MIGRATE kona|strict]
# Profiles:
#   A   = restore Stage-0 baseline tunables (schedutil, sched_boost=1, cpu7 max=0)
#   B   = pure scheduling: schedutil + 5.15 WALT + sched_boost=0 + input_boost + VM/cpuset/core_ctl/uclamp
#   C   = B + switch policy0/4/7 to walt governor and tune policyX/walt/* (default)
#   UAG = B + switch policy0/4/7 to cpufreq_uag ("uag") governor for A/B testing
#
# Verify shell-owned writes. Init owns page-cluster, cpusets and uclamp.

PROFILE="${1:-C}"
RT_CLAMP="${2:-1024}"
MIGRATE="${3:-kona}"

if [ -x /vendor/bin/uname ]; then
  KREL="$(/vendor/bin/uname -r)"
else
  KREL="$(uname -r)"
fi

case "$KREL" in
  5.15.*) ;;
  *)
    echo "SKIP: kernel release $KREL is not 5.15"
    exit 0
    ;;
esac

report_error() {
  echo "$*"
  # logcat can wrap before adbd connects. Retain the first error per boot.
  if [ "$ERR" = 0 ] && [ -x /vendor/bin/setprop ]; then
    setprop vendor.post_boot.parsed.sm8250.error "${path:-unknown}"
    setprop vendor.post_boot.parsed.sm8250.detail "rc=${rc:-NA} want=${wantn:-NA} got=${gotn:-NA}"
  fi
  if [ -x /vendor/bin/log ]; then
    /vendor/bin/log -p e -t sm8250_sched "$*"
  fi
}

if [ "$RT_CLAMP" != 1024 ]; then
  report_error "ERR RT clamp is kernel-owned"
  exit 2
fi

OK=0
ERR=0
SKIP=0
FAILED=""

# Android mksh runs printf as a separate process. Keep one write per
# vote, even if a subsequent read observes an older frequency limit.
write_vote() {
  if [ -n "${KSH_VERSION:-}" ]; then
    print -r -- "$1"
  else
    printf '%s\n' "$1"
  fi
}

# Each control contains one line of whitespace-separated values. Do not
# expand patterns while splitting or lose the caller's glob setting.
normalize_vote() {
  case "$-" in
    *f*) set -- $1 ;;
    *) set -f; set -- $1; set +f ;;
  esac
  normalized="$*"
}

read_vote() {
  # Byte-at-a-time read loses all but the first byte of some proc sysctls.
  # mksh's file substitution reads the whole value without an external cat.
  if [ -n "${KSH_VERSION:-}" ]; then
    got=$(<"$1") || return 1
  else
    got=$(cat "$1") || return 1
  fi
  [ -n "$got" ] || return 1
  normalize_vote "$got"
  gotn="$normalized"
}

write_check() {
  path="$1"
  want="$2"
  rc=NA gotn=unreadable wantn="$want"
  if [ ! -e "$path" ]; then
    report_error "ERR MISSING $path want=$want"
    ERR=$((ERR + 1))
    FAILED="$FAILED\nmissing:$path"
    return 1
  fi
  write_vote "$want" 2>/dev/null > "$path"
  rc=$?
  normalize_vote "$want"
  wantn="$normalized"
  # A freq_qos update schedules policy work. Re-read without issuing a
  # second vote. Fail closed on denied writes and persistent mismatches.
  tries=0
  while :; do
    read_vote "$path" 2>/dev/null || break
    if [ "$rc" -eq 0 ] && [ "$gotn" = "$wantn" ]; then
      echo "OK  $path = $gotn"
      OK=$((OK + 1))
      return 0
    fi
    [ "$rc" -eq 0 ] && [ "$tries" -lt 5 ] || break
    tries=$((tries + 1))
    sleep 0.1
  done
  report_error "ERR $path write_rc=$rc want='$wantn' got='$gotn'"
  ERR=$((ERR + 1))
  FAILED="$FAILED\nmismatch:$path(want=$wantn,got=$gotn,rc=$rc)"
  return 1
}

write_optional_check() {
  path="$1"
  want="$2"
  if [ ! -e "$path" ]; then
    echo "SKIP $path (absent)"
    SKIP=$((SKIP + 1))
    return 0
  fi
  write_check "$path" "$want"
}

clamp_freq_to_policy() {
  # $1 = desired kHz, $2 = policy dir
  # Returns nearest supported OPP <= desired (clamped to [min, max]).
  want="$1"
  pdir="$2"
  pmin=$(cat "$pdir/cpuinfo_min_freq" 2>/dev/null)
  pmax=$(cat "$pdir/cpuinfo_max_freq" 2>/dev/null)
  if [ -n "$pmax" ] && [ "$want" -gt "$pmax" ] 2>/dev/null; then
    want="$pmax"
  fi
  if [ -n "$pmin" ] && [ "$want" -lt "$pmin" ] 2>/dev/null; then
    want="$pmin"
  fi
  avail="$(cat "$pdir/scaling_available_frequencies" 2>/dev/null) $(cat "$pdir/scaling_boost_frequencies" 2>/dev/null)"
  best=""
  for f in $avail; do
    [ "$f" -eq "$f" ] 2>/dev/null || continue
    if [ "$f" -eq "$want" ]; then
      echo "$f"
      return 0
    fi
    if [ "$f" -lt "$want" ]; then
      if [ -z "$best" ] || [ "$f" -gt "$best" ]; then
        best="$f"
      fi
    fi
  done
  if [ -n "$best" ]; then
    echo "$best"
  else
    echo "$want"
  fi
}

pick_opp_ge() {
  # $1 = minimum desired kHz, $2 = policy dir
  # Returns smallest supported OPP >= desired (clamped to cpuinfo_max_freq).
  want="$1"
  pdir="$2"
  pmax=$(cat "$pdir/cpuinfo_max_freq" 2>/dev/null)
  if [ -n "$pmax" ] && [ "$want" -gt "$pmax" ] 2>/dev/null; then
    want="$pmax"
  fi
  avail="$(cat "$pdir/scaling_available_frequencies" 2>/dev/null) $(cat "$pdir/scaling_boost_frequencies" 2>/dev/null)"
  best=""
  for f in $avail; do
    [ "$f" -eq "$f" ] 2>/dev/null || continue
    if [ "$f" -ge "$want" ]; then
      if [ -z "$best" ] || [ "$f" -lt "$best" ]; then
        best="$f"
      fi
    fi
  done
  if [ -n "$best" ]; then
    echo "$best"
  else
    echo "$want"
  fi
}

write_migrate_pair() {
  # Kernel handlers enforce up >= down and group_up >= group_down.
  # $1 up_path $2 up_val $3 down_path $4 down_val
  up_path="$1"; up_val="$2"; dn_path="$3"; dn_val="$4"
  cur_up=$(cat "$up_path" 2>/dev/null | tr '\t' ' ')
  set -- $dn_val; dn1=$1; dn2=${2:-$1}
  set -- $cur_up; cu1=${1:-0}; cu2=${2:-${1:-0}}
  if [ "$dn1" -gt "$cu1" ] || [ "$dn2" -gt "$cu2" ]; then
    write_check "$up_path" "$up_val"
    write_check "$dn_path" "$dn_val"
  else
    write_check "$dn_path" "$dn_val"
    write_check "$up_path" "$up_val"
  fi
}

wait_for_dir() {
  dir="$1"
  tries=0
  while [ ! -d "$dir" ] && [ "$tries" -lt 20 ]; do
    sleep 0.1 2>/dev/null || sleep 1
    tries=$((tries + 1))
  done
  [ -d "$dir" ]
}

apply_vm_block() {
  write_check /proc/sys/vm/compaction_proactiveness 0
  # The Oplus dynamic readahead driver owns device-mapper queues.
}

apply_cpuset_corectl() {
  # init creates the group before this service starts. Its tasks file is
  # write-only to this domain, so check the write and verify membership externally.
  for f in $(grep -lE '^(kswapd0|kcompactd0)$' /proc/[0-9]*/comm 2>/dev/null); do
    pid=${f#/proc/}
    pid=${pid%/comm}
    comm=$(cat "$f" 2>/dev/null)
    if echo "$pid" > /dev/cpuset/kswapd-like/tasks 2>/dev/null; then
      echo "OK  moved $comm pid=$pid -> /dev/cpuset/kswapd-like"
      OK=$((OK + 1))
    else
      echo "SKIP move $comm pid=$pid -> kswapd-like (denied)"
      SKIP=$((SKIP + 1))
    fi
  done
  # Kona clusters: silver = cpu0-3, gold = cpu4-6 (3 cpus), prime = cpu7 (1 cpu).
  # Always write max_cpus before min_cpus so raising min_cpus never fails EINVAL.
  write_optional_check /sys/devices/system/cpu/cpu0/core_ctl/enable 0
  write_check /sys/devices/system/cpu/cpu4/core_ctl/max_cpus 3
  write_check /sys/devices/system/cpu/cpu4/core_ctl/min_cpus 3
  write_optional_check /sys/devices/system/cpu/cpu4/core_ctl/busy_up_thres "60 60 60"
  write_optional_check /sys/devices/system/cpu/cpu4/core_ctl/busy_down_thres "30 30 30"
  write_optional_check /sys/devices/system/cpu/cpu4/core_ctl/offline_delay_ms 100
  write_optional_check /sys/devices/system/cpu/cpu4/core_ctl/task_thres 3
  write_check /sys/devices/system/cpu/cpu7/core_ctl/max_cpus 1
  write_check /sys/devices/system/cpu/cpu7/core_ctl/min_cpus 1
  write_optional_check /sys/devices/system/cpu/cpu7/core_ctl/enable 0
  write_optional_check /sys/devices/system/cpu/cpu7/core_ctl/busy_up_thres 60
  write_optional_check /sys/devices/system/cpu/cpu7/core_ctl/busy_down_thres 30
  write_optional_check /sys/devices/system/cpu/cpu7/core_ctl/offline_delay_ms 100
  write_optional_check /sys/devices/system/cpu/cpu7/core_ctl/task_thres 1
  write_optional_check /sys/devices/system/cpu/cpu7/core_ctl/nr_prev_assist_thresh 1
}

apply_walt_sched() {
  if [ "$MIGRATE" = "strict" ]; then
    write_migrate_pair /proc/sys/walt/sched_upmigrate "95 95" /proc/sys/walt/sched_downmigrate "85 85"
    write_migrate_pair /proc/sys/walt/sched_group_upmigrate 400 /proc/sys/walt/sched_group_downmigrate 380
  else
    write_migrate_pair /proc/sys/walt/sched_upmigrate "80 85" /proc/sys/walt/sched_downmigrate "65 70"
    write_migrate_pair /proc/sys/walt/sched_group_upmigrate 100 /proc/sys/walt/sched_group_downmigrate 85
    write_optional_check /proc/sys/walt/sched_early_downmigrate "1575 1462"
    write_optional_check /proc/sys/walt/sched_early_upmigrate "1280 1204"
  fi
  write_check /proc/sys/walt/sched_coloc_downmigrate_ns 400000000
  write_optional_check /proc/sys/walt/sched_walt_rotate_big_tasks 1
  write_optional_check /proc/sys/walt/sched_min_task_util_for_colocation 156
  write_optional_check /proc/sys/walt/sched_cluster_util_thres_pct 40
  write_optional_check /proc/sys/walt/sched_idle_enough 30
  write_optional_check /proc/sys/walt/sched_ed_boost 10
  write_optional_check /proc/sys/walt/walt_low_latency_task_threshold 325
  write_optional_check /proc/sys/walt/sched_conservative_pl 1
  write_optional_check /proc/sys/walt/sched_coloc_busy_hyst_cpu_ns "16000000 16000000 16000000 16000000 16000000 16000000 16000000 5000000"
  write_optional_check /proc/sys/walt/sched_coloc_busy_hysteresis_enable_cpus 240
  write_optional_check /proc/sys/walt/sched_coloc_busy_hyst_cpu_busy_pct "10 10 10 10 10 10 10 95"
  write_optional_check /proc/sys/walt/sched_util_busy_hyst_cpu_ns "5000000 5000000 5000000 5000000 5000000 5000000 5000000 2000000"
  write_optional_check /proc/sys/walt/sched_util_busy_hyst_cpu_util "15 15 15 15 15 15 15 15"
  # Critical: clear boot-time sched_boost so idle/standby tasks aren't forced big.
  write_check /proc/sys/walt/sched_boost 0
  # Input boost auto-expires via delayed_work after input_boost_ms (no wakelock).
  ib0=$(clamp_freq_to_policy 1344000 /sys/devices/system/cpu/cpufreq/policy0)
  ib4=$(clamp_freq_to_policy 1478400 /sys/devices/system/cpu/cpufreq/policy4)
  ib7=$(clamp_freq_to_policy 1516800 /sys/devices/system/cpu/cpufreq/policy7)
  write_check /proc/sys/walt/input_boost/input_boost_freq "$ib0 $ib0 $ib0 $ib0 $ib4 $ib4 $ib4 $ib7"
  write_check /proc/sys/walt/input_boost/input_boost_ms 150
  write_optional_check /proc/sys/walt/input_boost/sched_boost_on_input 0
}

detect_ddr_type() {
  # Runtime DDR detection shared across LPDDR4X (07) and LPDDR5 (08) SM8250 boards
  # (OnePlus 8T and Find X3 both ship both DDR types; never hardcode by model).
  dt_path="${SM8250_DDR_TYPE_PATH:-/proc/device-tree/memory/ddr_device_type}"
  ddr_dir="$1"
  if [ -r "$dt_path" ]; then
    hex=$(od -An -tx1 "$dt_path" 2>/dev/null)
    last=""
    for b in $hex; do
      last="$b"
    done
    case "$last" in
      07|7) echo "lpddr4x"; return 0 ;;
      08|8) echo "lpddr5"; return 0 ;;
    esac
  fi
  # Fallback to kernel DT-selected DDR ceiling (LPDDR4X=2092048, LPDDR5=2735968).
  ddr_max=$(cat "$ddr_dir/hw_max_freq" 2>/dev/null)
  if [ -n "$ddr_max" ] && [ "$ddr_max" -ge 2700000 ] 2>/dev/null; then
    echo "lpddr5"
  else
    echo "lpddr4x"
  fi
}

clamp_bus_freq() {
  want="$1"
  hdir="$2"
  hmin=$(cat "$hdir/hw_min_freq" 2>/dev/null)
  hmax=$(cat "$hdir/hw_max_freq" 2>/dev/null)
  if [ -n "$hmax" ] && [ "$want" -gt "$hmax" ] 2>/dev/null; then
    want="$hmax"
  fi
  if [ -n "$hmin" ] && [ "$want" -lt "$hmin" ] 2>/dev/null; then
    want="$hmin"
  fi
  echo "$want"
}

tune_bwmon_node() {
  bdir="$1"
  zones="$2"
  io_pct="$3"
  max_want="$4"
  hdir="$5"
  max_clamped=$(clamp_bus_freq "$max_want" "$hdir")
  write_optional_check "$bdir/mbps_zones" "$zones"
  # Write sample_ms before window_ms so sample_ms <= window_ms always holds.
  write_optional_check "$bdir/sample_ms" 4
  write_optional_check "$bdir/window_ms" 40
  write_optional_check "$bdir/io_percent" "$io_pct"
  write_optional_check "$bdir/hist_memory" 20
  write_optional_check "$bdir/hyst_length" 10
  write_optional_check "$bdir/down_thres" 30
  write_optional_check "$bdir/guard_band_mbps" 0
  write_optional_check "$bdir/up_scale" 250
  write_optional_check "$bdir/idle_mbps" 1600
  write_optional_check "$bdir/max_freq" "$max_clamped"
}

apply_bus_dcvs() {
  # On SM8250 5.15, qcom_dcvs.ko initializes boost_freq = hw_max_freq for boot
  # perf (dcvs.c:816). Tune bwmon/memlat voters with Kona parameters first, then
  # drop boost_freq to hw_min_freq only when an active voter is present.
  bus_root="${SM8250_BUS_DCVS_ROOT:-/sys/devices/system/cpu/bus_dcvs}"

  for sub in "$bus_root/LLCC"/*bwmon*; do
    [ -d "$sub" ] || continue
    tune_bwmon_node "$sub" "4577 7110 9155 12298 14236 15258" 50 932984 "$bus_root/LLCC"
  done

  ddr_type=$(detect_ddr_type "$bus_root/DDR")
  if [ "$ddr_type" = "lpddr5" ]; then
    ddr_zones="1720 2086 2929 3879 5931 6881 7980 10437"
  else
    ddr_zones="1720 2086 2929 3879 5161 5931 6881 7980"
  fi
  for sub in "$bus_root/DDR"/*bwmon*; do
    [ -d "$sub" ] || continue
    echo "INFO DDR bwmon ddr_type=$ddr_type zones='$ddr_zones'"
    tune_bwmon_node "$sub" "$ddr_zones" 80 1804000 "$bus_root/DDR"
  done

  if [ -d "$bus_root/memlat_settings" ]; then
    write_optional_check "$bus_root/memlat_settings/sample_ms" 8
  fi
  for sub in "$bus_root/L3"/*memlat*l3:gold; do
    [ -d "$sub" ] || continue
    write_optional_check "$sub/ipm_ceil" 4000
  done
  for sub in "$bus_root/L3"/*memlat*l3:prime; do
    [ -d "$sub" ] || continue
    write_optional_check "$sub/ipm_ceil" 20000
  done
  for sub in "$bus_root/DDRQOS"/*memlat*ddrqos:gold; do
    [ -d "$sub" ] || continue
    write_optional_check "$sub/ipm_ceil" 50
  done

  for d in DDR LLCC L3 DDRQOS; do
    dir="$bus_root/$d"
    if [ ! -d "$dir" ]; then
      echo "SKIP $dir (absent)"
      SKIP=$((SKIP + 1))
      continue
    fi
    has_voter=0
    for sub in "$dir"/*memlat* "$dir"/*bwmon* "$dir"/[0-9]*; do
      if [ -d "$sub" ]; then
        has_voter=1
        break
      fi
    done
    if [ "$has_voter" -eq 1 ] || [ "${SM8250_DCVS_BOOST_DROP:-0}" = "1" ]; then
      hw_min=$(cat "$dir/hw_min_freq" 2>/dev/null)
      [ -n "$hw_min" ] && write_optional_check "$dir/boost_freq" "$hw_min"
    else
      cur_boost=$(cat "$dir/boost_freq" 2>/dev/null)
      echo "SKIP $dir/boost_freq (no bwmon/memlat voter; keeping boost=$cur_boost)"
      SKIP=$((SKIP + 1))
    fi
  done
}

apply_walt_gov() {
  for p in 0 4 7; do
    write_check "/sys/devices/system/cpu/cpufreq/policy${p}/scaling_governor" walt
  done
  for p in 0 4 7; do
    pdir="/sys/devices/system/cpu/cpufreq/policy${p}"
    case "$p" in
      0) hs_want=1248000; rtg_want=1000000; tl="80" ;;
      4) hs_want=1574400; rtg_want=940800; tl="80" ;;
      7)
        hs_want=1632000
        rtg_want=0
        p7max=$(cat "$pdir/cpuinfo_max_freq" 2>/dev/null)
        if [ -n "$p7max" ] && [ "$p7max" -ge 2841600 ] 2>/dev/null; then
          tl="80 2841600:99"
        else
          tl="80"
        fi
        ;;
    esac
    hs=$(clamp_freq_to_policy "$hs_want" "$pdir")
    if [ "$rtg_want" -eq 0 ]; then
      rtg=0
    else
      rtg=$(clamp_freq_to_policy "$rtg_want" "$pdir")
    fi
    dir="$pdir/walt"
    if ! wait_for_dir "$dir"; then
      report_error "ERR missing $dir after governor=walt"
      ERR=$((ERR + 1))
      FAILED="$FAILED\nmissing:$dir"
      continue
    fi
    write_check "$dir/up_rate_limit_us" 0
    write_check "$dir/down_rate_limit_us" 2000
    write_check "$dir/pl" 1
    write_check "$dir/hispeed_freq" "$hs"
    write_optional_check "$dir/rtg_boost_freq" "$rtg"
    write_optional_check "$dir/target_loads" "$tl"
  done
  p0min=$(pick_opp_ge 576000 /sys/devices/system/cpu/cpufreq/policy0)
  write_check /sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq "$p0min"
}

apply_uag_gov() {
  for p in 0 4 7; do
    pdir="/sys/devices/system/cpu/cpufreq/policy${p}"
    avail=$(cat "$pdir/scaling_available_governors" 2>/dev/null)
    case " $avail " in
      *" uag "*) ;;
      *)
        report_error "ERR governor 'uag' not available in $pdir (avail='$avail')"
        ERR=$((ERR + 1))
        FAILED="$FAILED\nmissing_gov:uag:$p"
        return 1
        ;;
    esac
  done
  for p in 0 4 7; do
    write_check "/sys/devices/system/cpu/cpufreq/policy${p}/scaling_governor" uag
  done
  for p in 0 4 7; do
    pdir="/sys/devices/system/cpu/cpufreq/policy${p}"
    case "$p" in
      0) hs_want=1248000; tl="80" ;;
      4) hs_want=1574400; tl="80" ;;
      7)
        hs_want=1632000
        p7max=$(cat "$pdir/cpuinfo_max_freq" 2>/dev/null)
        if [ -n "$p7max" ] && [ "$p7max" -ge 2841600 ] 2>/dev/null; then
          tl="80 2841600:99"
        else
          tl="80"
        fi
        ;;
    esac
    hs=$(clamp_freq_to_policy "$hs_want" "$pdir")
    dir="$pdir/uag"
    if ! wait_for_dir "$dir"; then
      report_error "ERR missing $dir after governor=uag"
      ERR=$((ERR + 1))
      FAILED="$FAILED\nmissing:$dir"
      continue
    fi
    write_check "$dir/up_rate_limit_us" 0
    write_check "$dir/down_rate_limit_us" 0
    write_check "$dir/hispeed_load" 85
    write_check "$dir/hispeed_freq" "$hs"
    write_optional_check "$dir/target_loads" "$tl"
    write_optional_check "$dir/cobuck_enable" 0
  done
  p0min=$(pick_opp_ge 576000 /sys/devices/system/cpu/cpufreq/policy0)
  write_check /sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq "$p0min"
}

restore_baseline() {
  write_check /proc/sys/vm/compaction_proactiveness 20
  write_check /sys/devices/system/cpu/cpu4/core_ctl/min_cpus 2
  write_check /sys/devices/system/cpu/cpu4/core_ctl/max_cpus 2
  write_check /sys/devices/system/cpu/cpu7/core_ctl/min_cpus 0
  write_check /sys/devices/system/cpu/cpu7/core_ctl/max_cpus 0
  write_migrate_pair /proc/sys/walt/sched_upmigrate "95 95" /proc/sys/walt/sched_downmigrate "85 85"
  write_migrate_pair /proc/sys/walt/sched_group_upmigrate 400 /proc/sys/walt/sched_group_downmigrate 380
  write_check /proc/sys/walt/sched_coloc_downmigrate_ns 0
  write_optional_check /proc/sys/walt/sched_conservative_pl 0
  write_check /proc/sys/walt/sched_boost 1
  write_check /proc/sys/walt/input_boost/input_boost_freq "0 0 0 0 0 0 0 0"
  write_check /proc/sys/walt/input_boost/input_boost_ms 40
  for p in 0 4 7; do
    write_check "/sys/devices/system/cpu/cpufreq/policy${p}/scaling_governor" schedutil
  done
  if [ -d /dev/cpuset/kswapd-like ]; then
    for p in /proc/[0-9]*; do
      [ -r "$p/comm" ] || continue
      comm=$(cat "$p/comm" 2>/dev/null)
      case "$comm" in
        kswapd0|kcompactd0) echo "${p#/proc/}" > /dev/cpuset/tasks 2>/dev/null ;;
      esac
    done
    rmdir /dev/cpuset/kswapd-like 2>/dev/null
  fi
}

echo "=== SM8250 5.15 post_boot profile=$PROFILE rt_clamp=$RT_CLAMP migrate=$MIGRATE kernel=$KREL $(date -Is 2>/dev/null || date) ==="
case "$PROFILE" in
  A)
    restore_baseline
    ;;
  B)
    apply_vm_block
    apply_cpuset_corectl
    apply_walt_sched
    for p in 0 4 7; do
      write_check "/sys/devices/system/cpu/cpufreq/policy${p}/scaling_governor" schedutil
      write_optional_check "/sys/devices/system/cpu/cpufreq/policy${p}/schedutil/rate_limit_us" 1000
    done
    apply_bus_dcvs
    ;;
  C)
    apply_vm_block
    apply_cpuset_corectl
    apply_walt_sched
    apply_walt_gov
    apply_bus_dcvs
    ;;
  UAG)
    apply_vm_block
    apply_cpuset_corectl
    apply_walt_sched
    apply_uag_gov
    apply_bus_dcvs
    ;;
  *)
    report_error "ERR unknown profile $PROFILE (expected A|B|C|UAG)"
    exit 2
    ;;
esac

echo "SUMMARY profile=$PROFILE rt_clamp=$RT_CLAMP migrate=$MIGRATE ok=$OK skip=$SKIP err=$ERR"
if [ "$ERR" -ne 0 ]; then
  echo "FAILED:$FAILED"
  exit 1
fi
exit 0
