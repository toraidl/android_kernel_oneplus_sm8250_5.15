#!/vendor/bin/sh
# SM8250 (Kona) Linux 6.18 mainline post-boot scheduling script.
# Mainline 6.18 uses EEVDF + EAS + schedutil (rate_limit_us ONLY).
# No WALT sysctls, no core_ctl, and optional devfreq/bwmon only.

if [ -x /vendor/bin/uname ]; then
  KREL="$(/vendor/bin/uname -r)"
else
  KREL="$(uname -r)"
fi

case "$KREL" in
  6.18.*) ;;
  *)
    echo "SKIP: kernel release $KREL is not 6.18"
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

OK=0
ERR=0
SKIP=0
FAILED=""

norm() {
  printf '%s' "$1" | tr '\t\r\n' '   ' | tr -s ' ' | sed 's/^ //; s/ $//'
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
  printf '%s\n' "$want" > "$path" 2>/dev/null
  rc=$?
  wantn=$(norm "$want")
  # A freq_qos update schedules policy work. Re-read without issuing a
  # second vote. Fail closed on denied writes and persistent mismatches.
  tries=0
  while :; do
    got=$(cat "$path" 2>/dev/null) || break
    gotn=$(norm "$got")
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

apply_vm_block() {
  write_optional_check /proc/sys/vm/compaction_proactiveness 0
  # The Oplus dynamic readahead driver owns device-mapper queues.
}

apply_cpuset() {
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
}

apply_schedutil() {
  for p in 0 4 7; do
    pdir="/sys/devices/system/cpu/cpufreq/policy${p}"
    if [ ! -d "$pdir" ]; then
      echo "SKIP $pdir (absent)"
      SKIP=$((SKIP + 1))
      continue
    fi
    write_check "$pdir/scaling_governor" schedutil
    # Mainline 6.18 schedutil exposes only rate_limit_us; 500 us keeps 120Hz ramp responsive.
    write_optional_check "$pdir/schedutil/rate_limit_us" 500
  done
}

apply_optional_devfreq() {
  # Shorten mainline Adreno GPU devfreq polling interval from 50 ms to 10 ms (~1.2 frames at 120Hz).
  # Match both 3d00000.qcom,kgsl-3d0 (SM8250 DT node name) and 3d00000.gpu.
  for gpu_poll in /sys/class/devfreq/3d00000.*/polling_interval; do
    [ -e "$gpu_poll" ] || continue
    write_optional_check "$gpu_poll" 10
  done
  found=0
  for d in /sys/class/devfreq/*; do
    [ -d "$d" ] || continue
    found=1
    case "${d##*/}" in
      *bwmon*|*ddr*|*llcc*)
        if [ -e "$d/governor" ]; then
          echo "INFO devfreq ${d##*/} gov=$(cat "$d/governor" 2>/dev/null)"
        fi
        ;;
    esac
  done
  if [ "$found" -eq 0 ]; then
    echo "SKIP /sys/class/devfreq (none present)"
    SKIP=$((SKIP + 1))
  fi
}

echo "=== SM8250 6.18 post_boot kernel=$KREL $(date -Is 2>/dev/null || date) ==="
apply_vm_block
apply_cpuset
apply_schedutil
apply_optional_devfreq

echo "SUMMARY kernel=$KREL ok=$OK skip=$SKIP err=$ERR"
if [ "$ERR" -ne 0 ]; then
  echo "FAILED:$FAILED"
  exit 1
fi
exit 0
