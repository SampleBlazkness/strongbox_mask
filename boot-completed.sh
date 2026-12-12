#!/system/bin/sh
# StrongBox Mask v6 - boot completed.
#
# Stop the NXP strongbox HAL so ServiceManager no longer lists it. This MUST
# happen after the boot, never earlier: keystore2 calls earlyBootEnded() per
# security level while vold prepares user storage, and an early dead HAL leaves
# CE storage unmounted, at which point every app fails to start.
#
# Delay defaults to 120 s and can be overridden in /data/adb/strongbox_mask/delay.

STATE=/data/adb/strongbox_mask
LOG=$STATE/mask.log
log() { echo "[$(date '+%F %T')] $*" >>"$LOG"; }

[ -e "$STATE/skip_hal" ] && { log "hal: skipped by flag"; exit 0; }

DELAY=$(cat "$STATE/delay" 2>/dev/null)
case "$DELAY" in
    ''|*[!0-9]*) DELAY=120 ;;
esac

log "hal: waiting ${DELAY}s before stopping vendor.keymint-strongbox"
sleep "$DELAY"

i=0
while [ "$i" -lt 5 ]; do
    svc=$(getprop init.svc.vendor.keymint-strongbox)
    if [ "$svc" != "running" ]; then
        log "hal: already $svc"
        break
    fi
    stop vendor.keymint-strongbox 2>>"$LOG"
    sleep 2
    i=$((i + 1))
done

log "hal: final state $(getprop init.svc.vendor.keymint-strongbox)"
