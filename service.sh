#!/system/bin/sh
# StrongBox Mask v6 - late_start stage.
#
# Only verification here: post-fs-data already did the work. If OMK rewrote its
# config while starting (or if the bind somehow vanished), repair it once and
# log the fact. Never touches the HAL - that happens in boot-completed.sh.

MODDIR=${0%/*}
STATE=/data/adb/strongbox_mask
LOG=$STATE/mask.log
log() { echo "[$(date '+%F %T')] $*" >>"$LOG"; }

sleep 5

DST=/odm/etc/permissions/android.hardware.hardware_keystore.jc-strongbox-keymint.nxp.xml
if [ -f "$DST" ]; then
    if grep -q "android.hardware.strongbox_keystore" "$DST" 2>/dev/null; then
        log "service: pm bind lost, re-applying"
        SRC=$STATE/permissions.xml
        want=$(ls -Z "$DST" 2>/dev/null | awk '{print $1}')
        [ -n "$want" ] && chcon "$want" "$SRC" 2>>"$LOG"
        mount --bind "$SRC" "$DST" 2>>"$LOG"
    else
        log "service: pm bind present"
    fi
fi

CFG=/data/misc/keystore/omk/config.toml
KM=/data/adb/modules/oh_my_keymint/libs/arm64-v8a/keymint
if [ -e "$STATE/skip_omk" ] || [ -e "$STATE/skip_all" ]; then
    log "service: omk skipped by flag"
elif [ -f "$CFG" ]; then
    cur=$(grep -m1 '^mask_strongbox_feature' "$CFG")
    case "$cur" in
        *true*) log "service: omk mask already on" ;;
        *) log "service: omk mask was '$cur'" ;;
    esac
    # The config value alone is only read when KeyMint restarts, so drive the
    # documented CLI switch instead; it saves and reloads in one step.
    if [ -x "$KM" ]; then
        out=$("$KM" --webui-set-strongbox-feature-mask 1 2>&1 | tail -n 1)
        log "service: omk cli: $out"
    else
        log "service: omk cli missing, falling back to config write"
        lab=$(ls -Z "$CFG" 2>/dev/null | awk '{print $1}')
        sed -i 's/^mask_strongbox_feature[[:space:]]*=.*/mask_strongbox_feature = true/' "$CFG" 2>>"$LOG"
        [ -n "$lab" ] && chcon "$lab" "$CFG" 2>/dev/null
    fi
fi
