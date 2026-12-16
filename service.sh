#!/system/bin/sh
# StrongBox Mask v6 - late_start stage.
#
# Only verification here: post-fs-data already did the work. If OMK rewrote its
# config while starting (or if the bind somehow vanished), repair it once and
# log the fact. Never touches the HAL - that happens in boot-completed.sh.

MODDIR=${0%/*}
STATE=/data/adb/strongbox_mask
STAGE=/data/misc/strongbox_mask
LOG=$STATE/mask.log
log() { echo "[$(date '+%F %T')] $*" >>"$LOG"; }

FLAGS=$STATE

# Give system_server/keystore2 time to finish their own VINTF scan before the
# path disappears; late_start alone can still overlap with it.
sleep 15

# ---------------------------------------------------------------- kernel
# Loaded here rather than in post-fs-data: hiding the VINTF manifest from
# init/system_server/keystore2 while they are still starting makes their own
# probes fail and the device bootloops. By late_start the boot no longer
# depends on that file, and the hide applies to the detector apps.
KO="$MODDIR/strongbox_mask_kmod.ko"
if [ -e "$FLAGS/skip_kmod" ]; then
    log "kmod: skipped by flag"
elif [ -f "$KO" ]; then
    HP=$(cat "$STATE/hide_paths" 2>/dev/null)
    [ -n "$HP" ] || HP=/odm/etc/vintf/manifest/android.hardware.security.keymint-service.strongbox.xml
    MP=$(cat "$STATE/mount_hide_paths" 2>/dev/null)
    [ -n "$MP" ] || MP=/odm/etc/permissions/android.hardware.hardware_keystore.jc-strongbox-keymint.nxp.xml,/odm/etc/vintf/manifest/android.hardware.security.keymint-service.strongbox.xml
    if [ -x /data/adb/ksud ]; then
        /data/adb/ksud insmod "$KO" hide_paths="$HP" mount_hide_paths="$MP" >>"$LOG" 2>&1
    else
        insmod "$KO" hide_paths="$HP" mount_hide_paths="$MP" >>"$LOG" 2>&1
    fi
    log "kmod: insmod rc=$? paths=$HP mounts=$MP"
fi

sleep 5

DST=/odm/etc/permissions/android.hardware.hardware_keystore.jc-strongbox-keymint.nxp.xml
if [ -f "$DST" ]; then
    if grep -q "android.hardware.strongbox_keystore" "$DST" 2>/dev/null; then
        log "service: pm bind lost, re-applying"
        SRC=$STAGE/permissions.xml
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
