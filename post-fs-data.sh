#!/system/bin/sh
# StrongBox Mask v6 - post-fs-data stage.
#
# Two things happen here, both before system_server starts:
#   1. bind a sanitised permissions XML over the NXP strongbox feature file,
#      so PackageManager never advertises android.hardware.strongbox_keystore;
#   2. force the OMK strongbox mask on, so Keystore2 answers -68 later.
#
# Everything is logged to /data/adb/strongbox_mask/mask.log and nothing aborts
# the boot: a failed step only means that particular check stays "true".

MODDIR=${0%/*}
STATE=/data/adb/strongbox_mask      # log / ko / flags
STAGE=/data/misc/strongbox_mask     # files that get bind-mounted
LOG=$STATE/mask.log
mkdir -p "$STATE" "$STAGE" 2>/dev/null
# the staged copies used to live under /data/adb; a bind mount's root field
# would show /adb/... to every reader of /proc/*/mountinfo
rm -f "$STATE/permissions.xml" "$STATE/vintf-empty.xml" 2>/dev/null

log() { echo "[$(date '+%F %T')] $*" >>"$LOG"; }

SRC=$STAGE/permissions.xml
DST=/odm/etc/permissions/android.hardware.hardware_keystore.jc-strongbox-keymint.nxp.xml

FLAGS=$STATE
[ -e "$FLAGS/skip_all" ] && { log "skip_all present, nothing to do"; exit 0; }

# ------------------------------------------------------------------- kernel
# A script-side bind mount only lands in init's mount namespace; detector apps
# run in their own namespace and still read the original file, so the path has
# to disappear in the kernel. strongbox_mask_kmod answers ENOENT for the paths
# listed in hide_paths.
# The kernel module is loaded from service.sh (late_start). Loading it here
# makes init, system_server and keystore2 hit ENOENT on the VINTF manifest
# during their own startup probes and the boot never completes.


# ---------------------------------------------------------------- permissions
if [ -e "$FLAGS/skip_pm" ]; then
    log "pm: skipped by flag"
else
cat "$MODDIR/files/permissions.xml" >"$SRC" 2>>"$LOG"
chmod 0644 "$SRC" 2>/dev/null
chown root:root "$SRC" 2>/dev/null

if [ ! -f "$DST" ]; then
    log "pm: $DST missing, skip"
else
    want=$(ls -Z "$DST" 2>/dev/null | awk '{print $1}')
    if [ -z "$want" ]; then
        log "pm: cannot read label of $DST, skip"
    else
        chcon "$want" "$SRC" 2>>"$LOG"
        got=$(ls -Z "$SRC" 2>/dev/null | awk '{print $1}')
        if [ "$got" != "$want" ]; then
            log "pm: label mismatch want=$want got=$got, skip bind"
        else
            mount --bind "$SRC" "$DST" 2>>"$LOG" && log "pm: bind $SRC -> $DST ($want)"
            if grep -q "android.hardware.strongbox_keystore" "$DST" 2>/dev/null; then
                log "pm: WARN feature still readable in $DST"
            else
                log "pm: verify clean"
            fi
        fi
    fi
fi

fi

# ------------------------------------------------------------------- VINTF
# The ODM manifest fragment declares android.hardware.security.keymint's
# StrongBox instance. PM, ServiceManager and Keystore2 already answer "no",
# so leaving this file readable is what makes Duck report a contradiction.
# Binding an empty device manifest over it removes the declaration while the
# TEE fragment stays untouched. Device-wide, no per-app namespace.
VSRC=$STAGE/vintf-empty.xml
VDST=/odm/etc/vintf/manifest/android.hardware.security.keymint-service.strongbox.xml
if [ -e "$FLAGS/skip_vintf" ]; then
    log "vintf: skipped by flag"
elif [ ! -f "$VDST" ]; then
    log "vintf: $VDST missing, skip"
else
    printf '<manifest version="1.0" type="device"/>' >"$VSRC" 2>>"$LOG"
    chmod 0644 "$VSRC" 2>/dev/null
    chown root:root "$VSRC" 2>/dev/null
    want=$(ls -Z "$VDST" 2>/dev/null | awk '{print $1}')
    if [ -z "$want" ]; then
        log "vintf: cannot read label, skip"
    else
        chcon "$want" "$VSRC" 2>>"$LOG"
        got=$(ls -Z "$VSRC" 2>/dev/null | awk '{print $1}')
        if [ "$got" != "$want" ]; then
            log "vintf: label mismatch want=$want got=$got, skip bind"
        else
            mount --bind "$VSRC" "$VDST" 2>>"$LOG" && log "vintf: bind empty manifest -> $VDST"
        fi
    fi
fi

# ---------------------------------------------------------------------- OMK
CFG=/data/misc/keystore/omk/config.toml
if [ -e "$FLAGS/skip_omk" ]; then
    log "omk: skipped by flag"
elif [ -f "$CFG" ]; then
    lab=$(ls -Z "$CFG" 2>/dev/null | awk '{print $1}')
    old=$(grep -m1 '^mask_strongbox_feature' "$CFG")
    if [ -n "$old" ]; then
        sed -i 's/^mask_strongbox_feature[[:space:]]*=.*/mask_strongbox_feature = true/' "$CFG" 2>>"$LOG"
    else
        echo 'mask_strongbox_feature = true' >>"$CFG"
    fi
    chown keystore:keystore "$CFG" 2>/dev/null
    chmod 0660 "$CFG" 2>/dev/null
    [ -n "$lab" ] && chcon "$lab" "$CFG" 2>/dev/null
    log "omk: $old -> $(grep -m1 '^mask_strongbox_feature' "$CFG")"
else
    log "omk: $CFG missing, nothing to mask"
fi
