#!/system/bin/sh
# KernelSU installer hook: pick the .ko that matches the running kernel.

KREL=$(uname -r)
AND=$(printf '%s' "$KREL" | sed -n 's/.*-android\([0-9][0-9]*\)-.*/\1/p')
VER=$(printf '%s' "$KREL" | sed -n 's/^\([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')

KMI=
[ -n "$AND" ] && [ -n "$VER" ] && KMI="android${AND}-${VER}"
SRC="$MODPATH/kmi/$KMI/strongbox_mask_kmod.ko"

if [ -z "$KMI" ] || [ ! -f "$SRC" ]; then
    ui_print "! kernel: $KREL"
    ui_print "! supported KMI: $(ls "$MODPATH/kmi" 2>/dev/null | tr '\n' ' ')"
    abort "! no kernel module matches this kernel, installation aborted"
fi

ui_print "- kernel $KREL -> $KMI"
cp -f "$SRC" "$MODPATH/strongbox_mask_kmod.ko" || abort "! cannot copy the kernel module"
rm -rf "$MODPATH/kmi"

for f in post-fs-data.sh service.sh boot-completed.sh uninstall.sh; do
    [ -f "$MODPATH/$f" ] && chmod 0755 "$MODPATH/$f"
done
chmod 0644 "$MODPATH/strongbox_mask_kmod.ko" 2>/dev/null
