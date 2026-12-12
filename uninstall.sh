#!/system/bin/sh
# StrongBox Mask v6 - uninstall.
#
# Puts the OMK mask back to false and drops the permissions bind. The bind is
# per-boot anyway, but unmounting here means the next "stop HAL" is not needed
# once the module is gone, without waiting for a reboot.

DST=/odm/etc/permissions/android.hardware.hardware_keystore.jc-strongbox-keymint.nxp.xml
umount "$DST" 2>/dev/null

CFG=/data/misc/keystore/omk/config.toml
if [ -f "$CFG" ]; then
    sed -i 's/^mask_strongbox_feature[[:space:]]*=.*/mask_strongbox_feature = false/' "$CFG" 2>/dev/null
    chown keystore:keystore "$CFG" 2>/dev/null
    chmod 0660 "$CFG" 2>/dev/null
fi

exit 0
