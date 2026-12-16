# StrongBox Mask v6

让整台设备的 StrongBox 变成“不存在”。四项判据同时为 false，Duck 的
`inspectStrongBoxBinder` 才会判 PASS。

| 判据 | 做法 | 生效范围 |
|---|---|---|
| PackageManager `hasSystemFeature(strongbox_keystore)` | post-fs-data 阶段把净化后的权限 XML bind 到 `/odm/etc/permissions/android.hardware.hardware_keystore.jc-strongbox-keymint.nxp.xml` | 整机 |
| VINTF | **不由本模块负责**：需要 PathMask 把 `/odm/etc/vintf/manifest/android.hardware.security.keymint-service.strongbox.xml` 加进黑名单 | 检测器进程 |
| ServiceManager | boot 完成后延迟 120 s `stop vendor.keymint-strongbox` | 整机 |
| Keystore2 `getSecurityLevel(STRONGBOX)` | 把 OMK 的 `mask_strongbox_feature` 置 true，返回 `-68` | 整机 |

## 依赖

- KernelSU（模块脚本依赖 KSU 的 `post-fs-data.sh` / `service.sh` / `boot-completed.sh` 生命周期）
- OhMyKeymint：`/data/misc/keystore/omk/config.toml` 必须存在，否则 Keystore2 那一项不会变
- PathMask：VINTF 那一项靠它，模块本身不碰 `/odm/etc/vintf`

## 安装

```
ksud module install strongbox_mask-v6.zip
```

装完重启。`/data/adb/strongbox_mask/mask.log` 里应能看到：

```
pm: bind ... (u:object_r:vendor_configs_file:s0)
pm: verify clean
omk: mask_strongbox_feature = false -> mask_strongbox_feature = true
hal: waiting 120s before stopping vendor.keymint-strongbox
hal: final state stopped
```

## 验证

```
CLASSPATH=/data/local/tmp/p7.jar app_process /system/bin Probe7 10361
```

期望：

```
[PM] hasSystemFeature(android.hardware.strongbox_keystore)=false
[VINTF] declaring=[] unreadable=[]
[SVC] service=false
[KS2] level 2 -> errorCode=-68
```

四项之外还要确认 CE 存储没炸：`ls /data/user/0` 有内容、应用能正常启动。

## 挂载隐藏（v6.4）
两项都靠 `strongbox_mask_kmod` 完成，不依赖任何 zygisk 框架的命名空间清理：

| 参数 | 作用 |
|---|---|
| `hide_paths` | 对列出的绝对路径，open()/stat() 一律返回 ENOENT（VINTF 清单） |
| `mount_hide_paths` | 对列出的挂载点，从 `/proc/*/mountinfo` 和 `/proc/*/mounts` 的输出里整行删掉（kretprobe `show_mountinfo` / `show_vfsmnt`，返回时把 `seq_file->count` 回滚） |

`service.sh` 默认传：

```
hide_paths       = /odm/etc/vintf/manifest/android.hardware.security.keymint-service.strongbox.xml
mount_hide_paths = /odm/etc/permissions/android.hardware.hardware_keystore.jc-strongbox-keymint.nxp.xml,
                   /odm/etc/vintf/manifest/android.hardware.security.keymint-service.strongbox.xml
```

可在 `/data/adb/strongbox_mask/mount_hide_paths` 写自定义列表覆盖。

另外，被 bind 的两个暂存文件移到 `/data/misc/strongbox_mask/`（日志/ko/flag 仍在
`/data/adb/strongbox_mask/`）。bind 挂载的 `root` 字段是源文件相对源文件系统根目录的路径，
放在 `/data/adb` 下会让每行 mountinfo 都带 `/adb/...` —— 这本身就是泄露的根目录路径。

## 分阶段开关（排障用）

在 `/data/adb/strongbox_mask/` 下放这些空文件即可关掉对应步骤，重启生效：

| 文件 | 作用 |
|---|---|
| `skip_pm` | 不做权限 XML 的 bind，PM feature 保持 true |
| `skip_omk` | 不动 OMK 配置，Keystore2 那一项保持 true |
| `skip_hal` | 不停 strongbox HAL，ServiceManager 那一项保持 true |
| `skip_all` | 上面三项全跳过 |

## 风险与回滚

- StrongBox 在整机层面不可用，密钥认证退到 TEE
- HAL 只能在 boot 完成后停；boot-completed 里延迟 120 s，可用
  `/data/adb/strongbox_mask/delay` 覆盖（单位秒）。**不要改成很小的值**
- 卸载模块会在 `uninstall.sh` 里把 `mask_strongbox_feature` 改回 false 并解除 bind；
  bind 本身也是每次开机重建的，重启即恢复原样
- bind 之前会 `chcon` 并回读校验 SELinux 标签，不一致就跳过 bind 并写日志，
  不会强行挂载
