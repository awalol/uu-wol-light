# UU WOL

为**内存和存储空间有限的路由器**提供轻量的 UU 远程网络唤醒功能。
原生程序约 **240 KiB**，MIPS Linux 测试中的运行 RSS 约 **308–312 KiB**，静态链接，无需额外运行库。

建议如果资源充足，还是使用官方的版本

## 功能

- 支持 UU App 搜索、绑定和远程唤醒。
- 自动读取 DHCP 租约和 ARP 记录，也可保存固定设备。
- LuCI 配置、运行状态、日志和手动唤醒。
- 开机启动、断线重连、procd 异常退出保活。

## 安装

支持 **OpenWrt 24 / ImmortalWrt 24**，当前提供以下 MIPS 安装包：

| 架构 | 安装包 |
|---|---|
| 小端 `mipsel_24kc` | [单 IPK](dist/openwrt24/uu-wol_0.2.0-4_mipsel_24kc.ipk) |
| 大端 `mips_24kc` | [单 IPK](dist/openwrt24/uu-wol_0.2.0-4_mips_24kc.ipk) |

```sh
opkg install /tmp/uu-wol_0.2.0-4_mipsel_24kc.ipk
```

安装后进入 **LuCI → 服务 → UU 远程唤醒**，启用服务并选择 LAN 网桥。手机连接同一局域网，在 UU App 中搜索和绑定。

也可在 LuCI 的“上传软件包”中直接上传这一个 `.ipk`。不要上传完整 `.tar.gz`。

从旧版两个包升级时，新包会接管 LuCI 文件并保留配置、SN。升级完成后可运行 `opkg remove luci-app-uu-wol` 清理旧包登记；页面由新包提供，不会被删除。完整部署压缩包里的 `install.sh` 会自动完成此清理。

## 使用说明

- 已绑定的路由器请保留原 SN；安装时会尝试迁移已有配置。
- 设备不必全部手动添加。当前 LuCI 表格只显示手动保存的设备，自动发现的设备会上报给 UU 云端。
- 建议保存需要唤醒的电脑，避免关机后 DHCP／ARP 记录消失。
- 目标电脑需要启用 WOL，路由器时间需要正确。

```sh
/etc/init.d/uu-wol restart       # 重启服务
/usr/libexec/uu-wol-helper status # 查看状态
logread -e uu-wol                # 查看日志
```
