# 本地构建与验证工具

这里只保留项目脚本。Zig、BearSSL、Ghidra、QEMU、OpenWrt 测试镜像和原插件样本不提交到仓库；清理时会删除下载及解压副本。发布文件在 `dist/`，不会被清理。

## 恢复构建依赖

Windows 上需要 Python 3.12+、PowerShell 7，以及 PATH 中的 `llvm-objcopy`。执行：

```powershell
python tools/bootstrap.py
```

脚本按固定版本下载 Zig 0.13.0 和 BearSSL 0.6，验证 SHA256 后解压到 `tools/.cache/`。它不修改系统安装和全局配置。`--list` 只列出固定下载地址和校验值。

如果已有工具链，可设置 `UU_WOL_ZIG` 为 `zig.exe` 路径，`UU_WOL_BEARSSL` 为 BearSSL 源码目录。构建：

```powershell
.\tools\build-bearssl.ps1 -Endian le
.\tools\build-mips.ps1 `
  -Sources @('src\main.c','src\pb.c','src\wol.c','src\transport.c','src\lan.c','src\lan_tls.c') `
  -Output build\uu-wol-mipsel -Endian le `
  -ExtraArguments @('-pthread','-Werror','-I','tools/.cache/bearssl-0.6/inc','build/bearssl-le/libbearssl.a')
```

大端将 `le` 改为 `be` 并链接 `build/bearssl-be/libbearssl.a`。正常开发先输出到 `build/`，通过测试后再更新 `dist/`。

## 打包

`make-ipk.py` 可以直接使用已有的已验证 `dist/` 二进制生成 OpenWrt IPK，不要求重新下载编译器。`--require-validation` 还会比对 `build/` 中的包装测试结果。

0.2.0-4 起，每个架构只生成一个 `uu-wol` IPK，包含原生程序、LuCI 和保活。新版以 `Replaces: luci-app-uu-wol` 接管旧页面文件；安装完成后再删除旧 LuCI 包登记，避免 opkg 的提前卸载路径漏记文件归属。合并安装与旧版升级测试在 `tests/single_ipk_integration.py`，结果在 `build/openwrt24/single-package-results.json`。

`make-release.py` 用原生二进制、许可证、部署文件和 `build/` 测试结果生成发布压缩包。它生成的是原生 0.2.0 发布物，不是 OpenWrt LuCI IPK。不要把完整 `.tar.gz` 直接交给 LuCI 的“上传软件包”；该入口需要独立 `.ipk`。

`make-anchor.py` 根据保留的公开根证书生成 `src/trust.h`；运行它需要 Python `cryptography`。该证书不是私钥。

## 逆向样本和可选运行测试

```powershell
python tools/bootstrap.py --sample-only
python analysis/original_oracle.py
```

样本固定为 `openwrt-mipsel/v14.14.4/uuplugin`，解包后再次校验独立二进制的 SHA256。如果服务端不再提供相同文件，脚本会失败，不会接受其他版本。运行 oracle 需要 `unicorn`；`analysis/mips_scan.py` 需要 `capstone`。

`mips-guest.py`、`test-init.c`、`make-guest-initramfs.py` 用于过去的隔离 MIPS Linux 测试。QEMU 和 OpenWrt 镜像已清理，重新执行这些测试前需要重新准备工具和测试 guest：

- `tools/qemu-w64/`：QEMU Windows 解压目录。
- `tools/openwrt-24.10.5-malta-{le,be}-vmlinux-initramfs.elf`：已核对官方校验值的 Malta 内核。
- `build/toolchain/test-init-{le,be}`：由 `test-init.c` 编译的静态测试 PID1；再生成 cpio overlay。

完整 OpenWrt/LuCI 包装测试另用隔离 x86 OpenWrt 24.10.5 虚拟机、同源 x86 测试客户端和 Playwright。相关脚本在 `tests/`；它们不能在清理后凭空启动已删除的虚拟机环境，也不会访问用户路由器。

历史验证的精简 JSON 已保留在 `analysis/evidence/`，完整日志仍在已有的 `build/` 目录并由 Git 忽略。

## 再次清理

```powershell
.\tools\clean-workspace.ps1 -WhatIf
.\tools\clean-workspace.ps1
```

脚本按保留清单清理 `tools/` 和 `analysis/`，记录到 `build/cleanup/`。仅这些目录的直接子项会成为删除目标；`src/`、`openwrt/`、`packaging/`、`tests/`、`docs/`、`dist/` 和已有 `build/` 验证环境不在其删除范围。
