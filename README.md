# BYD 13 TWRP 安装器

面向 **比亚迪 13 控制器车机** 的一键 TWRP / Magisk 安装工具（Android 客户端，包名 `com.bqmz001.byd13twrpinstaller`，作者 bqmz001）。

通过 Wi-Fi ADB 连接车机，在**只读探测并确认设备版本匹配**后，获取临时 root、备份原分区、刷入 Magisk-patched `boot` 与 TWRP `recovery`、安装 Magisk App，并支持重启到 Recovery / 系统 / Fastboot。

---

## 能干什么

| 功能 | 说明 |
| --- | --- |
| 连接与密钥管理 | 通过 `IP:端口`（默认 `192.168.5.113:5555`）连接车机网络 ADB；首次生成并持久化 RSA-2048 密钥，显示公钥 MD5 指纹（与车机授权弹窗一致），支持导入电脑上已授权的 `adbkey`、手动刷新密钥、断线自动重连 |
| 只读探测 | 读取系统版本、系统构建、指纹、Android/SDK、内核、A/B 活动槽、bootloader 锁定状态、Verified Boot、SELinux、UID 及分区设备节点，核对设备是否受支持并自动选定 boot 镜像；**不写入任何分区** |
| ① 临时提权 | 优先复用系统已有 `su`（Magisk）；否则推送内置 `kgsl_root`，利用内核漏洞获取临时 root 并置 SELinux 为 Permissive |
| ② 备份分区 | 只读备份当前活动槽的 `boot` 与 `recovery` 到手机本地 `filesDir/backups/`，校验字节数后落盘 |
| ③ 刷 Magisk boot | 按**当前系统版本**匹配内置 `boot_2511250.img` / `boot_2601230.img` / `boot_2605271.img`（原厂 boot + Magisk 26001），用 `dd` 写入当前活动槽 `boot_<slot>` |
| ④ 刷 TWRP | 将 `recovery_twrp.img`（两槽通用）写入当前活动槽 `recovery_<slot>` |
| ⑤ 装 Magisk.apk | 通过 `adb pm install -r` 安装内置 Magisk.apk |
| 一键全流程 | 探测 → 临时提权 → 备份 boot/recovery → 刷 boot → 刷 TWRP → 安装 Magisk.apk |
| 重启控制 | `adb reboot` / `adb reboot recovery` / `adb reboot bootloader`（不依赖 root，失败时以 root 命令兜底） |
| 日志与交互 | 实时运行日志、竖屏/横屏适配、单线程串行任务、执行中勾选风险确认并二次弹窗确认 |

---

## 原理

### 1. ADB 连接层（`AdbClient.kt` / `AdbKeyManager.kt`）

- 基于 `libadb-android` 建立 TCP ADB 连接，采用 AOSP 相同的 RSA-2048 密钥格式（524 字节 Montgomery 公钥结构 + NUL 结尾 Base64，指纹为 `MD5(524 字节公钥)`，签名算法 `SHA1withRSA`）。
- 库本身的 `open()` / `read()` / `write()` 为无限等待，因此额外封装了**看门狗**：超时后 interrupt 工作线程并异步关闭底层 socket；连接前先用带超时的 `Socket.connect()` 探测可达性；关闭连接放到独立 daemon 线程执行，避免半开连接卡死 UI。
- 自行实现 `sync:` 协议的 `SEND/DATA/DONE/OKAY` 报文用于文件推送，以及 `shellToFile()` 将 `dd` 的原始字节流直接写入本地文件用于备份。
- 所有关键的 shell 命令都追加完成标记（如 `__FACTS_DONE__`、`__RC__`），**未收到标记一律按失败处理**，避免把断连后的空输出误判成「没有 su」或「没有 root」而误走漏洞分支。

### 2. 内置资产（`Installer.kt`）

APK 的 `assets/` 内置约 310 MB 二进制：`kgsl_root`、`boot_2511250.img`、`boot_2601230.img`、`boot_2605271.img`、`recovery_twrp.img`、`Magisk.apk`。

首次运行按 APK zip 条目的 `size` 与 `CRC32` 校验释放：先写 `.tmp` → `fsync` → 校验大小/CRC → 重命名；APK 更新导致条目指纹变化时对已有文件做 CRC 复核，只重新释放变化的文件，并清理旧版命名的资产，避免重复占用空间；释放前检查可用空间（至少留 16 MB 余量）。

### 3. 身份与版本校验（`DeviceFacts` / `bootImageForSystem`）

- `readFacts()` 通过只读 `getprop` / `uname -r` / `id` / `getenforce` / `readlink -f /dev/block/by-name/...` 收集设备信息。
- 目标判定条件：
  - 内核包含 `4.14.117-perf`；
  - `persist.sys.version` 或 `apps.setting.product.outswver` 的值只能是 `13.1.22.2511250.1`、`13.1.22.2601230.1` 或 `13.1.22.2605271.1`；
  - `ro.build.version.incremental`（或 `ro.system.build.version.incremental`）为 `eng.build.20251125.033655` / `eng.build.20260124.012802` / `eng.build.20260806.045857`，且必须与系统版本一一对应。
- `bootImageForSystem()` 用同样的映射关系决定 boot 镜像；版本不支持或版本属性与构建不一致时**在提权和写入前直接拒绝**，防止内核混刷导致卡机。

### 4. 临时 root

- 先探测 `/sbin/su`、`/system/bin/su`、`/system/xbin/su`、`/su/bin/su`：存在则直接复用，并要求 Magisk 弹窗授权；**不回退到漏洞**，避免重复触发内核提权。
- 无系统 su 时，先检查上次提权残留（`/proc/net/unix` 中的 `kgsl_rootd` socket、`ps -A -o NAME` 中的 `kgsl_root` / `kgsl_rootd` / `coral_rootd` / `coral_broker` / `coral_sockhold`、SELinux 状态），有残留则要求先重启车机。
- 将 `kgsl_root` 推送至 `/data/local/tmp/kgsl_root`（755），以 `KGSL_PREPRESS_MB`、`KGSL_PRESSURE_MB`、`KGSL_SELINUX_MODE=page`、`KGSL_TASKS=16000` 等参数运行，复现 **CVE-2023-33107（KGSL GPU 驱动竞态/内存破坏）** 完成内核提权，切换 cred 拉起 root daemon 并将 SELinux 切换为 Permissive。
- 提权期间保持 ADB shell 不关闭，直到在**同一 shell 内**验证 `kgsl_root su -c id` 返回 `uid=0(root)` 才收尾（否则 daemon 可能在 `setsid` 前被会话信号带走），随后再从外部多次确认存活。

### 5. 分区读写

- 写分区前用 `blockdev --getsize64 /dev/block/by-name/<partition>` 读取分区大小，校验镜像不大于分区；推送镜像到 `/data/local/tmp/byd13_<name>`，执行 `dd if=<remote> of=/dev/block/by-name/<partition> bs=4M conv=fsync`，结束后删除临时文件。仅允许操作当前活动槽的 `boot_<slot>` 与 `recovery_<slot>`。
- 备份使用 `dd if=<dev> bs=4M` 经 ADB shell 输出到手机本地 `.partial` 文件，读满预期字节后才改名为正式镜像。
- 重启统一优先走 ADB `reboot[:target]` service（无需 root），仅在被拒绝时用 `su -c reboot` 兜底。

### 6. 架构

`MainActivity` 只负责 UI；`MainViewModel` 持有连接状态、单线程 worker 与环形日志（最多 4000 行），屏幕旋转时 Activity 重建但任务不会中断或重复执行；`Installer` 负责资产、探测、提权、备份、刷写与安装。

---

## 设备限制

**本工具不是通用 Root/刷机工具，仅适用于满足以下全部条件的设备：**

1. **机型与系统**：比亚迪 13 控制器车机，Android 10（API 29，ADB 客户端按 API 29 建连），内核包含 `4.14.117-perf`（存在 KGSL 漏洞）。
2. **系统版本严格限定**：
   - `13.1.22.2511250.1`，对应系统构建 `eng.build.20251125.033655` → `boot_2511250.img`
   - `13.1.22.2601230.1`，对应系统构建 `eng.build.20260124.012802` → `boot_2601230.img`
   - `13.1.22.2605271.1`，对应系统构建 `eng.build.20260806.045857` → `boot_2605271.img`
   - 其它版本，或 `persist.sys.version` / `apps.setting.product.outswver` 与 `ro.build.version.incremental` 不一致（例如正在 OTA 切换中）时，**拒绝刷 boot**。
3. **连接条件**：车机已开启网络 ADB（如 `adb tcpip 5555`），运行本 App 的手机与车机处于同一局域网，并在车机弹窗中授权 ADB（或导入已授权的 `adbkey`）。仅支持 TCP 连接，不支持 USB ADB 和 Android 11+ 无线调试配对模式；App 最低支持 Android 7.0（API 24）。
4. **提权条件**：若系统已有 Magisk `su`，需允许 shell/root 授权；否则须无上次提权残留的 daemon/socket，有残留需先重启车机。走 KGSL 提权时写分区要求 SELinux 变为 Permissive。提权会启动约 16000 个子进程并施加约 2048 MB 内存压力，车机会明显变慢甚至短暂卡顿，请保证车机与手机供电稳定。
5. **槽位与分区**：仅写入 `ro.boot.slot_suffix` 所指的当前活动槽的 `boot_<slot>` 与 `recovery_<slot>`，不修改其它分区；依赖 `/dev/block/by-name/` 节点。bootloader 无需解锁（通过内核漏洞 dd 写入），但 Verified Boot 状态会被记录，请自行评估影响。
6. **存储空间**：释放内置资产约需 310 MB 可用空间（另留 ≥16 MB 余量）；备份 boot/recovery 还需在手机本地额外预留至少一个分区大小的可用空间。
7. **使用前提**：所有按钮（提权、备份、刷写、一键全流程）均需先勾选风险确认框并二次弹窗确认。请仅在自己合法拥有、且已核对探测结果的设备上使用。

> **风险提示**：刷写 `boot` / `recovery` 属于高风险操作，可能导致车机无法启动或失去保修；操作前请务必完成备份并确认设备匹配。本工具按「现状」提供，作者不承担任何使用后果。

---

## 第三方库与内置组件

### Gradle 依赖（`app/build.gradle.kts`、`gradle/libs.versions.toml`）

| 依赖 | 版本 | 用途 | 许可证 |
| --- | --- | --- | --- |
| `com.github.MuntashirAkon:libadb-android` | `3.1.1` | ADB 协议客户端（CNXN 认证、shell/sync 流） | Apache-2.0 |
| `org.conscrypt:conscrypt-android` | `2.5.3` | 加密 Provider（配合 libadb） | Apache-2.0 |
| `androidx.core:core-ktx` | `1.20.0` | AndroidX 核心 Kotlin 扩展 | Apache-2.0 |
| `androidx.appcompat:appcompat` | `1.8.0` | 向后兼容 Activity / 对话框 | Apache-2.0 |
| `androidx.activity:activity-ktx` | `1.13.1` | `viewModels`、edge-to-edge | Apache-2.0 |
| `androidx.constraintlayout:constraintlayout` | `2.2.2` | 约束布局 | Apache-2.0 |
| `com.google.android.material:material` | `1.14.0` | Material 3 控件（卡片、文本框、按钮等） | Apache-2.0 |
| `junit:junit` | `4.13.2` | 单元测试 | EPL-1.0 |
| `androidx.test.ext:junit` / `espresso-core` | `1.3.0` / `3.7.0` | 仪器化测试 | Apache-2.0 |

构建工具：Android Gradle Plugin `9.3.3`、Gradle `9.5.0`、Kotlin（Java 11 目标）。

### 随 APK 内置的非 Gradle 二进制资产

| 资产 | 说明 | 上游许可 |
| --- | --- | --- |
| `Magisk.apk` | Magisk（v26001）安装包 | GPL-3.0 |
| `boot_2511250.img` / `boot_2601230.img` / `boot_2605271.img` | 对应版本的原厂 boot 打 Magisk 补丁 | 内核 GPL-2.0 / Magisk GPL-3.0 |
| `recovery_twrp.img` | TWRP Recovery | GPL-3.0（含 AOSP/BSD 等组件） |
| `kgsl_root` | 基于 CVE-2023-33107 的 KGSL 临时提权程序 | 遵循其上游源码许可 |

以上二进制资产的版权归各自上游项目所有，本项目仅做打包与分发；再分发 APK 时请同时遵守各上游组件的许可与源码提供义务。

---

## 构建

```bash
./gradlew assembleRelease      # Windows: gradlew.bat assembleRelease
```

输出位于 `app/release/`（当前已包含 `比亚迪13控制器twrp安装工具.apk`）。
---

## 开源协议

本项目源码采用 **GNU General Public License v3.0（GPL-3.0）**，详见 [LICENSE](LICENSE)。

