package com.bqmz001.byd13twrpinstaller

import android.content.Context
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.security.MessageDigest
import java.util.zip.CRC32
import java.util.zip.ZipFile

data class BootTarget(
    val version: String,
    val build: String,
    val assetName: String
)

data class DeviceFacts(
    val fingerprint: String = "",
    val android: String = "",
    val sdk: String = "",
    val kernel: String = "",
    val slot: String = "",
    val locked: String = "",
    val vbState: String = "",
    val uid: String = "",
    val seLinux: String = "",
    val systemVersion: String = "",
    val systemVersionAlt: String = "",
    val buildIncremental: String = "",
    val bootNode: String = "",
    val bootSize: Long = 0,
    val recoveryNode: String = "",
    val recoverySize: Long = 0
) {
    companion object {
        const val VERSION_2511250 = "13.1.22.2511250.1"
        const val VERSION_2601230 = "13.1.22.2601230.1"
        const val VERSION_2605271 = "13.1.22.2605271.1"
        const val BUILD_2511250 = "eng.build.20251125.033655"
        const val BUILD_2601230 = "eng.build.20260124.012802"
        const val BUILD_2605271 = "eng.build.20260806.045857"

        /** 系统版本 + 系统构建 → boot 镜像映射。 */
        val BOOT_TARGETS = listOf(
            BootTarget(VERSION_2511250, BUILD_2511250, "boot_2511250.img"),
            BootTarget(VERSION_2601230, BUILD_2601230, "boot_2601230.img"),
            BootTarget(VERSION_2605271, BUILD_2605271, "boot_2605271.img")
        )
    }

    /** 车辆设置里显示的系统版本来自 persist.sys.version / apps.setting.product.outswver。 */
    fun versionList(): List<String> =
        listOf(systemVersion, systemVersionAlt).map { it.trim() }.filter { it.isNotEmpty() }.distinct()

    fun versionDisplay(): String = versionList().joinToString(" / ").ifEmpty { "(未读取)" }

    /** 按系统版本与系统构建匹配 boot 目标；返回 null 表示不支持或两者不一致。 */
    fun bootTargetOrNull(): BootTarget? {
        val versions = versionList()
        if (versions.isEmpty()) return null
        if (versions.any { v -> BOOT_TARGETS.none { it.version == v } }) return null
        val build = buildIncremental.trim()
        return BOOT_TARGETS.firstOrNull { it.build == build && it.version in versions }
    }

    val isTarget: Boolean
        get() {
            if (!kernel.contains("4.14.117-perf")) return false
            return bootTargetOrNull() != null
        }

    val bootPartition: String get() = "boot$slot"
    val recoveryPartition: String get() = "recovery$slot"
}

data class RootConfig(
    val prepressMb: Int = 2048,
    val pressureMb: Int = 0,
    val selinuxMode: String = "page",
    val attempts: Int = 20,
    val delayUs: Int = 10,
    val tasks: Int = 16000
)

/** 资产、只读探测、临时提权、刷入与安装流程。 */
class Installer(private val context: Context) {
    companion object {
        private val ASSET_NAMES = listOf(
            "kgsl_root", "boot_2511250.img", "boot_2601230.img", "boot_2605271.img",
            "recovery_twrp.img", "Magisk.apk"
        )
        /** 旧版 APK 使用过的资产名，升级后清理，避免新版资产与旧版镜像同时占约 235MB。 */
        private val LEGACY_ASSET_NAMES = listOf(
            "boot_a_now.img", "boot_b_now.img", "recovery_twrp_v26.img"
        )
        private const val MIN_FREE_SPACE_MARGIN = 16L * 1024 * 1024
    }

    private val assetDir = File(context.filesDir, "assets")
    private val remoteRoot = "/data/local/tmp/kgsl_root"

    /** 系统 su 的绝对路径（Magisk）；为空则使用 KGSL 临时 root。 */
    @Volatile
    private var systemSuPath: String? = null

    private fun suPrefix(): String = systemSuPath ?: "$remoteRoot su"
    private fun suCmd(inner: String): String = "${suPrefix()} -c \"$inner\""

    /** 当前 root 入口（系统 su 或 kgsl 客户端），仅用于日志展示。 */
    fun rootShellHint(): String = suPrefix()

    /**
     * 执行一条短命令并要求收到完成标记。标记缺失说明 adbd/连接在命令结束前后断了，
     * 不能把空输出当成“没有 su / 没有 root”而误走 KGSL 漏洞分支。
     */
    private fun readChecked(client: AdbClient, command: String, timeoutMs: Long = 20000L): String {
        val marker = "__BYD13_DONE__"
        val out = client.shell(command + "; echo $marker", timeoutMs = timeoutMs, stopMarker = marker)
        if (!out.contains(marker)) {
            throw IOException("ADB 命令未收到完成标记（连接可能已断开）：${command.take(100)}")
        }
        return out.substringBefore(marker).trim()
    }

    val kgslRoot: File get() = File(assetDir, "kgsl_root")
    val boot2511250Image: File get() = File(assetDir, "boot_2511250.img")
    val boot2601230Image: File get() = File(assetDir, "boot_2601230.img")
    val boot2605271Image: File get() = File(assetDir, "boot_2605271.img")
    val recoveryImage: File get() = File(assetDir, "recovery_twrp.img")
    val magiskApk: File get() = File(assetDir, "Magisk.apk")

    /**
     * boot 必须按“当前系统版本”选择，而不是按槽位硬匹配：
     *  13.1.22.2511250.1 / eng.build.20251125.033655  -> boot_2511250.img
     *  13.1.22.2601230.1 / eng.build.20260124.012802  -> boot_2601230.img
     *  13.1.22.2605271.1 / eng.build.20260806.045857  -> boot_2605271.img
     * 版本或系统构建不在支持范围、两者不匹配时一律拒绝，避免内核混刷。
     */
    fun bootImageForSystem(f: DeviceFacts): File {
        val versions = f.versionList()
        val allVersions = DeviceFacts.BOOT_TARGETS.map { it.version }
        if (versions.isEmpty()) {
            throw IllegalStateException(
                "无法读取当前系统版本（persist.sys.version / apps.setting.product.outswver 都为空）。" +
                    "只支持系统版本 ${allVersions.joinToString("、")}，已拒绝刷 boot。"
            )
        }
        val unsupported = versions.filter { it !in allVersions }
        if (unsupported.isNotEmpty()) {
            throw IllegalStateException(
                "当前系统版本 ${versions.joinToString(" / ")} 不在支持范围。" +
                    "只支持 ${allVersions.joinToString(" 或 ")}；" +
                    "为避免刷错 boot 导致卡机，已拒绝刷写。"
            )
        }
        val target = f.bootTargetOrNull()
        if (target == null) {
            val build = f.buildIncremental.trim()
            val knownBuild = DeviceFacts.BOOT_TARGETS.firstOrNull { it.build == build }
            val reason = if (knownBuild != null) {
                "系统版本 ${versions.joinToString(" / ")} 与系统构建 $build 不一致" +
                    "（该构建对应 ${knownBuild.version}）。可能还处在版本切换/升级过程中，已拒绝刷写；请重启确认后再试。"
            } else {
                val pairs = DeviceFacts.BOOT_TARGETS
                    .joinToString(" / ") { "${it.version}: ${it.build}" }
                "当前系统构建 ${build.ifEmpty { "(空)" }} 不在支持范围（$pairs）。已拒绝刷 boot。"
            }
            throw IllegalStateException(reason)
        }
        return File(assetDir, target.assetName)
    }

    /**
     * 从 APK assets 释放内置二进制。
     *
     * 用 APK 内 zip 条目的真实大小/CRC 校验，先写 .tmp、fsync、校验通过后再改名，
     * 避免上一版“只要文件存在且大于 0 就复用”导致半截资产被永久当成好镜像。
     */
    fun prepareAssets(onLog: (String) -> Unit) {
        assetDir.mkdirs()
        val apk = File(context.applicationInfo.sourceDir)
        if (!apk.isFile) throw IOException("找不到本应用 APK：${apk.absolutePath}")

        ZipFile(apk).use { zip ->
            val entries = LinkedHashMap<String, java.util.zip.ZipEntry>()
            for (name in ASSET_NAMES) {
                val entry = zip.getEntry("assets/$name")
                    ?: throw IOException("APK 内置资产缺失：assets/$name（请检查打包配置）")
                entries[name] = entry
            }

            // 镜像类资产常被填充到固定分区大小：只比较 length 无法发现“新版 TWRP 同名同大小”。
            // 记录 APK 内条目的 (name,size,crc) 指纹；APK 更新导致指纹变化时，对已有文件做一次 CRC 核对，
            // 只重新释放内容确实变化的文件（避免每次更新都额外占用 ~185MB 临时空间）。
            val fingerprint = entries.entries.joinToString("|") { "${it.key}:${it.value.size}:${it.value.crc}" }
            val assetPrefs = context.getSharedPreferences("byd13_assets", Context.MODE_PRIVATE)
            val verifyExistingCrc = assetPrefs.getString("fingerprint", null) != fingerprint

            // 资产按版本号改名后，先清理旧版文件名，避免新旧 boot/TWRP 同时占约 235MB。
            var legacyFreed = 0L
            for (legacy in LEGACY_ASSET_NAMES) {
                val old = File(assetDir, legacy)
                if (old.isFile) {
                    val oldSize = old.length()
                    if (old.delete()) legacyFreed += oldSize
                }
            }
            if (legacyFreed > 0) {
                onLog("清理旧版 boot/TWRP 资产（${legacyFreed / 1024 / 1024} MB）")
            }

            val needsExtract = LinkedHashMap<String, Boolean>()
            var need = 0L
            for ((name, entry) in entries) {
                val dst = File(assetDir, name)
                var extract = !(dst.isFile && entry.size >= 0 && dst.length() == entry.size)
                if (!extract && verifyExistingCrc && entry.crc >= 0) {
                    extract = try {
                        crc32Of(dst) != entry.crc
                    } catch (_: Exception) {
                        true
                    }
                }
                needsExtract[name] = extract
                if (extract && entry.size > 0) need += entry.size
            }
            val free = assetDir.usableSpace
            if (need > 0 && free > 0 && free < need + MIN_FREE_SPACE_MARGIN) {
                throw IOException(
                    "手机内部存储空间不足：释放内置资产还需要 ${need / 1024 / 1024} MB，" +
                        "可用 ${free / 1024 / 1024} MB"
                )
            }

            for ((name, entry) in entries) {
                val dst = File(assetDir, name)
                if (needsExtract[name] != true) {
                    if (name == "kgsl_root" && !dst.canExecute()) {
                        try { dst.setExecutable(true, false) } catch (_: Exception) {}
                    }
                    continue
                }
                val tmp = File(assetDir, "$name.tmp")
                tmp.delete()
                onLog("释放内置资产 $name (${if (entry.size > 0) "${entry.size / 1024 / 1024} MB" else "未知大小"})…")
                val crc = CRC32()
                context.assets.open(name).use { input ->
                    FileOutputStream(tmp).use { out ->
                        val buf = ByteArray(256 * 1024)
                        while (true) {
                            val n = input.read(buf)
                            if (n <= 0) break
                            out.write(buf, 0, n)
                            crc.update(buf, 0, n)
                        }
                        out.flush()
                        try { out.fd.sync() } catch (_: Exception) {}
                    }
                }
                if (entry.size >= 0 && tmp.length() != entry.size) {
                    val got = tmp.length()
                    tmp.delete()
                    throw IOException("释放 $name 大小不符：$got / ${entry.size} 字节")
                }
                if (entry.crc >= 0 && crc.value != entry.crc) {
                    val got = crc.value
                    tmp.delete()
                    throw IOException("释放 $name CRC 校验失败：$got / ${entry.crc}")
                }
                if (name == "kgsl_root") tmp.setExecutable(true, false)
                dst.delete()
                if (!tmp.renameTo(dst)) {
                    tmp.copyTo(dst, overwrite = true)
                    tmp.delete()
                }
                onLog("  $name 就绪（${dst.length() / 1024 / 1024} MB）")
            }
            assetPrefs.edit().putString("fingerprint", fingerprint).apply()
        }
    }

    private fun crc32Of(file: File): Long {
        val crc = CRC32()
        file.inputStream().use { input ->
            val buf = ByteArray(256 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                crc.update(buf, 0, n)
            }
        }
        return crc.value
    }

    /** 只读探测设备身份与槽位。 */
    fun readFacts(client: AdbClient, onLog: (String) -> Unit): DeviceFacts {
        val props = client.shell(
            "for p in ro.build.fingerprint ro.build.version.release ro.build.version.sdk " +
                "ro.build.version.incremental ro.system.build.version.incremental " +
                "ro.boot.slot_suffix ro.boot.flash.locked ro.boot.verifiedbootstate " +
                "persist.sys.version apps.setting.product.outswver; do " +
                "echo \"\$p=\$(getprop \$p)\"; done; uname -r; id; getenforce; echo __FACTS_DONE__",
            timeoutMs = 30000L, stopMarker = "__FACTS_DONE__"
        )
        if (!props.contains("__FACTS_DONE__")) {
            throw IOException("设备探测被中断：未收到完成标记，请检查 ADB 连接后重试")
        }
        val map = mutableMapOf<String, String>()
        var kernel = ""
        var uid = ""
        var seLinux = ""
        for (raw in props.lineSequence()) {
            val line = raw.trim().replace("\r", "")
            when {
                line.contains('=') && !line.startsWith("uid=") && line.substringBefore('=').contains('.') -> {
                    val i = line.indexOf('=')
                    map[line.substring(0, i)] = line.substring(i + 1)
                }
                line.startsWith("Linux ") -> kernel = line
                line.startsWith("uid=") -> uid = line
                line.equals("Permissive", true) || line.equals("Enforcing", true) -> seLinux = line
            }
        }
        val slot = map["ro.boot.slot_suffix"] ?: ""
        val bootName = "boot$slot"
        val recoveryName = "recovery$slot"
        val nodesOut = client.shell(
            "echo __BOOT__; readlink -f /dev/block/by-name/$bootName; " +
                "echo __RECOVERY__; readlink -f /dev/block/by-name/$recoveryName; echo __NODES_DONE__",
            timeoutMs = 20000L, stopMarker = "__NODES_DONE__"
        )
        if (!nodesOut.contains("__NODES_DONE__")) {
            throw IOException("读取分区节点被中断：未收到完成标记，请检查 ADB 连接后重试")
        }
        val nodes = nodesOut.lineSequence().map { it.trim().replace("\r", "") }
            .filter { it.isNotEmpty() && it != "__NODES_DONE__" }.toList()
        var bootNode = ""
        var recoveryNode = ""
        var section = ""
        for (line in nodes) {
            when (line) {
                "__BOOT__" -> section = "boot"
                "__RECOVERY__" -> section = "recovery"
                else -> when (section) {
                    "boot" -> if (bootNode.isEmpty()) bootNode = line
                    "recovery" -> if (recoveryNode.isEmpty()) recoveryNode = line
                }
            }
        }
        val f = DeviceFacts(
            fingerprint = map["ro.build.fingerprint"] ?: "",
            android = map["ro.build.version.release"] ?: "",
            sdk = map["ro.build.version.sdk"] ?: "",
            slot = slot,
            locked = map["ro.boot.flash.locked"] ?: "",
            vbState = map["ro.boot.verifiedbootstate"] ?: "",
            kernel = kernel,
            uid = uid,
            seLinux = seLinux,
            systemVersion = map["persist.sys.version"] ?: "",
            systemVersionAlt = map["apps.setting.product.outswver"] ?: "",
            buildIncremental = (map["ro.build.version.incremental"] ?: "")
                .ifEmpty { map["ro.system.build.version.incremental"] ?: "" },
            bootNode = bootNode,
            recoveryNode = recoveryNode
        )
        onLog("设备指纹: ${f.fingerprint}")
        onLog("系统版本: ${f.versionDisplay()} | 系统构建: ${f.buildIncremental.ifEmpty { "?" }}")
        onLog("内核: ${f.kernel}")
        onLog("活动槽: ${f.slot.ifEmpty { "(A-only)" }} | bootloader locked=${f.locked} | ${f.vbState} | 当前 ${f.uid} | SELinux=${f.seLinux}")
        onLog("目标分区: ${f.bootPartition} (${f.bootNode.ifEmpty { "?" }}) / ${f.recoveryPartition} (${f.recoveryNode.ifEmpty { "?" }})")
        return f
    }

    /**
     * 检查上次提权是否留下 daemon / socket。进程名以源码里的 prctl(PR_SET_NAME) 为准：
     * coral_rootd / coral_broker / coral_sockhold；kgsl_root 是客户端进程名。
     *
     * 注意：只按 ps 的 NAME 列匹配，不看命令行，避免 grep 命中自己；
     * SELinux=Permissive 单独出现时不阻塞（可能是其他原因/旧内存状态），只在有 daemon/socket 时一起报错。
     */
    private fun checkResidue(client: AdbClient, onLog: (String) -> Unit): String? {
        val out = client.shell(
            "echo __SOCK__; cat /proc/net/unix 2>/dev/null | grep -F kgsl_rootd; " +
                "echo __PS__; ps -A -o NAME 2>/dev/null; " +
                "echo __ENF__; getenforce 2>/dev/null; echo __DONE__",
            timeoutMs = 15000L, stopMarker = "__DONE__"
        )
        if (!out.contains("__DONE__")) {
            throw IOException("环境检查被中断：未收到完成标记，请检查 ADB 连接后重试")
        }
        val procNames = setOf("kgsl_root", "kgsl_rootd", "coral_rootd", "coral_broker", "coral_sockhold")
        val reasons = LinkedHashSet<String>()
        var permissive = false
        var section = ""
        for (raw in out.lineSequence()) {
            val line = raw.trim().replace("\r", "")
            when (line) {
                "__SOCK__" -> section = "sock"
                "__PS__" -> section = "ps"
                "__ENF__" -> section = "enf"
                "__DONE__" -> section = "done"
                else -> if (line.isNotEmpty()) {
                    when (section) {
                        "sock" -> if (line.contains("kgsl_rootd")) reasons.add("@kgsl_rootd socket 仍在")
                        "ps" -> if (line in procNames) reasons.add("$line 进程仍在")
                        "enf" -> if (line.equals("Permissive", true)) permissive = true
                    }
                }
            }
        }
        if (permissive) {
            if (reasons.isEmpty()) {
                onLog("⚠️ 当前 SELinux=Permissive，但未发现 kgsl/coral 进程或 kgsl_rootd socket，继续提权（不要求重启）")
            } else {
                reasons.add("SELinux 仍为 Permissive")
            }
        }
        return if (reasons.isEmpty()) null else reasons.joinToString("、")
    }

    /** 探测系统里是否有 su 可执行文件（不执行它）。探测本身失败时直接抛出，绝不当作“没有 su”而误跑漏洞。 */
    private fun findSystemSu(client: AdbClient): String? {
        val out = client.shell(
            "for p in /sbin/su /system/bin/su /system/xbin/su /su/bin/su; do [ -x \$p ] && echo \$p; done; echo __SU_DONE__",
            timeoutMs = 12000L, stopMarker = "__SU_DONE__"
        )
        if (!out.contains("__SU_DONE__")) {
            throw IOException("探测系统 su 被中断：未收到完成标记，不能确认设备是否有 root 能力")
        }
        val found = out.lineSequence().map { it.trim() }.firstOrNull { it.startsWith("/") && it.endsWith("/su") }
        systemSuPath = found
        return found
    }

    /** 若系统已有 Magisk/su，直接复用；否则按 04 文档复现临时 root（CVE-2023-33107 KGSL）。 */
    fun tempRoot(client: AdbClient, cfg: RootConfig, onLog: (String) -> Unit): Boolean {
        val su = findSystemSu(client)
        if (su != null) {
            onLog("检测到系统 su：$su")
            val existing = try {
                readChecked(client, "$su -c id 2>&1", timeoutMs = 30000L)
            } catch (e: Exception) {
                throw IllegalStateException(
                    "检测到系统 su（$su），但执行 su -c id 失败：${e.message}。请在车机 Magisk 弹窗中允许 shell/root 后重试。", e
                )
            }
            if (existing.contains("uid=0(root)")) {
                systemSuPath = su
                onLog("检测到系统已有 su（Magisk 已 root），直接复用：${existing.trim().replace("\r", "")}")
                return true
            }
            throw IllegalStateException(
                "检测到系统 su（$su）但当前未获 root 授权：" +
                    "${existing.trim().replace("\r", "").takeLast(300).ifEmpty { "(无输出)" }}。\n" +
                    "请在车机 Magisk 弹窗中允许 shell/root 后重试；本次不会回退到 KGSL 漏洞，以免重复触发内核提权导致卡死。"
            )
        }
        systemSuPath = null

        val residue = try {
            checkResidue(client, onLog)
        } catch (e: Exception) {
            throw IllegalStateException(
                "环境检查失败（${e.message}）：无法确认车机是否还有上次提权残留。请先确认 ADB 连接正常再重试；" +
                    "不要在环境不明时重复运行提权。", e
            )
        }
        if (residue != null) {
            onLog("⚠️ 检测到提权残留：$residue")
            throw IllegalStateException("检测到上次提权残留（$residue），请先重启车机再试，避免 daemon/socket 冲突导致卡死")
        }
        onLog("未发现提权残留，开始 KGSL 临时提权")
        onLog("推送 kgsl_root 到 $remoteRoot…")
        client.push(kgslRoot, remoteRoot, AdbClient.MODE_755) { sent, total ->
            if (total > 0 && (sent == total || sent % (10 * 1024 * 1024) < 60000)) {
                onLog("  推送 ${sent * 100 / total}%")
            }
        }
        onLog("运行提权（${cfg.prepressMb}MB 预压力，约 ${cfg.tasks} 子进程，车机会明显变慢，请耐心等待）…")
        val env = "KGSL_PREPRESS_MB=${cfg.prepressMb} KGSL_PRESSURE_MB=${cfg.pressureMb} " +
            "KGSL_SELINUX_MODE=${cfg.selinuxMode} KGSL_TASKS=${cfg.tasks} " +
            "$remoteRoot ${cfg.attempts} ${cfg.delayUs}"
        /*
         * 关键：不能在看到 ROOT_DAEMON_DETACHED 时就关闭 ADB shell 流。
         * 提权程序里，父进程先打印 DETACHED 并退出，而真正提供 root 的 coral_rootd（被选中的子进程）
         * 要到之后进入 run_root_daemon() 才 setsid；broker 早就 setsid 了，所以只留下 broker。
         * 如果此时客户端立刻关掉 adb shell，root daemon 可能在 setsid 之前就被会话结束信号带走，
         * 表现就是：ROOT_DAEMON_READY=true、SELinux=Permissive，但所有 su -c id 都空输出。
         *
         * 这里把 shell 保持到 root daemon 真正能执行命令为止：在同一个 shell 里循环验证；
         * 验证成功时 coral_rootd 必然已经 setsid，之后关闭 ADB 流是安全的。
         */
        val sessionDone = "__ROOT_SESSION_DONE__"
        val verifyTail = "; ok=0; i=0; while [ \$i -lt 20 ]; do sleep 1; " +
            "if $remoteRoot su -c id >/dev/null 2>&1; then ok=1; break; fi; " +
            "i=\$((i+1)); done; echo ROOT_VERIFY=\$ok; echo $sessionDone"
        val output = try {
            client.shell(env + verifyTail, onOutput = { text ->
                for (line in text.lineSequence()) {
                    val s = line.trim()
                    if (s.isNotEmpty() && (s.contains("attempt=") || s.contains("PREPRESSURE") ||
                                s.contains("RACE_WON") || s.contains("RACE_NOT_WON") ||
                                s.contains("TASK_FOUND") || s.contains("KASLR_LEAK") ||
                                s.contains("INIT_CRED_SWITCH") || s.contains("ROOT_STAGE") ||
                                s.contains("SELINUX_") || s.contains("ROOT_DAEMON") ||
                                s.contains("ROOT_VERIFY") || s.contains("DAEMON_STAGE") ||
                                s.contains("failed") || s.contains("FAILED"))
                    ) onLog("  $s")
                }
            }, timeoutMs = 20 * 60 * 1000L, stopMarker = sessionDone)
        } catch (e: Exception) {
            throw IllegalStateException(
                "提权运行超时/中断：${e.message}。若车机负载很高，请等待车机恢复后检查是否已获得 root；" +
                    "如仍失败，重启车机后再试。", e
            )
        }
        val daemonReady = output.contains("ROOT_DAEMON_READY")
        val shellVerified = output.contains("ROOT_VERIFY=1")
        onLog("提权程序结束：ROOT_DAEMON_READY=$daemonReady，shell 内 root 验证=${if (shellVerified) "通过" else "未通过"}")
        if (!daemonReady) {
            onLog("提权输出末尾：\n${output.takeLast(1500)}")
        }
        if (!shellVerified) {
            onLog("⚠️ 提权 shell 内 20 秒未拿到 root（可能只留下 broker）；下面继续做外部确认，若仍失败请重启车机后再试。")
        }
        // 正常情况下 shell 内循环已经验证过 root；这里再确认一次 root daemon 在关闭 ADB 流后仍存活
        var check = ""
        val maxChecks = if (shellVerified) 3 else if (daemonReady) 15 else 3
        for (i in 1..maxChecks) {
            Thread.sleep(if (shellVerified) 500 else if (daemonReady) 2000 else 1000)
            val r = try {
                readChecked(client, "$remoteRoot su -c id 2>&1", timeoutMs = 20000L)
            } catch (e: Exception) {
                onLog("验证[$i] 失败：${e.message}")
                if (!client.isConnected) break
                continue
            }
            check = r
            onLog("验证[$i]：${r.trim().replace("\r", "")}")
            if (r.contains("uid=0(root)")) break
        }
        val enforce = try { readChecked(client, "getenforce", timeoutMs = 10000L) } catch (_: Exception) { "" }
        onLog("SELinux：${enforce.ifEmpty { "未知" }}")
        return check.contains("uid=0(root)")
    }

    /** 实测当前 root 是否真的可用，并同步 suPrefix 模式；不依赖调用方的布尔标志。
     *  系统 su 或 kgsl daemon 均可；走 kgsl 时还要求 SELinux=Permissive（写分区需要）。 */
    fun checkRoot(client: AdbClient, onLog: (String) -> Unit): Boolean {
        val su = findSystemSu(client)
        if (su != null) {
            val sys = try {
                readChecked(client, "$su -c id 2>&1", timeoutMs = 20000L)
            } catch (e: Exception) {
                throw IllegalStateException(
                    "检测到系统 su（$su），但执行 su -c id 超时/失败：${e.message}。" +
                        "请在车机 Magisk 弹窗中允许 shell/root 后重试。", e
                )
            }
            if (sys.contains("uid=0(root)")) {
                systemSuPath = su
                onLog("root 检查通过：系统 su（${sys.trim().replace("\r", "")}）")
                return true
            }
            systemSuPath = su
            throw IllegalStateException(
                "检测到系统 su（$su）但当前未获 root 授权：" +
                    "${sys.trim().replace("\r", "").takeLast(300).ifEmpty { "(无输出)" }}。\n" +
                    "请在车机 Magisk 弹窗中允许 shell/root 后重试；为避免误跑 KGSL 漏洞，本次不会回退到临时提权。"
            )
        }
        systemSuPath = null

        val kgsl = try {
            readChecked(client, "$remoteRoot su -c id 2>&1", timeoutMs = 12000L)
        } catch (e: Exception) {
            onLog("root 检查失败：kgsl 客户端执行超时/失败（${e.message}）")
            return false
        }
        if (kgsl.contains("uid=0(root)")) {
            val enforce = try { readChecked(client, "getenforce", timeoutMs = 10000L) } catch (_: Exception) { "" }
            if (enforce.equals("Permissive", ignoreCase = true)) {
                onLog("root 检查通过：kgsl daemon，SELinux=Permissive（${kgsl.trim().replace("\r", "")}）")
                return true
            }
            onLog("root 检查未通过：kgsl daemon 在线但 SELinux=$enforce，需重新提权")
            return false
        }
        onLog("root 检查未通过：无可用系统 su / kgsl daemon")
        return false
    }

    /** 通过临时 root 备份分区原始镜像到手机本地。先写 .partial，校验完整后再改名。 */
    fun backupPartition(client: AdbClient, partition: String, onLog: (String) -> Unit, onProgress: (Long) -> Unit): File {
        require(partition == "boot" || partition == "recovery" ||
            partition.startsWith("boot_") || partition.startsWith("recovery_")) {
            "拒绝备份非 boot/recovery 分区：$partition"
        }
        val dir = File(context.filesDir, "backups")
        dir.mkdirs()
        val ts = System.currentTimeMillis()
        val dst = File(dir, "${partition}_$ts.img")
        val partial = File(dir, "${partition}_$ts.img.partial")
        val dev = "/dev/block/by-name/$partition"
        val sizeInfo = client.shell(
            suCmd("blockdev --getsize64 $dev; echo __RC__\\$?"),
            timeoutMs = 20000L, stopMarker = "__RC__"
        )
        if (!sizeInfo.contains("__RC__")) {
            throw IOException("读取分区 $partition 大小时连接中断（未收到完成标记），已中止备份")
        }
        val expected = sizeInfo.lineSequence().map { it.trim() }.firstOrNull()?.toLongOrNull() ?: -1L
        if (expected <= 0) {
            throw IllegalStateException("无法读取分区 $partition 大小（输出：${sizeInfo.trim().takeLast(200)}），已中止备份")
        }
        val free = dir.usableSpace
        if (free > 0 && free < expected + 16L * 1024 * 1024) {
            throw IllegalStateException(
                "手机内部存储空间不足，无法备份 $partition：需要 ${expected / 1024 / 1024} MB，可用 ${free / 1024 / 1024} MB"
            )
        }
        onLog("只读备份 $partition → ${dst.name} … (${expected / 1024 / 1024} MB)")
        val written = try {
            client.shellToFile(
                // 外层 2>/dev/null 用于屏蔽 su 自身可能打印到 stdout 的提示，保证备份流是纯镜像字节
                suCmd("dd if=$dev bs=4M 2>/dev/null") + " 2>/dev/null",
                partial,
                timeoutMs = 10 * 60 * 1000L,
                onProgress = onProgress,
                expectedBytes = expected,
                stallMs = 60000L
            )
        } catch (e: Exception) {
            partial.delete()
            throw IOException("备份 $partition 失败：${e.message}", e)
        }
        if (written != expected) {
            partial.delete()
            throw IOException("备份 $partition 不完整：$written / $expected 字节，已删除不完整文件")
        }
        if (!partial.renameTo(dst)) {
            partial.copyTo(dst, overwrite = true)
            partial.delete()
        }
        onLog("备份完成：${dst.absolutePath}（$written 字节，已校验大小）")
        return dst
    }

    /** 推送镜像并用 dd 写入指定分区（仅限当前活动槽的 boot/recovery）。 */
    fun flashImage(
        client: AdbClient,
        image: File,
        partition: String,
        onLog: (String) -> Unit,
        onProgress: (Long, Long) -> Unit
    ) {
        require(partition == "boot" || partition == "recovery" ||
            partition.startsWith("boot_") || partition.startsWith("recovery_")) {
            "拒绝写入非 boot/recovery 分区：$partition"
        }
        if (!image.isFile || image.length() <= 0) {
            throw IOException("镜像不存在或为空：${image.absolutePath}")
        }
        val dev = "/dev/block/by-name/$partition"
        val info = client.shell(suCmd("blockdev --getsize64 $dev; echo __RC__\\$?"), timeoutMs = 20000L, stopMarker = "__RC__")
        if (!info.contains("__RC__")) {
            throw IOException("读取目标分区 $partition 大小失败（未收到完成标记），请检查 ADB 连接")
        }
        val partSize = info.lineSequence().map { it.trim() }.firstOrNull()?.toLongOrNull() ?: 0L
        onLog("目标分区 $dev：${if (partSize > 0) "${partSize / 1024 / 1024} MB" else "大小未知"} | 镜像 ${image.length() / 1024 / 1024} MB")
        if (partSize > 0 && image.length() > partSize) {
            throw IllegalStateException("镜像 (${image.length()}) 大于分区 $partition ($partSize)，拒绝写入")
        }
        val remote = "/data/local/tmp/byd13_${image.name}"
        onLog("推送 ${image.name} (${image.length() / 1024 / 1024} MB) → $remote …")
        client.push(image, remote, AdbClient.MODE_644, onProgress)
        try {
            val cmd = "dd if=$remote of=/dev/block/by-name/$partition bs=4M conv=fsync; echo __RC__\\$?"
            val out = client.shell(suCmd(cmd), timeoutMs = 5 * 60 * 1000L, stopMarker = "__RC__")
            onLog("写入 $partition：${out.trim()}")
            if (!out.contains("__RC__0")) throw IllegalStateException("写入 $partition 失败，请检查输出或从备份恢复")
            onLog("已写入 $partition")
        } finally {
            try { client.shell("rm -f $remote", timeoutMs = 8000L) } catch (_: Exception) {}
        }
    }

    /** 安装内置 Magisk.apk 到车机。 */
    fun installMagisk(client: AdbClient, onLog: (String) -> Unit, onProgress: (Long, Long) -> Unit) {
        if (!magiskApk.isFile || magiskApk.length() <= 0) {
            throw IOException("Magisk.apk 不存在或为空：${magiskApk.absolutePath}")
        }
        val remote = "/data/local/tmp/Magisk.apk"
        onLog("推送 Magisk.apk (${magiskApk.length() / 1024 / 1024} MB)…")
        client.push(magiskApk, remote, AdbClient.MODE_644, onProgress)
        try {
            val out = client.shell("pm install -r $remote; echo __DONE__", timeoutMs = 5 * 60 * 1000L, stopMarker = "__DONE__")
            onLog("安装结果：${out.trim()}")
            if (!out.contains("__DONE__")) {
                throw IOException("pm install 被中断（未收到完成标记），请检查车机连接/安装结果")
            }
            if (!out.contains("Success", ignoreCase = true)) {
                throw IllegalStateException("Magisk.apk 安装失败：$out")
            }
        } finally {
            try { client.shell("rm -f $remote", timeoutMs = 8000L) } catch (_: Exception) {}
        }
    }

    /**
     * 重启类操作统一先走 ADB reboot service（等价 adb reboot [target]），不依赖 root，
     * 不会受 KGSL root daemon 的 shell 上下文影响；只有 adbd 不接受 service 时才用 root 的 reboot 兜底。
     */
    private fun rebootWithFallback(client: AdbClient, target: String, onLog: (String) -> Unit) {
        val arg = if (target.isEmpty()) "" else " $target"
        onLog("执行 adb reboot$arg（无需 root）…")
        if (client.tryReboot(target)) return
        onLog("ADB reboot$arg 服务未被接受，尝试通过 root 的 reboot$arg 兜底…")
        try {
            val out = client.shell(suCmd("reboot$arg"), timeoutMs = 8000L)
            if (out.isNotBlank()) onLog("reboot 输出：${out.trim().takeLast(800)}")
        } catch (e: Exception) {
            // 车机开始重启时 ADB 连接会先断，这不是失败
            onLog("reboot 命令已发出或连接已断开：${e.message}")
        }
    }

    fun rebootToRecovery(client: AdbClient, onLog: (String) -> Unit) {
        rebootWithFallback(client, "recovery", onLog)
    }

    fun rebootSystem(client: AdbClient, onLog: (String) -> Unit) {
        rebootWithFallback(client, "", onLog)
    }

    fun rebootBootloader(client: AdbClient, onLog: (String) -> Unit) {
        rebootWithFallback(client, "bootloader", onLog)
    }

    fun sha256(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { fis ->
            val buf = ByteArray(256 * 1024)
            while (true) {
                val n = fis.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }
}
