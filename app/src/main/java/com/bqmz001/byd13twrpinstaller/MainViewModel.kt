package com.bqmz001.byd13twrpinstaller

import android.app.Application
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.widget.Toast
import androidx.lifecycle.AndroidViewModel
import java.util.concurrent.Executors

/**
 * 所有连接、任务和日志都放在 ViewModel 里：
 * 屏幕旋转时 Activity 会重建，但 ViewModel 存活，worker 不会在新旧两个 Activity 中被重复启动，
 * 也不会出现“转屏后界面显示未连接，实际后台还在刷分区”的状态错乱。
 */
class MainViewModel(app: Application) : AndroidViewModel(app) {

    data class UiState(
        val busy: Boolean,
        val taskName: String?,
        val connected: Boolean,
        val status: String,
        val factsText: String,
        val keyFingerprint: String
    )

    interface Listener {
        fun onLog(line: String)
        fun onLogReset(text: String)
        fun onState(state: UiState)
    }

    companion object {
        const val DEFAULT_HOST = "192.168.5.113:5555"
        private const val KEY_HOST = "host"
        private const val KEY_PREPRESS = "prepressMb"
        private const val KEY_SELINUX = "selinuxMode"
        private const val MAX_LOG_LINES = 4000
        private const val HEALTH_IDLE_MS = 15_000L
    }

    private val appContext = app.applicationContext
    private val main = Handler(Looper.getMainLooper())
    private val prefs = appContext.getSharedPreferences("byd13_installer", Context.MODE_PRIVATE)
    private val worker = Executors.newSingleThreadExecutor { r ->
        Thread(r, "byd13-worker").apply { isDaemon = true }
    }
    private val keys = AdbKeyManager(appContext)
    private val installer = Installer(appContext)
    private val stateLock = Any()

    @Volatile private var client: AdbClient? = null
    @Volatile private var activeSpec: String? = null
    @Volatile private var facts: DeviceFacts? = null
    @Volatile private var rooted = false
    @Volatile private var busy = false
    @Volatile private var taskName: String? = null
    @Volatile private var status = "未连接"
    @Volatile private var factsText = "连接后点击「只读探测」核对设备身份与活动槽"
    @Volatile private var keyFingerprint = "读取中…"
    @Volatile private var hostSpec: String = DEFAULT_HOST
    @Volatile private var rootConfig = RootConfig()
    @Volatile private var listener: Listener? = null
    @Volatile private var lastProgressLog = 0L

    private val logLines = ArrayList<String>()

    init {
        val savedHost = prefs.getString(KEY_HOST, null)
        if (!savedHost.isNullOrBlank()) hostSpec = savedHost
        rootConfig = RootConfig(
            prepressMb = prefs.getInt(KEY_PREPRESS, 2048),
            selinuxMode = prefs.getString(KEY_SELINUX, "page") ?: "page"
        )
        worker.execute {
            try {
                updateKeyFingerprint()
                installer.prepareAssets(::log)
                log("内置资产就绪：kgsl_root / boot_2511250.img / boot_2601230.img / boot_2605271.img / recovery_twrp.img / Magisk.apk")
            } catch (e: Exception) {
                log("初始化失败：${e.message}")
            }
        }
    }

    val initialHost: String get() = hostSpec
    val initialPrepress: Int get() = rootConfig.prepressMb
    val initialSelinux: String get() = rootConfig.selinuxMode
    val logTextNow: String get() = synchronized(logLines) { currentLogTextLocked() }

    private fun currentLogTextLocked(): String =
        if (logLines.isEmpty()) "" else logLines.joinToString("\n") + "\n"

    fun bind(l: Listener) {
        listener = l
        val text = synchronized(logLines) { currentLogTextLocked() }
        main.post {
            l.onLogReset(text)
            l.onState(snapshot())
        }
    }

    fun unbind(l: Listener) {
        // 只用旧的监听者解绑自己，避免旋转时旧 Activity 的 onStop 把新 Activity 的监听清掉
        if (listener === l) listener = null
    }

    private fun snapshot() = UiState(
        busy = busy,
        taskName = taskName,
        connected = client?.isConnected == true,
        status = status,
        factsText = factsText,
        keyFingerprint = keyFingerprint
    )

    private fun notifyState() {
        main.post { listener?.onState(snapshot()) }
    }

    private fun log(msg: String) {
        synchronized(logLines) {
            logLines.add(msg)
            if (logLines.size > MAX_LOG_LINES) {
                logLines.subList(0, logLines.size - MAX_LOG_LINES).clear()
            }
        }
        main.post { listener?.onLog(msg) }
    }

    private fun toast(msg: String) {
        main.post { Toast.makeText(appContext, msg, Toast.LENGTH_LONG).show() }
    }

    private fun updateKeyFingerprint() {
        try {
            keyFingerprint = keys.fingerprint()
        } catch (e: Exception) {
            keyFingerprint = "读取失败：${e.message}"
            log("读取 ADB 公钥指纹失败：${e.message}")
        }
        notifyState()
    }

    // ---------------------------------------------------------------- tasks

    /**
     * 所有耗时任务都经这里进入单线程 worker；同一时刻只允许一个任务。
     * worker 内的每一步 ADB 操作都有超时，最坏情况会报错返回，不会永久占住 busy。
     */
    private fun launch(name: String, block: () -> Unit) {
        synchronized(stateLock) {
            if (busy) {
                val running = taskName ?: "任务"
                log("正在执行「$running」，请稍候")
                toast("正在执行「$running」，请稍候")
                return
            }
            busy = true
            taskName = name
            lastProgressLog = 0L
        }
        notifyState()
        worker.execute {
            log("=== $name ===")
            try {
                installer.prepareAssets(::log)
                block()
                log("=== $name 完成 ===")
            } catch (e: Exception) {
                val msg = e.message?.takeIf { it.isNotBlank() } ?: e.javaClass.simpleName
                log("❌ $name 失败：$msg")
                toast("$name 失败：$msg")
                if (client != null && client?.isConnected != true) {
                    status = "连接已断开，请重新连接"
                    facts = null
                    rooted = false
                }
            } finally {
                synchronized(stateLock) {
                    busy = false
                    taskName = null
                }
                notifyState()
            }
        }
    }

    // ----------------------------------------------------------- connection

    private fun parseHostSpec(spec: String): Pair<String, Int> {
        val s = spec.trim()
        val idx = s.lastIndexOf(':')
        if (idx <= 0 || idx >= s.length - 1) {
            throw IllegalArgumentException("地址格式应为 IP:端口，例如 192.168.5.113:5555")
        }
        val host = s.substring(0, idx).trim().removePrefix("[").removeSuffix("]")
        if (host.isEmpty()) throw IllegalArgumentException("地址缺少 IP/主机名")
        val port = s.substring(idx + 1).trim().toIntOrNull()
            ?: throw IllegalArgumentException("端口不是数字：${s.substring(idx + 1)}")
        if (port !in 1..65535) throw IllegalArgumentException("端口超出范围：$port")
        return host to port
    }

    fun setHost(spec: String) {
        val v = spec.trim()
        hostSpec = v
        if (v.isNotEmpty()) prefs.edit().putString(KEY_HOST, v).apply()
    }

    private fun closeClient() {
        val c = client
        client = null
        activeSpec = null
        try { c?.close() } catch (_: Exception) {}
        facts = null
        rooted = false
    }

    private fun connectInternal(spec: String): AdbClient {
        val (host, port) = parseHostSpec(spec)
        closeClient()
        var attempt = 0
        while (true) {
            attempt++
            val c = AdbClient(host, port, keys)
            try {
                c.connect(
                    timeoutMs = 20_000L,
                    onAuthHint = { msg ->
                        status = msg
                        log(msg)
                        notifyState()
                    },
                    onLog = ::log
                )
            } catch (e: Exception) {
                c.close()
                val authTimeout = e is java.io.IOException &&
                    e.message?.contains("ADB 认证超时") == true
                if (attempt == 1 && authTimeout) {
                    // 这台车首次认证经常超时、第二次秒连；把用户的手动第二次点击变成自动重试。
                    log("首次 ADB 认证超时（20 秒），自动重试一次…")
                    status = "首次认证超时，正在自动重试…"
                    notifyState()
                    continue
                }
                status = "未连接（连接失败）"
                activeSpec = null
                notifyState()
                throw e
            }
            client = c
            activeSpec = spec
            hostSpec = spec
            prefs.edit().putString(KEY_HOST, spec).apply()
            facts = null
            rooted = false
            status = "已连接 $spec"
            notifyState()
            return c
        }
    }

    /**
     * 每次真正使用连接前调用：
     *  - 连接还在、地址没变且刚用过 → 直接返回；
     *  - 空闲较久或车机重启后 → 先 ping，失败则重连（自动清掉“明明断了却显示已连接”的旧状态）。
     */
    private fun ensureConnected() {
        val c = client
        if (c != null && c.isConnected && activeSpec == hostSpec) {
            if (c.idleMs() < HEALTH_IDLE_MS || c.ping(8_000L)) return
            log("ADB 连接无响应（可能车机重启或网络中断），自动重连…")
        } else if (c != null && activeSpec != hostSpec) {
            log("目标地址已变化，重新连接 $hostSpec …")
        } else if (c != null) {
            log("ADB 连接已断开，重新连接…")
        }
        closeClient()
        val s = hostSpec.trim()
        if (s.isEmpty()) throw IllegalStateException("未填写车机 ADB 地址")
        connectInternal(s)
        log("已重新连接 $s")
    }

    private fun needClient(): AdbClient = client ?: throw IllegalStateException("未连接车机")

    fun connect(spec: String) {
        val s = spec.trim()
        if (s.isEmpty()) {
            toast("请先填写车机 ADB 地址，例如 192.168.5.113:5555")
            return
        }
        setHost(s)
        launch("连接") {
            connectInternal(s)
            factsText = "已连接，正在只读探测…"
            notifyState()
            log("✅ 连接成功：$s")
            probeInternal()
        }
    }

    fun disconnect() {
        if (busy) {
            toast("任务执行中，暂不允许断开")
            return
        }
        closeClient()
        status = "未连接"
        factsText = "连接后点击「只读探测」核对设备身份与活动槽"
        notifyState()
        log("已断开")
    }

    // ------------------------------------------------------------ facts/root

    private fun updateFactsText(f: DeviceFacts) {
        val match = if (f.isTarget) "✅ 系统版本/构建与目标匹配" else "⚠️ 系统版本/构建与目标不完全一致，请自行确认"
        val bootImageName = try {
            installer.bootImageForSystem(f).name
        } catch (_: Exception) {
            null
        }
        factsText = buildString {
            append("$match\n")
            append("系统版本: ${f.versionDisplay()}\n")
            append("系统构建: ${f.buildIncremental.ifEmpty { "?" }}\n")
            append("boot 镜像: ${bootImageName ?: "❌ 当前系统版本不在支持列表，禁止刷 boot"}\n")
            append("指纹: ${f.fingerprint}\n")
            append("Android: ${f.android} (SDK ${f.sdk})\n")
            append("内核: ${f.kernel}\n")
            append("槽位: ${f.slot.ifEmpty { "(A-only)" }} → ${f.bootPartition} (${f.bootNode.ifEmpty { "?" }}) / ${f.recoveryPartition} (${f.recoveryNode.ifEmpty { "?" }})\n")
            append("locked=${f.locked} vb=${f.vbState} ${f.uid} SELinux=${f.seLinux}\n")
            append("只读探测完成，未写入任何分区")
        }
    }

    private fun refreshFacts(): DeviceFacts {
        val f = installer.readFacts(needClient(), ::log)
        facts = f
        updateFactsText(f)
        notifyState()
        return f
    }

    private fun probeInternal() {
        refreshFacts()
    }

    private fun ensureFacts(): DeviceFacts {
        ensureConnected()
        return facts ?: refreshFacts()
    }

    private fun partitionOf(kind: String, f: DeviceFacts): String = "$kind${f.slot}"

    fun partitionLabel(kind: String): String = "$kind${facts?.slot ?: "?"}"

    /** 记录当前系统和将要使用的 boot 镜像；2511250 版本还要提醒共用模块的兼容性问题。 */
    private fun logBootVersionInfo(f: DeviceFacts, image: java.io.File) {
        log("当前系统版本 ${f.versionDisplay()}，系统构建 ${f.buildIncremental} → boot 镜像：${image.name}")
        if (image.name == "boot_2511250.img") {
            log("⚠️ 13.1.22.2511250.1 系统较旧，/data/adb/modules 与 2601230 共用；若用该版本启动后 SystemUI/桌面崩溃，请先禁用不兼容的模块（如 bydautoservice_nosig），或整套升级到更新的受支持版本。")
        }
        if (f.versionList().size > 1) {
            log("注意：两个版本属性值不一致（${f.versionList().joinToString(" / ")}），已按系统构建 ${f.buildIncremental} 选择 ${image.name}。")
        }
    }

    private fun doRoot() {
        ensureConnected()
        rooted = installer.tempRoot(needClient(), rootConfig, ::log)
        if (!rooted) {
            throw IllegalStateException("未获得 root，请参考上方日志；若旧 daemon 占用请重启车机后重试")
        }
        log("root 可用：${installer.rootShellHint()} -c '<命令>'")
    }

    private fun ensureRooted() {
        ensureConnected()
        if (installer.checkRoot(needClient(), ::log)) {
            rooted = true
            return
        }
        rooted = false
        doRoot()
    }

    // ---------------------------------------------------------------- flows

    fun probe() = launch("只读探测") {
        ensureConnected()
        probeInternal()
    }

    fun root() = launch("临时提权") {
        ensureRooted()
    }

    private fun doBackup() {
        ensureRooted()
        val f = ensureFacts()
        installer.backupPartition(needClient(), partitionOf("boot", f), ::log) { progressBytes(it) }
        installer.backupPartition(needClient(), partitionOf("recovery", f), ::log) { progressBytes(it) }
    }

    fun backup() = launch("备份分区") {
        doBackup()
    }

    private fun doFlashBoot() {
        ensureConnected()
        val pre = ensureFacts()
        val preImage = installer.bootImageForSystem(pre) // 版本/构建不支持时在提权前就报错
        logBootVersionInfo(pre, preImage)
        ensureRooted()
        val f = facts ?: refreshFacts()
        val image = installer.bootImageForSystem(f)
        installer.flashImage(needClient(), image, partitionOf("boot", f), ::log) { s, t -> progressPush(s, t) }
    }

    fun flashBoot() = launch("刷入 boot") {
        doFlashBoot()
    }

    private fun doFlashTwrp() {
        ensureRooted()
        val f = ensureFacts()
        installer.flashImage(needClient(), installer.recoveryImage, partitionOf("recovery", f), ::log) { s, t -> progressPush(s, t) }
    }

    fun flashTwrp() = launch("刷入 TWRP") {
        doFlashTwrp()
    }

    fun installMagisk() = launch("安装 Magisk.apk") {
        ensureConnected()
        installer.installMagisk(needClient(), ::log) { s, t -> progressPush(s, t) }
    }

    fun rebootRecovery() = launch("重启到 Recovery") {
        ensureConnected()
        installer.rebootToRecovery(needClient(), ::log)
        afterReboot()
    }

    fun rebootSystem() = launch("重启系统") {
        ensureConnected()
        installer.rebootSystem(needClient(), ::log)
        afterReboot()
    }

    fun rebootBootloader() = launch("重启至 Fastboot") {
        ensureConnected()
        installer.rebootBootloader(needClient(), ::log)
        afterReboot()
    }

    fun all() = launch("一键全流程") {
        ensureConnected()
        probeInternal()
        installer.bootImageForSystem(ensureFacts()) // 版本/构建不支持时在提权前中止；boot 按系统版本选择
        ensureRooted()
        doBackup()
        doFlashBoot()
        doFlashTwrp()
        ensureConnected()
        installer.installMagisk(needClient(), ::log) { s, t -> progressPush(s, t) }
        log("✅ 全流程完成。可点击「重启到 Recovery」进入 TWRP。")
    }

    private fun afterReboot() {
        log("已发送重启命令，车机重启时 ADB 连接会断开。")
        closeClient()
        status = "已发送重启命令（连接已断开）"
        factsText = "车机正在重启。等待 30~60 秒后再点「连接」。"
        notifyState()
    }

    // -------------------------------------------------------------- settings

    fun setRootConfig(prepressMb: Int, selinuxMode: String) {
        val mode = selinuxMode.trim().ifEmpty { "page" }
        val cfg = RootConfig(
            prepressMb = prepressMb.coerceIn(0, 8192),
            selinuxMode = mode
        )
        rootConfig = cfg
        prefs.edit()
            .putInt(KEY_PREPRESS, cfg.prepressMb)
            .putString(KEY_SELINUX, cfg.selinuxMode)
            .apply()
    }

    fun importKey(pem: String) = launch("导入 ADB 密钥") {
        keys.replaceWithPem(pem)
        closeClient()
        status = "未连接（已更换密钥，请重新连接）"
        updateKeyFingerprint()
        log("已导入 ADB 私钥；若该 key 已在车机授权，现在可直接连接。")
    }

    fun resetKey() = launch("刷新 ADB 密钥") {
        keys.resetKey()
        closeClient()
        status = "未连接（已刷新密钥，请重新授权后连接）"
        updateKeyFingerprint()
        log("已重新生成本机 ADB 密钥，指纹：${keys.fingerprint()}，请在车机重新授权")
    }

    fun clearLog() {
        synchronized(logLines) { logLines.clear() }
        main.post { listener?.onLogReset("") }
    }

    // ------------------------------------------------------------- progress

    private fun progressPush(sent: Long, total: Long) {
        if (total <= 0) return
        val now = System.currentTimeMillis()
        if (sent == total || now - lastProgressLog > 1500) {
            lastProgressLog = now
            log("  传输 ${sent * 100 / total}% (${sent / 1024 / 1024}/${total / 1024 / 1024} MB)")
        }
    }

    private fun progressBytes(bytes: Long) {
        val now = System.currentTimeMillis()
        if (now - lastProgressLog > 1500) {
            lastProgressLog = now
            log("  备份 ${bytes / 1024 / 1024} MB")
        }
    }

    override fun onCleared() {
        listener = null
        try { client?.close() } catch (_: Exception) {}
        client = null
        worker.shutdownNow()
        super.onCleared()
    }
}
