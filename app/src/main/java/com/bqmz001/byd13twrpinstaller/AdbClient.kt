package com.bqmz001.byd13twrpinstaller

import io.github.muntashirakon.adb.AdbAuthenticationFailedException
import io.github.muntashirakon.adb.AdbConnection
import io.github.muntashirakon.adb.AdbPairingRequiredException
import io.github.muntashirakon.adb.AdbStream
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.PrivateKey
import java.security.PublicKey
import java.security.cert.Certificate
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * 基于 libadb-android 的车机 ADB 客户端。
 *
 * 库本身的 AdbConnection.open()、AdbStream.read()/write() 都是无限等待，
 * 一旦 adbd 不响应（车机重启、负载过高、网络半开）worker 就会永久卡死。
 * 这里为每个操作加看门狗：超时后同时 interrupt 工作线程并关闭底层 socket，
 * 确保读/写/打开流都能被唤醒，worker 一定会返回（报错而不是卡死）。
 */
class AdbClient(
    private val host: String,
    private val port: Int,
    private val keys: AdbKeyManager
) {
    companion object {
        const val MODE_755 = 493
        const val MODE_644 = 420
        private const val S_IFREG = 0x8000
        private const val SYNC_DATA_MAX = 60000
        private const val TCP_CONNECT_TIMEOUT_MS = 5000L
        private const val OPEN_TIMEOUT_MS = 15000L
        private const val PUSH_STALL_MS = 45000L
        private const val PUSH_MAX_MS = 10 * 60 * 1000L

        /** 看门狗定时器只做“置位 + interrupt + 异步关连接”，不会阻塞；cancel 后立即移出队列。 */
        private val watchdog: ScheduledExecutorService =
            java.util.concurrent.ScheduledThreadPoolExecutor(1) { r ->
                Thread(r, "adb-watchdog").apply { isDaemon = true }
            }.apply { removeOnCancelPolicy = true }
    }

    private val connLock = Any()

    @Volatile
    private var connection: AdbConnection? = null

    @Volatile
    private var lastSuccessfulIoAt: Long = 0L

    val isConnected: Boolean
        get() = connection?.isConnected == true

    /** 距上次成功 I/O 的毫秒数，用于判断连接是否值得先 ping 一下。 */
    fun idleMs(): Long {
        val t = lastSuccessfulIoAt
        return if (t == 0L) Long.MAX_VALUE else System.currentTimeMillis() - t
    }

    private fun takeConnection(): AdbConnection? {
        synchronized(connLock) {
            val c = connection
            connection = null
            return c
        }
    }

    /**
     * 关闭连接但不阻塞调用线程：lib 的 close() 会 join 连接线程，
     * 半开连接时可能卡住，所以放到独立 daemon 线程里执行。
     */
    fun close() {
        val c = takeConnection() ?: return
        Thread({
            try { c.close() } catch (_: Exception) {}
        }, "adb-close").apply { isDaemon = true; start() }
    }

    /**
     * 看门狗到点时调用：先摘掉连接引用，再异步关 socket。
     * 调用线程同时被 interrupt，用以唤醒 AdbStream/AdbConnection 里的 Object.wait()。
     */
    private fun abortConnectionAsync() {
        val c = takeConnection() ?: return
        Thread({
            try { c.close() } catch (_: Exception) {}
        }, "adb-abort").apply { isDaemon = true; start() }
    }

    /**
     * 连接车机。
     *
     * libadb 的 Builder.build() 使用 new Socket(host, port)，没有超时，
     * 车机不在线时可能卡住系统 TCP 超时（可达数分钟）。这里先用带超时的
     * Socket.connect() 探测可达性，再交给 lib 做 ADB 认证。
     */
    fun connect(
        timeoutMs: Long = 20_000,
        onAuthHint: (String) -> Unit = {},
        onLog: (String) -> Unit = {}
    ) {
        close()
        onAuthHint("正在连接 $host:$port …")
        onLog("使用 libadb-android 连接 $host:$port")

        var lastError: Exception? = null
        for (attempt in 1..2) {
            try {
                Socket().use { s -> s.connect(InetSocketAddress(host, port), TCP_CONNECT_TIMEOUT_MS.toInt()) }
                lastError = null
                break
            } catch (e: Exception) {
                lastError = e
                onLog("TCP 连接检查失败 ($attempt/2)：${e.message ?: e.javaClass.simpleName}")
                if (attempt == 1) {
                    try { Thread.sleep(700) } catch (ie: InterruptedException) {
                        Thread.currentThread().interrupt()
                        throw IOException("连接被中断", ie)
                    }
                }
            }
        }
        if (lastError != null) {
            throw IOException(
                "无法连接车机 $host:$port（TCP 不可达：${lastError.message ?: lastError.javaClass.simpleName}）。" +
                    "请确认车机已开启网络 ADB（adb tcpip 5555）、IP/端口正确、手机与车机在同一网络。",
                lastError
            )
        }

        val pair = keys.getKeyPair()
        // 普通 TCP 连接下证书只用于取 getPublicKey()，用最小 Certificate 包装即可
        val cert = PublicKeyCertificate(pair.public)
        val conn = try {
            AdbConnection.Builder(host, port)
                .setApi(29) // 车机 Android 10
                .setPrivateKey(pair.private as PrivateKey)
                .setCertificate(cert)
                .setDeviceName("BYD13-TWRP-Installer")
                .build()
        } catch (e: Exception) {
            throw IOException("打开 ADB TCP 连接失败：${e.message ?: e.javaClass.simpleName}", e)
        }

        val ok = try {
            // 第三个参数保持 false：等待车机上用户点“允许”，而不是直接判定认证失败
            conn.connect(timeoutMs, TimeUnit.MILLISECONDS, false)
        } catch (e: AdbAuthenticationFailedException) {
            closeAsync(conn)
            throw IOException(
                "ADB 认证被拒绝。请先在车机上点「允许」，或通过「导入已授权 adbkey」导入电脑上已授权的那把私钥后再连接。",
                e
            )
        } catch (e: AdbPairingRequiredException) {
            closeAsync(conn)
            throw IOException("该车机要求 ADB 配对（Android 11+ 无线调试），当前地址无法直接连接。", e)
        } catch (e: InterruptedException) {
            closeAsync(conn)
            Thread.currentThread().interrupt()
            throw IOException("ADB 连接被中断", e)
        } catch (e: Exception) {
            closeAsync(conn)
            throw IOException("ADB 连接失败：${e.message ?: e.javaClass.simpleName}", e)
        }

        if (!ok) {
            closeAsync(conn)
            throw IOException(
                "ADB 认证超时（${timeoutMs / 1000} 秒）。若车机弹出了授权框，请勾选「一律允许」并点「允许」后重新连接；" +
                    "若反复弹窗，说明本机公钥未入库，可导入电脑上已授权的 adbkey。"
            )
        }
        synchronized(connLock) { connection = conn }
        lastSuccessfulIoAt = System.currentTimeMillis()
        onLog("CNXN 认证成功 (maxdata=${conn.maxData})")
    }

    private fun requireConn(): AdbConnection = connection ?: throw IOException("ADB 未连接")

    private fun closeAsync(c: AdbConnection) {
        Thread({
            try { c.close() } catch (_: Exception) {}
        }, "adb-close").apply { isDaemon = true; start() }
    }

    private fun openStream(destination: String): AdbStream {
        return try {
            requireConn().open(destination)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            throw IOException("打开 ADB 流被中断", e)
        } catch (e: Exception) {
            throw IOException("打开 ADB 流失败 ($destination): ${e.message ?: e.javaClass.simpleName}", e)
        }
    }

    /** 命令级看门狗：fire 之后 worker 被中断、socket 被关闭，当前操作必定能返回。 */
    private inner class Deadline(private val timeoutMs: Long, private val label: String) {
        private val worker = Thread.currentThread()
        private val state = AtomicInteger(0) // 0=active 1=cancelled 2=timed out
        @Volatile var timedOut: Boolean = false
            private set
        private val future = if (timeoutMs > 0) {
            watchdog.schedule({
                if (state.compareAndSet(0, 2)) {
                    timedOut = true
                    worker.interrupt()
                    abortConnectionAsync()
                }
            }, timeoutMs, TimeUnit.MILLISECONDS)
        } else null

        fun cancel() {
            if (state.compareAndSet(0, 1)) {
                future?.cancel(false)
            } else if (state.get() == 2) {
                // 清除可能已经打在 worker 身上的 interrupt，避免影响后续任务
                Thread.interrupted()
            }
        }
    }

    /**
     * 执行 shell 命令，输出实时回调并返回完整文本。
     * stopMarker 命中即收尾；timeoutMs 到期强制关流并抛异常，绝不静默返回半截结果。
     */
    fun shell(
        command: String,
        onOutput: ((String) -> Unit)? = null,
        timeoutMs: Long = 60000,
        stopMarker: String? = null
    ): String {
        val deadline = Deadline(timeoutMs, "shell:${command.take(100)}")
        val all = StringBuilder()
        var stream: AdbStream? = null
        var failure: Exception? = null
        var stopHit = false
        var streamOpened = false
        try {
            stream = openStream("shell:$command")
            streamOpened = true
            stream.openInputStream().use { ins ->
                val buf = ByteArray(16384)
                val pending = java.io.ByteArrayOutputStream()
                while (!stopHit) {
                    val n = try { ins.read(buf) } catch (e: IOException) { failure = e; break }
                    if (n < 0) break
                    if (n == 0) continue
                    pending.write(buf, 0, n)
                    val arr = pending.toByteArray()
                    var cut = arr.size
                    while (cut > 0 && (arr[cut - 1].toInt() and 0xC0) == 0x80) cut--
                    if (cut > 0) {
                        val text = String(arr, 0, cut, StandardCharsets.UTF_8)
                        all.append(text)
                        onOutput?.invoke(text)
                        pending.reset()
                        pending.write(arr, cut, arr.size - cut)
                        if (stopMarker != null && !stopHit) {
                            val idx = all.indexOf(stopMarker)
                            // 标记后须再收到至少一个字符（通常是换行）才收尾，避免半包截断
                            if (idx >= 0 && all.length > idx + stopMarker.length) stopHit = true
                        }
                    }
                }
                if (!stopHit && pending.size() > 0) {
                    val text = pending.toString("UTF-8")
                    all.append(text)
                    onOutput?.invoke(text)
                }
            }
        } catch (e: Exception) {
            failure = e
        } finally {
            // 超时后 socket 已被看门狗关闭，这里不要再碰 stream，避免 sendPacket 再次阻塞
            if (!deadline.timedOut) {
                try { stream?.close() } catch (_: Exception) {}
            }
            deadline.cancel()
        }
        if (deadline.timedOut) {
            throw IOException("ADB 命令超时（${timeoutMs} ms）：${command.take(120)}", failure)
        }
        if (!stopHit && failure != null) {
            // 带 stopMarker 的命令没收到标记就断流，按失败处理；
            // 不带标记的普通命令（清理/重启等）沿用旧行为：远端 CLSE 有时表现为 IOException，保留已读输出。
            if (stopMarker != null || !streamOpened) {
                throw if (failure is IOException) failure else IOException("ADB shell 执行失败：${failure.message}", failure)
            }
        }
        lastSuccessfulIoAt = System.currentTimeMillis()
        return all.toString()
    }

    /**
     * 执行 shell 并把原始字节写入本地文件（用于备份分区镜像）。
     * expectedBytes>0 时读满即停；stallMs 内无新数据、或总时长超过 timeoutMs 即中止并抛异常。
     */
    fun shellToFile(
        command: String,
        dest: File,
        timeoutMs: Long = 600000,
        onProgress: ((Long) -> Unit)? = null,
        expectedBytes: Long = -1L,
        stallMs: Long = 60000L
    ): Long {
        val worker = Thread.currentThread()
        val done = AtomicBoolean(false)
        val timedOut = AtomicBoolean(false)
        val startedAt = System.currentTimeMillis()
        val lastDataAt = AtomicLong(startedAt)
        var stream: AdbStream? = null
        var total = 0L
        var failure: Exception? = null

        // 在 open 之前启动：open() 本身也可能无限等待
        val watcher = Thread({
            while (!done.get()) {
                try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                if (done.get()) break
                val now = System.currentTimeMillis()
                val idle = now - lastDataAt.get()
                if (idle > stallMs || now - startedAt > timeoutMs) {
                    if (timedOut.compareAndSet(false, true)) {
                        worker.interrupt()
                        abortConnectionAsync()
                    }
                    break
                }
            }
        }, "adb-file-watchdog").apply { isDaemon = true; start() }

        try {
            stream = openStream("shell:$command")
            lastDataAt.set(System.currentTimeMillis())
            stream.openInputStream().use { ins ->
                dest.outputStream().use { fos ->
                    val buf = ByteArray(65536)
                    while (true) {
                        if (expectedBytes > 0 && total >= expectedBytes) break
                        val n = try { ins.read(buf) } catch (e: IOException) { failure = e; break }
                        if (n < 0) break
                        if (n == 0) continue
                        val toWrite = if (expectedBytes > 0) minOf(n.toLong(), expectedBytes - total).toInt() else n
                        fos.write(buf, 0, toWrite)
                        total += toWrite
                        lastDataAt.set(System.currentTimeMillis())
                        onProgress?.invoke(total)
                    }
                    fos.flush()
                }
            }
        } catch (e: Exception) {
            failure = e
        } finally {
            done.set(true)
            watcher.interrupt()
            if (!timedOut.get()) {
                try { stream?.close() } catch (_: Exception) {}
            }
        }
        if (timedOut.get()) {
            Thread.interrupted()
            val reason = if (System.currentTimeMillis() - lastDataAt.get() > stallMs) "长时间无数据" else "总超时"
            throw IOException("读取数据超时（$reason，已接收 $total 字节）：${command.take(100)}", failure)
        }
        if (expectedBytes > 0 && total < expectedBytes) {
            throw IOException(
                "数据不完整：收到 $total / $expectedBytes 字节" + (failure?.let { "（${it.message}）" } ?: ""),
                failure
            )
        }
        if (failure != null && (expectedBytes <= 0 || total < expectedBytes)) {
            throw if (failure is IOException) failure else IOException("读取数据失败：${failure.message}", failure)
        }
        lastSuccessfulIoAt = System.currentTimeMillis()
        return total
    }

    /** 通过 sync 协议推送本地文件到车机（在库的 sync: 流上跑标准 sync 报文）。 */
    fun push(
        localFile: File,
        remotePath: String,
        mode: Int = MODE_755,
        onProgress: ((Long, Long) -> Unit)? = null
    ) {
        val total = localFile.length()
        val worker = Thread.currentThread()
        val done = AtomicBoolean(false)
        val timedOut = AtomicBoolean(false)
        val startedAt = System.currentTimeMillis()
        val lastDataAt = AtomicLong(startedAt)
        var stream: AdbStream? = null
        var sent = 0L
        var failure: Exception? = null

        val watcher = Thread({
            while (!done.get()) {
                try { Thread.sleep(1000) } catch (_: InterruptedException) { break }
                if (done.get()) break
                val now = System.currentTimeMillis()
                if (now - lastDataAt.get() > PUSH_STALL_MS || now - startedAt > PUSH_MAX_MS) {
                    if (timedOut.compareAndSet(false, true)) {
                        worker.interrupt()
                        abortConnectionAsync()
                    }
                    break
                }
            }
        }, "adb-push-watchdog").apply { isDaemon = true; start() }

        try {
            stream = openStream("sync:")
            lastDataAt.set(System.currentTimeMillis())
            val out = stream.openOutputStream()
            val ins = stream.openInputStream()
            val sendArg = "$remotePath,${mode or S_IFREG}"
            val argBytes = sendArg.toByteArray(Charsets.UTF_8)
            out.write(syncHeader("SEND", argBytes.size) + argBytes)
            out.flush()
            lastDataAt.set(System.currentTimeMillis())

            FileInputStream(localFile).use { fis ->
                val buf = ByteArray(SYNC_DATA_MAX)
                while (true) {
                    val n = fis.read(buf)
                    if (n <= 0) break
                    out.write(syncHeader("DATA", n) + buf.copyOfRange(0, n))
                    out.flush()
                    sent += n
                    lastDataAt.set(System.currentTimeMillis())
                    onProgress?.invoke(sent, total)
                }
            }
            out.write(syncHeader("DONE", (System.currentTimeMillis() / 1000).toInt()))
            out.flush()
            lastDataAt.set(System.currentTimeMillis())

            val resp = ByteArray(8)
            var off = 0
            while (off < 8) {
                val r = try { ins.read(resp, off, 8 - off) } catch (e: IOException) { throw IOException("sync 读取 OKAY 失败", e) }
                if (r < 0) throw IOException("sync 读取 OKAY 失败（连接已断开）")
                off += r
                lastDataAt.set(System.currentTimeMillis())
            }
            val id = String(resp, 0, 4, Charsets.US_ASCII)
            val len = ByteBuffer.wrap(resp, 4, 4).order(ByteOrder.LITTLE_ENDIAN).int
            if (id != "OKAY") {
                var msg = ""
                if (len in 1..4096) {
                    val err = ByteArray(len)
                    var e = 0
                    while (e < len) {
                        val r = try { ins.read(err, e, len - e) } catch (_: IOException) { -1 }
                        if (r < 0) break
                        e += r
                    }
                    msg = String(err, 0, e, Charsets.UTF_8)
                }
                throw IOException("push 失败：$id $msg")
            }
        } catch (e: Exception) {
            failure = e
        } finally {
            done.set(true)
            watcher.interrupt()
            if (!timedOut.get()) {
                try { stream?.close() } catch (_: Exception) {}
            }
        }
        if (timedOut.get()) {
            Thread.interrupted()
            throw IOException(
                "推送超时（已发送 $sent / $total 字节）：$remotePath。可能是车机存储慢、ADB 卡住或网络中断。",
                failure
            )
        }
        if (failure != null) {
            throw if (failure is IOException) failure else IOException("推送失败：${failure.message}", failure)
        }
        lastSuccessfulIoAt = System.currentTimeMillis()
    }

    /** 发送 ADB reboot service（等价于 adb reboot [target]），不依赖 root。 */
    fun reboot(target: String = "") {
        val deadline = Deadline(5000L, "reboot:$target")
        try {
            openStream("reboot:$target").close()
        } catch (_: Exception) {
            // 设备重启会断开连接，忽略
        } finally {
            deadline.cancel()
        }
        close()
    }

    /**
     * 尝试 ADB reboot service，返回服务是否被 adbd 接受。
     * 成功时设备会开始重启，调用方不要再继续操作；失败时保留连接，可让调用方尝试其它退路。
     */
    fun tryReboot(target: String = ""): Boolean {
        val deadline = Deadline(5000L, "reboot:$target")
        return try {
            openStream("reboot:$target").close()
            true
        } catch (_: Exception) {
            false
        } finally {
            deadline.cancel()
        }
    }

    /** 轻量探测连接是否还活着；失败时看门狗会关闭连接。 */
    fun ping(timeoutMs: Long = 8000L): Boolean {
        return try {
            shell("echo __PING__", timeoutMs = timeoutMs, stopMarker = "__PING__").contains("__PING__")
        } catch (_: Exception) {
            false
        }
    }

    private fun syncHeader(cmd: String, length: Int): ByteArray {
        return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
            .put(cmd.toByteArray(Charsets.US_ASCII))
            .putInt(length).array()
    }

    /** 仅用于给库提供 getPublicKey() 的最小证书包装（TCP 连接不做 TLS 握手）。 */
    private class PublicKeyCertificate(private val pub: PublicKey) : Certificate("X.509") {
        override fun getPublicKey(): PublicKey = pub
        override fun getEncoded(): ByteArray = byteArrayOf()
        override fun verify(key: PublicKey?) = throw UnsupportedOperationException()
        override fun verify(key: PublicKey?, sigProvider: String?) = throw UnsupportedOperationException()
        override fun toString(): String = "PubKeyCert"
    }
}
