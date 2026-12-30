package com.bqmz001.byd13twrpinstaller

import android.os.Bundle
import android.text.method.ScrollingMovementMethod
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.CheckBox
import android.widget.TextView
import android.widget.Toast
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.google.android.material.textfield.TextInputEditText

class MainActivity : AppCompatActivity() {

    private val vm: MainViewModel by viewModels()

    private lateinit var hostEdit: TextInputEditText
    private lateinit var connStatus: TextView
    private lateinit var keyFingerprint: TextView
    private lateinit var factsText: TextView
    private lateinit var logText: TextView
    private lateinit var confirmBox: CheckBox
    private lateinit var prepressEdit: TextInputEditText
    private lateinit var selinuxEdit: TextInputEditText
    private lateinit var connectBtn: Button
    private lateinit var disconnectBtn: Button
    private var connectBtnLabel = "连接"

    private val ui = object : MainViewModel.Listener {
        override fun onLog(line: String) {
            if (!::logText.isInitialized) return
            logText.append("$line\n")
            scrollLogToBottom()
        }

        override fun onLogReset(text: String) {
            if (!::logText.isInitialized) return
            logText.text = text
            scrollLogToBottom()
        }

        override fun onState(state: MainViewModel.UiState) {
            if (!::connectBtn.isInitialized) return
            render(state)
        }
    }

    private val pickKey = registerForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            val pem = contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                ?: error("无法读取所选文件")
            vm.importKey(pem)
        } catch (e: Exception) {
            Toast.makeText(this, "导入私钥失败：${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_main)
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.main)) { v, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        hostEdit = findViewById(R.id.hostEdit)
        connStatus = findViewById(R.id.connStatus)
        keyFingerprint = findViewById(R.id.keyFingerprint)
        factsText = findViewById(R.id.factsText)
        logText = findViewById(R.id.logText)
        logText.movementMethod = ScrollingMovementMethod()
        factsText.movementMethod = ScrollingMovementMethod()
        confirmBox = findViewById(R.id.confirmBox)
        prepressEdit = findViewById(R.id.prepressEdit)
        selinuxEdit = findViewById(R.id.selinuxEdit)
        connectBtn = findViewById(R.id.connectBtn)
        disconnectBtn = findViewById(R.id.disconnectBtn)
        connectBtnLabel = connectBtn.text.toString()

        if (savedInstanceState == null) {
            hostEdit.setText(vm.initialHost)
            prepressEdit.setText(vm.initialPrepress.toString())
            selinuxEdit.setText(vm.initialSelinux)
        }

        connectBtn.setOnClickListener { vm.connect(hostEdit.text?.toString()?.trim().orEmpty()) }
        disconnectBtn.setOnClickListener { vm.disconnect() }
        findViewById<Button>(R.id.importKeyBtn).setOnClickListener { pickKey.launch("*/*") }
        findViewById<Button>(R.id.resetKeyBtn).setOnClickListener {
            AlertDialog.Builder(this)
                .setTitle("刷新 ADB 密钥")
                .setMessage("将重新生成本机 RSA 密钥，需要在车机上重新授权。仅在需要重刷密钥时才点，继续？")
                .setNegativeButton("取消", null)
                .setPositiveButton("刷新") { _, _ -> vm.resetKey() }
                .show()
        }
        findViewById<Button>(R.id.probeBtn).setOnClickListener {
            setHost()
            vm.probe()
        }
        findViewById<Button>(R.id.rootBtn).setOnClickListener {
            confirmWrite("临时提权", "将优先复用系统 su；若没有系统 su，会向 /data/local/tmp 推送 kgsl_root 并运行内核漏洞获取临时 root。\n运行期间车机负载很高，可能短暂卡顿。") {
                setHost()
                applyRootConfig()
                vm.root()
            }
        }
        findViewById<Button>(R.id.backupBtn).setOnClickListener {
            confirmWrite("备份分区", "将只读备份当前活动槽的 boot 与 recovery 到手机本地。") {
                setHost()
                vm.backup()
            }
        }
        findViewById<Button>(R.id.flashBootBtn).setOnClickListener {
            confirmWrite("刷入 Magisk-patched boot", "目标分区：/dev/block/by-name/${vm.partitionLabel("boot")}\n镜像按当前系统版本选择：\n  13.1.22.2511250.1 → boot_2511250.img（2511250 原厂 boot + Magisk 26001）\n  13.1.22.2601230.1 → boot_2601230.img（2601230 原厂 boot + Magisk 26001）\n  13.1.22.2605271.1 → boot_2605271.img（2605271 原厂 boot + Magisk 26001）\n其它版本，或系统版本属性与系统构建不一致时，拒绝刷写。\n13.1.22.2511250.1 系统较旧且与 2601230 共用 /data/adb/modules，若用该版本启动后 SystemUI/桌面崩溃，请先禁用不兼容的模块。") {
                setHost()
                vm.flashBoot()
            }
        }
        findViewById<Button>(R.id.flashTwrpBtn).setOnClickListener {
            confirmWrite("刷入 TWRP recovery", "目标分区：/dev/block/by-name/${vm.partitionLabel("recovery")}\n镜像：recovery_twrp.img（两个槽位通用；同一镜像按当前活动槽写入对应 recovery 分区）") {
                setHost()
                vm.flashTwrp()
            }
        }
        findViewById<Button>(R.id.installMagiskBtn).setOnClickListener {
            confirmWrite("安装 Magisk.apk", "将通过 adb pm install 把内置 Magisk.apk 安装到车机。") {
                setHost()
                vm.installMagisk()
            }
        }
        findViewById<Button>(R.id.rebootRecoveryBtn).setOnClickListener {
            confirmWrite("重启到 Recovery", "将通过 adb reboot recovery 重启进入 Recovery（不依赖临时 root）。请确认 TWRP 已刷入。") {
                setHost()
                applyRootConfig()
                vm.rebootRecovery()
            }
        }
        findViewById<Button>(R.id.rebootSystemBtn).setOnClickListener {
            confirmWrite("重启系统", "将执行 adb reboot，车机正常重启。") {
                setHost()
                vm.rebootSystem()
            }
        }
        findViewById<Button>(R.id.rebootBootloaderBtn).setOnClickListener {
            confirmWrite("重启至 Fastboot", "将执行 adb reboot bootloader，车机进入 fastboot 模式（可通过 USB 连接电脑）。") {
                setHost()
                vm.rebootBootloader()
            }
        }
        findViewById<Button>(R.id.allBtn).setOnClickListener {
            confirmWrite("一键执行全流程", "顺序执行：临时提权 → 备份 boot/recovery → 刷 Magisk boot → 刷 TWRP → 安装 Magisk.apk。\nboot 按当前系统版本选择：13.1.22.2511250.1 → boot_2511250.img，13.1.22.2601230.1 → boot_2601230.img，13.1.22.2605271.1（eng.build.20260806.045857）→ boot_2605271.img；其它版本或版本与系统构建不一致时在写入前中止。\nrecovery_twrp.img 两槽通用。\n13.1.22.2511250.1 系统较旧且与 2601230 共用 /data/adb/modules，若用该版本启动后 SystemUI/桌面崩溃，请先禁用不兼容模块。\n请保证手机与车机供电稳定。") {
                setHost()
                applyRootConfig()
                vm.all()
            }
        }
        findViewById<Button>(R.id.clearLogBtn).setOnClickListener { vm.clearLog() }
    }

    override fun onStart() {
        super.onStart()
        vm.bind(ui)
    }

    override fun onStop() {
        vm.unbind(ui)
        super.onStop()
    }

    private fun setHost() {
        vm.setHost(hostEdit.text?.toString()?.trim().orEmpty())
    }

    private fun applyRootConfig() {
        val prepress = prepressEdit.text?.toString()?.trim()?.toIntOrNull() ?: 2048
        val selinux = selinuxEdit.text?.toString()?.trim().orEmpty().ifEmpty { "page" }
        vm.setRootConfig(prepress, selinux)
    }

    private fun render(state: MainViewModel.UiState) {
        setButtonsEnabled(!state.busy)
        connectBtn.text = if (state.busy && state.taskName == "连接") "连接中…" else connectBtnLabel
        connStatus.text = state.status
        factsText.text = state.factsText
        keyFingerprint.text = "本机 ADB 公钥指纹 (MD5，应与车机弹窗一致):\n${state.keyFingerprint}"
        if (state.busy) {
            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
    }

    private fun confirmWrite(title: String, message: String, action: () -> Unit) {
        if (!confirmBox.isChecked) {
            Toast.makeText(this, "请先勾选「我已确认设备匹配并了解写 boot/recovery 的风险」", Toast.LENGTH_LONG).show()
            return
        }
        AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(message)
            .setNegativeButton("取消", null)
            .setPositiveButton("确认执行") { _, _ -> action() }
            .show()
    }

    private fun setButtonsEnabled(enable: Boolean) {
        for (id in listOf(
            R.id.connectBtn, R.id.disconnectBtn, R.id.probeBtn, R.id.rootBtn, R.id.backupBtn,
            R.id.flashBootBtn, R.id.flashTwrpBtn, R.id.installMagiskBtn, R.id.rebootRecoveryBtn,
            R.id.rebootSystemBtn, R.id.rebootBootloaderBtn,
            R.id.allBtn, R.id.importKeyBtn, R.id.resetKeyBtn
        )) findViewById<View>(id).isEnabled = enable
    }

    private fun scrollLogToBottom() {
        val layout = logText.layout ?: return
        val n = layout.lineCount
        if (n > 0) {
            val y = layout.getLineTop(n) - logText.height
            logText.scrollTo(0, maxOf(0, y))
        }
    }
}
