package com.example.crc_test

import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.Process
import android.util.Log
import android.view.View
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import java.util.concurrent.atomic.AtomicBoolean

class MainActivity : AppCompatActivity() {

    companion object {
        private const val TAG = "CRC_test"

        init {
            System.loadLibrary("crc_checker")
            System.loadLibrary("game_core")
            System.loadLibrary("anticheat_detector")
        }

        // ── 作弊判定原因码（与 cpp/anticheat_detector.cpp 一一对应）──

        /** 未检测到 */
        const val CHEAT_NONE = 0

        /** 被外部 ptrace 附加（调试器/注入器） */
        const val CHEAT_PTRACE = 1

        /** 进程被挂起/冻结 */
        const val CHEAT_SUSPENDED = 2

        /** 有人读过缺页诱饵（内存搜索） */
        const val CHEAT_SEARCH = 3

        /** 游戏数值被改（编码/冗余/CRC 不符） */
        const val CHEAT_DATA = 4

        /** 总心跳 / 反作弊任务心跳停了 */
        const val CHEAT_HEARTBEAT = 5

        /** 看门狗判定 */
        const val CHEAT_WATCHDOG = 6

        /** 关键函数耗时异常（单步 / 插桩） */
        const val CHEAT_TIMING = 7

        /** Java 与 native 互校失败 */
        const val CHEAT_CROSS = 8

        /** 调用栈出现匿名可执行地址 */
        const val CHEAT_STACK = 9

        /** native 独立复核 CRC 失败（不经过 crc_checker 那条链） */
        const val CHEAT_CRC = 10

        /** Java 侧结论与 native 不一致，或不再回传 */
        const val CHEAT_JAVA = 11

        /** RELRO/GOT 被改（data-only 注入） */
        const val CHEAT_RELRO = 12

        /** Java 方法被 ART 层 hook（ArtMethod 被替换） */
        const val CHEAT_ART = 13

        /** 操作时序像脚本（间隔过于规律 / 补弹紧跟射击） */
        const val CHEAT_AUTO = 14

        /** 游戏函数被直接调用（调用栈里没有 View 的点击链） */
        const val CHEAT_ORIGIN = 15

        /** 注入痕迹：新增可执行映射 / 私有目录 .so / 匿名 RWX（以前混在 1 里） */
        const val CHEAT_MAPS = 16

        /** 新增匿名可执行页（trampoline / JIT / shellcode） */
        const val CHEAT_ANON_PAGE = 17

        /** Java↔native 互校常量（与 anticheat_detector.cpp 的 kCrossK* 必须一致） */
        private const val K_CROSS_JAVA = 0x6A4E2C31
        private const val K_CROSS_NATIVE = 0x3F19B7E5

        /** 检测间隔 */
        private const val POLL_MS = 500L

        /** 弹窗停留多久后自杀（留时间看完封号原因） */
        private const val KILL_DELAY_MS = 2500L
    }

    // ── 来自 game_core 库 ──
    private external fun nativeGetAmmo(): Int
    private external fun nativeShoot()
    private external fun nativeNoteClick(prov: Int)
    private external fun nativeReload()

    // ── 来自 crc_checker 库（返回 true 表示未篡改）──
    private external fun nativeCheckCRC(): Boolean

    /** 一行 CRC 完整性汇总（三方互校 + 匿名段），长按射击 → 菜单查看 */
    private external fun nativeCrcDiag(): String

    /** 总心跳年龄（毫秒）：>2000 说明 native 心跳线程停了 */
    private external fun nativeHeartbeatAge(): Long

    /** Java↔native 互校：传 seq 和 Java 侧 token，返回 native 侧 token */
    private external fun nativeCrossCheck(seq: Int, javaToken: Int): Int

    /**
     * 把"我在 Java 侧看到的结论"回传给 native。
     * native 手里有真值：对不上（判定被吞/伪造）或 2 秒不回传，都会判 Java 被改。
     */
    private external fun nativeJavaReport(reason: Int, crcOk: Boolean)

    /** 监视一个 Java 方法的 ArtMethod（entry 指向 / access_flags） */
    private external fun nativeWatchJavaMethod(method: java.lang.reflect.Method, tag: String)

    /** 上一条判定详情（弹窗里显示，截图就能定位，不需要 logcat） */
    private external fun nativeLastDetail(): String

    /** 上次运行被看门狗终止的原因；只返回一次（空串 = 没有） */
    private external fun nativeTakeKillReport(): String

    /** 自测：写一条假的死亡记录，下次启动验证弹窗链路 */
    private external fun nativeWriteTestKillNote()

    /** 把 filesDir 交给 native，避免它猜 /data/user/0/<pkg>/files 是否存在 */
    private external fun nativeSetFilesDir(dir: String)

    /** 上报"这次调用是从哪来的"：3 真触摸 / 2 performClick / 1 直接调用 */
    private external fun nativeNoteAction(prov: Int)

    // ── 来自 anticheat_detector 库 ──
    private external fun nativeStartDetector()

    /** 进入前台：开始判定挂起（并丢弃后台期间的时间跳变） */
    private external fun nativeResumeMonitor()

    /** 进入后台：停止判定，避免把系统的后台冻结误判成作弊 */
    private external fun nativePauseMonitor()

    private external fun nativePollCheat(): Int
    private external fun nativePauseMs(): Long
    private external fun nativeTracerPid(): Int

    // ── 诊断接口（靶场调参用）──
    private external fun nativeDumpableGuard(): Boolean
    private external fun nativePollCount(): Long
    private external fun nativeTracerSeenCount(): Long
    private external fun nativeLastTracer(): Int
    private external fun nativeDumpDiagnostics()

    /** 开启 1ms 狂扫抓取窗口（在 GG 操作前点，用来钉死有无 ptrace 附加） */
    private external fun nativeBurstCapture(ms: Int)

    // ── 注入痕迹检测（2026-10-11 新增）──
    // TracerPid 只在 attach 与 detach 之间非 0，注入器 detach 后立刻归零，
    // 异步轮询基本抓不到。新增的检测面改为查「附着结束后依然留在 maps 里的痕迹」
    // （远程 mmap 的可执行落脚点、远程 dlopen 进来的 .so）。
    /** 一行汇总：maps 基线是否建立 / 累计发现几次可疑新增映射 */
    private external fun nativeInjectDiag(): String
    /** 重建 maps 基线并清零计数（对照实验用：先重置，再注入） */
    private external fun nativeInjectResetBaseline()
    /**
     * 自保自证（2026-10-11 新增）：fork 子进程尝试 PTRACE_ATTACH 自己。
     * attach 被拒 = 自保生效（外部 ptrace 注入同样会被挡住）；
     * 这也是"某个注入器是否用 ptrace"的硬答案。
     */
    private external fun nativeSelfAttachTest(): String

    // ── 可行性探针：dlinject 思路在 Android/ARM64 上能否落地 ──
    private external fun nativeProbeSyscall(): Boolean
    private external fun nativeProbeSelfMem(): Boolean
    private external fun nativeProbeWxMaps()

    /** 决定性探针：dlinject 的「覆盖 PC 处指令」在 W^X 下能否成立 */
    private external fun nativeProbeDlinject()

    private lateinit var ammoText: TextView
    private val handler = Handler(Looper.getMainLooper())
    private var crcFailed = false

    /** 互校节流（1s 一次） */
    private var lastCrossMs = 0L

    /** 一旦判定作弊就锁定，避免重复弹窗/重复自杀 */
    private val caught = AtomicBoolean(false)

    /**
     * 自动检测：每 500ms 问一次 native 检测器。
     *
     * native 侧有一个独立线程在看 /proc/self/status 的 TracerPid（ptrace 附加）
     * 和墙上时钟跳变（挂起）。这里只负责拿到结论后弹窗 + 自杀。
     */
    private val detectRunnable = object : Runnable {
        override fun run() {
            if (caught.get()) return

            val reason = runCatching { nativePollCheat() }.getOrDefault(CHEAT_NONE)
            val crcOk = !crcFailed && runCatching { nativeCheckCRC() }.getOrDefault(true)

            // 先回传结论再处理：native 用它来校验"Java 有没有把判定吞掉"
            runCatching { nativeJavaReport(reason, crcOk) }

            if (reason != CHEAT_NONE) {
                onCheatDetected(reason)
                return
            }

            // 顺带保留原有的 CRC 完整性校验
            if (!crcOk) {
                crcFailed = true
                onCheatDetected(CHEAT_NONE, crcTampered = true)
                return
            }

            // 总心跳：native 心跳线程 1s 一拍；停了 2s 就判作弊。
            // 它跑在独立线程里，被人干掉时其他检测可能还在，所以单独看它的年龄。
            val hbAge = runCatching { nativeHeartbeatAge() }.getOrDefault(0L)
            if (hbAge > 2000L) {
                Log.w(TAG, "总心跳停了 ${hbAge}ms")
                onCheatDetected(CHEAT_HEARTBEAT)
                return
            }

            // Java↔native 互校（1s 一次）：两边各算一份 token，对不上就是某一侧被改了
            val nowMs = System.currentTimeMillis()
            if (nowMs - lastCrossMs >= 1000L) {
                lastCrossMs = nowMs
                val seq = (nowMs / 1000L).toInt()
                val expectNative = crossToken(seq, K_CROSS_NATIVE)
                val got = runCatching {
                    nativeCrossCheck(seq, crossToken(seq, K_CROSS_JAVA))
                }.getOrDefault(expectNative)
                if (got != expectNative) {
                    Log.w(TAG, "Java↔native 互校失败: got=$got expect=$expectNative")
                    onCheatDetected(CHEAT_CROSS)
                    return
                }
            }

            handler.postDelayed(this, POLL_MS)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        ammoText = findViewById(R.id.textAmmo)
        val btnShoot: Button = findViewById(R.id.btnShoot)
        val btnReload: Button = findViewById(R.id.btnReload)

        updateAmmoDisplay()

        // 监听器要留引用：一是为了在里面算调用来源，二是为了把它纳入 ArtMethod 监控
        val shootListener = View.OnClickListener {
            val prov = provenanceOfCurrentStack()
            runCatching { nativeNoteAction(prov) }
            runCatching { nativeNoteClick(prov) }     // 看门狗要求 shots <= clicks
            nativeShoot()
            updateAmmoDisplay()
        }
        val reloadListener = View.OnClickListener {
            runCatching { nativeNoteAction(provenanceOfCurrentStack()) }
            nativeReload()
            updateAmmoDisplay()
        }
        btnShoot.setOnClickListener(shootListener)
        btnReload.setOnClickListener(reloadListener)

        // 先把文件目录交给 native（死亡记录落盘用），必须在 nativeStartDetector 之前
        runCatching { nativeSetFilesDir(filesDir.absolutePath) }

        // 自动运行：立刻启动 native 检测线程（幂等）
        runCatching { nativeStartDetector() }
            .onFailure { Log.e(TAG, "检测器启动失败", it) }

        // 监视关键 Java 方法：LSPlant 只改堆里的 ArtMethod，文件 CRC / GOT / 回传都看不见
        runCatching {
            val cls = MainActivity::class.java
            nativeWatchJavaMethod(cls.getDeclaredMethod("updateAmmoDisplay"), "updateAmmoDisplay")
            nativeWatchJavaMethod(cls.getDeclaredMethod("killSelf"), "killSelf")
            nativeWatchJavaMethod(
                cls.getDeclaredMethod("onCheatDetected", Integer.TYPE, java.lang.Boolean.TYPE),
                "onCheatDetected"
            )
            nativeWatchJavaMethod(detectRunnable.javaClass.getDeclaredMethod("run"), "detectRunnable.run")
            // 监听器本身也纳入监控：把来源硬编码成 3 会被这里抓到
            nativeWatchJavaMethod(shootListener.javaClass.getDeclaredMethod("onClick", View::class.java),
                "shoot.onClick")
            nativeWatchJavaMethod(reloadListener.javaClass.getDeclaredMethod("onClick", View::class.java),
                "reload.onClick")
        }.onFailure { Log.w(TAG, "监视 Java 方法失败", it) }

        // 上次是不是被看门狗杀的？窗口挂好之后再弹，避免 onCreate 阶段弹不出来
        val killReport = runCatching { nativeTakeKillReport() }.getOrDefault("")
        if (killReport.isNotBlank()) {
            window.decorView.postDelayed({
                runCatching {
                    // 说明按 reason 区分：ammo/authority_start 不是"心跳停摆"，
                    // 用同一句文案会把排查方向带偏。
                    val why = when {
                        killReport.contains("reason=authority_start") ->
                            "独立弹药账本启动失败（fork / 握手没成功），游戏数据已停用。"
                        killReport.contains("reason=ammo") ->
                            "子弹字段跨进程校验失败：父进程的弹药状态/镜像/不变式和账本对不上。"
                        killReport.contains("reason=childcrc") ->
                            "父进程的游戏代码段和 fork 时刻的副本不一致（代码被改过）。"
                        killReport.contains("reason=childmeta") ->
                            "父进程的 .crcmeta 和 fork 时刻的副本不一致。"
                        killReport.contains("reason=crc") ->
                            "看门狗共享状态 CRC 不符（心跳数据被改）。"
                        killReport.contains("reason=magic") ->
                            "看门狗共享页魔数/版本被改。"
                        else ->
                            "上一个进程心跳停摆超过 5 秒，看门狗子进程直接结束了它。" +
                            "常见原因：被调试器/断点拖慢，或被系统整体冻结。"
                    }
                    AlertDialog.Builder(this)
                        .setTitle("上次运行被看门狗终止")
                        .setMessage(
                            "$killReport\n\n说明：$why\n" +
                            "这段信息也会常驻在「查看注入检测状态」里。"
                        )
                        .setPositiveButton("确定", null)
                        .show()
                }
            }, 400L)
        }

        // 启动时打印一次诊断：能一眼确认 dumpable 守卫是否生效、轮询是否在跑
        runCatching { nativeDumpDiagnostics() }

        // 可行性地基探针：dlinject 思路（免 ptrace 热注入）在 Android 上
        // 依赖 /proc/<tid>/syscall 拿 PC/SP、靠 /proc/<pid>/mem 写 shellcode。
        // 这三行日志用来判断这些读面在本机是否可用。
        runCatching {
            Log.i(TAG, "=== 探针: syscall 可读=" + nativeProbeSyscall() +
                " selfMem 可写=" + nativeProbeSelfMem())
            nativeProbeWxMaps()
            // 决定性探针：W^X 是否拦得住「往 r-x 页写 shellcode」
            nativeProbeDlinject()
        }

        // 长按弹药数字 = 开启 5 秒「1ms 狂扫」抓取窗口（靶场取证用）：
        // 先长按，再立刻去 GG 操作，就能确认到底有没有出现 ptrace 附加。
        // 抓取期间常规判定让位，不会因为取证把自己杀掉。
        ammoText.setOnLongClickListener {
            Log.i(TAG, "开始 5 秒抓取窗口，请立刻去 GG 操作")
            runCatching { nativeDumpDiagnostics() }
            Thread { runCatching { nativeBurstCapture(5000) } }.start()
            true
        }

        // 长按"射击"按钮 = 检测工具菜单（2026-10-11 新增）。
        // 加在这里而不是新增控件：主界面布局保持不动，且弹药数字已被占用。
        btnShoot.setOnLongClickListener {
            showDetectTools()
            true
        }
    }

    /**
     * 注入检测工具菜单（2026-10-11 新增）。
     *
     * 为什么需要它：`TracerPid` 只能反映"此刻是否被跟踪"，注入器 detach 后立刻归零。
     * 加强后的检测面查的是"附着结束后仍在 maps 里的痕迹"，用这个菜单可以：
     *   1) 先重置基线 → 再执行注入 → 看是否被抓到（对照实验的正确姿势）；
     *   2) 直接查看当前检测状态（基线是否已建立、累计抓到几次）。
     */
    private fun showDetectTools() {
        val items = arrayOf(
            "查看注入检测状态",
            "自保自证（尝试 attach 自己）",
            "重置 maps 基线（先重置再注入）",
            "打印完整诊断到 logcat",
            "1ms 狂扫 TracerPid 5 秒",
            "CRC 完整性状态",
            "写测试死亡记录（下次启动弹窗）"
        )
        AlertDialog.Builder(this)
            .setTitle("注入检测")
            .setItems(items) { _, which ->
                when (which) {
                    0 -> {
                        val s = runCatching { nativeInjectDiag() }.getOrDefault("(读取失败)")
                        AlertDialog.Builder(this)
                            .setTitle("注入检测状态")
                            .setMessage(s)
                            .setPositiveButton("确定", null)
                            .show()
                    }
                    1 -> {
                        // 自保自证：fork 子进程 attach 自己，看是否被拒
                        val s = runCatching { nativeSelfAttachTest() }
                            .getOrDefault("(调用失败)")
                        AlertDialog.Builder(this)
                            .setTitle("自保自证")
                            .setMessage(s)
                            .setPositiveButton("确定", null)
                            .show()
                    }
                    2 -> {
                        runCatching { nativeInjectResetBaseline() }
                        Toast.makeText(this, "基线已重置，现在去注入", Toast.LENGTH_SHORT).show()
                    }
                    3 -> runCatching { nativeDumpDiagnostics() }
                    4 -> {
                        Log.i(TAG, "开始 5 秒抓取窗口")
                        Thread { runCatching { nativeBurstCapture(5000) } }.start()
                    }
                    5 -> {
                        val s = runCatching { nativeCrcDiag() }.getOrDefault("(读取失败)")
                        AlertDialog.Builder(this)
                            .setTitle("CRC 完整性")
                            .setMessage(s)
                            .setPositiveButton("确定", null)
                            .show()
                    }
                    6 -> {
                        runCatching { nativeWriteTestKillNote() }
                        Toast.makeText(this, "已写入，杀进程后重开验证", Toast.LENGTH_LONG).show()
                    }
                }
            }
            .show()
    }

    override fun onResume() {
        super.onResume()
        // 回到前台：开启挂起判定。
        // 注意这里不做「恢复后立刻判定」——后台冻结期间的时间跳变由
        // native 侧的代际计数整段丢弃，否则切后台再回来就会被误封。
        if (!caught.get()) {
            runCatching { nativeStartDetector() }
            runCatching { nativeResumeMonitor() }
            handler.removeCallbacks(detectRunnable)
            handler.postDelayed(detectRunnable, POLL_MS)
        }
    }

    override fun onPause() {
        super.onPause()
        // 进后台就停判定：此后 Android 冻结本进程产生的时间跳变不计入。
        runCatching { nativePauseMonitor() }
        handler.removeCallbacks(detectRunnable)
    }

    override fun onDestroy() {
        super.onDestroy()
        handler.removeCallbacks(detectRunnable)
    }

    /**
     * 与 crc_engine.h 的 crc32_of() + 异或完全一致的 token。
     * 注意：这是 Java 侧的独立实现，故意不复用 native —— 互校的意义就在这里。
     */
    private fun crossToken(seq: Int, k: Int): Int {
        var c = -1
        for (i in 0 until 4) {
            c = c xor ((seq ushr (8 * i)) and 0xFF)
            repeat(8) {
                c = if ((c and 1) != 0) (c ushr 1) xor 0xEDB88320.toInt() else c ushr 1
            }
        }
        return c.inv() xor k
    }

    /**
     * 当前调用栈的"来源等级"：
     *   3 = 栈里有 dispatchTouchEvent / onTouchEvent（真触摸）
     *   2 = 栈里有 View.performClick（无障碍、自动化框架走这条，必须放行）
     *   1 = 都没有（调度循环 / 直接 ffi 调用）
     * 注意：这里的栈是 ART 当场生成的，不是调用方随便写的。
     */
    private fun provenanceOfCurrentStack(): Int {
        val st = Throwable().stackTrace
        var clicked = false
        for (f in st) {
            when (f.methodName) {
                "dispatchTouchEvent", "onTouchEvent" -> return 3
                "performClick" -> clicked = true
            }
        }
        return if (clicked) 2 else 1
    }

    private fun updateAmmoDisplay() {
        ammoText.text = "弹药: ${nativeGetAmmo()}"
    }

    /**
     * 判定作弊：弹窗说明原因，随后结束自身进程。
     *
     * 说明：这里「封号」只是靶场占位文案，不做任何真实封禁动作；
     * 真实的处置是 killProcess(自己)。
     */
    private fun onCheatDetected(reason: Int, crcTampered: Boolean = false) {
        if (!caught.compareAndSet(false, true)) return
        handler.removeCallbacks(detectRunnable)

        val pause = runCatching { nativePauseMs() }.getOrDefault(0L)
        val tracer = runCatching { nativeTracerPid() }.getOrDefault(0)

        val title = when {
            crcTampered -> getString(R.string.cheat_title_crc)
            reason == CHEAT_SUSPENDED -> getString(R.string.cheat_title_suspend)
            else -> getString(R.string.cheat_title_trace)
        }
        val detail = buildString {
            append(getString(R.string.cheat_body_header))
            append("\n\n")
            append(getString(R.string.cheat_body_reason))
            append("\n")
            when {
                crcTampered -> append(getString(R.string.reason_crc))
                reason == CHEAT_PTRACE -> append(getString(R.string.reason_ptrace))
                reason == CHEAT_SUSPENDED -> append(getString(R.string.reason_suspended))
                reason == CHEAT_SEARCH -> append(getString(R.string.reason_search))
                reason == CHEAT_DATA -> append(getString(R.string.reason_data))
                reason == CHEAT_HEARTBEAT -> append(getString(R.string.reason_heartbeat))
                reason == CHEAT_WATCHDOG -> append(getString(R.string.reason_watchdog))
                reason == CHEAT_TIMING -> append(getString(R.string.reason_timing))
                reason == CHEAT_CROSS -> append(getString(R.string.reason_cross))
                reason == CHEAT_STACK -> append(getString(R.string.reason_stack))
                reason == CHEAT_CRC -> append(getString(R.string.reason_crc))
                reason == CHEAT_JAVA -> append(getString(R.string.reason_java))
                reason == CHEAT_RELRO -> append(getString(R.string.reason_relro))
                reason == CHEAT_ART -> append(getString(R.string.reason_art))
                reason == CHEAT_AUTO -> append(getString(R.string.reason_auto))
                reason == CHEAT_ORIGIN -> append(getString(R.string.reason_origin))
                reason == CHEAT_MAPS -> append(getString(R.string.reason_maps))
                reason == CHEAT_ANON_PAGE -> append(getString(R.string.reason_anon_page))
                else -> append(getString(R.string.reason_unknown))
            }
            if (reason == CHEAT_PTRACE && tracer > 0) {
                append("\n")
                append(getString(R.string.reason_tracer_pid, tracer))
            }
            if (reason == CHEAT_SUSPENDED || pause > 0) {
                append("\n")
                append(getString(R.string.reason_pause_ms, pause))
            }
            // 详情直接写在弹窗里：没有电脑抓 logcat 时，截图就是证据
            val detail = runCatching { nativeLastDetail() }.getOrDefault("")
            if (detail.isNotBlank() && detail != "无") {
                append("\n\n详情：")
                append(detail)
            }
            append("\n\n")
            append(getString(R.string.cheat_body_punish))
        }

        Log.w(TAG, "检测到作弊: reason=$reason crcTampered=$crcTampered pause=$pause tracer=$tracer")

        AlertDialog.Builder(this)
            .setTitle(title)
            .setMessage(detail)
            .setCancelable(false)
            .setPositiveButton(R.string.cheat_ok) { _, _ -> killSelf() }
            .show()

        // 不管用户点不点，到点就杀——反作弊不能等确认。
        handler.postDelayed({ killSelf() }, KILL_DELAY_MS)
    }

    /** 结束自身进程。用 killProcess 让内核直接收掉，比自己 finish 更"干净"。 */
    private fun killSelf() {
        Log.w(TAG, "反作弊处置：结束进程 pid=${Process.myPid()}")
        handler.removeCallbacksAndMessages(null)
        Process.killProcess(Process.myPid())
        // 兜底：某些 ROM 上 killProcess 之后还会走完当前消息循环
        @Suppress("DEPRECATION")
        System.exit(1)
    }
}
