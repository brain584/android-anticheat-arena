# Android Anticheat Arena（Android 用户态反作弊靶场）

Android Anticheat Arena 原名 `CRC_test`，是一个供逆向学习者和反作弊开发者使用的 **Android 用户态反作弊靶场**。App 只模拟一件事：管理弹药。开局 100 发，点「射击」消耗一发，点「填充」恢复到 100 发。围绕这套简单的规则，靶场实现了弹药状态校验、代码完整性检查和跨进程看门狗。

开源的目的是提供一个**明确授权、可重复实验的目标**。逆向学习者可以用同一个 APK 观察程序行为和检测结果。反作弊开发者可以阅读源码，对照不同检测机制能观察到什么、如何配合，以及正常操作为什么可能被误判。

## 通关标准

1. 从 GitHub Releases 下载原版 APK，安装到自己的设备上。
2. 挑战按黑盒进行，不参考或修改源码，不修改、重签名或重打包 APK。
3. **改变运行中的弹药的任意逻辑**——射击不减反加、锁住弹药、改成 999 等任意逻辑。结果须通过实际操作验证，单改界面显示不算。
4. **让同一进程继续存活**——改动生效后继续操作，确认效果，期间进程未触发反作弊处置。进程退出后重启不算连续存活。

> **请在通关后，或多次失败决定不再尝试后，再看源码。**

## 为什么没有混淆

靶场没有代码混淆，Kotlin 和 C++ 均以明文公开，弹药规则只有两条。挑战的难点在**动态运行时**：游戏逻辑、状态校验和进程监控同时工作，通关结果取决于原版 APK 实际运行时的行为，不是静态读代码能直接得出的。

## 检测范围与已知边界

以下结果来自 Android 16 / arm64 真机实测：

| 操作 | 检测结果 |
| --- | --- |
| 附加 + 只读搜索内存 | **检测不到**（原理性限制，不是调参问题） |
| 修改数值 | 检测到 |
| SIGSTOP 挂起进程 | 检测到（前台状态下墙钟跳变） |
| 进程切到后台（系统冻结） | **不判**，前台门控避免误杀 |

**只读搜索为什么检测不到**：root 下直接走 `process_vm_readv` 或 `/proc/pid/mem`，全程不建立 ptrace 关系，`TracerPid` 保持为 0。

**零 ptrace 注入**：在本设备上实测，`/proc/<tid>/syscall` 可免 ptrace 读取 PC/SP，`/proc/<pid>/mem` 可写，且 `/proc/pid/mem` 写入绕过 W^X（内核 `FOLL_FORCE`，这是所有调试器共用的既有能力）。这意味着覆盖式注入可以在不建立任何 ptrace 关系的情况下劫持执行流。代码段 CRC 能抓"改了指令"，但只把新代码映射进来执行不改原始指令的方案，当前版本覆盖不全。

## 检测项

| 原因码 | 检测内容 | 机制简述 |
| --- | --- | --- |
| 1 | ptrace 附加 | 逐线程读 `/proc/self/task/*/status` 的 `TracerPid`，只读主线程会漏检 |
| 2 | 进程被挂起 | 前台状态下监测墙钟跳变，切后台后不判（避免系统冻结误杀） |
| 3 | 内存搜索 | 缺页诱饵页 + `mincore` 轮询，读了诱饵就是扫描器；只检测，不阻止 |
| 4 | 弹药数值被篡改 | 三处不同编码镜像 + 跨进程账本 + 合法状态机期望值；`.gcstate` 页常驻只读，进程内直接写会触发 SIGSEGV 并记录写者 PC。任一不符即判 |
| 5 | 心跳停摆 | native 心跳线程 2 秒未更新 |
| 6 | 看门狗判定 | fork 子进程独立监控；主进程被冻住时子进程仍在运行，5 秒无心跳发 SIGKILL |
| 7 | 关键函数耗时异常 | 以运行期最小值为基线，>20× 或单次 >20ms 才判（只抓 ptrace 单步级拖慢） |
| 8 | Java↔native 互校失败 | 两侧各独立计算 CRC token，每秒比对一次 |
| 10 | 代码段 CRC 独立复核失败 | anticheat_detector 自带校验副本，不经过 crc_checker 聚合链路 |
| 11 | Java 结论停报或不一致 | Java 侧每 500ms 回传判定结论，2 秒未收到或与 native 不符即判 |
| 12 | RELRO / GOT 被改 | 三个库均为 BIND_NOW full RELRO，启动后拍快照逐字节比对，同时监测该段是否被 mprotect 成可写 |
| 13 | ArtMethod 被 hook | 扫方法结构体中指向可执行内存的槽，落在 ART 自身代码区（`libart.so` / JIT 缓存）以外即判 |
| 14 | 操作时序异常 | 连续射击/填充间隔抖动极小，或"射击→填充"延迟持续低于人类反应阈值 |
| 15 | 游戏函数被直接调用 | Java 侧当场取调用栈，无 `dispatchTouchEvent` / `performClick` 链路即判 |
| 16 | 注入痕迹 | maps 基线比对，新增可执行映射或私有目录 `.so` |
| 17 | 新增匿名可执行页 | 基线后出现连续两轮的匿名可执行段（trampoline / shellcode 落脚点） |
| — | 弹药数值不符合游戏规则 | 看门狗子进程每 250ms 用心跳携带的累计射击/填充数、当前弹药和 `since_reload` 做增量校验：恒等式 `ammo + since == 100`、没填充时 `since` 与 `ammo` 必须随射击数同步变化、有填充时 `shots - since` 单调不减、单拍增量不超过 60，不符即 SIGKILL |

## 技术设计

| 模块 | 职责 |
| --- | --- |
| 弹药状态 | Native 层处理射击和填充，维护三处不同编码的镜像，并与独立子进程中的弹药账本核对。见 [game_core.cpp](app/src/main/cpp/game_core.cpp) 和 [ammo_authority.h](app/src/main/cpp/ammo_authority.h)。 |
| 完整性校验 | 构建时为三个 native 库生成 `.crcmeta`，期望值不在源码里，构建期在 strip 后写入，所以"改完文件再启动"不会变成新基准。运行时三份 meta 交叉校验，覆盖代码段、整个文件和一段匿名快照。见 [crc_checker.cpp](app/src/main/cpp/crc_checker.cpp) 和 [crc_engine.h](app/src/main/cpp/crc_engine.h)。 |
| 运行时检测 | 观察调试附加（逐线程 `TracerPid`）、进程挂起、RELRO/GOT 变化、可执行内存映射变化、ArtMethod 异常和调用行为。见 [anticheat_detector.cpp](app/src/main/cpp/anticheat_detector.cpp)。 |
| 跨进程看门狗 | Fork 子进程独立监控主进程心跳与代码段完整性。主进程被冻住时子进程仍在运行，判定成立时由子进程发信号结束主进程。见 [watchdog.h](app/src/main/cpp/watchdog.h)。 |
| 界面和诊断 | Kotlin 界面通过 JNI 读取弹药和检测结果，触发处置时显示原因并结束自身进程。长按「射击」可进入开发调试菜单。见 [MainActivity.kt](app/src/main/java/com/example/crc_test/MainActivity.kt)。 |

## 构建

需要 JDK 17+、Android SDK 36、NDK、CMake 3.22.1 和 Python 3。

```bash
./gradlew assembleDebug
# Windows: gradlew.bat assembleDebug
```

Gradle 在 native 库 strip 之后、APK 打包之前写入 CRC 元数据（`patchCrcMeta` 任务）。正式挑战使用 Releases 提供的 APK，本地构建适合阅读源码和做检测对照实验。

## 源码复盘

> 建议在通关后或放弃挑战后再看这部分。

- **射击流程**：从按钮的 JNI 调用进入 native，看一次射击怎样更新三处镜像、向账本提交，以及状态机期望值是怎么跟踪的。[game_core.cpp](app/src/main/cpp/game_core.cpp)
- **检测判据**：从记录下来的原因码入手，对照检测器的逻辑，再看正常操作（切后台、切回前台）为什么不触发。[anticheat_detector.cpp](app/src/main/cpp/anticheat_detector.cpp) · [watchdog.h](app/src/main/cpp/watchdog.h)
- **构建期校验**：从 `crcmeta_patch.py` 生成期望值，到运行时校验的比对逻辑，看清楚校验基准从哪来、覆盖哪些字节。[crcmeta_patch.py](tools/crcmeta_patch.py) · [crc_engine.h](app/src/main/cpp/crc_engine.h)

## 反馈

欢迎分享实验结论和误判复现。提交问题时请写清楚 APK 版本、Android 版本、设备架构、操作过程，以及弹窗原因或观察到的进程退出情况。

## 开源协议

[Apache License 2.0](LICENSE)
