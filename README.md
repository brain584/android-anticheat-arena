# CRC_test · Android 反作弊靶场

一个**假游戏 + 多层"自杀式"反作弊**的 Android 实验工程：主界面只有「弹药 / 射击 / 填充」，
背后是自校验、跨库互校、看门狗子进程、独立账本、RELRO 基线和 ART 层监控。

它的用途是**攻防对照实验**——自己写检测，自己写注入，看哪一层先崩、哪一层漏。
不是加固产品，也不适合直接搬进商业 App。

> 检测到「作弊」时，它唯一会做的事是**杀掉自己**。弹窗里的「封号」只是占位文案。

---

## 界面

- 弹药数 + 「射击」+ 「填充」三个元素，没有别的功能
- **长按弹药数字** → 开 5 秒「1ms 狂扫」窗口（取证用：期间常规判定让位，不会自杀）
- **长按「射击」** → 检测工具菜单（注入检测状态 / 自保自证 / 重置 maps 基线 / CRC 状态 /
  1ms 狂扫 / 写测试死亡记录 / 打印诊断）

## 检测面

原因码与 `anticheat_detector.cpp` 一一对应（部分码在迭代中已并入其他判据，以源码为准）：

| 码 | 含义 | 机制 |
|---|---|---|
| 1 | 被 ptrace 附加 | 遍历 `/proc/self/task/*/status` 的 `TracerPid`（逐线程，不只主线程） |
| 2 | 进程被挂起 | 前台状态下墙钟跳变（进后台不计，避免系统冻结误判） |
| 3 | 有人在扫内存 | 缺页诱饵页 + `mincore` 轮询，谁读了诱饵谁就是扫描器 |
| 4 | 数值被改 | 三处编码镜像 + 跨进程账本 + 合法状态机期望值 |
| 5 | 心跳停摆 | native 心跳线程 2 秒没拍 |
| 6 | 看门狗判定 | 子进程 SIGKILL 父进程，并留死亡记录供下次启动弹窗 |
| 7 | 关键函数耗时异常 | 以运行期最小值为基线，>20× 或单次 >20ms 才算（宁可漏不误报） |
| 8 | Java↔native 互校失败 | 两侧各算一份 CRC token，对不上即判 |
| 10 | 独立复核 CRC 失败 | 不经过 `crc_checker` 链路的第二份结论 |
| 11 | Java 结论不回传/不一致 | native 手里有真值，2 秒内没收到回传即判 |
| 12 | GOT / RELRO 被改 | full RELRO 段启动后拍快照，逐字节比对（data-only 注入） |
| 13 | Java 方法被 ART hook | 扫 `ArtMethod` 的可执行槽是否落在 ART 代码区（LSPlant 类） |
| 14 | 操作时序像脚本 | 间隔过于规律 / 补弹紧跟射击 |
| 15 | 游戏函数被直接调用 | Java 侧取栈，无 `dispatchTouchEvent` / `performClick` 链即判 |
| 16 | 注入痕迹 | maps 新增可执行映射、私有目录 `.so` |
| 17 | 匿名可执行页 | trampoline / JIT / shellcode 的落脚点 |

## 架构

```
app/src/main/
├── java/com/example/crc_test/MainActivity.kt   UI + 500ms 轮询 + 弹窗 + 自杀
└── cpp/
    ├── game_core.cpp          假游戏数据：三处编码镜像 + seqlock 同步写入
    ├── crc_checker.cpp        聚合点：每 2s 跑一遍，三份结论必须都为 0
    ├── anticheat_detector.cpp ptrace / 挂起 / maps / 互校
    ├── crc_engine.h           header-only 完整性引擎：.crcmeta + text/file/anon CRC
    ├── watchdog.h             fork 子进程 + 心跳共享页（父进程冻结时唯一还在跑的）
    ├── ammo_authority.h       SOCK_SEQPACKET 独立弹药账本（另一进程，只认单调 id）
    ├── page_canary.h          缺页诱饵（检测搜索，不阻止搜索）
    ├── relro_guard.h          PT_GNU_RELRO 段基线
    ├── javamethod_guard.h     ArtMethod 扫描
    ├── perf.h                 耗时基线采样
    └── ac_freeze.h            判定后硬停：冻结点位 → SIGSTOP → SIGKILL 兜底
tools/crcmeta_patch.py         strip 之后把真实 CRC 补写进 .so 的 .crcmeta 段
```

三个 native 库（`crc_checker` / `game_core` / `anticheat_detector`）各自持有一份
**逐字节相同**的 `.crcmeta`，互校；任何一份单独被改都会被另外两份发现。

## 构建

需要：JDK 17+、Android SDK 36、NDK、CMake 3.22.1、**Python 3**（构建期补写 CRC）。

```bash
./gradlew assembleDebug
# 产物：app/build/outputs/apk/debug/app-debug.apk
```

`patchCrcMeta` 任务挂在打包前：它读 `stripped_native_libs` 里三个 `.so`，
用 `tools/crcmeta_patch.py` 就地补写期望值，然后删掉旧的 APK 中间产物强制整包重打
（AGP 的增量打包会按「路径+大小+mtime」复用旧 zip 条目，同尺寸改写会漏更新）。

## 几条硬约束（改代码前先看）

1. **挂起判定只在前台做。** 否则任何 App 进后台超阈值都会误封——这是本项目最大的一次误报教训。
2. **`TracerPid` 是按线程的。** 只读 `/proc/self/status` 会漏检，必须遍历 `task/*/status`。
3. **期望值在文件里，不在源码里。** `.crcmeta` 由构建期写入，「改完再启动」不会变成新基准（非 TOFU）。
4. **停摆必须由 native 执行。** Java 侧的 `killProcess` 可以被摘掉，所以先冻数据、再 SIGSTOP、再挂一个
   不可捕获的 SIGKILL 定时器。
5. **阈值宁可漏，不要误杀。** 所有判据都按「误报一次就等于毁掉靶场」来设。

## 已知边界（诚实说明）

- **只读搜索原理上检测不到。** 诱饵页只能发现「读了诱饵」的扫描器，绕开诱饵的定向读取没有解。
- 同 uid 仍可写子进程内存、杀子进程（子进程被杀 → 父进程 3 秒内判 reason=6）。
- root / `CAP_SYS_PTRACE` 会直接跳过 `PR_SET_DUMPABLE` 检查，`dumpable` 守卫挡不住 root。
- 三个库的校验函数、三份 meta、匿名页内容和比对分支同时改掉，就抓不到——这是所有自校验方案的共同上限。
- 耗时检测只对 10~100 倍的拖慢有效（ptrace 单步、重调试器、frida），对微秒级 inline hook 无效。
- 账本子进程本身被改的情况没有覆盖；账本失联时按 reason=4 收口，属于「宁可误报」的取舍。

## 状态

最后验证：**v31（2026-11-25）**，真机 Android 16 / aarch64（无 root），`assembleDebug` 通过，
三个库 `.crcmeta` 均已重打。检测面在真机上做过对照实验：挂起、改值、分配活页可抓；
只读搜索确认抓不到。

## 免责声明

本项目仅用于**自有设备、自有应用**的安全研究，以及学习 Android 反调试/完整性校验的实现方式。
请勿用于绕过他人应用的保护机制、外挂或任何未经授权的用途。作者不对使用者的行为负责。

## License

[Apache-2.0](LICENSE)
