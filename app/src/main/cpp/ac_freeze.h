// ac_freeze.h —— 判定作弊后的"硬停"：先断数据，再整进程卡死
//
// 为什么不能只靠 Java 的 killSelf：那一段是 dex 里的代码，摘掉/killProcess 换成空实现，
// 进程就继续跑，作弊者可以随便改。所以停摆必须由 native 自己执行，而且要有两层：
//   1) 立刻置冻结点位：所有游戏 JNI（GetAmmo/Shoot/Reload）一进来就看到它，
//      直接返回、不再改任何数值 —— "所有数据停下来"这一条靠它。
//   2) 宽限 grace_ms（留给 Java 弹窗说明原因）之后 kill(getpid(), SIGSTOP)：
//      SIGSTOP 是**进程级**的，整个线程组一起停，包括所有 Java 线程 —— 这就是"卡死"。
//   3) 卡死之后再挂一个 kill_after_s 秒的 SIGKILL 定时器（timer_create + SIGEV_SIGNAL）：
//      SIGKILL 不可捕获、不依赖任何线程（进程停了照样会生效），所以就算看门狗子进程
//      被干掉、Java 的 killSelf 也被摘掉，进程也会在几秒内必然收尸，不会一直挂着内存。
//
// 冻结点位要通过 ac_freeze_flag() 暴露出去给 game_core 读（跨库只能走 dlsym）。
#pragma once

#include <signal.h>
#include <unistd.h>

#include <string.h>

#include <atomic>
#include <chrono>
#include <thread>
#include <time.h>

namespace acfreeze {

inline std::atomic<int>  g_flag{0};
inline std::atomic<bool> g_scheduled{false};

inline int*  flag_ptr() { return reinterpret_cast<int*>(&g_flag); }
inline bool  frozen()   { return g_flag.load(std::memory_order_relaxed) != 0; }

// 装一个"到点必杀"的定时器：SIGKILL 不能被捕获、也不依赖线程是否被停住。
inline void arm_kill_timer(int seconds) {
    timer_t t;
    struct sigevent sev;
    memset(&sev, 0, sizeof(sev));
    sev.sigev_notify = SIGEV_SIGNAL;
    sev.sigev_signo = SIGKILL;
    if (timer_create(CLOCK_MONOTONIC, &sev, &t) != 0) return;
    struct itimerspec its;
    memset(&its, 0, sizeof(its));
    its.it_value.tv_sec = seconds;
    timer_settime(t, 0, &its, nullptr);
}

// 幂等。grace_ms <= 0 表示立即卡死（不弹窗）。
inline void trigger(int grace_ms, int kill_after_s = 3) {
    if (g_scheduled.exchange(true)) return;
    g_flag.store(1, std::memory_order_relaxed);   // 数据立刻停
    std::thread([grace_ms, kill_after_s] {
        if (grace_ms > 0)
            std::this_thread::sleep_for(std::chrono::milliseconds(grace_ms));
        arm_kill_timer(kill_after_s);             // 先挂收尸定时器，再卡死
        kill(getpid(), SIGSTOP);
    }).detach();
}

}  // namespace acfreeze
