//
// Created by Alive on 2026/9/4.
//
// 完整性校验（真实实现，2026-11 替换掉原来的 TODO 桩）
//
// 分工：
//   - 本库是【聚合点】：每 2 秒跑一遍 crcm::verify()，再调另外两个库的 crcm_verify()，
//     三份结论都必须为 0 才算通过（互校）。
//   - 期望值不在源码里，在 .crcmeta 段里，由 tools/crcmeta_patch.py 在 strip 之后写进去。
//     所以「改文件之后再启动」不会变成新的基准（不是 TOFU）。
//   - 匿名段快照（crcm::seal）在 crcm::verify 里完成，mprotect 只读。
//
// 想调参数/看状态：长按「射击」→ CRC 完整性状态。
#include <jni.h>
#include <android/log.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>

#include "ac_freeze.h"
#include "crc_engine.h"

#define LOG_TAG "CrcChecker"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)

// ── 本库的期望值槽位 ──
// 源码里只写 magic/version，其余全 0；构建脚本会把真实数值补写到 .so 文件里。
// 注意：这段必须留在非可执行段（const + used），否则会被算进 text_crc 形成自指。
extern "C" __attribute__((used, section(".crcmeta")))
const crcm::CrcMeta kCrcMeta = {
    crcm::kMagic,
    crcm::kVersion,
    {0, 0, 0},
    {0, 0, 0},
    {0, 0, 0},
    0,
    {0, 0, 0, 0},
};

extern "C" __attribute__((visibility("default")))
const crcm::CrcMeta* crcm_meta(void) { return &kCrcMeta; }

extern "C" __attribute__((visibility("default")))
int crcm_verify(char* d, int cap) { return crcm::verify(d, cap > 0 ? (size_t)cap : 0); }

namespace {

std::atomic<int>   g_verdict{0};          // 0 = 完整
std::atomic<bool>  g_started{false};
std::mutex         g_detail_mu;
std::string        g_detail = "尚未检查";

// 调另一个库的 crcm_verify（它自己会把三个模块也各算一遍）
int verify_peer(const char* soname, char* d, int cap) {
    void* h = dlopen(soname, RTLD_NOW | RTLD_NOLOAD);
    if (!h) {
        // Android 上按 soname 不一定能 dlopen 到（库是从 APK 里映射的），
        // 用 dl_iterate_phdr 拿到的完整名字再试一次。
        char full[256];
        if (crcm::loaded_name(soname, full, sizeof(full)))
            h = dlopen(full, RTLD_NOW | RTLD_NOLOAD);
    }
    if (!h) return -1;                    // 未加载：跳过，不算异常
    typedef int (*Fn)(char*, int);
    Fn fn = reinterpret_cast<Fn>(dlsym(h, "crcm_verify"));
    if (!fn) return -2;                   // 加载了却没导出：按异常处理
    return fn(d, cap);
}

void run_once() {
    char d[192] = {0};
    int rc = crcm::verify(d, sizeof(d));
    if (rc == 0) {
        for (int i = 0; i < crcm::kMods; ++i) {
            if (i == 1) continue;         // 1 = 本库（libcrc_checker）
            char pd[192] = {0};
            const int pr = verify_peer(crcm::mod_name(i), pd, sizeof(pd));
            if (pr == -1) {
                snprintf(d, sizeof(d), "未加载 %s，跳过", crcm::mod_name(i));
                continue;
            }
            if (pr == -2) {
                rc = 50;
                snprintf(d, sizeof(d), "%s 没有 crcm_verify 导出", crcm::mod_name(i));
                break;
            }
            if (pr != 0) {
                rc = 51;
                snprintf(d, sizeof(d), "%s 自检不通过: %s", crcm::mod_name(i), pd);
                break;
            }
        }
    }
    {
        std::lock_guard<std::mutex> lk(g_detail_mu);
        g_detail = d[0] ? d : "OK";
    }
    g_verdict.store(rc, std::memory_order_relaxed);
    if (rc != 0) {
        LOGW("完整性校验失败 rc=%d: %s", rc, d);
        // 同样先断数据再卡死：不依赖 Java 那侧的 killSelf。
        acfreeze::trigger(800);
    }
}

void start_once() {
    bool expected = false;
    if (!g_started.compare_exchange_strong(expected, true)) return;
    std::thread([] {
        for (;;) {
            try { run_once(); } catch (...) { LOGW("校验线程异常（已兜住）"); }
            std::this_thread::sleep_for(std::chrono::milliseconds(2000));
        }
    }).detach();
    LOGI("完整性校验线程已启动（2s 一轮，三方互校）");
}

}  // namespace

/** 给 anticheat_detector 用的纯 C 导出：1 = 完整，0 = 已判定失败。 */
extern "C" __attribute__((visibility("default")))
int crc_check_ok(void) {
    return g_verdict.load(std::memory_order_relaxed) == 0 ? 1 : 0;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_example_crc_1test_MainActivity_nativeCheckCRC(JNIEnv*, jobject) {
    start_once();
    return g_verdict.load(std::memory_order_relaxed) == 0 ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_example_crc_1test_MainActivity_nativeCrcDiag(JNIEnv* env, jobject) {
    start_once();
    char d[192] = {0};
    {
        std::lock_guard<std::mutex> lk(g_detail_mu);
        snprintf(d, sizeof(d), "%s", g_detail.c_str());
    }
    char out[640];
    snprintf(out, sizeof(out),
             "verdict=%d\n%s\n"
             "text=[0x%08x, 0x%08x, 0x%08x]\n"
             "file=[0x%08x, 0x%08x, 0x%08x]\n"
             "size=[%u, %u, %u]  anon=0x%08x  (magic=0x%08x ver=%u)",
             g_verdict.load(std::memory_order_relaxed), d,
             kCrcMeta.text_crc[0], kCrcMeta.text_crc[1], kCrcMeta.text_crc[2],
             kCrcMeta.file_crc[0], kCrcMeta.file_crc[1], kCrcMeta.file_crc[2],
             kCrcMeta.file_size[0], kCrcMeta.file_size[1], kCrcMeta.file_size[2],
             kCrcMeta.anon_crc, kCrcMeta.magic, kCrcMeta.version);
    LOGI("CRC 诊断: %s", out);
    return env->NewStringUTF(out);
}
