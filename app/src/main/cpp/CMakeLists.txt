cmake_minimum_required(VERSION 3.22.1)
project("crc_test")

add_library(crc_checker SHARED
        crc_checker.cpp)

add_library(game_core SHARED
        game_core.cpp)

# 反调试 / 反挂起检测器（靶场用）
add_library(anticheat_detector SHARED
        anticheat_detector.cpp)

# 三个库都编译同一份 crc_engine.h（完整性校验引擎，header-only），
# 并且每个库都必须保留 .crcmeta 段：期望值由 tools/crcmeta_patch.py
# 在 strip 之后补写进 .so 文件（见 app/build.gradle.kts 的 patchCrcMeta）。
foreach(t crc_checker game_core anticheat_detector)
    target_link_libraries(${t}
            android
            log
            dl)
    set_target_properties(${t} PROPERTIES
            CXX_STANDARD 17
            CXX_STANDARD_REQUIRED ON)
    # 指令保护：BTI（间接跳转目标必须 bti 开头）+ PAC（返回地址签名）。
    # 对"把跳转写到函数中间"的 inline hook 是硬件级约束：不按规范落地就 SIGILL。
    if (ANDROID_ABI STREQUAL "arm64-v8a")
        target_compile_options(${t} PRIVATE -mbranch-protection=standard)
    endif()
endforeach()

# ac_probe 是注入实验用的探针库（本质上是后门），2026-11 起不再参与构建。
# 源码保留在 cpp/ac_probe.cpp 备查；要恢复就把下面两行注释放开。
# add_library(ac_probe SHARED ac_probe.cpp)
# target_link_libraries(ac_probe android log)
