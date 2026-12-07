plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "com.example.crc_test"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.example.crc_test"
        minSdk = 24
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        externalNativeBuild {
            cmake {
                cppFlags += "-std=c++17"
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    kotlinOptions {
        jvmTarget = "11"
    }
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }
    buildFeatures {
        viewBinding = true
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.core:core:1.13.1")
    implementation("androidx.appcompat:appcompat:1.6.1")
    implementation("com.google.android.material:material:1.11.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test.ext:junit:1.1.5")
    androidTestImplementation("androidx.test.espresso:espresso-core:3.5.1")
}

// ── .crcmeta 补写（完整性校验的期望值）──────────────────────────────────────
// 为什么挂在 Gradle 而不是 CMake：CMake 的 POST_BUILD 跑在 strip【之前】，
// 而进 APK 的是 strip 过的文件（体积差一半），CRC 必须对最终字节算。
val patchCrcMeta = tasks.register("patchCrcMeta") {
    group = "build"
    description = "计算三个 native 库的 CRC 并补写 .crcmeta（跳过 .crcmeta 自身）"
    doLast {
        val root = layout.buildDirectory.dir("intermediates/stripped_native_libs")
            .get().asFile
        if (!root.isDirectory) throw GradleException("找不到 ${root}：strip 任务没跑？")
        val script = rootProject.file("tools/crcmeta_patch.py").absolutePath
        val candidates = listOf(
            listOf("python3", script, root.absolutePath),
            listOf("python", script, root.absolutePath),
            listOf("py", "-3", script, root.absolutePath)
        )
        var lastErr: String? = null
        for (cmd in candidates) {
            try {
                val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
                val out = proc.inputStream.bufferedReader().readText()
                val rc = proc.waitFor()
                println(out.trim())
                if (rc == 0) {
                    // 【必须】AGP 的增量打包按"路径+大小+mtime"复用上一个 APK 里的 zip 条目。
                    // 我们是在原地改写**同样大小**的 .so，且 strip 与 patch 落在同一秒，
                    // 会被误判成"没变"→ 包里留下上一次的旧字节（实测三个库里只有一个被重打）。
                    // 删掉旧 APK 与打包中间产物，强制整包重打；代价 2~3 秒。
                    val bd = layout.buildDirectory.get().asFile
                    file(bd.path + "/outputs/apk").deleteRecursively()
                    file(bd.path + "/intermediates/apk").deleteRecursively()
                    return@doLast
                }
                lastErr = "exit=$rc"
            } catch (e: Exception) {
                lastErr = e.message
            }
        }
        throw GradleException("crcmeta_patch.py 执行失败（需要 python3 / python / py -3）：$lastErr")
    }
}

// strip 必须先跑完；打包必须在补写之后。
// 注意：这里只能用任务名（不能拿 strip 任务的 provider 去 configure，
// 那会在任务实例化期间触发 "cannot be executed in the current context"）。
patchCrcMeta.configure {
    mustRunAfter("stripDebugDebugSymbols", "stripReleaseDebugSymbols")
}
tasks.matching { it.name.startsWith("package") }
    .configureEach { dependsOn(patchCrcMeta) }
