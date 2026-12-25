import java.util.Properties

plugins {
    id("com.android.application") version "9.1.1"
    id("org.jetbrains.kotlin.plugin.compose") version "2.2.10"
    id("org.jetbrains.kotlin.plugin.serialization") version "2.2.10"
}

val abis = mapOf(
    "arm64-v8a" to "aarch64-linux-android",
    "armeabi-v7a" to "armv7-linux-androideabi",
    "x86_64" to "x86_64-linux-android"
)

android {
    namespace = "com.protoorigin.android"
    compileSdk = 36
    ndkVersion = "28.2.13676358"
    defaultConfig {
        applicationId = "com.protoorigin.android"
        minSdk = 29
        targetSdk = 36
        // 依赖也带 x86 动态库，只打包具备完整加密核心的架构。
        ndk { abiFilters += abis.keys }
        versionCode = 3
        versionName = "0.3.6"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    sourceSets["main"].apply {
        assets.directories.add("build/generated/shared/assets")
        res.directories.add("build/generated/shared/res")
        jniLibs.directories.add("build/generated/native")
    }
}

val shareResources by tasks.registering(Sync::class) {
    into(layout.buildDirectory.dir("generated/shared"))
    from("../../ui/templates.json") { into("assets") }
    from("../../ui/fonts/EndfieldByButan.ttf") {
        into("res/font")
        rename { "endfield.ttf" }
    }
    from("../../ui/icons") {
        into("res/drawable-nodpi")
        include("*.png")
        rename { "po_" + it.replace("-", "_") }
    }
    from("../../src-tauri/icons/icon.png") {
        into("res/drawable-nodpi")
        rename { "launcher.png" }
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.12.01"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.activity:activity-compose:1.12.2")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.10.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.10.0")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("androidx.camera:camera-camera2:1.5.2")
    implementation("androidx.camera:camera-lifecycle:1.5.2")
    implementation("androidx.camera:camera-view:1.5.2")
    implementation("com.google.zxing:core:3.5.4")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation(platform("androidx.compose:compose-bom:2025.12.01"))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
}

val rustSources = files("../native/Cargo.toml", "../native/Cargo.lock", "../native/src",
    "../../crates/protoorigin-core/Cargo.toml", "../../crates/protoorigin-core/src")
val nativeDir = layout.buildDirectory.dir("generated/native")
val ndk = androidComponents.sdkComponents.ndkDirectory
// Android Studio 从桌面启动时可能没有继承终端里的 Rust 工具链路径。
val local = Properties().apply {
    rootProject.file("local.properties").takeIf { it.isFile }?.inputStream()?.use { load(it) }
}
fun Exec.buildRust(targetDir: File, vararg args: String) {
    val cargoHome = local.getProperty("cargo.home")
    if (cargoHome != null) environment("CARGO_HOME", cargoHome)
    local.getProperty("rustup.home")?.let { environment("RUSTUP_HOME", it) }
    val cargo = if (cargoHome == null) "cargo" else File(cargoHome, "bin/cargo").absolutePath
    commandLine(cargo, "build", "--locked", "--release", "--manifest-path", "../native/Cargo.toml",
        "--target-dir", targetDir, *args)
}

val androidLibraries = abis.map { (abi, target) ->
    val cargo = tasks.register<Exec>("rust" + abi.replace("-", "_")) {
        inputs.files(rustSources)
        inputs.property("ndk", android.ndkVersion)
        val out = layout.buildDirectory.dir("rust")
        outputs.file(out.map { it.file("$target/release/libprotoorigin_android.so") })
        doFirst {
            val os = System.getProperty("os.name")
            val host = when {
                os.startsWith("Mac") -> "darwin-x86_64"
                os.startsWith("Windows") -> "windows-x86_64"
                else -> "linux-x86_64"
            }
            val clang = target.replace("armv7-", "armv7a-") + "29-clang" + if (host.startsWith("windows")) ".cmd" else ""
            val linker = ndk.get().file("toolchains/llvm/prebuilt/$host/bin/$clang")
            environment("CARGO_TARGET_" + target.uppercase().replace('-', '_') + "_LINKER", linker.asFile)
            environment("RUSTFLAGS", "-C link-arg=-Wl,-z,max-page-size=16384")
        }
        buildRust(out.get().asFile, "--target", target)
    }
    tasks.register<Copy>("stage" + abi.replace("-", "_")) {
        dependsOn(cargo)
        from(cargo)
        into(nativeDir.map { it.dir(abi) })
    }
}
tasks.named("preBuild") { dependsOn(shareResources, androidLibraries) }

// JVM 测试也加载真实的 Rust 实现，避免用替代加密实现掩盖格式差异。
val hostLibrary by tasks.registering(Exec::class) {
    inputs.files(rustSources)
    val out = layout.buildDirectory.dir("host")
    outputs.file(out.map { it.file("release/" + System.mapLibraryName("protoorigin_android")) })
    buildRust(out.get().asFile)
}
tasks.withType<Test>().configureEach {
    dependsOn(hostLibrary)
    systemProperty("java.library.path", layout.buildDirectory.dir("host/release").get().asFile.absolutePath)
}
