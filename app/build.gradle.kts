import java.security.cert.CertificateFactory

plugins {
    alias(libs.plugins.android.application)
}

// =================================================================================================
// Host certificate
//      The host's public key is compiled into the app as the Java resource /HostCert.Cer.
//      Default:  app/HostCert/HostCert.Cer
//      Replace:  ./gradlew assembleRelease -PhostCert=<path to .cer>   (relative to app/, or absolute)
//      The file is checked to be an X.509 certificate (PEM or DER); a bad one fails the build.
//
abstract class HostCertTask : DefaultTask() {
    @get:InputFile         abstract val source: RegularFileProperty
    @get:OutputDirectory   abstract val outputDir: DirectoryProperty

    @TaskAction
    fun copy() {
        val src = source.get().asFile
        src.inputStream().use { CertificateFactory.getInstance("X.509").generateCertificate(it) }   // throws on a bad file
        val out = outputDir.get().asFile
        out.deleteRecursively()
        out.mkdirs()
        src.copyTo(File(out, "HostCert.Cer"))
    }
}

val hostCertFile = layout.projectDirectory.file(providers.gradleProperty("hostCert").orElse("HostCert/HostCert.Cer"))

androidComponents {
    onVariants { variant ->
        val task = tasks.register<HostCertTask>("${variant.name}HostCert") { source.set(hostCertFile) }
        variant.sources.resources?.addGeneratedSourceDirectory(task, HostCertTask::outputDir)
    }
}

android {
    namespace = "com.digitallocksmiths.ItsoHce"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "com.digitallocksmiths.sodor"
        minSdk = 24
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        debug {
            isDebuggable = true
            isMinifyEnabled = false
        }
        release {
            // Signed with the debug key for sharing with test engineers; not for store distribution.
            signingConfig = signingConfigs.getByName("debug")
            isMinifyEnabled = false
            optimization {
                enable = false
            }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
}

dependencies {
    implementation(project(":filepicker"))
    implementation(libs.activity.ktx)
    implementation(libs.appcompat)
    implementation(libs.constraintlayout)
    implementation(libs.bouncycastle.pkix)                  // CMS (.p7m) parsing for ImageImportP7m
    implementation(libs.material)
    testImplementation(libs.junit)
    androidTestImplementation(libs.espresso.core)
    androidTestImplementation(libs.ext.junit)
}