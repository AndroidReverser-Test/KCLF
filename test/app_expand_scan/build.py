from pathlib import Path
import os
import subprocess
import zipfile

work = Path(__file__).resolve().parent
core = work.parent.parent / "examples/app-self-check/expand_scan"
sdk = Path(os.environ.get("ANDROID_SDK_ROOT", "D:/androidSDK"))
jdk = Path(os.environ.get("JAVA_HOME", "D:/java21"))
build_tools = sdk / "build-tools/36.0.0"
clang = sdk / "ndk/27.0.12077973/toolchains/llvm/prebuilt/windows-x86_64/bin/clang.exe"
android_jar = sdk / "platforms/android-36/android.jar"
env = dict(os.environ, JAVA_HOME=str(jdk), PATH=str(jdk / "bin") + os.pathsep + os.environ["PATH"])


def run(*args):
    subprocess.run([str(x) for x in args], check=True, cwd=work, env=env)


for folder in ("classes", "dex"):
    (work / folder).mkdir(exist_ok=True)
run(clang, "--target=aarch64-linux-android26", "-O2", "-Wall", "-Wextra", "-Werror",
    "-std=c11", "-fPIC", "-shared", "-Wl,-z,max-page-size=16384",
    "-I", core, core / "expand_scan.c", "check.c", "workload.c", "-ldl", "-o", "libexpandcheck.so")
for source, output, flags in [("ordinary.c", "libordinaryselfview.so", []),
                              ("passive.c", "libpayload.so", []),
                              ("passive.c", "libpayload2.so", ["-DDATA_BYTES=32768"]),
                              ("passive.c", "libpayload3.so", ["-DDATA_BYTES=65536"]),
                              ("passive.c", "liblarge.so", ["-DDATA_BYTES=1048576"]),
                              ("payload.c", "libhold.so", ["-DHOLD_MS=2000"])]:
    run(clang, "--target=aarch64-linux-android26", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fPIC", "-shared", "-Wl,-z,max-page-size=16384", *flags, source, "-o", output)
run(jdk / "bin/javac.exe", "--release", "8", "-Xlint:-options", "-classpath",
    android_jar, "-d", "classes", "ProbeReceiver.java", "MainActivity.java")
run(build_tools / "d8.bat", "--lib", android_jar, "--min-api", "26", "--output", "dex",
    *sorted((work / "classes").rglob("*.class")))
run(build_tools / "aapt2.exe", "link", "--manifest", "AndroidManifest.xml", "-I", android_jar, "-o", "base.apk")
with zipfile.ZipFile(work / "base.apk", "a", compression=zipfile.ZIP_DEFLATED) as archive:
    archive.write(work / "libexpandcheck.so", "lib/arm64-v8a/libexpandcheck.so")
    archive.write(work / "libordinaryselfview.so", "lib/arm64-v8a/libordinaryselfview.so")
    archive.write(work / "dex/classes.dex", "classes.dex")
run(build_tools / "zipalign.exe", "-f", "4", "base.apk", "aligned.apk")
if not (work / "local.jks").exists():
    run(jdk / "bin/keytool.exe", "-genkeypair", "-noprompt", "-alias", "observer",
        "-keyalg", "RSA", "-keysize", "2048", "-validity", "2", "-dname", "CN=Local diagnostic",
        "-keystore", "local.jks", "-storepass", "ephemeral", "-keypass", "ephemeral")
run(build_tools / "apksigner.bat", "sign", "--ks", "local.jks", "--ks-pass", "pass:ephemeral",
    "--out", "test.apk", "aligned.apk")
run(build_tools / "apksigner.bat", "verify", "test.apk")

