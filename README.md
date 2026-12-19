# UltraCam Personal 0.1.0

Android 11+ sender and Windows 11 x64 receiver intended for the iQOO Neo 10R and Lenovo IdeaPad Gaming 3. This is an experimental local camera pair. Use only with permission. See windows/START-HERE.txt for setup, troubleshooting and OBS instructions.

## Contents

- android/app.py describes Android framework calls and callbacks. android/dex.py assembles them into DEX 035 bytecode. android/package.py builds the binary manifest and signs the APK. The offline UI is android/phone.html.
- windows/launcher.c is a small native Windows launcher. The receiver runs in Node.js 24 with built-in modules only. studio.html provides a loopback UI using Edge or Chrome. No public site or cloud relay is used.
- tests contains repeatable receiver integration and APK structure tests. docs describes the protocol, safety boundaries and remaining device checks.

This build uses direct Android bytecode generation in place of the originally discussed Kotlin/Gradle toolchain. It is not an Android Studio project. The emitter is part of the source. No Python interpreter runs on either device. Video capture and compression run in Camera2 and MediaCodec. A foreground service owns the camera. The Android WebView hosts only the local settings page. The Windows side uses a C launcher, Node.js and a local WebCodecs viewer. No Rust, Tauri, NVIDIA SDK or native Windows camera driver is bundled. Edge selects a decoder. GPU use is not guaranteed.

## Run the receiver from source

From the windows folder run the following in PowerShell with Node.js 24 on PATH.

    node .\receiver.cjs

No npm packages are required. To build the optional launcher in an x64 MSVC developer terminal, run

    cl /nologo /O2 /W3 launcher.c /link /SUBSYSTEM:WINDOWS user32.lib kernel32.lib /OUT:UltraCam.exe

On x86-64 Linux with GCC, GNU assembler and binutils supporting i386pep, run

    sh windows/build-linux.sh

Only the resulting UltraCam.exe and the four CJS/HTML runtime files go in the same Windows folder. The linker builds temporary import libraries from the documented Win32 symbols. No DLLs are shipped.

## Build an APK locally

Use Python 3.11+ with the cryptography package. In a new local environment, from the repository root run

    python -m pip install cryptography==50.0.0
    python -B android/package.py UltraCam.apk
    python -B tests/verify_apk.py UltraCam.apk

These commands generate your own signing key in ~/.ultracam-personal-key unless ULTRACAM_SIGNING_DIR selects another private directory. Keep that folder private and backed up outside the repository. The key for the APK delivered in this chat is not included. If you rebuild with a new key, Android requires removal of the differently signed test build first. Future builds made with the same personal key can update one another after increasing the version code. The receiver stores all video recordings on the laptop.

With Android SDK Build Tools installed, independently check the package before a device test using apksigner verify --verbose --print-certs UltraCam.apk and aapt dump badging UltraCam.apk. The included offline checks do not replace Android installation and runtime verification.

## Run the tests

The following uses Node.js 24, ffmpeg with libx264 and ffprobe on PATH. These media utilities are only needed for the tests.

    node --test tests/receiver.test.cjs

The tests create generated video and loopback connections only. The receiver test mode never binds a real network adapter. Temporary clips are removed after verification. See docs/VALIDATION.md for what was and was not checked.

