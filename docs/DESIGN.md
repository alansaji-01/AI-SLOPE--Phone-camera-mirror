# Implementation and privacy notes

## Signal path

The phone opens a TLS 1.3 TCP connection to the selected private IPv4 interface, port 47982. Both Wi-Fi and Android USB tethering use this path. USB mode requires tethering support. There is no raw USB driver or Android Debug Bridge requirement.

The PC creates a temporary self-signed P-256 certificate in RAM using Node crypto. The QR code contains the private IP, the first 20 hexadecimal characters of the SHA-256 certificate fingerprint and an independent eight-digit authorization code. The Android TLS trust manager verifies the certificate dates and displayed 80-bit pin before sending authorization. This is a personal pairing scheme with a shortened pin and a short-lived code. There is no public CA or account recovery. Only scan a code from your own screen. A QR reader may keep a history. A different app can register a custom URL scheme. Manual entry avoids passing the key through a scanner. Keep the computer, QR reader and local user account trusted.

One code is accepted per connection. Codes expire after five minutes. Five consecutive incorrect attempts rotate the code and pause pairing for 15 seconds. The receiver limits pending connections. An authenticated phone can send media only. It cannot set a destination path or run PC commands. An untrusted device on the LAN could still disrupt service. Use only on an isolated or trusted network. No automatic restart on device boot or silent recapture after disconnection.

The Windows controls and preview bind to 127.0.0.1 on a random port with an unguessable path. The terminal prints this private link. It may remain in the browser history. Do not share it. The controller checks Host, Origin and a custom header on changes. Quit stops the receiver. A normal WebView window close sends a leave signal with a short refresh grace period. If the signal is lost, the receiver eventually exits after about 100 seconds without a UI heartbeat. Use Stop on the phone to end capture immediately. The Android app requests camera, notification and foreground service permissions, network access and a wake lock. The microphone is opt-in. Android or the manufacturer may silence audio or interrupt capture. No call audio API, contacts, gallery access, analytics or remote camera activation is used.

## Wire layout

All integers are big endian, except PCM samples. The phone sends the eight ASCII code digits inside TLS. Byte 1 from the PC authorizes the session. It then sends four unsigned 32-bit integers for width, height, FPS and the microphone flag. Available presets are 1280x720, 1920x1080, 2560x1440 and 3840x2160, at 30 or 60 FPS. These are requested operating modes, not throughput guarantees.

Each message is one kind byte, a 64-bit phone monotonic timestamp in milliseconds, a 32-bit payload length and a payload. Kind 1 carries an H.264 codec configuration or access unit up to 8 MiB. Kind 2 carries up to 12 KiB of 48 kHz mono little-endian PCM16 audio. The sender watches for stalled video. The receiver rejects invalid sizes, profiles, backwards timestamps and over-limit traffic. The preview uses the same framing locally with separate kinds for key video frames, predicted frames and audio. Slow preview readers wait for the next key frame rather than building an unbounded queue.

The native encoder uses a single input surface. The app checks the regular Camera2 stream sizes, declared minimum frame duration and auto-exposure FPS ranges before opening a camera. It does not implement constrained high-speed sessions or vendor extensions. The requesting app may see fewer modes than the phone manufacturer's camera app. Camera hardware, heat, radio link and decode capacity determine actual FPS. The visible FPS counter measures incoming video, not screen refresh.

## Recording and limits

Recording is off by default. The laptop muxes H.264 and optional uncompressed mono PCM into streaming Matroska from the next key frame. It checks free space periodically and stops below a 256 MiB reserve. The initial implementation omits a seek index and duration at the head of the file, so duration and seeking depend on the player. Encoded frame timing uses monotonic output arrival time, not calibrated lip synchronization. Preview rotate and mirror do not rewrite recordings. Snapshots use the current canvas. Files are stored as normal local files without additional encryption. Manage deletion and backups yourself. You can choose an encrypted local drive at the OS level if needed.

The camera service uses a time-limited wake lock. On connection failure the sender releases its resources and a fresh key is required. The app cannot guarantee capture while locked, during another video call or under battery restrictions. No automatic thermal quality control, auto reconnect, HEVC, camera preview on the phone or built-in Windows camera/audio driver is included. OBS Studio can provide a virtual video camera from its Window Capture source. Its resolution and frame rate depend on OBS, the video window and the calling app. The H.264 stream recorded to disk is independent of the preview size.

