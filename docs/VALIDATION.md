# Validation for personal build 0.1.0

## Completed on the Linux build host

- The APK was assembled and APK Signature Scheme v2 signed using an ephemeral build-environment personal key. The included checker reads the package bytes, checks the signer, verifies the certificate signature, recalculates the signed content digest, validates the binary manifest and checks DEX section order, checksums, instruction sizes, branch destinations and invocation widths.
- A Win64 PE launcher was cross-compiled. The PE header and Win32 imports were inspected. The launcher is unsigned.
- Six receiver tests passed with Node 24 on Linux. They cover temporary certificate creation, private address filtering, fragmented packets, invalid sizes, unsupported profiles, local web controls, origin checks, TLS 1.3, rejection of a wrong certificate pin, rejection of bad or reused codes, stream reset, preview packet delivery, recording and decoding the resulting MKV files with FFmpeg.
- The generated clips used 15 input frames per mode with a nominal 720p30 plus PCM profile and a 4K60 video-only profile. Tests decoded ten recorded frames per clip starting on a key frame. These are short interoperability fixtures, not real-time or sustained performance measurements.
- The QR matrix for a sample pairing string matched an independent version 5-L byte-mode encoder with mask 0. The pairing and phone controls were rendered offscreen with a desktop Qt WebEngine harness. Clean view was checked with a disconnected session. This is not an Android WebView or Windows Edge runtime test.

## Device checklist, still pending

1. Verify the APK using Android SDK tools when available. Install it on the iQOO and launch the receiver on Windows. Confirm the local firewall prompt is limited to your private network.
2. Deny camera permission once. Verify that nothing streams. Allow the camera and notifications and leave the mic off. Try an incorrect key and then the correct one. Confirm the wrong key cannot activate capture.
3. Select rear 1x, 1080p30 and observe the Windows preview. Test a 10-second recording and play it back. Compare the frame counter with the requested rate. Stop from the notification and confirm the camera indicator clears.
4. Test the front camera, 720p and 4K30 separately. Try 4K60 only if the phone permits it. If either device becomes hot or frames drop, stop and choose a lower setting.
5. Try app switching, screen lock, network loss, USB tethering and a voice call. A second video app may interrupt the camera. Do not assume you can use the same camera in two apps.
6. With headphones, enable the microphone. Verify mute, playback and audio timing. The PC Listen switch only controls local playback. Stop the session and disable the phone microphone option to stop transmitting audio.
7. In OBS check the selected source before starting Virtual Camera. Test a disconnect in Clean view while not in a call. Never share the pairing screen. Stop OBS before leaving Clean view.
8. Quit the receiver. Check that the listener is gone and no capture remains. Check the Videos folder and delete test clips when finished.

If you need help, report the selected profile and the exact error message. Remove the QR, pairing key, local control URL and personal file paths from screenshots.

