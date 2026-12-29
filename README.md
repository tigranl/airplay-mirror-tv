# AirPlay Mirror TV

![Android](https://img.shields.io/badge/Android%20TV-7.0%2B%20(API%2024)-3DDC84?logo=android&logoColor=white)
![Kotlin](https://img.shields.io/badge/Kotlin-2.0-7F52FF?logo=kotlin&logoColor=white)
![Architecture](https://img.shields.io/badge/ABI-Universal%20(No%20NDK)-blue)
![License](https://img.shields.io/badge/License-GPLv3-green)

An open-source **AirPlay Screen Mirroring & audio receiver** for **Android TV / Google TV** — no time limits, ads, or subscriptions.

Turns any Android TV, Google TV, or Android TV box into a local AirPlay mirroring target for iPhone, iPad, and Mac.

---

## Supported

- **Screen Mirroring (H.264 / AVC)** — hardware-accelerated decoding via Android `MediaCodec`, supporting `720p · 30 fps`, `1080p · 30 fps` (default), and `1080p · 60 fps`, with automatic aspect-ratio scaling and portrait/landscape rotation.
- **Mirroring Audio (AAC-ELD, AAC-LC, PCM)** — UDP RTP receiver with 16-bit sequence reordering, RTCP packet-loss resend requests (`PT 85`/`86`), pre-buffered low-latency `AudioTrack`, remote mute, and AirPlay volume control.
- **Universal APK (Pure JVM)** — pure-JVM FairPlay SAP v3 (`PlayFairEngine`) + BouncyCastle X25519/Ed25519 with zero native `.so` binaries. One APK runs on 32-bit `armeabi-v7a`, 64-bit `arm64-v8a`, and `x86` TVs.
- **Always-On Background Discovery** — foreground service (`AirPlayService`) advertising `_airplay._tcp` and `_raop._tcp` via JmDNS with `MulticastLock` and automatic network recovery.
- **10-Foot TV UI & Settings** — Leanback launcher support, D-Pad navigation, slide-out mirroring controls (Mute / Disconnect / Settings), custom receiver name, discovery pause/resume, optional passcode (RFC 2617 Digest auth), and quality selector.

## Current Limitations

- **No DRM / FairPlay-protected video** (e.g. Netflix, Apple TV+, Amazon Prime Video) — Apple restricts encrypted video playback to certified receivers.
- **AirPlay 1 Mirroring only** — AirPlay 2 multi-room audio, HomeKit pairing, and URL casting (`/play`) are not implemented yet.
- **Video/Audio codecs** — H.264 video and AAC-ELD / AAC-LC / PCM audio are supported; HEVC (H.265) and ALAC audio are not yet decoded.

---

## Compatibility

| Category | Supported |
| --- | --- |
| **Receivers** | Android TV / Google TV 7.0+ (API 24+), including 32-bit (`armeabi-v7a`) and 64-bit (`arm64-v8a`) TVs and streaming boxes |
| **Senders** | macOS, iOS, iPadOS (same local Wi-Fi / LAN) |

---

## Build & Sideload

### Prerequisites

- JDK 17
- Android SDK (`platforms;android-35`, `build-tools;35.0.0`, `platform-tools`)

### 1. Build & Test

```bash
./gradlew testDebugUnitTest assembleDebug
```

The APK is output to `app/build/outputs/apk/debug/app-debug.apk`.

### 2. Enable ADB on Your TV

1. Open **Settings → Device Preferences (or System) → About**.
2. Click **Android TV OS build** 7 times to enable **Developer options**.
3. Open **Developer options** and enable **USB debugging** (and **Network debugging** if present).

### 3. Install Over Wi-Fi

```bash
adb connect <TV_IP>:5555
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n com.airplaymirror.tv/.ui.MainActivity
```

### 4. Start Mirroring

1. Make sure your Apple device and TV are on the same Wi-Fi/LAN.
2. Open **Control Center → Screen Mirroring** on iPhone, iPad, or Mac.
3. Select the receiver name shown on the TV screen.

---

## How It Works

AirPlay Mirroring uses a control channel plus three dynamically negotiated media/sync sockets:

1. **Discovery (mDNS / UDP `5353`)**: Advertises `_airplay._tcp` and `_raop._tcp` with feature flags, MAC device ID, and Ed25519 public key.
2. **Control & Pairing (RTSP/HTTP on TCP `7000`)**: Handles `/info`, `/pair-setup`, two-stage X25519/Ed25519 `/pair-verify`, FairPlay SAP v3 `/fp-setup`, multi-stage `SETUP`, `RECORD`, `FLUSH`, `GET_PARAMETER`/`SET_PARAMETER`, `/feedback`, and per-stream `TEARDOWN`.
3. **Video Stream (TCP, stream type `110`)**: Reads 128-byte little-endian headers, parses unencrypted `avcC` SPS/PPS config, decrypts continuous AES-128-CTR H.264 frames (`SHA-512` key/IV derived from `ecdhSecret` + `streamConnectionID`), converts AVCC NALUs to Annex-B, and feeds `MediaCodec` with input backpressure so P-frames are never dropped.
4. **Audio Stream (UDP RTP, stream type `96`)**: Decrypts per-packet AES-128-CBC payloads, reorders out-of-order UDP packets by 16-bit sequence number, requests RTCP `PT 85` retransmits on packet loss, decodes AAC-ELD/AAC-LC via `MediaCodec`, and plays PCM via `AudioTrack`.
5. **Clock Sync (UDP)**: Responds to NTP-style timing requests (`PT 82` → `PT 83`).
