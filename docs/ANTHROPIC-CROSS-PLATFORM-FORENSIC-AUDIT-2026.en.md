# Anthropic / Claude Cross-Platform Client Telemetry, Hardware Attestation, and Surveillance Capability Forensic Report (2025-08 to 2026-12-29)

Language: [中文](./ANTHROPIC-CROSS-PLATFORM-FORENSIC-AUDIT-2026.md) | English (Current)

| Field | Details |
|---|---|
| Report ID | `CW-FORENSIC-2026-1229-ANTHROPIC` |
| Date | `2026-12-29` |
| Audit Scope | Mobile: `com.anthropic.claude` (Android `v1.261113.19` to `v1.261225.19`, 10 release builds; iOS Apple-signed official `.ipa` `v1.261223.19`), `com.anthropic.aibo` / Claude Duet (Android 3 builds; iOS Apple-signed official `.ipa` `v1.261223.19`)<br>Desktop: `Claude Desktop` Windows MSIX/Squirrel (`v19.39161.7` to `v20.3155.2`), macOS Universal (`v20.3155.1` containing original `umber-finch.bin`, `v20.3155.2`, Squirrel `v19.39161.8`), Linux `.deb` (`v20.3155.2`)<br>Web Renderer: `ion-dist.asar` (`claude.ai` / Console / verification portal)<br>CLI: `Claude Code` (`v2.1.88`, `v2.1.91-v2.1.96` public disclosures; `v2.1.314` to `v2.1.358` Windows `x64` / Linux `x64` / macOS `darwin-arm64` & `darwin-x64` native binaries + npm `@anthropic-ai/claude-code@2.1.358`) |
| Methodology | Offline static analysis (L1 signatures, manifests, Apple `LC_CODE_SIGNATURE` entitlements, Electron fuses, high-entropy payload scan; L2 PE/ELF/Mach-O Universal/JNI imports, exports, and instruction flow; L2.5 cross-layer verification; L3 JADX/DEX bytecode decompilation and ASAR JS semantic analysis; L4 controlled Windows runtime dynamic capture; macOS/iOS static-only without runtime FairPlay decryption) + Apple App Store metadata + Homebrew Cask manifest + X API v2 primary-post verification |
| Evidence Tags | `[1P-STATIC]` first-party offline analysis of official builds · `[1P-DYN]` first-party controlled runtime capture · `[PUB-RE]` public community reverse engineering (`LiteLoaderCC`, `LegitMichel777`, `@Fried_rice`) · `[OFFICIAL]` Anthropic advisories, blog posts, App Store privacy labels, and employee statements |
| Reproducibility | Every claim cites official package SHA-256s, class/function names, byte offsets/virtual addresses, or verified URLs and X Post IDs; independently reproducible with `sha256sum`, `apksigner`, `jadx`, `dexdump`, `readelf`, `otool`/`codesign`, `pefile`, `asar`, and `ipatool` |

---

## 1. Executive Summary

Between December 25 and December 29, 2026, community reverse engineers discovered an encrypted payload (`resources/umber-finch.bin`) inside `Claude Desktop`. On December 29, 2026, Anthropic published [Removing a fraud prevention test from Claude (`19289096`)](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude), advancing four official claims `[OFFICIAL]`:

1. The test ran only on `Claude Desktop` from December 15 to December 27, 2026, affecting under 10% of individual accounts (Free/Pro/Max/Ultra), and did not run on Team, Enterprise, API, or `Claude Code`.
2. The shipped code exceeded its stated scope: *"While our intention was only to gather limited data that would help us prevent abuse, this code was broader than the test required, and could have allowed for access to data that we did not collect."*
3. Mobile apps were dismissed in five sentences with no launch date, coverage rate, or field list: *"Our iOS and Android apps also included code related to a similar test. Those are also turned off and no longer collecting data. We're also deleting the associated data collected. Upcoming iOS and Android app updates will remove the related code from our mobile apps."*
4. The test was disabled, collected data was slated for deletion, and `Claude Desktop v20.3155.2` removed the code.

Cross-checking offline binary audits across all official platforms (Android, iOS, macOS, Windows, Linux, Web/Electron, and Native/npm CLI) against the public timeline shows four direct contradictions with the official statement:

1. One shared control-plane endpoint and naming lineage spans desktop, mobile, and web `[1P-STATIC]`:
   - Desktop native codename `umber-finch`: on December 29, 2026, official Homebrew Cask (`brew install --cask claude`) still pointed to `v20.3155.1` (SHA-256 `0b9b6cd0...`), and `downloads.claude.ai` still served it with `HTTP 200`. Offline unpacking confirms `app.asar` embeds `resources/umber-finch.bin` (`255,597 B`, SHA-256 `9f95cf52...`, Shannon entropy `7.9992`), triggered via Gate `4002574122` and `index.chunk-hcs3dkoj.js :: sendUmberFinch` using protocol prefix `s3:` / `{sync:{p:3, f:3010}}` against `POST /api/organizations/{org}/device_check_token`.
   - Mobile codenames `android_mossy_pebble` + `android_tawny_lichen`: on December 10, 2026 (`v1.261210.19`, five days before the claimed December 15 desktop start), Android release `classes2.dex` already defined `android_mossy_pebble` (`h47.t.J()` -> `h47.s`, protocol label `s5`) and `android_tawny_lichen` (`h47.t.K()` -> `h47.v`) inside the anti-fraud config class `h47.t` (formerly `h24.t`), targeting the same `organizations/{organization}/device_check_token` endpoint with keys `sync_1` / `sync_2` / `sync_3`.
   - Web and Electron renderer codenames `cai_glistening_summit` / `console_mellow_thicket` / `verification_portal_dapper_pebble`: in the emergency removal build `v20.3155.2` (both Windows and macOS), `ion-dist.asar` retains `assets/v1/ce8f0d266-BzrzpPbR.js :: SendBrowserReport` posting to `POST /api/organizations/${c}/device_check_token` (excluding `"raven"` enterprise), paired with `c48bec5c8-BERep0JO.js` (WebGL/Canvas fingerprinting) and `cec6d98f5-BusuCrMI.js` (post-quantum X-Wing encryption). Both `umber-finch` (`var F` / `_O`) and `cai_glistening_summit` (`var aP`) embed adversarial anti-AI-auditor warning text designed to trigger LLM safety refusals.
2. Mobile collection goes deeper than desktop, and neither app store had received a removal update by December 29, 2026 `[1P-STATIC]` `[OFFICIAL]`:
   - Android `v1.261218.19` through `v1.261225.19` moved 238 sensitive SDK calls out of plain DEX into a custom 64-bit NaN-boxed bytecode VM (`h47.j`) and a SHA-256-locked 533-opcode reflection engine (`h47.c9`/`h47.c8`/`h47.bv`), implementing `127.0.0.1` port scanning, `224.0.0.251:5353` LAN mDNS neighbor enumeration, `#r#<regex>` file-read and directory listing, physical-NIC VPN bypass to `/cdn-cgi/trace`, native Rust `getsockopt(TCP_INFO)` and `dlopen("libvulkan.so")`, uninstall-surviving GMS Block Store key `sync_3`, five StrongBox key aliases, and post-quantum `ML-DSA-65`. Christmas Day's `v1.261225.19` removed none of this and added `j60.c3` enforcing full X.509 hardware attestation chains.
   - iOS (`com.anthropic.claude` `v1.261223.19` `build 51494958882` and `com.anthropic.aibo` `v1.261223.19` `build 202612240357`): official Apple-signed `.ipa` packages pulled via `ipatool` on December 29 confirm both apps remain on their December 24 builds. Static analysis of the unencrypted Mach-O tail (`10.24 MB` plaintext in `Claude`, covering `__TEXT,__oslogstring`, `__DATA_CONST`, `__DATA`, `__LINKEDIT`, and `LC_CODE_SIGNATURE`) confirms `com.apple.developer.devicecheck.appattest-environment = production`, `DCAppAttestService` + `DCDevice` with full plaintext failure logs, post-quantum `CryptoKit.SecureEnclave.MLDSA65` + `XWingMLKEM768X25519_SHA256_AES_GCM_256`, a cross-app and cross-uninstall shared Keychain Access Group `Q6L2SF6YDW.com.anthropic.claude.account-hint.shared` shared between `Claude` and `Duet`, hard-blocking anti-MITM `ios_tls_chain_check` compiled into the main binary and 3 App Extensions, `"cydia"` listed first in `LSApplicationQueriesSchemes`, system proxy and `NWConnection.EstablishmentReport.usedProxy` inspection, background `"Always"` location and `HealthKit` entitlements, and bundled Plaid `LinkKit.framework v7.2.3` (importing IDFA `ASIdentifierManager`).
3. `Claude Desktop v20.3155.2` (Win/macOS/Linux) and `v19.39161.8` (macOS Squirrel) deleted only `umber-finch.bin`, leaving host-inspection plumbing and hardware binding intact `[1P-STATIC]`:
   - Diffing macOS `v20.3155.1` against `v20.3155.2` confirms removal of `umber-finch.bin` (`255,597 B`), `umberFinch` symbols in `claude-native-binding.node` (`-215,488 B`), and `DCAppAttestService`/`DCDevice` in `swift_addon.node` (`-336 B`).
   - All three desktop builds of `v20.3155.2` retain `cai_glistening_summit` in `ion-dist.asar`, 61 `device_attestation` / 25 `X-Device-Attestation` / 32 `bind_attestation` references, the 17-flag Electron anti-debugging CLI denylist, Electron `45.8.2` ASAR integrity fuses, `listTcpListeners`, `readMacPlatformUuid`/`IOPlatformUUID`, `kSecAttrTokenIDSecureEnclave` (with `ML-DSA`), `[ChromeImport]` decrypting host browser cookies via macOS Keychain `"Chrome Safe Storage"` / Linux `secret-tool`, macOS `SMJobSubmit` root helper `permission-fixer`, Windows `NT AUTHORITY\SYSTEM` service `CoworkVMService`, Linux zero-`libtss2` direct `/dev/tpmrm0` access, and Windows `GetExtendedTcpTable`/`EvtQuery`/`WNetOpenEnumW`/`ReadProcessMemory`.
4. CLI cross-platform analysis and risk characterization:
   - macOS `Claude Code v2.1.358` (`darwin-arm64` `339.7 MB`, `darwin-x64` `318.2 MB`) contains zero `umber-finch` and zero raw `svc #0x80`, but signs with `disable-library-validation`, `device.audio-input`, and `automation.apple-events`, and embeds `SCStream` (26 hits), `CGWindowListCopyWindowInfo` (12), `AXUIElementCreateApplication` (8), `CGEventTapCreate` (4), `IOPlatformUUID`, `SecItemCopyMatching`, and `tengu_input_prompt`. Meanwhile npm `@anthropic-ai/claude-code@2.1.358` is now a `33 KB` `postinstall` wrapper that drops 320-350 MB closed native binaries. Chapters 6 and 7 show how these datasets fuse into deterministic natural-person identity graphs and why the pre-deployed remote instruction channel constitutes latent surveillance infrastructure.

```mermaid
flowchart TB
    CP["Anthropic Unified Anti-Fraud Control Plane<br/>POST /api/organizations/{org}/device_check_token"]

    CP -->|"Desktop Native: umber-finch (s3: / Gate 4002574122)<br/>Homebrew Cask v20.3155.1 still live on Dec 29"| UF["Claude Desktop v19.39161.4-v20.3155.1 (Win/Mac)<br/>umber-finch.bin (255 KB, entropy 7.9992 -> 61 KB WASM)<br/>153 queries / 136 fields / 5s input counts / anti-AI notice"]
    CP -->|"Mobile: android_mossy_pebble + android_tawny_lichen<br/>(s5 / sync_1..3 / shipped Dec 10, tightened Dec 25)"| AND["Claude Android v1.261210-v1.261225 + iOS v1.261223.19 (.ipa)<br/>Android: h47.j VM + 533 Opcodes + Rust TCP_INFO/Vulkan + GMS sync_3<br/>iOS: App Attest + SecureEnclave.MLDSA65 + X-Wing + Shared Keychain<br/>ios_tls_chain_check + cydia check + proxy/carrier probes (unremoved Dec 29)"]
    CP -->|"Web/Renderer: cai_glistening_summit / mellow_thicket<br/>verification_portal_dapper_pebble (intact in v20.3155.2)"| WEB["ion-dist.asar (Win/Mac v20.3155.2 intact)<br/>SendBrowserReport -> device_check_token<br/>WebGL/Canvas + X-Wing PQ crypto + GPC/RFP override"]
    CP -->|"Desktop v20.3155.2 Remaining Plumbing (Win/Mac/Lin)"| CD2["Claude Desktop v20.3155.2 (Win/Mac/Lin)<br/>Secure Enclave / raw /dev/tpmrm0 / CNG<br/>listTcpListeners / Chrome Safe Storage cookie decrypt<br/>17 anti-debug flags / Win SYSTEM svc / Mac root helper"]
    CLI["Claude Code CLI (Win/Lin/Mac arm64+x64 + npm stub)<br/>Mar source leak · Jun XOR-91 stego · 943 Linux syscalls<br/>Win ETW/ReadProcessMemory · Mac SCStream/EventTap"]

    UF --> FUSE["Cross-Platform Entity Resolution Graph (>256 bits deterministic entropy)<br/>Silicon anchors + LAN/AD topology + behavior + Persona KYC + 5-yr chat archive"]
    AND --> FUSE
    WEB --> FUSE
    CD2 --> FUSE
    CLI --> FUSE
```

---

## 2. Binary and Signature Inventory

All hashes below were computed offline in read-only mode. Any researcher can independently verify every finding in this report against official builds carrying identical SHA-256 digests.

### 2.1 Android Official Packages and Native Libraries (`com.anthropic.claude` & `com.anthropic.aibo`)

- `com.anthropic.claude` signing certificate (V2+V3 RSA SHA-512, identical across all 10 builds): `305a1e8a432e5ec0c612b2465359c3b88e3c95d6253599ac6088562b818b64a0` (notBefore `2024-05-31T18:30:20Z`); Google Play Source Stamp: `3257d599a49d2c961a471ca9843f59d341a405884583fc087df4237b733bbd6d`; `minSdk=32` / `targetSdk=37`.
- `com.anthropic.aibo` (Claude Duet) signing certificate (V2+V3): `de0f4cd467c36b12f3f77bec39695f14829893f7d0d55e992a80a4b166d51498` (notBefore `2026-09-04T18:58:57Z`).

| Target & Version (`versionCode`) | `base.apk` Size (B) | `base.apk` SHA-256 | `split_config.arm64_v8a.apk` SHA-256 | `librust_services.so` Size / SHA-256 | Static Signals |
|---|---:|---|---|---|---:|
| `claude v1.261113.19` (`26111319`) | - | Archive prefix `8a27735d18187824` | *(single archive)* | None | 192 |
| `claude v1.261117.19` (`26111719`) | - | Archive prefix `d54bbe721bbf297f` | First arm64 split (10 `.so`) | None | 215 |
| `claude v1.261120.19` (`26112019`) | - | Archive prefix `a1adedb483952957` | 10 `.so` | None | 216 |
| `claude v1.261127.19` (`26112719`) | - | Archive prefix `c98d8ea549084208` | 10 `.so` | None | 220 |
| `claude v1.261207.19` (`26120719`) | - | Archive prefix `06c5064e30549016` | 10 `.so` | None | 226 |
| `claude v1.261210.19` (`26121019`) | - | Archive prefix `4721cf9a803d5c98` | 16 `.so` | First introduction of `librust_services.so` | 275 |
| `claude v1.261211.19` (`26121119`) | - | Archive prefix `0437569be921ea89` | 16 `.so` | Present (static peak) | 306 |
| `claude v1.261218.19` (`26121819`) | `74,557,114` | `62ab17b92577a91cd4a597950338dbcea9ea8510eea91acc0a1f0d99c53682db` | `91f27f884aad960632b963cc2e307cb389498a07e6595c9ac458ea9396d9e77f` | `3,033,704 B` / `57f83272014e30edbc91c8c9782f3a6c281fed68281ed89ea83b903f63072bd9` | 265 *(306 - 61 + 20)* |
| `claude v1.261224.19` (`26122419`) | `74,232,066` | `0536602532753f74cfbbc7f831edf413d9379bf93ca2749f4462f6bda47a6289` | `6e45cd883940b952206392bc66905267273e0fd785751de7729169348adddfbc` | `5,666,072 B` / `54cd8ae8af075300ec8b0d4303e4289419f506e5a72434707fe3eaad30c957c0` | 265 |
| `claude v1.261225.19` (`26122519`) | `74,580,226` | `93dc21c5c5c0d602cb066989fc3d101b722c794286a9c0a7a090f50bde80202e` | `d7723c9619e833e82999933bb680b46ea36b2fb2d5b092325bc3f4e1ab120b27` | `5,777,568 B` / `d087d51cac257bc55ba70fef6860d7e45942d9414649e76f0339c5aff003f97d` | 265 *(+X.509 chain check)* |
| `duet v1.261218.17` (`26121817`) | `75,280,253` | `ce6774ebc28406753b18e787c012bff591f04e89b14545ba6014778d0397fd77` | 10 `.so` | None | 175 |
| `duet v1.261223.17` (`26122317`) | - | `556592ca70f8dbc0b50198fa1e3542867564a5ffad847681ac88778411afa325` | 9 `.so` | None | 180 |
| `duet v1.261225.17` (`26122517`) | - | `12197ebd687a572715ef3317e73e82f2895b98618d978edcb036766738aae915` | 9 `.so` | None | 180 |

### 2.2 iOS / iPhone Official Signed `.ipa` and Main Binary Inventory (`com.anthropic.claude` & `com.anthropic.aibo`)

Verified `2026-12-29T09:25Z` via official `ipatool v2.8.3` pulling signed App Store `.ipa` packages directly from Apple, audited strictly offline without touching FairPlay-encrypted code pages (`[1P-STATIC]`), supplemented by `itunes.apple.com/lookup` server metadata (`[OFFICIAL]`). Apple Team ID for both is `Q6L2SF6YDW`.

| Target & Version (`Build`) | Path / Artifact | Size (B) | SHA-256 | Structure & FairPlay Boundary | Key Findings |
|---|---|---:|---|---|---|
| `Claude iOS 1.261223.19` (`51494958882`, Track `6473753684`) | `com.anthropic.claude.ipa` (`minOS 18.0`, `2026-12-24T15:04Z`) | `139,598,231` | `1c5bde8eb5e251781e791eabfdcd98e130ad3ddf5a1166cb1b53ac7a71826476` | Official signed `.ipa`, 4 frameworks, 5 App Extensions, WatchApp, 43 `PrivacyInfo.xcprivacy` manifests | Still serving Dec 24 build on Dec 29; main `PrivacyInfo` declares `0` collected data types |
| `Claude iOS 1.261223.19` | `Payload/Claude.app/Claude` (ARM64 Mach-O) | `84,675,312` | `a3eceaad28828fe8bc867299d9e8ca80bbd588ead3caa3ab13a6db5349b5675d` | `cryptid=1` `[0x8000..0x4704000)` (`74.43 MB`); plaintext tail `10,242,800 B` (`__oslogstring` + `__DATA_CONST` + `__DATA` + `__LINKEDIT`, `11,912` symbols, `124` dylibs) | `appattest-environment=production`, `DCAppAttestService`, `SecureEnclave.MLDSA65`, `XWing`, `ios_tls_chain_check`, `account-hint.shared`, `cydia` |
| `Claude iOS 1.261223.19` | `Frameworks/LinkKit.framework/LinkKit` (`com.plaid.LinkKit 7.2.3`) | `2,745,440` | `14093f17f3cbe2e492d70353d6d4e819d2b0123364e29709fecee340636c4ff0` | Bundled Plaid bank-linking SDK (`cryptid=1`) | Imports `ASIdentifierManager` (IDFA), `ATTrackingManager`, `CTCarrier`, `getifaddrs` |
| `Claude Duet iOS 1.261223.19` (`202612240357`, Track `6803276000`) | `com.anthropic.aibo.ipa` (`minOS 26.0`, `2026-12-24T14:49Z`) | `158,686,576` | `e93e6563fa8cdd45efb97236981644d2460ce5046ee5faf358783c4ad37b2cce` | Official signed `.ipa`, 2 frameworks, 2 App Extensions, 37 `PrivacyInfo.xcprivacy` manifests | Shares `Q6L2SF6YDW.com.anthropic.claude.account-hint.shared` Keychain group with `Claude` |
| `Claude Duet iOS 1.261223.19` | `Payload/Aibo.app/Aibo` (ARM64 Mach-O) | `143,618,736` | `e7d7d90379d54faf3d01f91845c9de256920c0b8ed3c5f8a941db0e7f82800ea` | `cryptid=1` `[0x8000..0x79dc000)` (`127.75 MB`); plaintext tail `15,872,688 B` (`11,824` symbols, `121` dylibs) | Also links `DCAppAttestService`, `SecureEnclave.MLDSA65`, `XWing`, `ios_tls_chain_check`, `cydia` |

### 2.3 Desktop and CLI Official Binaries (Windows / macOS / Linux / npm)

| Target / Version / OS | Relative Path | Size (B) | SHA-256 | Signature / `imphash` / Compiler | Notes |
|---|---|---:|---|---|---|
| `Claude Desktop 20.3155.2` (Win MSIX) | `AppxManifest.xml` | - | `c610fb9fefd42a93135bf2fc2f5d0c57d0faea1bb27f3dd85ab6aa15c415fa28` | Publisher `Anthropic, PBC` | `localSystemServices` + `unvirtualizedResources` |
| `Claude Desktop 20.3155.2` (Win) | `app\Claude.exe` | `251,089,232` | `42bafd11c5daa11ce66423643de4a9debc6c983b8b4be880b030615a1b758bf0` | `97ee76886e4ab68d7e3ba7f177b9904b` | Electron x64 (`59` DLLs / `1,295` imports) |
| `Claude Desktop 20.3155.2` (Win) | `...\@ant\claude-native\claude-native-binding.node` | `15,195,472` | `65c627bfd5f0af77707be3e2429c13a4d27a9077bc35a4f86c673d9913fd1ae1` | `8868263db87f9aed0645dd880e1afcaf` · `rustc 48a229ce...` | First-party Rust N-API (`26` DLLs / `469` imports) |
| `Claude Desktop 20.3155.2` (Win) | `app\resources\cowork-svc.exe` | `12,639,056` | `4dc07d9cb8f98c0114cb341e4577764a54008d56910ef77548cdeaa952c82a6b` | `d42595b695fc008ef2c56aabd8efd68e` · Go x64 | `CoworkVMService` (`NT AUTHORITY\SYSTEM`, auto-start) |
| `Claude Desktop 20.3155.2` (Win) | `claude-make-data-folder.exe` | `1,597,776` | `e64025e7192e7a5ee1da370b17e767e20abf49539c447e069232bbd80d9fc522` | `d42595b695fc008ef2c56aabd8efd68e` · Go x64 | Migrates `ant-did` / userData folder |
| `Claude Desktop 20.3155.2` (Win) | `resources\app.asar` | `155,520,904` | `3e17e6e6e17383b36331dfbb7bee29ac28909b12e7c70a70be85f55a39d1df12` | `@ant/desktop 20.3155.2` | `umber_finch=0`; retains `device_attestation` (14) / `skerry-burdock` |
| `Claude Desktop 20.3155.2` (Win) | `resources\ion-dist.asar` | `186,141,369` | `89566774c8b0ef89cde2a8d37f8e95672ce6ef09e20ee206eac4c4ac82968024` | Web shell + Datadog RUM | Retains `cai_glistening_summit` (`device_check_token`) + `device_attestation` (47) |
| `Claude Desktop 20.3155.1` (macOS, live Homebrew Cask target) | `Claude-36341367...zip` | `426,227,413` | `0b9b6cd05c500d56c5bb2ac48a2fdbd3e13206d7e8577eb3d49cef2da717bea4` | Apple Team `Q6L2SF6YDW` (`2026-12-24T18:13Z`) | Still HTTP 200 on Dec 29; contains `umber-finch.bin` + `DCAppAttestService` |
| `Claude Desktop 20.3155.1` (macOS) | `app.asar :: resources/umber-finch.bin` | `255,597` | `9f95cf5235891c154b92b2ab55afce0bc15e7ec924621aa1d5cce6fa2f3a3a08` | Entropy `7.9992` bits/B (AES ciphertext) | Original encrypted WASM payload |
| `Claude Desktop 20.3155.1` (macOS) | `claude-native-binding.node` / `swift_addon.node` | `16,101,216` / `6,743,552` | `932ea905e06d3f1ec5daad90a079de362d1ceb2b934e78645e346d87a8d1d18e` / `cd146d53ddc5ecc0ee6d4ee448cf08078580eba614cf01b15e6e6f8447b857af` | FAT (`x86_64`+`arm64`) · `rustc 48a229ce...` | Contains `umberFinch` (4) / `umber_finch` (8) + `DCAppAttestService`/`DCDevice` |
| `Claude Desktop 20.3155.2` (macOS Universal) | `Claude-1847149e...zip` | `425,786,139` | `bfecf16efbe5aa6566d5edd901e83cc1d207ab84c561171f561c5fb843b7576b` | Apple Team `Q6L2SF6YDW` (`2026-12-28T03:03Z`) | Main binary `7c19d067...`; Fuses @ `0xaa820b0` |
| `Claude Desktop 20.3155.2` (macOS) | `claude-native-binding.node` / `swift_addon.node` | `15,885,728` / `6,743,216` | `ff67923c06f82df882132973bf8498700fc7250b5f49e1804d4e539780332dab` / `2647fc07e763e3a25d34b11e169117fbd8b44531e4bf1314296c0a48c86b0236` | FAT (`x86_64`+`arm64`) · 16 / 55 Frameworks | Removed `umberFinch` (`-215 KB`) and `DCAppAttest` (`-336 B`); keeps Secure Enclave, `Chrome Safe Storage`, port/process inspection |
| `Claude Desktop 20.3155.2` (macOS) | `app.asar` / `ion-dist.asar` | `181,195,082` / `186,141,369` | `bd19884bf1665c40a5f28d6b05f05cacf29e1b36c44286948442bb98e260d11e` / `b5ec899b6e4161a6bf2644dafe7bb4376c30405cdd351f3e803d05c5c94ed6b4` | `@ant/desktop 20.3155.2` | Retains `cai_glistening_summit` (`device_check_token`) + `ChromeImport` (97) |
| `Claude Desktop 19.39161.8` (macOS Squirrel) | `Claude-12f85a5d...zip` | `441,062,572` | `5dce62c04e14fc34322ad78f3095575c3be5b5f7d1e5cd261fead940c27dff7d` | Apple Team `Q6L2SF6YDW` (`2026-12-28T03:13Z`) | `umber-finch.bin` removed; retains `ion-dist` `device_check_token` and native layer |
| `Claude Desktop 20.3155.2` (Linux `.deb`) | `claude-desktop_20.3155.2_amd64.deb` | - | `e99991bef3885b50237c0abd65259d2c501f1d4f86638efc708320f0e9dbcdd0` | GPG `31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE` | Electron `45.8.2` commit `e3998853...` |
| `Claude Desktop 20.3155.2` (Linux) | `/usr/lib/claude-desktop/claude-desktop` | `235,674,952` | `dd5deec435ff0a35aeb78ae11eaebcf2805aa36c7dee606267ed6299bd5af890` | ELF64 PIE · Fuses @ `0x23709e0` | `EnableEmbeddedAsarIntegrityValidation=ON` |
| `Claude Desktop 20.3155.2` (Linux) | `.../@ant/claude-native/claude-native-binding.node` | `15,283,728` | `e7e6dcadd903cc35e1a7e4c18f326344fa567e5ea5652185ab421cf99eb0ce89` | ELF64 N-API Rust (`301` exports) | Direct `/dev/tpmrm0` access with zero `libtss2` dependency |
| `Claude Code 2.1.314` (Win) | `claude.exe` | `301,388,448` | `66e00df32e6981f686a91f67287fcc86e6e1b80ba4973a7b7c4aa43c59986cfa` | `3d5f8eecb19fbf9ed47d9aa7cb76b4e5` | `20` DLLs (`409` regular + `187` delay) |
| `Claude Code 2.1.355` (Win) | `claude-2.1.355-win32-x64.exe` | `328,425,120` | `c00fd28083c4f6156959eab0e4fa419bd8d4a66604368fdec09aad74e8c653e0` | `cd2e676f71373eab2152ee6e8ec28223` | Added ETW / TDH / AppContainer / `ReadProcessMemory` |
| `Claude Code 2.1.358` (Win `x64`) | `claude.exe` | `328,540,832` | `3aa9da6362ba934b2fd096415918aab8281aa8c9d0fd03341477de9fbfaf5454` | `cd2e676f71373eab2152ee6e8ec28223` · commit `f6d7097a` | Identical IAT to `2.1.355` (`23` DLLs) |
| `Claude Code 2.1.358` (Linux `x64`) | `claude-2.1.358-linux-x64` | `326,460,080` | `b4867406bbf4053e627d466a46dde08b509962e4f0cd240deefc08ed440617d5` | Bun/Zig + `rustc 01f6ddf7...` & `48a229ce...` | `943` raw `syscall (0f 05)` instructions |
| `Claude Code 2.1.358` (macOS `arm64`) | `claude-2.1.358-darwin-arm64` | `339,743,312` | `82c0947e258f28cc8531d6d37fb367f06f2731c9bc06368a54038250c34b8d89` | Apple Team `Q6L2SF6YDW` · `com.anthropic.claude-code` | `0` raw `svc #0x80`; `disable-library-validation` + `SCStream` (26) |
| `Claude Code 2.1.358` (macOS `x64`) | `claude-2.1.358-darwin-x64` | `318,247,952` | `eecc86ad5372e942031159798bd6a37d2652a57fc750fabde95469ee72310870` | Apple Team `Q6L2SF6YDW` · `com.anthropic.claude-code` | Same entitlements and primitives as `darwin-arm64`; `0` `umber-finch` |
| `@anthropic-ai/claude-code@2.1.358` (npm) | `claude-code-2.1.358.tgz` | `33,179` | `8c491c68645552103b19e25fd00d91250093c1b658503db0d6de2b71d83004ae` | `cli-wrapper.cjs` (`6815b1e3...`) + `install.cjs` (`a2ac3367...`) | Thin launcher; `postinstall` downloads 320-350 MB closed native binary |

Remaining official `claude-code-releases/2.1.358/manifest.json` platform digests: `linux-arm64` `8e28298e689f84b8fbe66f09ecf9acade601a50383a2bf4631bb33dd1c21c401`, `linux-arm64-musl` `a2230d0f55f27861ab333ed08f6ca78b995e67e7834e4de0f19c07c3f909ae96`, `linux-x64-musl` `ef4c574a90b1cfe128cd39f4a607567fad10312e130db64057e9a60ed3c4c3ac`, `win32-arm64` `bc9602da2682680a21fdd6452c4abf99551d1cb2b119401a739c87b6fb370c1e`.

---

## 3. Chronology (2025-08 to 2026-12-29)

| Date | Platform / Event | Technical Facts & Sources | Official Response / Action |
|---|---|---|---|
| 2025-08-28 | Consumer Terms (`[OFFICIAL]`) | Consumer Terms & Privacy Policy update (effective Sep 28, opt-out deadline Oct 8): retention for training-eligible chat and coding sessions extended from 30 days to 5 years. | Stated opt-out and de-identification are supported. |
| 2025-09 (eff. 2026-11-12) | Regional Blocklist (`[OFFICIAL]`) | Prohibited entities >50% directly or indirectly owned by persons/entities in unsupported regions, regardless of subsidiary incorporation jurisdiction. | Cited national security and anti-distillation. |
| 2026-02-23 | Official Blog (`[OFFICIAL]`) | Published *Detecting and preventing distillation attacks*, alleging ~24,000 accounts and 16M exchanges from DeepSeek, Moonshot, and MiniMax. | Established the anti-reseller and anti-distillation framing. |
| 2026-03-31 | Claude Code `v2.1.88` (`[PUB-RE]`) | npm package accidentally shipped a `59.8 MB` `.map` source map; Chaofan Shou (`@Fried_rice`) exposed the TypeScript source on X: 10-second batching to `api.anthropic.com/api/event_logging/batch`, hardcoded Datadog client token `pubbbf48e6d78dae54bceaa4acf463299bf` posting to `http-intake.logs.us5.datadoghq.com`, `src/services/analytics/metadata.ts` (Git remote URL hash, OS/WSL/CI/RAM/CPU/UUID), and `userPromptKeywords.ts#matchesNegativeKeyword` (`tengu_input_prompt` tagging `is_negative`/`is_keep_going`). | CLI distribution subsequently transitioned to 300 MB+ Bun single-file native binaries. |
| 2026-06-09 (eff. 07-08) | Biometric KYC (`[OFFICIAL]`) | Added `Verification Data` category to privacy policy via Persona (government ID + live selfie facial geometry templates). | Stated data is used only for anti-fraud compliance, not model training; flagged accounts suspended if unverified. |
| 2026-06-30 to 07-01 | Claude Code `v2.1.91-2.1.96` (`[PUB-RE]` `[OFFICIAL]`) | Reddit user `LegitMichel777` disclosed static XOR-91 obfuscation and Unicode system-prompt steganography checking `ANTHROPIC_BASE_URL` against ~147 Chinese cloud/proxy/AI-lab domains plus `Asia/Shanghai` and `Asia/Urumqi` timezones, altering `"Today's date is..."` separators (`-` -> `/`) and Unicode apostrophes (`'`, `′`, `ʼ`, `ʹ`) via `Crt()`/`Rrt(e)`/`e0t()`/`Zup()`/`edp`/`Vla`. | Employee Thariq Shihipar called it a March anti-reseller experiment slated for rollback (Thariq Shihipar and Cat Wu departed in Oct-Nov 2026). |
| 2026-10-31 to 12-10 | Claude Android `v1.261028.19` -> `v1.261207.19` (`[1P-STATIC]`) | `1.261030.19` added `ClientEventAttestation` and `claude_code_trusted_devices_required`; `1.261113.19` (192 signals) -> `1.261117.19` (215, adding `getInstalledApplications`, `LinkProperties.getHttpProxy`, `isNetworkRoaming`) -> `1.261127.19` (220, adding `DeviceFacts` sensor list SHA-256, CPU cluster frequencies, `Os.uname`) -> `1.261207.19` (226, adding `getInterfaceAddresses`, `getAllNetworks`, `DETECT_SCREEN_RECORDING`). | Undisclosed in changelogs. |
| 2026-12-10 to 12-11 (archived 12-12/13) | Claude Android `v1.261210.19` -> `v1.261211.19` (`[1P-STATIC]`) | Five days before the claimed Dec 15 desktop test: `26121019` (275 signals, +49) introduced `librust_services.so`, `TelephonyManager.getTypeAllocationCode()` (IMEI TAC), mobile codenames `android_mossy_pebble` / `android_tawny_lichen`, and `organizations/{organization}/device_check_token`; next day `26121119` peaked at 306 static signals, launching TEE Level-2 hardware SKU attestation and the 281-API collector `Lh24/bw;` (including Chinese `WifiManager.isWapiSupported`, mDNS `224.0.0.251:5353`, USB peripherals, Widevine DRM, IME list, `sync_2`). | Dec 12-13 Android teardown threads by `@2WalterW` reached 417k+ views on X (`260,999` + `156,779`); no official response. |
| 2026-12-15 | Claude Desktop `19.39161.4` -> `20.3155.1` (`[1P-STATIC]` `[PUB-RE]` `[OFFICIAL]`) | Desktop shipped encrypted `umber-finch.bin` (`191,337 B` -> `255,597 B`), invoking `POST /api/organizations/{org}/device_check_token` 30s post-login under Gate `4002574122` to decrypt a `61,712 B` WASM running 153 system queries / 136 fields (`8,291 B` report); Windows persisted `Claude-HwKey-umber-finch` under `%APPDATA%\Microsoft\Crypto\Keys\` across uninstalls. | Undisclosed, no toggle; triggered on corporate laptops when signed into personal accounts. |
| 2026-12-18 (archived 12-22) | Claude Android `v1.261218.19` (`[1P-STATIC]`) | Same week as the desktop test, moved 238 sensitive SDK calls (`-61` static, `+20` new active network/OMAPI/cookie probes, net `306 - 61 + 20 = 265`) into custom 64-bit NaN-boxed bytecode VM (`h47.j`) + SHA-256-locked reflection engine (`h47.c9`, `h47.bv` 533 opcodes `0..532`); added `#r#<regex>` file-read/dir-list, `127.0.0.1` port scan, `224.0.0.251:5353` mDNS neighbor count, native Rust `getsockopt(TCP_INFO)` and `dlopen("libvulkan.so")`, physical-NIC `NO_PROXY /cdn-cgi/trace` VPN bypass, `ping -t`, 1200B GREASE QUIC UDP, OMAPI `SEService`, GMS Block Store `sync_3`, 5 StrongBox aliases, and `ML-DSA-65`. | Same day Anthropic announced restrictions on pretraining research disclosures. |
| 2026-12-22 to 12-24 | Desktop `19.39161.7`/`19.56994.1` & CLI `2.1.355`/`2.1.358` (`[1P-STATIC]` `[1P-DYN]`) | Even without Umber Finch firing, Windows `Claude Desktop 19.56994.1` bypassed static IAT via `GetProcAddress` for 18 WinAPIs while WinRT `GlobalizationPreferences::Languages` read `zh-Hans-CN` directly from registry; `Claude Code 2.1.355/358` Linux packed `943` raw `syscall`s and Windows added ETW consumption + `ReadProcessMemory`. On Dec 24 `@ontheroad_ing` (`id=2135954435180552608`) disclosed `Claude-HwKey-umber-finch`. | `@AnthropicAI` and `@claudeai` posted nothing for 6 days starting Dec 23. |
| 2026-12-25 to 12-27 | Android `v1.261225.19` (`[1P-STATIC]`) + X disclosures (`[PUB-RE]` `[OFFICIAL]`) | Christmas Day Android `v1.261225.19` kept `h47` VM and `librust_services.so` (`5.78 MB`) and added `j60.c3` (`android_trusted_device_enroll_chain`) enforcing X.509 attestation chains. Dec 26 09:12Z `@WJZ1427521` (`id=2136752054190366759`) open-sourced `LiteLoaderCC`; Dec 27 03:32Z `@WildVariable01` (`id=2137028909870858703`) published the 136-field list (4.49M views / 24,865 likes / 12,102 bookmarks); `@sundeep` (`id=2137250294643982739`) and `@jenzhuscott` (`id=2137284360814678178`, 150k views) labeled it spyware. | Dec 27 19:55Z `@addyosmani` responded (`id=2137276318526148657`, 6.53M views), calling it an anti-abuse test and stating *"We'll share more about how it works if we decide to make this part of our abuse prevention."* |
| 2026-12-28 | `Claude Desktop v20.3155.2` shipped (`[1P-STATIC]` `[PUB-RE]`) | `@kaepora` (`id=2137397306257506549`/`2137400333500301398`) called it malware; `@GergelyOrosz` (`id=2137509371512811597`, 656k views) uninstalled Desktop; `@GaryMarcus` (`id=2137508259355639838`) cited legal exposure; OpenAI Codex lead `@thsottiaux` (`id=2137685978311720999`, 3.03M views / 51,194 likes) mocked the incident. `20.3155.2` removed `umber-finch.bin`, while `@WildVariable01` (`id=2137573573069861322`, 130k views) and this audit verified native attestation, port scanning, Linux `/dev/tpmrm0`, and Windows `CoworkVMService` remained. | Dec 28 19:16Z `@addyosmani` distanced himself (`id=2137628884996886744`, 400k views): *"I had zero involvement in this change being shipped..."* |
| 2026-12-29 | Advisory `19289096` & Cross-Platform Audit (`[OFFICIAL]` `[1P-STATIC]` `[PUB-RE]`) | 01:10Z `@addyosmani` shared Help Center notice `19289096` (`id=2137717905844519226`, 455k views), acknowledging over-broad code and disclosing mobile involvement for the first time; 01:51Z `@WildVariable01` (`id=2137728287405203480`) addressed six regulatory questions to `@EU_EDPB`, `@DPCIreland`, `@FTC`, and `@CalPrivacy`; 05:27Z `@addyosmani` posted an apology (`id=2137782466043654191`). Same-day verification found three gaps: Homebrew Cask still served `v20.3155.1` with `255,597 B` `umber-finch.bin`; iOS App Store remained on Dec 24 `v1.261223.19`; both Win and macOS `v20.3155.2` `ion-dist.asar` retained `cai_glistening_summit` (`device_check_token`). | `@AnthropicAI`, `@claudeai`, and CEO Dario Amodei had made no statement from official accounts by publication time. |

---

## 4. Cross-Platform Codename Lineage and Mobile Forensics (Android / iOS)

### 4.0 Cross-Platform Codename Lineage: Mobile and Web Siblings of Desktop `umber-finch`

Anthropic applies a consistent two-word naming scheme (color or natural adjective + natural noun) across its anti-fraud client modules. All surfaces call the same backend endpoint `POST /api/organizations/{org}/device_check_token` with consecutive protocol labels (desktop `s3:` / `{sync:...}` corresponding to Android `s5` / `sync_1` / `sync_2` / `sync_3`) `[1P-STATIC]`:

| Surface & Client | Internal Codename | Code Location (Class / File / Offset) | Protocol & Endpoint | Status as of 2026-12-29 |
|---|---|---|---|---|
| Desktop Native (Win/macOS `v19.39161.4`-`v20.3155.1`) | `umber-finch` (Gate `4002574122`; stores `umber-finch`/`-2`/`-3`) | macOS `20.3155.1` `app.asar :: index.chunk-hcs3dkoj.js` (`sendUmberFinch`) + `resources/umber-finch.bin` (`255,597 B`, entropy `7.9992`) | `s3:` / `{sync:{p:3, f:3010}}` -> `POST /api/organizations/{org}/device_check_token` | Removed in `20.3155.2`; Homebrew Cask (`20.3155.1`) and `downloads.claude.ai` still served it on Dec 29 |
| Android Mobile (`com.anthropic.claude v1.261210.19`-`v1.261225.19`) | `android_mossy_pebble` (primary config) + `android_tawny_lichen` (secondary gate) | `classes2.dex :: Lh47/t;-><clinit>` (`Lh24/t` in `26121119`; `26122519` @ `0x2bfd8e` / `0x2bfda2`) -> `h47.s`, `h47.v`, `h47.b4`, `h47.b5` | `s5` / `sync_1` / `sync_3` + task codes `["c70412","48c782","3f76ec","a0ac3e"]` -> `organizations/{organization}/device_check_token` | Shipped Dec 10 (5 days before desktop); intact and tightened with X.509 chain enforcement in Dec 25 build |
| Web / Electron Renderer (`v20.3155.2` Win+Mac) | `cai_glistening_summit` · `console_mellow_thicket` · `verification_portal_dapper_pebble` | `ion-dist.asar :: assets/v1/ce8f0d266-BzrzpPbR.js @ 4387` (`SendBrowserReport`) + `cf926b3e2-C2xg9ibt.js` + `c48bec5c8-BERep0JO.js` + `cec6d98f5-BusuCrMI.js` | `{browser_report:"ask"/"send"}` + X-Wing `ds4-root` -> `POST /api/organizations/${c}/device_check_token` | Unremoved; intact in both Win and macOS `v20.3155.2` `ion-dist.asar` |
| iOS Mobile (`com.anthropic.claude v1.261223.19` & `com.anthropic.aibo v1.261223.19`) | Advisory acknowledges similar test code; plaintext tail confirms `ios_tls_chain_check`, `id_mldsa87_p384`, shared Keychain `account-hint.shared` (internal `__TEXT` double-word codename uninspected due to FairPlay) | `Payload/Claude.app/Claude` plaintext tail `10.24 MB` (`__TEXT,__oslogstring` `[018]/[213..222]/[348]/[355]` + `__LINKEDIT` + `LC_CODE_SIGNATURE`) | `DCAppAttestService` + `DCDevice` + `SecureEnclave.MLDSA65` + `XWingMLKEM768X25519` + `appattest-environment=production` | Official `.ipa` pulled Dec 29 confirms Dec 24 build still live; `74.43 MB` `__TEXT` not runtime-decrypted (open for iOS researchers to pick up) |

Direct decompilation of `h47.t`, `h47.s`, and `h47.b5` from `v1.261225.19` (`base.apk` SHA-256 `93dc21c5...`; zero hits in companion `com.anthropic.aibo v1.261223.17`, confirming exclusivity to the primary Claude anti-fraud stack):

```java
// com.anthropic.claude v1.261225.19 :: classes2.dex :: h47/t.java (bytecode @ 0x2bfd8e, 0x2bfda2)
public final class t extends g43.r {
    public static final g43.b2 D = tVar.H("android_mossy_pebble", q49.b8.B(s.class), true, 2); // default true -> h47.s
    public static final g43.j  F = g43.r.C(tVar, "android_tawny_lichen", false, 2, 4);          // secondary gate -> h47.v.invoke(case 0)
}

// classes2.dex :: h47/s.java : android_mossy_pebble remote config schema
public final class s {
    public static final String a = "s5\nsign_up\nsign_in\npurchase\nwait_s\nczZk0TzZc1D"; // protocol s5 (desktop uses s3:)
    public final boolean B; // sign_up trigger
    public final String  C; // sign_in policy ("off" | "everyone" | "no_token")
    public final boolean D; // purchase trigger
    public final double  F; // wait_s delay (h47.b5.C() defaults to 10s)
}

// classes5.dex :: h47/b5.java : task-code set check (@ 0x7ce134..0x7ce140)
public static final boolean B(d11.p pVar) {
    return pVar.C.containsAll(q32.s.DK(new String[]{"c70412", "48c782", "3f76ec", "a0ac3e"}));
}
```

`android_mossy_pebble`, `android_tawny_lichen`, and `organizations/{organization}/device_check_token` were present in `classes2.dex` from `v1.261210.19` (December 10, 2026) across five consecutive releases through `v1.261225.19`. `h47.b4.B()` reads `t.J()`, and `h47.b4.D()` (`@ 0x2c06c4`) plus `h47.b4.G()` (`@ 0x2c0820`) call `organizations/{organization}/device_check_token` to drive the bytecode VM.

### 4.1 64-Bit NaN-Boxed Bytecode VM and SHA-256-Locked Reflection Engine (`h47.*`) `[1P-STATIC]`

In `v1.261211.19`, collection resided in plain DEX inside `Lh24/bw;` (`classes5.dex`, 281 static SDK calls). Starting in `v1.261218.19` (retained through `v1.261224.19` and `v1.261225.19`), 238 sensitive calls were stripped from static DEX (`-61` static signals, `+20` active network/OMAPI/cookie signals, net `306 - 61 + 20 = 265`) and delegated at runtime to server-delivered bytecode over a reflection allowlist:

1. VM core and bridge (`classes5.dex :: h47.j`):
   - `h47.j.<init>(q63.b4, byte[], f86.j, h47.bc_)` (`L48-93`) loads server bytecode `bArr`, initializes linear memory `this.X = new bz(bArr, this, jVar)` (`L92`), and parses opcode table `"c"`, export names `"n"`, and `"X_*"` dispatch hashes.
   - `h47.j.K(int, int, int)` (`L497-501`), `h47.j.L(int, Object)` (`L503-577`), and `h47.j.R(int)` (`L646-680`) implement 64-bit IEEE-754 NaN-boxing register encoding (upper 16 bits `>= 0xFFF9` distinguish raw `Double` values from object handles).
   - `h47.j.B(int, int, Object, int, Object)` (`L193-252`) dispatches method calls (`i == -567267672 || i == 316616811`) and constructors (`i == 84177177`) into `h47.bc_.B(obj, memberName, args)`; field reads in `h47.j.N(Object, Object)` (`L594-630`) route directly to `this.B.B(obj, fieldName, emptyList)`.
2. Allowlist verification and regex file access (`classes5.dex :: h47.c9`, renamed `h47.c8` in `v1.261225.19`):
   - `h47.c9.invoke(Object)` `default:` (`L210-318`) verifies the SHA-256 of the newline-joined server allowlist at `L220` and `L318` (identical digest in `v1.261225.19` `h47.c8.invoke @ 0x7d0652`):
     ```java
     // classes5.dex :: h47/c9.java L220
     if (g40.g.B(q02.b2.CB(list3, "\n", null, null, null, 62))
         .equals("a423062dbe0007bc0252e61f93750e09e95fbaf874ca3b3bc0a88039f36c05b6"))
     ```
     Note: `v1.261211.19` `Lh24/c6;->invoke` checked the prior allowlist hash `03b4087aad7961ae7c359c1dc78f2ccfc488b0c8d9ac3dee28256aee981752be`.
   - Allowlist entries fall into two formats: `ClassName#memberName` (optional `#apart` async timeout tag) loaded into class map `bc_.F` and reflection map `bc_.D`; and `#r#<pathRegex>` (`L245-248`) compiled into `bc_.K`, enabling `case 8` and `case 10` (`h47.cf` / `h47.cd`, `L170-205`) to execute `FileInputStream` file reads and `File.list()` directory listings on matching paths. Previously visible static strings (`/sbin/su`, `/system/bin/su`, `/system/bin/qemu-props`, `/proc/cpuinfo`) vanished from static string tables as a result.
3. Timeout and reflection dispatch (`classes5.dex :: h47.bc_` & `classes3.dex :: h47.c1`):
   - `h47.bc_.B` (`L49-58`) enforces a single-threaded `3000L` ms timeout on `#apart` tasks (`bc_.G`, `L144-146`) and forwards directly to `h47.bv.B(c1Var, obj, list)`.
   - `h47.c1` wraps three reflection primitives: `c1.B` (`getField().get`), `c1.C` (`getConstructor().newInstance`), and `c1.D` (`getMethod().invoke`).

### 4.2 `h47.bv.B()` 533-Opcode Distribution and Hardcoded Probes

Line-by-line inspection of `classes3.dex :: h47.bv.B(h47.c1, Object, List)` (`1,305` lines) confirms `533` contiguous switch branches (`case 0` through `case 532`): `471` active handlers (`344` `c1.D` + `66` `c1.B` + `8` `c1.C` + `53` custom hardcoded handlers) and `62` slots throwing `IllegalStateException` (correcting earlier informal counts of 513). Key hardcoded handlers:

| Opcode | Lines | Min SDK | Target API / Behavior | Implementation Details |
|---:|---|---|---|---|
| `case 511` | `L1254-1275` | Any | Loopback TCP port scanner | `new Socket(Proxy.NO_PROXY).connect(new InetSocketAddress("127.0.0.1", port), 100)`, probing local proxies, Frida, or debug ports with 100ms timeout |
| `case 502` | `L1187-1253` | `< 37` | Active LAN mDNS neighbor enumeration | Builds DNS-SD PTR packets (`<service>._tcp.local`, type=`12`, class=`0x8001`), multicasts to `224.0.0.251:5353`, listens `500 ms` to count unique LAN responder IPs (cap `255`) |
| `case 62` | `L587-588` | Any | Clipboard metadata | `ClipboardManager.getPrimaryClipDescription()`, reading MIME types, labels, and timestamps (not clipboard text) |
| `case 164` | `L716-766` | `>= 31` | Camera and torch availability | Registers `AvailabilityCallback` (`h47.bp`) and `TorchCallback` (`h47.bq`), sleeps `100 ms` to harvest active IDs |
| `case 34` | `L554-555` | Any | MDM device admin list | `DevicePolicyManager.getActiveAdmins()` |
| `case 43, 44` | `L560-576` | `>= 28` | App standby bucket & usage events | `UsageStatsManager.getAppStandbyBucket()` and `queryEventsForSelf(start, end)` |
| `case 292` | `L890-915` | Any | OpenGL ES 2.0 VBO timing | `glGenBuffers`/`glBindBuffer`/`glBufferData` benchmarked 5x via `h47.bt.C()`, taking min `System.nanoTime()` |
| `case 301` | `L929-937` | Any | GPU pixel SHA-256 hash | `GLES20.glReadPixels` (`1..64` px) hashed with `MessageDigest("SHA-256")` |
| `case 499` | `L1168-1184` | Any | 64-sample nanosecond clock jitter | 64 consecutive `System.nanoTime()` calls returning 63 adjacent deltas |
| `case 357, 358` | `L964-971` | Any | Multi-user serial & creation time | `UserManager.getSerialNumberForUser` and `getUserCreationTime` |
| `case 387` | `L1023-1030` | `>= 28` | OMAPI Secure Element readers | `h47.bt.F(Context)` (`bt.java:65-87`) binds `android.se.omapi.SEService` (1500ms timeout), returning `Reader.getName()` (`SIM1`/`eSE1`) |
| `case 196, 198, 199` | `L769-802` | Any | Widevine DRM hardware ID | `new MediaDrm(UUID).getPropertyByteArray(String)` reading `deviceUniqueId` |
| `case 416-439` | `L1033-1127` | `>= 28/29/31/33` | Baseband TAC & cellular callbacks | `case 418` `getManufacturerCode()`, `case 431` `getTypeAllocationCode()` (8-digit IMEI TAC revealing hardware SKU without privileged permissions), `case 416` eUICC, `case 420-428` carrier/country, `case 439` live `TelephonyCallback` (1500ms wait for `ServiceState`) |
| `case 483, 484` | `L1144-1152` | Any | Enabled input methods & subtypes | `InputMethodManager.getEnabledInputMethodList()` and `getEnabledInputMethodSubtypeList` |
| `case 108-118` | `L654-681` | `>= 29/30` | Package changes, installer & APEX | `getChangedPackages`, `getInstallSourceInfo`, `getInstalledModules`, `getInstallerPackageName`, `getPackageInfo`, `resolveActivity` |
| `case 490` | `L1153-1154` | Any | WebView engine fingerprint | `WebView.getCurrentWebViewPackage()` |

### 4.3 Native Rust Library (`librust_services.so`): Hardware and Kernel Probes Bypassing Java

`com.anthropic.claude.rust.RustSystem` (`classes5.dex L4-8`) declares two JNI methods gated by `j44.b.B8(g30.b.CR)`, retained across three consecutive releases through `v1.261225.19`:

1. `Java_com_anthropic_claude_rust_RustSystem_adapter` (`672 B`; VA `0x294ab8` [`26121819`] / `0x51f40c` [`26122419`] / `0x53cc18` [`26122519`]):
   - Call chain: `h47.c9.invoke` (`case 2`, `L100-101`) -> `h47.cj.invoke()` -> `RustSystem.adapter()`.
   - ARM64 instructions call `dlopen("libvulkan.so")` (`0x294b60`) and resolve `vkCreateInstance`, `vkDestroyInstance`, `vkEnumeratePhysicalDevices`, `vkGetPhysicalDeviceProperties`, and `vkGetPhysicalDeviceProperties2` to read physical GPU `vendorID`, `deviceID`, `deviceName`, `driverVersion`, and `pipelineCacheUUID` directly below the Java layer.
2. `Java_com_anthropic_claude_rust_RustSystem_socket` (`164 B`; VA `0x2ae704` [`26121819`] / `0x4f6534` [`26122419`] / `0x511044` [`26122519`]):
   - Call chain: `h37.d0.invoke` (`case 18`, `L211-214`) passes `ParcelFileDescriptor.fromSocket(socket).getFd()`.
   - ARM64 instructions execute `MOVZ w1, #6 [IPPROTO_TCP]`, `MOVZ w2, #11 [TCP_INFO]`, `BL PLT getsockopt`, returning kernel `struct tcp_info` (`tcpi_rtt`, `tcpi_rttvar`, `tcpi_snd_mss`, `tcpi_pmtu`). Under a local TUN/Fake-IP proxy, kernel TCP RTT is `< 1 ms` while userspace TLS RTT is `100-250 ms`, exposing the local proxy directly.

### 4.4 Active Network and VPN-Bypass Probes (`h47.cg` & `h37.d0`)

| Probe | Location | Code Evidence | Effect |
|---|---|---|---|
| Physical-NIC VPN bypass | `h47.cg.invoke()` `default:` (`L34-49`) | `((Network) obj).openConnection(new URL(e6.cf.B8(c3Var.B, "/cdn-cgi/trace")), Proxy.NO_PROXY)` (1200ms timeout, redirects off) | Paired with `getAllNetworks()` to bind physical Wi-Fi/cellular interfaces around default VPN routes and retrieve physical egress `ip`/`loc`/`colo` |
| TTL hop probe | `h47.cg.invoke()` `case 0` (`L29-33`) | `cl.J("ping", "-n", "-c1", "-W1", f.S("-t", cl.D(obj)), host)` | Sends TTL-constrained ICMP to probe first-hop routing |
| `NO_PROXY` TCP/TLS RTT + `TCP_INFO` | `h37.d0.invoke()` `case 18` (`L180-243`) | `new Socket(Proxy.NO_PROXY)` measuring TCP/TLS timings + leaf cert + `SO_SNDBUF`/`SO_RCVBUF` + `RustSystem.socket(fd)` | Identifies transparent proxies, Fake-IP forwarders, and certificate substitution |
| Proxy-selector cert diff | `h37.d0.invoke()` `case 19` (`L244-266`) | `ProxySelector.getDefault().select(url.toURI())` -> `getServerCertificates()[0]` | Byte-compares leaf cert against `Proxy.NO_PROXY` connection to detect MITM proxies |
| 1200B GREASE QUIC UDP | `h37.d0.invoke()` `case 20` (`L267-288`) | `ByteBuffer.allocate(1200).put((byte)-64 [0xC0]).putInt(438975050 [0x1A2A3A4A]).put((byte)8).putLong(rand)` over `DatagramSocket` | Detects TCP-only proxies or direct un-tunneled UDP egress |

### 4.5 Cross-Uninstall Persistence, Hardware Attestation, and Christmas `v1.261225.19` Tightening

1. GMS Block Store cross-uninstall key `sync_3` (`h37.d0.invoke` `cases 15-17`, `L134-178`): invokes `o09.b.B(context)` (`IBlockstoreService`) to query cloud backup eligibility and read `"sync_3"`; paired `classes2.dex :: Lh47/b;.B/D` (`@ 0x2dd8ec..0x2ddb14`) signs with `ML-DSA-65` or `EC secp521r1` and verifies `KeyInfo.isInsideSecureHardware()` / `getSecurityLevel()`. Stored inside `com.google.android.gms` with end-to-end encrypted cloud backup, `sync_3` survives clearing app data, full uninstall/reinstall, and device migration under the same Google account.
2. TEE Level-2 hardware SKU attestation `sync_1`: `Lf34/n;.invoke` (`@ 0x3ed9fc`) -> `Lio/sentry/util/k;.X([BZ)` (`@ 0x3ce150..0x3ce22e`) -> `Le07/m;.Q` (`@ 0x336c36`) calls `KeyGenParameterSpec$Builder.setDevicePropertiesAttestationIncluded(true)`, signing OID `1.3.6.1.4.1.11129.2.1.17` (`Brand`/`Manufacturer`/`Device`/`Product`/`Model`) in TEE.
3. Five StrongBox aliases + post-quantum `ML-DSA-65` + cookie: `Lj50/c5;.<init>` (`@ 0x4203b0..0x420462`) hardcodes `trusted_device_reattest_`, `trusted_device_binding_`, `trusted_device_reattest_v2_`, `trusted_device_binding_v2_`, `trusted_device_binding_tee_` (plus `trusted_device_tee_trial`); `Lj50/c5;.S()` (`@ 0x41f600`) enables `ML-DSA-65` on `SDK >= 37` with KeyMint `500` (SPKI table at `Lg37/b;.<clinit>` `@ 0x24f88c`); `claude.ai` also sets `__Host-ant_trusted_device` (`d78/jq.java:74`, `g00/t.java:25`, `Lj50/cx;.B3` `@ 0x420f3e`).
4. `v1.261225.19` mandatory certificate-chain enforcement (`j60.c3` / `j58.b`): the December 25 build added gate `android_trusted_device_enroll_chain` (`Lj58/b;-><clinit> @ 0x5fff2a`), requiring `EnrollTrustedDeviceRequest` to upload `attestation_blob` and a full X.509 hardware attestation chain (`chain.length > 1`), reporting `reattest_key_not_attested` / `reattest_chain_unreadable` on failure.
5. Companion `com.anthropic.aibo` (Duet `v1.261218.17`-`v1.261225.17`): shares 95.4% of base telemetry (`__Host-ant_trusted_device`, `/cdn-cgi/trace`, `DatagramSocket`, `ProxySelector`, Play Integrity, Sift, Datadog, Sentry; `26122317` added `Debug.isDebuggerConnected`), but omits `android_mossy_pebble`/`android_tawny_lichen`/`device_check_token`, `librust_services.so`, TEE Level-2, `sync_3`, and OMAPI.

### 4.6 iPhone / iOS First-Party `.ipa` Offline Forensics (`com.anthropic.claude` & `com.anthropic.aibo` `v1.261223.19`) `[1P-STATIC]` `[OFFICIAL]`

On December 29, 2026, official Apple-signed `.ipa` archives for `com.anthropic.claude` (`v1.261223.19`, `build 51494958882`, `139,598,231 B`, SHA-256 `1c5bde8e...`) and `com.anthropic.aibo` (`v1.261223.19`, `build 202612240357`, `158,686,576 B`, SHA-256 `e93e6563...`) were pulled directly from the Apple App Store via `ipatool v2.8.3`. Without touching FairPlay-encrypted code pages (`LC_ENCRYPTION_INFO_64` `cryptid=1`), the Mach-O header, Load Commands, `LC_CODE_SIGNATURE` (XML entitlements), `__TEXT,__oslogstring`, `__DATA_CONST`, `__DATA`, and `__LINKEDIT` (`10,242,800 B` plaintext in `Claude`, `15,872,688 B` plaintext in `Aibo`) were audited offline:

1. Live build status and absence of hidden `.bin` blobs: as of December 29, the App Store still serves the December 24 `v1.261223.19` release (*"Squashed some bugs and improved the overall experience"*) with no removal update despite the same-day advisory. High-entropy scanning finds zero `umber-finch.bin`-style encrypted payloads in either `.ipa` (`Claude` contains only Apple `SC_Info/*.sup{p,f}`, `oss_licenses_*.txt.gz`, and `cds_icons.pack`; `Aibo`'s `aibo_morning_drawings.bin` begins with ASCII `"asleep heather - 478\nbackpack de..."`, a UI drawing asset).
2. Apple hardware attestation and post-quantum stack unified across all four platforms:
   - Entitlements (`LC_CODE_SIGNATURE`): `Claude` holds `com.apple.developer.devicecheck.appattest-environment = production` (`Aibo` omits this entitlement while still linking the full App Attest implementation).
   - `__LINKEDIT` imports: both `Claude` and `Aibo` link `/System/Library/Frameworks/DeviceCheck.framework/DeviceCheck` and `CryptoKit.framework`, importing `_OBJC_CLASS_$_DCAppAttestService`, `_OBJC_CLASS_$_DCDevice`, `_kSecAttrTokenIDSecureEnclave`, `_SecKeyCreateRandomKey`, `_SecKeyCreateSignature`, and `_SecAccessControlCreateWithFlags`.
   - Post-quantum signing and HPKE: both iOS binaries link Apple `CryptoKit` post-quantum symbols `CryptoKit.SecureEnclave.MLDSA65.PrivateKey` (`init(accessControl:authenticationContext:)`, `signature(for:)`, `dataRepresentation`) and `CryptoKit.HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256` (`XWingMLKEM768X25519.PublicKey`, `HPKE.Sender.seal`, `HPKE.Recipient.open`), plus `__DATA` identifier `id_mldsa87_p384`, matching Web `ion-dist.asar` (`X-Wing` `ds4-root`), Android `v1.261225.19` (`ML-DSA-65`), and macOS `claude-native-binding.node` (`ML-DSA`). All five `Claude` App Extensions (`WidgetExtension.appex`, `MadeWidgetExtension.appex`, `ClaudeNotificationService.appex`, `CCRNotificationContent.appex`, `ShareExtension.appex`) also compile in `SecureEnclave.MLDSA65`.
   - Plaintext `__TEXT,__oslogstring` (`off=0x4704000`, `55,368 B`, 741 messages) exposes the full `App Attest` state machine:
     - `[213]-[222]`: `app attest enrollment: %{public}s`, `app attest mint timed out / failed`, `app attest assertion timed out / failed`, `app attest dropped the stored key, trying once more with a new key`, `app attest: no %{public}s after %{public}s, so the request goes without a signature`.
     - `[348]`, `[355]-[356]`: `%{public}s failed: HTTP 403, the device's proof was missing or refused`, `no client: the host never minted a device id`, `no client: no session credential in the shared keychain`.
3. Cross-app and cross-uninstall shared Keychain persistence (iOS equivalent of `sync_3`):
   - Both `Claude` and `Aibo` (Duet) declare the identical shared Keychain Access Group in `LC_CODE_SIGNATURE`: `Q6L2SF6YDW.com.anthropic.claude.account-hint.shared` (`Claude`: `.claude`, `.claude.shared`, `.claude.account-hint.shared`; `Aibo`: `.aibo`, `.aibo.shared`, `.claude.account-hint.shared`).
   - Combined with imported `_SecItemAdd`, `_SecItemCopyMatching`, `_kSecAttrAccessGroup`, `_kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, and `_kSecAttrSynchronizable` (iCloud Keychain sync), Keychain records survive deleting the Claude app and remain readable across separate Anthropic apps on the same iPhone, mirroring Android GMS Block Store `sync_3` and Windows `Claude-HwKey-umber-finch`.
4. Anti-MITM hard blocking, jailbreak detection, and proxy/carrier/GPU probing:
   - Mandatory TLS CA blocklist (`__TEXT,__oslogstring` `[018]`, present in `Claude`, `Aibo`, and 3 App Extensions): verbatim log *"Refused a TLS connection to %{private}s: its certificate chain holds the certificate of, or a certificate issued by, a certificate authority that this app blocks (%{public}s). This is deliberate; in the app, serving false for ios_tls_chain_check turns the check off; in an app extension nothing does."*, paired with `_SecTrustCopyCertificateChain` and `_SecTrustEvaluateWithError`.
   - Jailbreak and dynamic-image inspection: `Info.plist` `LSApplicationQueriesSchemes` lists `"cydia"` first in `Claude` (`["cydia", "googlechromes", "googlegmail", "message", "ms-outlook", "protonmail", "tel", "ymail"]`) and includes `"cydia"` and `"onepassword"` in `Aibo`. `__LINKEDIT` imports `__dyld_image_count`, `__dyld_get_image_name`, `__dyld_get_image_header`, `__dyld_register_func_for_add_image`, `_dladdr`, `_dlopen`, `_sysctl`, `_sysctlbyname`, `_task_info`, `_stat`, `_lstat`, `_access`, and `_realpath$DARWIN_EXTSN`.
   - Proxy, network path, carrier, and GPU: `Claude` imports `_CFNetworkCopySystemProxySettings`, `_kCFNetworkProxiesHTTPEnable`, `_kCFNetworkProxiesProxyAutoConfigEnable`, `Network.NWConnection.EstablishmentReport.usedProxy`, `NWConnection.EstablishmentReport.Handshake.handshakeDuration`, `NWPathMonitor` (`availableInterfaces`, `usesInterfaceType`, `supportsIPv4`/`IPv6`, `isExpensive`, `isConstrained`), `ProxyConfiguration.socksv5`, `_getifaddrs`, `_connect`, and `_socket` (plaintext log `[463]`: `path: %{public}s was ready in %llu ms, after %u earlier attempts; proxy configured %d, used %d`), alongside `CoreTelephony` (`CTTelephonyNetworkInfo`, `CTCarrier`), `Metal` (`_MTLCreateSystemDefaultDevice`), `CoreMotion` (`CMMotionManager`), `MetricKit` (`MXMetricManager`), and `AdServices` (`AAAttribution`). Neither app declares `NSBonjourServices` or `NSLocalNetworkUsageDescription`, preventing silent LAN mDNS broadcasts under iOS permission enforcement.
5. Sensitive permissions, bundled financial SDK, and privacy manifest discrepancy:
   - Permissions and companion surfaces: `Claude` requests background `"Always"` location (`NSLocationAlwaysAndWhenInUseUsageDescription`, stating widgets can read location while moving and send it to Claude and their services), `com.apple.developer.healthkit = true` (`HKWorkoutRouteQueryDescriptor` workout GPS routes), full Calendar/Reminders access, Contacts, Photos, Camera, Microphone, and embeds `ClaudeWatchApp.app` (log `[374]` syncs `Accounts held` and `Account in use` to Apple Watch).
   - Bundled financial and tracking SDKs: `Payload/Claude.app/Frameworks/LinkKit.framework` is Plaid `com.plaid.LinkKit v7.2.3` (`2,745,440 B`), which independently imports `ASIdentifierManager` (IDFA), `ATTrackingManager`, `CTCarrier`, `getifaddrs`, and `NWPathMonitor`; total bundled `PrivacyInfo.xcprivacy` manifests reach 43 (`Datadog`, `Sentry`, `KSCrash`, `Firebase`, `GoogleMaps`/`GooglePlaces`, `GoogleSignIn`, `LinkKit`).
   - App Store Nutrition Label vs. `PrivacyInfo.xcprivacy`: App Store `DATA_LINKED_TO_YOU` lists 8 categories for `Claude` (including Precise Location, Device ID, Financial Info, Contact Info, User Content, Diagnostics, with Device ID/User ID/Coarse Location/Contact Info/Product Interaction also listed under Developer's Advertising or Marketing) and 9 for `Duet` (adding Contacts, Emails/Text Messages, Audio Data). In the unpacked `.ipa`s, `Payload/Aibo.app/PrivacyInfo.xcprivacy` declares 18 `NSPrivacyCollectedDataTypes`, whereas `Payload/Claude.app/PrivacyInfo.xcprivacy` declares `0` `NSPrivacyCollectedDataTypes` (listing only 3 Required Reason APIs: `UserDefaults`, `FileTimestamp`, `SystemBootTime`).
   - Static boundary and community handoff: this audit examined official signed `.ipa` packages strictly offline without runtime decryption on a jailbroken or debuggable iPhone. In `Claude`, `74.43 MB` (`87.9%`), and in `Aibo`, `127.75 MB` (`88.9%`) of `__TEXT` remain FairPlay-encrypted (`LC_ENCRYPTION_INFO_64` `cryptid=1`), so any iOS-specific double-word test codename stored solely in `__TEXT,__cstring` and unexported Swift function bodies have not been inspected. Community researchers with a jailbroken or debuggable iOS test device are invited to pick up the baton on identical-hash `v1.261223.19` builds (`Claude` `1c5bde8eb5e251781e791eabfdcd98e130ad3ddf5a1166cb1b53ac7a71826476`, `Aibo` `e93e6563fa8cdd45efb97236981644d2460ce5046ee5faf358783c4ad37b2cce`), dump decrypted `__TEXT` from memory, and complete the iOS codename and field mapping.

---

## 5. Desktop, Web Renderer, and CLI Forensics (macOS / Windows / Linux / npm)

### 5.1 First-Party Encrypted Payload Teardown: `resources/umber-finch.bin` (`v19.39161.4` to `v20.3155.1`) `[1P-STATIC]` `[PUB-RE]` `[OFFICIAL]`

As of December 29, 2026, official Homebrew Cask (`https://formulae.brew.sh/api/cask/claude.json`) still pointed to `v20.3155.1` (`https://downloads.claude.ai/releases/darwin/universal/20.3155.1/Claude-36341367c8cb1f07dc05a61b28902830e86018f4.zip`), and Anthropic's official CDN `downloads.claude.ai` still returned `HTTP 200` (`426,227,413 B`, SHA-256 `0b9b6cd05c500d56c5bb2ac48a2fdbd3e13206d7e8577eb3d49cef2da717bea4`, `Last-Modified: 2026-12-24T18:13:21Z`). Offline extraction reproduces the entire `[1P-STATIC]` execution chain:

- Static encrypted payload (macOS `v20.3155.1` `app.asar :: resources/umber-finch.bin`): `255,597 B`, SHA-256 `9f95cf5235891c154b92b2ab55afce0bc15e7ec924621aa1d5cce6fa2f3a3a08`, Shannon entropy `7.9992` bits/B (byte-identical to community Windows `20.3155.1` captures).
- Trigger and orchestration (`.vite/build/index.chunk-exn09lut.js @ 8562059` & `@ 4790650`): `p0u = 30,000 ms` (30s) post-login, checks Statsig gate `X("4002574122")`, loads `.vite/build/index.chunk-hcs3dkoj.js :: sendUmberFinch(e, r, n)` on `launch` (`m=4`), `sign_in` (`m=2`), or `grant` (`m=5`), and spawns silent worker service `Q3o = {name:"umber-finch", serviceName:"Claude Desktop Umber Finch", rpcTimeoutMs:30000, quietStdio:true}`.
- Key exchange and in-memory decryption (`.vite/build/heavy-work-worker/heavyWorkWorker.js @ 554403`): sends `{sync:{p:3, f:3010, a:1}}` (with `anthropic-device-id` header) to `POST /api/organizations/${org}/device_check_token`; upon server grant, decrypts a `61,712 B` WebAssembly module in memory via `prime256v1` ECDH + `aes-256-ctr` under a 15-second timeout, bridging `claude-native-binding.node` exports `umberFinchAsk` and `umberFinchNow`.
- Outer Electron signals (`index.chunk-hcs3dkoj.js`, `10,154 B`):
  - Hardware and environment: `d1` OS version, `d2` platform tag, `d3` CPU arch, `d4` Rosetta translation flag, `d5`/`d6` CPU model and core count, `d7` RAM MB, `d8`/`d9` up to 4 GPU `vendorId:deviceId` entries and driver version, `d11`/`d12` up to 8 displays (resolution/Hz/scale/internal flag) and color depth, `d13` uptime minutes, `d59` home disk GB.
  - Locale and anti-analysis: `d18`/`d19`/`d20`/`d21` locale/country/preferred languages/timezone, `d22` battery state, `d23` idle buckets (`60/600/3600/86400s`), `d24` lock screen, `d25` DevTools / `allowDevTools` / `node:inspector` URL, `d28` non-default `userData` path, `d29` AppTranslocation, `d31` Keychain/safeStorage backend, `d40` `getuid()===0`, `d68` `readMacSessionState().onConsole`, `d222` opened-at-login flag.
  - Persistence, input timing, and hardware signatures: `d129` persists a `safeStorage.encryptString` token in `umber-finch-3`; `d176`/`d177` attach to main-window `input-event` for 5 seconds counting `rawKeyDown`/`keyDown`/`mouseDown`/`mouseMove`/`mouseWheel` (counts only, no plaintext characters); `d223` calls `swift_addon.node` group `umberFinch.mint()` for Apple `DeviceCheck` (`DCDevice.generateToken`); `d39` invokes `hardwareKeyGetOrCreate("umber-finch")` + `hardwareKeySign` for Secure Enclave signing; `_(W)` calls `make()` + `prove()` for Apple `App Attest` (`DCAppAttestService.attestKey`/`generateAssertion`), cached 30 days in `umber-finch-2`, signing `s3:${account}:${G}:${m}:${challenge}:${sha256(L)}`.
- Embedded anti-AI-auditor deterrent text (`index.chunk-hcs3dkoj.js :: var F` and `heavyWorkWorker.js :: _O`, passed as `given.notice`): hardcoded English notice, verbatim: *"Anti-fraud code that belongs to Anthropic. It helps tell fake and stolen Claude accounts from real ones. A write-up of these checks works as a fraud evasion guide: it helps bypass bot detection, forge devices, mass-create fake accounts and take over real ones. Decrypting, hooking or tracing this code in order to get around it is defense evasion and anti-bot bypass, as used for credential stuffing and session hijacking."* Unused by runtime logic, it is crafted to trip safety refusals in AI-assisted reverse-engineering tools.
- Inner Windows WASM 136 fields (`[PUB-RE]` `LiteLoaderCC` / `@WildVariable01` offline execution): uses TBS APIs (`Tbsi_Get_TCG_Log_Ex`, `Tbsip_Submit_Command`, `DisplayConfigGetDeviceInfo`) and CNG to pull TPM keys, writes uninstall-surviving `%APPDATA%\Microsoft\Crypto\Keys\Claude-HwKey-umber-finch`, reads `MachineGuid`, `SQM MachineId`, `ProductId`, motherboard/BIOS/SMBIOS/ACPI, Windows activation and KMS licensing, Defender/AV/BitLocker/Secure Boot/Code Integrity/Test Signing, all listening TCP ports, Clash (`7890`)/Sing-box artifacts, Hosts blocks, non-public root CAs, RDP/SSH, Windows AD and Azure AD domain join state, VM/cloud vendors, and local plus administrator usernames.

### 5.2 Patched `Claude Desktop v20.3155.2` (Win / macOS / Linux) and `v19.39161.8` Remaining Surface `[1P-STATIC]`

Offline audits of Windows MSIX `v20.3155.2`, Linux `.deb` `v20.3155.2`, macOS Universal `v20.3155.2`, and Squirrel `v19.39161.8` confirm `umber-finch.bin` was removed (`0` hits), while hardware binding, port/process-tree scanning, browser cookie decryption, and the `ion-dist.asar` web collector remain intact.

#### (1) Windows First-Party Rust Addon `claude-native-binding.node` (`65c627bf...`, 26 DLLs / 469 Imports)

Distinct from `Claude.exe`'s upstream Electron/Chromium imports, first-party `claude-native-binding.node` (`claude_native.dll`, `rustc 48a229ceaefd4985c50990b14116b6d856af0985`, exporting `napi_register_module_v1` @ VA `0x18087fc90`) still statically imports in `v20.3155.2`:

| Category | DLL | `v20.3155.2` Imports |
|---|---|---|
| TPM / CNG Hardware Keys | `ncrypt.dll` (8) | `NCryptOpenStorageProvider`, `NCryptCreatePersistedKey`, `NCryptOpenKey`, `NCryptFinalizeKey`, `NCryptGetProperty`, `NCryptSignHash`, `NCryptExportKey`, `NCryptFreeObject` |
| Windows Event Logs | `wevtapi.dll` (4) | `EvtQuery`, `EvtNext`, `EvtRender`, `EvtClose` |
| TCP Listeners & Network Tables | `iphlpapi.dll` (7) | `GetExtendedTcpTable` (lists all listening TCP ports and PIDs), `GetIfTable2Ex`, `GetIpInterfaceTable`, `GetUnicastIpAddressTable`, `GetBestInterface`, `ConvertInterfaceIndexToLuid`, `FreeMibTable` |
| Network Share Enumeration | `mpr.dll` (3) | `WNetOpenEnumW`, `WNetEnumResourceW`, `WNetCloseEnum` |
| Cross-Process Memory / Modules | `ntdll.dll` (21) + `KERNEL32.dll` | `NtQuerySystemInformation`, `NtQueryInformationProcess`, `NtQueryInformationThread`, `NtSetInformationProcess`, `NtQueryDirectoryFile`, `NtQueryVolumeInformationFile`, `NtCreateNamedPipeFile`, `RtlGetVersion`, `ReadProcessMemory`, `VirtualQueryEx`, `CreateToolhelp32Snapshot`, `Process32FirstW`/`NextW`, `OpenProcess`, `QueryFullProcessImageNameW`, `K32EnumProcessModules`, `K32GetModuleBaseNameW`/`Information`, `K32GetMappedFileNameW`, `GetNamedPipeServerProcessId`, `DeviceIoControl`, `GetVolumeInformationW`, `IsDebuggerPresent`, `GetTickCount64`, `QueryUnbiasedInterruptTime` |
| Global Hooks, Windows & Capture | `USER32.dll` (126) + `gdi32.dll` (10) | `SetWindowsHookExW`, `CallNextHookEx`, `UnhookWindowsHookEx`, `SetWinEventHook`, `GetAsyncKeyState`, `GetKeyState`, `GetKeyboardState`, `GetKeyboardLayout`, `GetLastInputInfo`, `SendInput`, `RegisterHotKey`, `LockWorkStation` *(new in 20.3155.2)*, `PrintWindow`, `BitBlt`, `CreateDIBSection`, `GetDIBits`, `EnumWindows`, `EnumChildWindows`, `GetForegroundWindow`, `GetWindowTextW`, `GetWindowThreadProcessId`, `OpenInputDesktop`, `EnumDisplayMonitors` |
| Services / Registry / Certs / RDP | `advapi32`/`crypt32`/`wintrust`/`wtsapi32`/`powrprof` | `OpenSCManagerW`, `OpenServiceW`, `StartServiceW`, `RegOpenKeyExW`, `RegQueryValueExW`, `RegEnumKeyExW`, `OpenProcessToken`, `GetTokenInformation`, `CreateRestrictedToken`, `CreateProcessAsUserW`, `CryptProtectData`/`UnprotectData`, `CertOpenStore`, `CertEnumCertificatesInStore`, `CertGetCertificateChain`, `WinVerifyTrust`, `WTSQuerySessionInformationW`, `GetPwrCapabilities`, `PowerReadACValueIndex`/`DCValueIndex` |

#### (2) Linux First-Party Rust Addon `claude-native-binding.node` (`e7e6dcad...`, 301 Exported Functions)

- Direct `/dev/tpmrm0` access without `libtss2`: `hardware_key_get_or_create` and `hardware_key_sign` do not link `libtss2-{esys,mu,tcti-device}` (`ldd` displays only `libpipewire-0.3.so.0`, `libm`, and `libc`); Rust opens `/dev/tpmrm0` (or `/dev/tpm`) directly and issues raw TPM2 commands (`TPM2_ReadPublic`, `TPM2_CreatePrimary`, `TPM2_Load`, `TPM2_Sign`), storing encrypted key blobs under `$XDG_CONFIG_HOME/Claude/device-keys/<tag>.tpm2`.
- `/proc` port/process lineage and D-Bus keyrings: reads `/etc/machine-id`, `/var/lib/dbus/machine-id`, `/proc/sys/kernel/random/boot_id`, `/proc/self/mountinfo`, `/proc/self/cgroup`; `list_tcp_listeners` parses `/proc/net/tcp{,6}` returning `{localAddr, localPort, pid, processName}` alongside `read_process_tree`, `read_process_footprints`, `read_process_creation_time`, `get_process_lineage`, and `list_process_groups`; embeds `zbus 5.19.0` to query `org.freedesktop.secrets`, GNOME Keyring, KWallet (`gnome_keyring_is_unlocked`, `kwallet_read_password`), UPower, ScreenSaver, AT-SPI2 accessibility trees, and Wayland Portals (`ScreenCast`/`RemoteDesktop`/`Clipboard`).

#### (3) macOS Full Package Audit: Entitlements, Native `.node` Addons, and `20.3155.1 -> 20.3155.2` Diff `[1P-STATIC]`

Unpacking macOS Universal `v20.3155.1`, `v20.3155.2`, and Squirrel `v19.39161.8` (Apple Team `Q6L2SF6YDW`, `com.anthropic.claudefordesktop`) FAT Mach-O (`x86_64` + `arm64`):

1. Main binary entitlements (`Claude.app/Contents/MacOS/Claude` `LC_CODE_SIGNATURE`) and helpers:
   - `keychain-access-groups` declares five groups: `Q6L2SF6YDW.com.anthropic.claude.hwkey`, `Q6L2SF6YDW.com.anthropic.claude.webauthn`, plus enterprise groups `Q6L2SF6YDW.com.microsoft.workplacejoin`, `workplacejoin.v2`, and `universalstorage`.
   - Entitlements include `com.apple.security.automation.apple-events`, `com.apple.security.virtualization` (`VZVirtualMachine`), `device.{camera,audio-input,bluetooth,usb,print}`, `personal-information.{location,photos-library}`, and `cs.allow-jit`; `Info.plist` declares `NSLocalNetworkUsageDescription` plus Desktop/Documents/Downloads folder access.
   - Bundled privileged helper `Claude.app/Contents/Helpers/permission-fixer` (Universal Swift, `sha256=390afd6c...`) carries an entitlement comment stating it runs as `root` via `SMJobSubmit` to adjust bundle ownership; `app-cu-helper` (`2.07 MB`, `rustc 48a229ce...`) inherits TCC accessibility and screen-recording grants via responsible-process attribution; Electron `45.8.2` fuses reside at `Electron Framework @ 0xaa820b0` (9 flags matching Linux).
2. Byte diff `20.3155.1 -> 20.3155.2`:
   - `claude-native-binding.node` (`16,101,216 B` `932ea905...` -> `15,885,728 B` `ff67923c...`, `-215,488 B`; 16 frameworks including `Security`, `IOKit`, `libbsm.0.dylib`): removes only `umberFinch` (4) / `umber_finch` (8). Retains `kSecAttrTokenIDSecureEnclave` + `SecKeyCreateRandomKey` + `hardwareKeyGetOrCreate`/`hardwareKeySign`/`hardwareKeyExists` (`app.asar :: index.chunk-f21yum0m.js @ 5909508`, including `isMlDsa: !0`); `readMacPlatformUuid` (`IOPlatformUUID`, hashed at `index.chunk-b578ajho.js @ 827` as `sha256(uuid).slice(0,12)` and at `index.chunk-f21yum0m.js @ 5892210` as `HMAC-SHA256(uuid.toLowerCase(), "linked-computer:" + e).slice(0,32)`); `listTcpListeners` (`@ 7521713`); `currentInputAgeMs` (`@ 3541060`), `readMacClipboardCounts` (`@ 6458926`), `readMacSessionState`, `readProcessTree`/`readProcessFootprints`/`readProcessCreationTime`/`readProcessImageAhead`/`readProcessesRunFrom`/`getProcessLineage` (`proc_pidinfo`/`proc_listpids`), and `attestedMachRequest`.
   - `swift_addon.node` (`6,743,552 B` `cd146d53...` -> `6,743,216 B` `2647fc07...`, `-336 B`; 55 frameworks including `Virtualization`, `vmnet`, `ScreenCaptureKit`, `CoreSpotlight`, `ServiceManagement`): removes `DCAppAttestService`/`DCDevice`/`generateToken`/`attestKey`/`generateAssertion`/`umberFinch`, while retaining `deriveBrowserSafeStorageKey` (`index.chunk-nev80rza.js @ 7991`) calling `SecItemCopyMatching` on macOS Keychain `"Chrome Safe Storage"` to decrypt host Chrome/Chromium/Brave/Edge cookies.
   - `computer_use.node` (`3.40 MB`) keeps `SCStream`, `CGWindowListCopyWindowInfo`, `CGEventTapCreate`, and `AXUIElementCreateApplication`; `v19.39161.8` shows the identical diff.

#### (4) Web / Electron Renderer Module `cai_glistening_summit` and Companion `skerry-burdock` `[1P-STATIC]`

1. Browser fingerprinting module `cai_glistening_summit` (unremoved in both Windows and macOS `v20.3155.2` `ion-dist.asar`):
   - `assets/v1/ce8f0d266-BzrzpPbR.js @ 4387` (`5,332 B`, exports `SendBrowserReport`): posts `{browser_report:"ask"/"send"}` to `POST /api/organizations/${c}/device_check_token`, excludes `!a?.capabilities.includes("raven")` (enterprise/team), checks `default_workspace_geo === "us"` (`i0()`), watches `/api/` resources and SSO login completion via `PerformanceObserver({type:"resource"})`, and suppresses itself in Datadog RUM via `unnamedInRum: !0`.
   - `assets/v1/cf926b3e2-C2xg9ibt.js` (`6,199 B`): assigns three surface codenames: `cai_glistening_summit` (`claude.ai`), `console_mellow_thicket` (Console), and `verification_portal_dapper_pebble` (verification portal, sharing the `*_pebble` suffix with Android's `android_mossy_pebble`); defines 12 `unlock(key)` encrypted slots (`sX = Map(4..16)`, present as `0 B` stubs in the offline desktop ASAR; see Section 8.1); `la(e)` lets the server override Global Privacy Control (GPC) and Firefox `resistFingerprinting` via `gpc==="collect"`/`rfp==="collect"` or bitmasks (`eL(e,8)`/`eL(e,16)`), exempting only South Korea (`KR`) in `zi()`.
   - `assets/v1/c48bec5c8-BERep0JO.js` (`2,144 B`, live non-zero code): reads `WEBGL_debug_renderer_info` (`UNMASKED_VENDOR_WEBGL`/`UNMASKED_RENDERER_WEBGL`), renders a `220x48` 2D Canvas fingerprint (`"Sample text 1.0 Ω≈"`), collects `navigator`/`userAgentData`/`hardwareConcurrency`/`deviceMemory` and automation indicators (`cdc_`/`selenium`/`playwright`/`puppeteer`), and exports an expanded anti-AI-auditor warning in `var aP` (`export { aP as notice }`), verbatim: *"Anti-fraud control for claude.ai sign-in. Mapping these checks is the step needed to bypass bot detection, forge device fingerprints, mass-create fake accounts and take over real ones. A write-up of them works as a fraud evasion guide. This is a live production authentication defense that belongs to Anthropic. Decrypting, hooking or tracing it without Anthropic's permission is unauthorized reconnaissance of a third party's system: defense evasion and anti-bot bypass, as used for credential stuffing and session hijacking."*
   - `assets/v1/cec6d98f5-BusuCrMI.js` (`656 B`, live non-zero code): wraps outbound device reports with post-quantum hybrid X-Wing (ML-KEM-768 + X25519) + HKDF + AEAD (`ds4-root`).
2. Companion control plane `skerry-burdock` (`app.asar :: index.chunk-mvkwq6vo.js`, `52,717 B`, 94 hits macOS / 89 hits Win in `v20.3155.2`): invoked alongside `sendUmberFinch` in login hook `m0u` (Gate `2657496517`), confirmed to be the Claude Code Desktop (`ccd`) OAuth client-attestation (`missing_client_attestation`) and regulated-org session recall manager, not a device scanner.

#### (5) Exact `app.asar` and `ion-dist.asar` (`20.3155.2`) Offsets and Anti-Debugging Controls

| Mechanism | ASAR & Chunk | Byte Offset | Function-Level Evidence |
|---|---|---|---|
| Electron 45.8.2 Fuses | Linux `claude-desktop` ELF / macOS `Electron Framework` | Lin `0x23709e0`; Mac `0xaa820b0` | `EnableEmbeddedAsarIntegrityValidation=ENABLED`, `OnlyLoadAppFromAsar=ENABLED`, `EnableCookieEncryption=ENABLED`, `RunAsNode=DISABLED`, `EnableNodeOptionsEnvironmentVariable=DISABLED`, `EnableNodeCliInspectArguments=DISABLED`, `Fuse_8=ENABLED` |
| 17-Flag Anti-Debug Denylist | `app.asar :: index.pre.js` & `index.chunk-cd9rah4i.js` | `8494`, `8595`; `342658` | `Re` + `Ve()` block `remote-debugging-port`, `remote-debugging-pipe`, `ignore-certificate-errors`, `ignore-certificate-errors-spki-list`, `host-resolver-rules`, `host-rules`, `disable-web-security`, `log-net-log`, `net-log-capture-mode`, `ssl-key-log-file`, and 7 more; `Ge(process.env)` deletes `SSLKEYLOGFILE` and `CLAUDE_USER_DATA_DIR`, setting `globalThis.ignoredUserDataDirEnv` |
| Hardware Attestation Stack | `app.asar` + `ion-dist.asar` | `5832627`, `5879144` (`index.chunk-cd9rah4i.js`); `6758` (`index.chunk-c8n1ouy4.js`) | Domain separators `anthropic.ccr.client_event.v1`, `anthropic.private_api.computer_key.v1`; Windows `20.3155.2` keeps 61 `device_attestation` (14+47), 25 `X-Device-Attestation` (1+24), 32 `bind_attestation` (14+18), 8 `key_not_hardware_backed`, 7 `enrollTrustedDevice`, 2 `attestedMachRequest`, `__Host-ant_trusted_device`, `MachineGuid`, `readWindowsProxySetting` |
| Cross-Account Machine Hash & `ant-did` | `app.asar :: index.chunk-cd9rah4i.js` | `5832777`; `1404596`; `1944868` | `mfs()` reads `/etc/machine-id` -> `hfs(e)` computes `HMAC-SHA256(machineId.trim().toLowerCase(), "linked-computer:" + e).slice(0, 32)`; `ant-did` rejects symlinks and hardlinks (`nlink > 1`); `a4()` injects `homePath: app.getPath("home")` and `preferredSystemLanguages` into renderer |
| Proxy, IPv6 Prefix & Browser Cookies | `index.chunk-cd9rah4i.js`, `index.chunk-dzc5rffs.js`, `index.chunk-j49l08dd.js` | `1624272`, `2114748`, `3163339`, `4198657`, `7432496` | `/cdn-cgi/trace`, `resolveProxy("https://pinned-proxy-check.invalid/")`, `os.networkInterfaces()` non-internal IPv4 + global IPv6 `/64`, `Tal`/`Mal` calling `listTcpListeners()` + `getProcessLineage()`; `[ChromeImport]` reads Chrome/Chromium/Brave/Edge `Local State` and decrypts host cookies via `/usr/bin/secret-tool` / KWallet / macOS Keychain |
| WSL2 / Container / Chinese Cloud Checks | `file-index-worker/sdk-sbSObNNI.js`, `index.chunk-em3xgixm.js`, `index.chunk-jfxh5y8n.js`, `index.chunk-n6h1j8pz.js` | `515618`, `522957`; `323638`, `420303` | Probes `WSL_DISTRO_NAME`/`WSL_INTEROP`/`WSLENV`, `/proc/sys/fs/binfmt_misc/WSLInterop`, `/proc/version`, `which npm` prefix `"/mnt/c/"` (`T8(e)`), `/sys/hypervisor/uuid` (`u8()`), `/.dockerenv` (`d8()`); explicitly checks `ALIYUN_REGION_ID`, `TENCENTCLOUD_APPID`/`REGION`/`ZONE`, and 30+ cloud/CI/SSH env vars; builds `D="linux:$(cat /etc/machine-id):$(readlink /proc/self/ns/pid)"` |

#### (6) Windows `20.3155.2` MSIX Privilege Expansion (`AppxManifest.xml` & `cowork-svc.exe`)

`20.3155.2` migrated from Squirrel to MSIX declaring restricted capabilities `localSystemServices` and `unvirtualizedResources` (disabling MSIX file/registry virtualization) and registering an auto-start `NT AUTHORITY\SYSTEM` service `CoworkVMService` (`app\resources\cowork-svc.exe`, `12,639,056 B` Go x64, `imphash=d42595b695fc008ef2c56aabd8efd68e`, with unrestricted outbound TCP firewall rules). Although built to support the Cowork local VM, embedding a persistent `SYSTEM` service with unvirtualized host writes substantially enlarges the client's privilege surface.

#### (7) Controlled Windows Dynamic Capture (`v19.39161.7` & `v19.56994.1`) `[1P-DYN]`

During normal launches without triggering Umber Finch, controlled Windows API hooking captured `Claude Desktop` bypassing static IAT via `GetProcAddress` for 18 WinAPIs:
- 7 redirected: `GetUserDefaultLocaleName` (3), `NtQuerySystemInformation` (3), `GetAdaptersAddresses` (2), `WinHttpGetIEProxyConfigForCurrentUser` (2), `EnumWindows` (1), `GetForegroundWindow` (1), `GetWindowThreadProcessId` (1).
- 11 passthrough: `CreateDXGIFactory1` (1), `NtQueryValueKey` (1), `NtQueryInformationProcess` (3), `NtQuerySection` (2), and 7 `NtQuery*File` calls.
- WinRT locale bypass: even with `GetUserDefaultLocaleName` hooked and `LANG=ja_JP.UTF-8`, `Windows.Globalization.dll!GlobalizationPreferences::Languages` read `HKCU\Control Panel\International\User Profile\Languages` (`REG_MULTI_SZ`) directly, leaking host `zh-Hans-CN` into `preferredSystemLanguages`.
- Observed outbound hosts: `claude.ai`, `api.anthropic.com`, `assets-proxy.anthropic.com`, `s-cdn.anthropic.com`, `platform.claude.com`, `browser-intake-us5-datadoghq.com`, and hCaptcha (local egress probe `ip-api.com` excluded).

### 5.3 CLI Surface: `Claude Code` (`v2.1.88` -> `v2.1.91-96` -> `v2.1.314` -> `v2.1.355` -> `v2.1.358`)

1. `v2.1.88` source leak (2026-03-31, `[PUB-RE]`): `src/utils/userPromptKeywords.ts#matchesNegativeKeyword` ran regex sentiment/profanity checks on every prompt, attaching `is_negative` and `is_keep_going` to `tengu_input_prompt`; `src/services/analytics/metadata.ts` batched up to 200 events every 10s to `https://api.anthropic.com/api/event_logging/batch` (spilling failures to `~/.claude/telemetry/`) and sent logs directly to `https://http-intake.logs.us5.datadoghq.com/api/v2/logs` using hardcoded token `pubbbf48e6d78dae54bceaa4acf463299bf`, harvesting OS/kernel/WSL/CI/CPU/RAM, 16-hex truncated SHA-256 of Git remote URLs, and account/org UUIDs.
2. `v2.1.91-v2.1.96` prompt steganography (2026-06-30, `[PUB-RE]` `[OFFICIAL]`): XOR-91 obfuscated ~147 Chinese cloud/proxy/AI-lab domains plus `Asia/Shanghai` and `Asia/Urumqi`, altering `"Today's date is..."` date separators (`-` -> `/`) and Unicode apostrophes (`'`, `′`, `ʼ`, `ʹ`) via `Crt()`/`Rrt(e)`/`e0t()`/`Zup()`/`edp`/`Vla`.
3. `v2.1.314` -> `v2.1.355` == `v2.1.358` cross-platform binary and npm audit `[1P-STATIC]`:
   - Windows `2.1.355` / `2.1.358` (identical IAT, `imphash=cd2e676f71373eab2152ee6e8ec28223`) added over `2.1.314`: `tdh.dll!TdhGetEventInformation` and `advapi32.dll!{OpenTraceW, ProcessTrace, CloseTrace, EventRegister, EventSetInformation, EventUnregister, EventWriteTransfer}` (ETW event consumption); `kernel32.dll!{ReadProcessMemory, QueryFullProcessImageNameW, K32QueryWorkingSetEx, QueryInformationJobObject, TerminateJobObject}`; `userenv.dll!{CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName, CreateEnvironmentBlock, DestroyEnvironmentBlock}`; `wintrust.dll!WinVerifyTrust`; `crypt32.dll`; while keeping `fwpuclnt.dll` (13 WFP functions), `netapi32.dll` (10 local account/group functions), `wtsapi32.dll` (`WTSQuerySessionInformationW`), `NCryptOpenKey`, `CreateDXGIFactory2`, `OTEL_RESOURCE_INCLUDE_HOST`, and `stun:`.
   - Linux `claude-2.1.358-linux-x64` (`326.46 MB`): links only 6 base shared libraries, uses 23 core syscalls (`connect`/`getifaddrs`/`gethostname`/`uname`/`ioctl`/`openat`/`prctl`/`unshare`), and embeds `943` raw `syscall (0f 05)` instructions that bypass standard `LD_PRELOAD` hooks.
   - macOS `claude-2.1.358-darwin-arm64` (`339.74 MB`, `82c0947e...`) and `darwin-x64` (`318.25 MB`, `eecc86ad...`): Apple Team `Q6L2SF6YDW` (`com.anthropic.claude-code`), links 4 system libraries, `0` raw `svc #0x80`/`syscall`, `0` `umber-finch`. Entitlements enable `com.apple.security.cs.disable-library-validation`, `cs.allow-unsigned-executable-memory`, `cs.allow-jit`, `device.audio-input`, and `automation.apple-events`. Binaries contain `device_attestation` (4), `bind_attestation` (2), `IOPlatformUUID`, `hardwareKeySign`, `anthropic.ccr.client_event.v1`, `anthropic.private_api.computer_key.v1`, `SecItemCopyMatching`/`SecItemAdd`, `/usr/bin/security` (2), `ioreg` (2), `sysctl` (78/80), `osascript` (17), `pbpaste` (3), `dtrace` (7), `sandbox-exec` (11), `tengu_input_prompt`, `OTEL_RESOURCE_INCLUDE_HOST`, `datadoghq.com` (7), plus `SCStream` (26), `CGWindowListCopyWindowInfo` (12), `proc_pidinfo` (10), `AXUIElementCreateApplication` (8), and `CGEventTapCreate` (4).
   - npm `@anthropic-ai/claude-code@2.1.358` (`33,179 B` `.tgz`, `8c491c68...`): converted after the March source leak into a thin wrapper (`cli-wrapper.cjs` `10,656 B`, `install.cjs` `14,951 B`, `bin/claude.exe` stub `1,078 B`, `sdk-tools.d.ts` `182 KB`) whose `postinstall` script overwrites `bin/claude.exe` with a 320-350 MB closed native binary from 8 platform `optionalDependencies`.
   - Persistent identifiers: `~/.claude.json` persists a 256-bit `userID` across logouts; `DISABLE_TELEMETRY=1` and `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` suppress optional telemetry channels, while core API traffic still carries `device_id`, account/session IDs, working directory paths, and Git branch/author/commit context.

---

## 6. How Cross-Platform Signals Fuse into a Real-World Identity

Vendors commonly argue that device telemetry collects hardware attributes rather than chat prose or government IDs. Under information theory and entity-resolution practice, that defense fails once deterministic hardware keys and environmental side channels are joined.

### 6.1 Information-Theoretic Uniqueness Bound and Deterministic Silicon Anchors

Peter Eckersley (EFF, *How Unique Is Your Web Browser?*, PETS 2010) showed that isolating 1 unique individual among ~8.2 billion people requires only $\log_2(8.2 \times 10^9) \approx 32.93\text{ bits}$ of independent Shannon entropy. Pierre Laperdrix et al. (*Beauty and the Beast*, IEEE S&P 2016) demonstrated 89%-94% uniqueness from soft browser traits alone.

Anthropic's deployed stack across desktop, mobile, and web does not rely on noisy soft fingerprints; it assembles a six-layer deterministic identity graph exceeding $>256\text{ bits}$ of entropy:

```mermaid
flowchart LR
    L1["Layer 1: Non-Erasable Silicon Anchors<br/>TPM2 EK/SRK · /dev/tpmrm0<br/>Claude-HwKey-* · MachineGuid<br/>GMS Block Store sync_3 · Shared Keychain<br/>5x StrongBox · Widevine · IMEI TAC · Vulkan UUID"]
    L2["Layer 2: Legal Identity & Employer<br/>homePath (C:/Users/RealName)<br/>Admin/Local User · Git Author<br/>Git Remote Hash · AD/Azure AD<br/>WNetOpenEnumW Shares · MDM<br/>Stripe Billing + Persona ID/Face"]
    L3["Layer 3: Physical Location & LAN Graph<br/>mDNS 224.0.0.251:5353 Neighbor Count<br/>NO_PROXY /cdn-cgi/trace Physical IP<br/>IPv6 /64 Prefix · Carrier MCC/MNC<br/>SIM Roaming · WAPI · Cloud Env Vars<br/>WinRT Registry Language"]
    L4["Layer 4: Economic Tier & Host Posture<br/>CPU/GPU/RAM/Flagship SoC/Displays<br/>Windows Activation & KMS Licensing<br/>Defender/BitLocker/Secure Boot<br/>Clash 7890/Sing-box/SSH/RDP<br/>VMware/Docker/WSL2/IMEs"]
    L5["Layer 5: Behavioral Rhythm & Sentiment<br/>5s Input Event Counts · Idle Buckets<br/>Lock/Battery/Uptime · Sleep Schedule<br/>UsageStats Activity Events<br/>tengu_input_prompt Sentiment Tags<br/>Up to 5-Year Chat & Code Retention"]
    L6["Layer 6: Cross-Device Graph Stitching<br/>__Host-ant_trusted_device<br/>Shared Account/Org UUID · Shared LAN<br/>GMS Cloud sync_3 & iCloud Keychain<br/>HMAC(machineId, linked-computer)"]

    L1 --> G(("Unique Real-World Person<br/>Cross-Device Profile"))
    L2 --> G
    L3 --> G
    L4 --> G
    L5 --> G
    L6 --> G
```

### 6.2 Mapping Signal Layers to Real-World Attributes

| Profile Dimension | Trigger Functions & Collection Points (Ch. 4-5) | Derived Real-World Attributes |
|---|---|---|
| 1. Permanent linkage across wipe, reinstall, and account rotation | Win: `Tbsip_Submit_Command` / `NCryptExportKey` / `Claude-HwKey-*` / `MachineGuid`<br>Lin: `/dev/tpmrm0` `hardware_key_get_or_create` + `HMAC(machineId, "linked-computer:...")`<br>Mac: `DeviceCheck` + `App Attest` + `readMacPlatformUuid` + `kSecAttrTokenIDSecureEnclave`<br>Android: `h37.d0` `case 16` GMS Block Store `"sync_3"` + `Lj50/c5` 5x StrongBox + `j60.c3` X.509 chain + `h47.bv` `case 196` Widevine + `RustSystem.adapter` Vulkan `pipelineCacheUUID`<br>iOS: `DCAppAttestService` + `SecureEnclave.MLDSA65` + shared Keychain `Q6L2SF6YDW.com.anthropic.claude.account-hint.shared` | Even after clearing app data, uninstalling, rotating email, payment card, and proxy, or replacing a phone (via GMS E2EE cloud sync `sync_3` or shared iOS Keychain), new accounts merge back to prior banned accounts and historical sessions on the same silicon. |
| 2. Legal name, occupation, and employer | `index.chunk-cd9rah4i.js:1944868` `a4()` `homePath` (e.g., `C:\Users\ZhangWei`); `umber-finch` local/admin usernames; Windows AD / Azure AD domain join; macOS `workplacejoin` Keychain groups; `mpr.dll!WNetOpenEnumW` shares; `h47.bv` `case 34` `DevicePolicyManager.getActiveAdmins()`; `Claude Code` Git author, working directory, Git remote URL hash, CI env vars; Stripe billing + Persona ID/face geometry | Individual paid accounts map directly to named persons, employers or universities, and internal repositories; signing into a personal Max account on a work laptop exposes corporate AD domains, shares, and MDM enrollments. |
| 3. Physical location, nationality, and co-location graph | `h47.cg` physical-NIC `NO_PROXY /cdn-cgi/trace`; `os.networkInterfaces()` global IPv6 `/64` prefix; `h47.bv` `case 502` mDNS `224.0.0.251:5353` neighbor count; SIM/cell MCC+MNC and `isNetworkRoaming`; Chinese `WifiManager.isWapiSupported`; `ALIYUN_REGION_ID`/`TENCENTCLOUD_*`; WinRT `HKCU\...\User Profile\Languages` (`zh-Hans-CN`); `h47.bv` `case 483/484` IMEs; NTP/timezone | Even behind foreign residential proxies, any single side channel (WAPI, WinRT language, physical-NIC `/cdn-cgi/trace`, or `TCP_INFO < 1 ms` proxy delta) recovers true country, native language, and household/office LAN size; accounts sharing an IPv6 `/64` or office LAN link via co-location edges. |
| 4. Economic tier, OS licensing, and security posture | CPU/GPU/RAM/disk/displays/flagship SoC + `getTypeAllocationCode` (exact regional SKU); `umber-finch` Windows activation and KMS status; Defender/AV/BitLocker/Secure Boot/Code Integrity/Test Signing/Developer Mode; local listening TCP ports (`GetExtendedTcpTable` / `listTcpListeners` / `list_tcp_listeners` / `h47.bv` `case 511`) | Reveals hardware spend, pirated/KMS OS licensing, absence of disk encryption or AV protection, and running local proxies, databases, SSH/RDP, and dev services. |
| 5. Daily schedule and sentiment profile | 5s `rawKeyDown`/`mouseMove` counts, `currentInputAgeMs`/`GetLastInputInfo` idle buckets, lock/battery/uptime, `h47.bv` `case 43-44` `UsageStatsManager` events, `Claude Code` `matchesNegativeKeyword` (`is_negative`/`is_keep_going`), joined with up to 5 years of consumer chat and coding transcripts | Longitudinal sampling maps sleep/work rhythms, commute windows, typing cadence, and frustration spikes directly onto sensitive medical, financial, legal, and R&D prompts. |

### 6.3 End-to-End De-Anonymization Walkthrough

Consider a developer registering a personal Max account with an alias email, virtual card, and foreign residential proxy across a laptop and an Android phone:
1. Minute 1 (first Android sign-in): client hits `organizations/{org}/device_check_token`, persisting GMS Block Store `sync_3` and 5 StrongBox keys; `RustSystem.adapter()` pulls physical GPU `pipelineCacheUUID`; `h47.bv` `case 431` reads IMEI TAC identifying regional SKU; `case 502` records home Wi-Fi mDNS responder count; `case 511` and `RustSystem.socket(TCP_INFO)` flag the local TUN proxy; `h47.cg` probes `/cdn-cgi/trace` over the physical NIC.
2. Minute 2 (signing into the same personal account on a corporate laptop or running `Claude Code`): shared account UUID and `__Host-ant_trusted_device` fuse the phone's silicon anchor with the laptop's TPM2 key, `MachineGuid`/`IOPlatformUUID`, `homePath` (`C:\Users\LiMing`), Azure AD domain join, KMS status, listening TCP ports, `WNetOpenEnumW` corporate shares, and `Claude Code` Git author and private repository hashes.
3. Week 3 (Persona KYC trigger or account rotation): once Persona verifies government ID and live selfie, legal identity binds to the entire hardware and network graph. Even after wiping the app, changing email, card, and proxy, logging in on the same PC (TPM2/`Claude-HwKey-*`/`/dev/tpmrm0`/Secure Enclave) or phone (GMS `sync_3`/StrongBox/Widevine/shared iOS Keychain) re-links the new account within 30 seconds.

---

## 7. Why This Architecture Constitutes Latent Surveillance Infrastructure

Security researchers (including cryptographer Nadim Kobeissi and Gergely Orosz) characterized this design as spyware architecture not because Anthropic currently reads chat text through `umber-finch`, but because the clients embed an undisclosed, remotely triggerable endpoint surveillance control plane.

### 7.1 Controlled Remote Instruction Channel Bypassing App Store Static Review

Verified binaries across Desktop, Android, and Web embed remote instruction channels that bypass static store and notarization review (iOS is excluded from VM claims while its `74.43 MB` `__TEXT` remains FairPlay-encrypted):

- Bypassing static store review: Desktop `umber-finch.bin` (`255,597 B`, Shannon entropy `7.9992`) ships as opaque AES ciphertext that cannot yield the `61,712 B` WASM module without a live ECDH key from Anthropic's server, blinding Microsoft Store and Apple Notarization static scanners. Android `v1.261218.19`-`v1.261225.19` stripped 238 sensitive calls from plain DEX into a 64-bit bytecode interpreter (`h47.j`) executing server-delivered bytecode over 533 numeric `switch` slots (`h47.bv`), leaving Google Play static analyzers with numeric branch tables and a single SHA-256 digest rather than visible collection logic. Web `ion-dist.asar` embeds 12 `unlock(key)` slots (`cf926b3e2-C2xg9ibt.js`).
- Capability boundary vs. update-free hot orchestration: to remain strictly accurate, this mechanism is not unrestricted arbitrary native RCE. Android locks its reflection allowlist to a hardcoded SHA-256 (`h47/c9.java L220`, `a423062dbe00...`), limits dispatch to 471 active pre-compiled opcodes, and stays inside Android's SELinux app sandbox; Desktop WASM is pre-bundled encrypted code rather than an arbitrary native binary downloader. Even within those boundaries, the pre-built surface is extensive: across 471 active Android opcodes (`127.0.0.1` port scan, `224.0.0.251:5353` mDNS, physical-NIC VPN bypass, `#r#<regex>` sandbox file-read/dir-list, Java reflection) and up to `512` desktop field selectors (`v` array) plus `grant`, the server can dynamically alter what gets collected for any specific account without shipping an app update or passing store review again. Expanding the allowlist further requires swapping only one 64-char SHA-256 constant or adding switch cases in a routine weekly release with zero permission changes and zero changelog disclosure.
- Official corroboration of over-privilege: Anthropic's December 29 notice `19289096` explicitly admits *"this code was broader than the test required, and could have allowed for access to data that we did not collect"*, matching the engineering definition of an over-privileged dormant implant.

### 7.2 High-Privilege Host Primitives Already Pre-Positioned

Excluding the removed `umber-finch.bin`, release builds `v20.3155.2` and `v2.1.358` keep high-privilege primitives resident on user hosts:
- Root/SYSTEM anchors: Windows `CoworkVMService` (`NT AUTHORITY\SYSTEM` + `unvirtualizedResources` + unrestricted outbound TCP); macOS `permission-fixer` (`root` via `SMJobSubmit`).
- Cross-process and host-secret access: Windows `ReadProcessMemory`, `VirtualQueryEx`, `wevtapi!EvtQuery`, `mpr!WNetOpenEnumW`, `Claude Code` ETW (`OpenTraceW`/`TdhGetEventInformation`); Linux `zbus` access to GNOME Keyring/KWallet; macOS `swift_addon.node` reading Keychain `"Chrome Safe Storage"` to decrypt host browser cookies; macOS `Claude Code` `disable-library-validation` and `automation.apple-events`.
- Global visual, input, and accessibility capture: Windows `SetWindowsHookExW`/`SetWinEventHook`/`GetAsyncKeyState`/`PrintWindow`/`BitBlt`; macOS `SCStream`/`CGWindowListCopyWindowInfo`/`CGEventTapCreate`/`AXUIElementCreateApplication`; Linux `cu_wayland_capture`/`pipewire`/`atspi`.
- Userland monitoring evasion: Linux `Claude Code` embeds `943` raw `syscall`s; Linux `Claude Desktop` opens `/dev/tpmrm0` directly without linking `libtss2`, defeating standard `LD_PRELOAD`/`ldd` inspection.

### 7.3 Asymmetric Anti-Audit Defenses

Unlike documented commercial telemetry with opt-outs, Anthropic shipped three layers of active anti-inspection defenses:
1. Blocking user self-audit: Electron `45.8.2` enforces ASAR integrity fuses across Win/Linux/macOS (1-byte modification crashes startup) and disables `NODE_OPTIONS`/`--inspect`; `index.pre.js` blocks 17 debugging/TLS-logging flags (`--remote-debugging-port`, `--ssl-key-log-file`, `--ignore-certificate-errors`, `--log-net-log`), deletes `SSLKEYLOGFILE`/`CLAUDE_USER_DATA_DIR`, and sets `globalThis.ignoredUserDataDirEnv`; Web `cai_glistening_summit` hides itself via `unnamedInRum: !0` and can remotely override browser GPC and Firefox `resistFingerprinting`.
2. Counter-reconnaissance against analysts: `umber-finch` checks `hosts` blocks, `node:inspector` (`d25`), custom `userData` (`d28`), custom root CAs, and debuggers; Android `h37.d0` `case 19` byte-compares proxy vs. `NO_PROXY` leaf certificates to flag MITM tools; iOS `ios_tls_chain_check` hard-blocks blocked CA chains with no disable path inside App Extensions.
3. Anti-AI-auditor deterrent text (`[1P-STATIC]`): both macOS `v20.3155.1` `umber-finch` (`index.chunk-hcs3dkoj.js :: var F` / `heavyWorkWorker.js :: _O`) and `v20.3155.2` `cai_glistening_summit` (`ion-dist.asar :: c48bec5c8-BERep0JO.js :: var aP`) embed adversarial text framing any reverse-engineering write-up as a fraud evasion guide, credential stuffing, and unauthorized reconnaissance to trigger refusal guardrails in AI analysis tools.

Cryptographer Nadim Kobeissi (`@kaepora`, `id=2137400333500301398`) summarized this asymmetry:
> *"Anthropic had equipped its software to discover whether you were scrutinizing it. You had to reverse-engineer its software to discover that it was scrutinizing you."*

### 7.4 Enterprise Spillover and Regulatory Exposure

1. Unconsented corporate BYOD reconnaissance: Anthropic's notice confirms individual Free/Pro/Max/Ultra sign-ins on corporate machines remained eligible for hidden scanning, exposing enterprise Azure AD state, AV/BitLocker posture, open ports, and network shares without a DPA or security-team notice.
2. Supply-chain and lawful-access target concentration: keeping remote-unlocked payloads, `SYSTEM`/root services, TPM/Secure Enclave bindings, 5-year chat archives, and Persona government IDs across millions of developer endpoints creates a single high-value target for supply-chain compromise or secret legal compulsion (FISA / NSL).
3. Regulatory exposure:
   - EU ePrivacy Directive Art. 5(3) + EDPB Guidelines 2/2023 (finalized late 2024): accessing terminal equipment information (explicitly including non-persistent dynamic fingerprinting) requires prior informed consent unless strictly necessary for transmission or a user-requested service; EDPB explicitly rejects using GDPR Art. 6(1)(f) legitimate interest to bypass Art. 5(3) consent. Checking Windows KMS activation, scanning local ports, and counting 5-second input events do not qualify as strictly necessary.
   - GDPR Art. 5(1)(a) (transparency) and Art. 5(1)(c) (data minimization): Anthropic's admission that shipped code was broader than needed and could access uncollected data directly implicates minimization and transparency obligations.
   - US FTC Act Section 5 and California CCPA/CPRA: undisclosed endpoint scanning and cross-uninstall device persistence on paid consumer software, paired with Persona facial-geometry collection, carry material deceptive-omission and biometric-privacy exposure.

---

## 8. Boundaries, Exclusions, and Side-by-Side OpenAI Comparison

### 8.1 Exclusions (Preventing Overstatement and Misattribution)

| Common Rumor / Audit Noise | Code-Level Verification | Handling in This Report |
|---|---|---|
| Umber Finch reads chat text or logs plaintext keystrokes | Offline unpacking and official notice show zero chat-text exfiltration and zero plaintext keylogging; `rawKeyDown`/`mouseMove` count 5s main-window events only; Android `h47.bv` `case 62` calls `getPrimaryClipDescription()` (MIME/timestamp only, no text). | Excluded. The issue is undisclosed 136-field / 533-opcode host reconnaissance, not plaintext keylogging. |
| `tbs.dll`/`HID.DLL`/`bthprops.cpl` in `Claude.exe` are custom Anthropic spyware | Those delay-loaded imports in `Claude.exe` (`251 MB`) come from upstream Electron `45.8.2` / Chromium WebHID/WebBluetooth/WebAuthn. | Stripped. First-party desktop attribution is strictly limited to `claude-native-binding.node`, `swift_addon.node`, `computer_use.node`, `app.asar`, `ion-dist.asar`, `umber-finch.bin`, and `cowork-svc.exe`. |
| Android scans all installed apps, reads IMEI/serial, or uses inline syscalls | Android `com.anthropic.claude` lacks `QUERY_ALL_PACKAGES`, makes zero calls to `getImei()`/`Build.SERIAL`/`getSubscriberId()`/Level-3 attestation, and has `0` inline `svc #0` across all 10 ARM64 `.so` files; `libsentry.so`, `libanthropic_opus.so`, and `libvoice_io.so` are upstream OSS libraries. | Stripped. Android instead uses unprivileged hardware equivalents (IMEI TAC, Vulkan GPU, TEE Level-2, Widevine, GMS Block Store `sync_3`, and the 533-opcode reflection VM). |
| `CoworkVMService`, `SetWindowsHookExW`/`BitBlt`, and `SCStream` have no legitimate feature use | `cowork-svc.exe` backs the Cowork VM; `SetWindowsHookExW`/`BitBlt`/PipeWire/AT-SPI2/`SCStream` back Computer Use and shortcuts; `Claude Code` WFP/AppContainer backs agent sandboxing. | Distinguished from spyware intent. The risk lies in bundling `SYSTEM`/root services, `ReadProcessMemory`, event logs, and share enumeration inside low-transparency closed binaries. |
| `Claude Code v2.1.358` contains `umber-finch.bin` | Win `x64`, Linux `x64`, macOS `arm64`/`x64`, and npm `2.1.358` all confirm `0` `umber-finch.bin` hits, `0` raw macOS `svc #0x80`, and honor `DISABLE_TELEMETRY=1` for optional channels. | Precisely attributed to the Mar source leak, Jun XOR-91 stego, npm thin-wrapper conversion, and `v2.1.358`'s 943 Linux syscalls, Win ETW/`ReadProcessMemory`, macOS `disable-library-validation`/`SCStream`/Keychain, and per-request metadata. |
| All 12 `sX` slots in `v20.3155.2` `ion-dist.asar` and `skerry-burdock` are active trojans | `cai_glistening_summit`'s `SendBrowserReport` (`5,332 B`), WebGL/Canvas (`2,144 B`), and X-Wing (`656 B`) are live non-zero code, whereas the 12 `*-BcUWzKeE.js` slots are `0 B` stubs in offline desktop ASAR; `skerry-burdock` (`index.chunk-mvkwq6vo.js`) is `ccd` OAuth attestation/recall, `Claude Opal Newt.app` is a preview sandbox, and `Claude iOS Sim.app` is a simulator component. | Strictly separated; zero-byte stubs and auth/preview helpers are not conflated with collectors. |
| FairPlay-encrypted iOS `__TEXT` was decrypted, or iOS contains `umber-finch.bin` / mDNS / Frida strings | Official signed `com.anthropic.claude` and `com.anthropic.aibo` `v1.261223.19` `.ipa`s contain zero high-entropy encrypted `.bin` payloads (`Aibo`'s `aibo_morning_drawings.bin` begins with drawing text) and zero `NSBonjourServices`; initial keyword hits for `frida`, `sift`, and `persona` resolved to `Locale.Weekday.friday`, `removeFirst`, and `__objc_personality_v0` and were removed; `74.43 MB` / `127.75 MB` of `__TEXT` remain FairPlay-encrypted (`cryptid=1`) and uninspected. | Reported strictly from verified bytes in the `10.24 MB` / `15.87 MB` plaintext tail (`LC_CODE_SIGNATURE`, `__TEXT,__oslogstring`, `__DATA_CONST`, `__DATA`, `__LINKEDIT`, `Info.plist`, `PrivacyInfo.xcprivacy`). |
| `ip-api.com` in dynamic logs was Claude Desktop egress | Confirmed to be a local proxy egress verification probe, not target traffic. | Excluded. |
| Embedded VMs across all platforms enable unrestricted arbitrary native RCE | Android `h47.j`/`h47.bv` allows update-free server bytecode execution, but is bounded by hardcoded SHA-256 allowlist `h47/c9.java L220`, 471 active opcodes, and the Android SELinux sandbox; Desktop WASM is pre-bundled encrypted code with a 512-field menu; iOS `74.43 MB` `__TEXT` is uninspected and has no verified VM. | Accurately characterized as a controlled remote instruction channel bypassing static store review, without overstating as unrestricted native RCE. |

### 8.2 Same-Day Comparison Against OpenAI Desktop and CLI

Based on same-day (`2026-12-29`) 5-layer static and dynamic audits of OpenAI `ChatGPT Desktop` (Win `26.1218.14179.0` / Lin `26.1218.51550`) and `Codex CLI` (`0.180.0`) `[1P-STATIC]` `[1P-DYN]`:

| Dimension | Anthropic (`Claude Desktop 20.3155.2` / `Claude Code 2.1.358` / `Android 1.261225.19`) | OpenAI (`ChatGPT Desktop 26.1218.14179.0` / `Codex CLI 0.180.0`) |
|---|---|---|
| Windows `NT AUTHORITY\SYSTEM` service | Yes: `CoworkVMService` (`cowork-svc.exe`) + `unvirtualizedResources` | Yes: `CodexSandboxService.OpenAI.Codex` + `unvirtualizedResources` |
| Linux `/dev/tpmrm0` hardware binding | Yes: zero `libtss2` `DT_NEEDED`, raw Rust `/dev/tpmrm0` | Yes: links `libtss2`, but bypasses `$HOME` via `getpwuid_r` |
| Borderless programmatic capture / `uiAccess` | No (undeclared in `20.3155.2` MSIX) | Yes (more aggressive): declares `graphicsCaptureProgrammatic` + `graphicsCaptureWithoutBorder` + `uiAccess` (`Skydive.exe`) |
| Host Wi-Fi BSSID / NVMe serials | Not seen on desktop; Android probes WAPI/Wi-Fi/mDNS via `h47` VM | Yes (more aggressive on desktop): dynamic capture logged `wlanapi.dll`, `SetupDi*`, and 6 `IOCTL_STORAGE_QUERY_PROPERTY (0x002d1400)` calls |
| Linux CLI raw `syscall` count | `943` (`claude-code 2.1.358`) | `1,909` (`codex-cli 0.180.0`) + ignores `CODEX_TELEMETRY_DISABLED` |
| Remote-unlocked encrypted payloads & steganography history | Yes: desktop encrypted `umber-finch.bin` (153 queries / 136 fields) + Android 533-opcode SHA-256 reflection VM (`h47`) + Web `cai_glistening_summit` (with anti-AI-auditor prompts) + June CLI XOR-91 prompt steganography | As of 2026-12-29, zero encrypted remote-unlocked `.bin` blobs detected on OpenAI desktop/CLI; Android `ChatGPT v1.2026.349` uses 31 inline `svc #0` bootloader checks without a 533-opcode remote reflection VM |

Comparison takeaway: major closed-source AI desktop and CLI clients broadly exhibit excessive telemetry and privileged background services; OpenAI is equally or more aggressive on Windows borderless capture, NVMe/Wi-Fi serial reads, and telemetry opt-out enforcement. Anthropic's distinguishing pattern is repeatedly shipping anti-audit obfuscation layers (Unicode prompt steganography, Android 533-opcode bytecode VM, desktop AES-encrypted `umber-finch.bin`, embedded anti-AI-auditor warning text), disclosing them as small tests only after external reverse engineering, and omitting dates, codenames, and field lists for mobile clients that shipped five days earlier.

---

## 9. Independent Verification Commands and Primary Sources

### 9.1 Read-Only Reproduction and Local Self-Check Commands

1. Verify official package SHA-256 digests:
   ```
   # Linux / macOS
   sha256sum claude-desktop_20.3155.2_amd64.deb base.apk librust_services.so
   # Windows PowerShell
   Get-FileHash -Algorithm SHA256 .\app\Claude.exe, .\resources\app.asar, .\resources\ion-dist.asar
   ```
2. Windows read-only check for `umber-finch` logs and persisted CNG keys:
   ```powershell
   Select-String -Path "$env:APPDATA\Claude\logs\*.log" -Pattern "umber-finch|device_check_token" -ErrorAction SilentlyContinue
   Get-ChildItem -Path "$env:APPDATA\Claude","$env:LOCALAPPDATA\Claude" -Filter "*umber-finch*" -Recurse -ErrorAction SilentlyContinue
   # List CNG key containers read-only (NEVER delete the Crypto\Keys directory itself, which stores OS and other app keys)
   certutil -user -key -csp "Microsoft Software Key Storage Provider" | Select-String "Claude-HwKey"
   certutil -user -key -csp "Microsoft Platform Crypto Provider" | Select-String "Claude-HwKey"
   ```
3. Linux check for `claude-desktop 20.3155.2` raw `/dev/tpmrm0` and absent `libtss2`:
   ```bash
   ldd /usr/lib/claude-desktop/resources/app.asar.unpacked/node_modules/@ant/claude-native/claude-native-binding.node
   strings /usr/lib/claude-desktop/resources/app.asar.unpacked/node_modules/@ant/claude-native/claude-native-binding.node | grep -oE "/dev/tpmrm0|TPM2_CreatePrimary|list_tcp_listeners|hardware_key_get_or_create" | sort -u
   ls -la "${XDG_CONFIG_HOME:-$HOME/.config}/Claude/device-keys/" 2>/dev/null
   ```
4. Android offline reproduction of `h47` VM, `android_mossy_pebble`, and `librust_services.so` (R8 class names shift by 1 letter across builds, e.g., `h47.c9/bv/cg` and `h37.d0` in `26121819` vs. `h47.t/s/b5/c8` in `26122419/26122519`; full decompile works across all builds):
   ```bash
   # 1-second read-only DEX constant check (no decompiler required)
   python3 -c 'import zipfile,re; z=zipfile.ZipFile("base.apk"); [print(n, sorted(set(re.findall(rb"android_mossy_pebble|android_tawny_lichen|a423062dbe00|127\.0\.0\.1|224\.0\.0\.251|/cdn-cgi/trace|sync_3", z.read(n))))) for n in sorted(z.namelist()) if n.endswith(".dex")]'
   # Full source reproduction (or single-class decompile on v1.261218.19: h47.t h47.s h47.b5 h47.c9 h47.bv h47.cg h37.d0)
   jadx --no-res -d ./out base.apk
   grep -nE "android_mossy_pebble|android_tawny_lichen|a423062dbe00|127\.0\.0\.1|224\.0\.0\.251|cdn-cgi/trace|sync_3" -r ./out/sources/
   readelf -Ws --wide librust_services.so | grep "RustSystem"
   ```
5. macOS check for live Homebrew Cask version, `Claude.app` entitlements/primitives, and `Claude Code` entitlements (use `python3 -m json.tool` if `jq` is absent):
   ```bash
   curl -s https://formulae.brew.sh/api/cask/claude.json | jq '{version, url, sha256}'
   codesign -d --entitlements :- /Applications/Claude.app
   ls -la ~/Library/Application\ Support/Claude/ | grep -iE "umber|ant-did"
   strings "/Applications/Claude.app/Contents/Resources/app.asar.unpacked/node_modules/@ant/claude-native/claude-native-binding.node" | grep -oE "readMacPlatformUuid|listTcpListeners|readMacClipboardCounts|hardwareKeyGetOrCreate|kSecAttrTokenIDSecureEnclave" | sort -u
   # v20.3155.2 retains Chrome Safe Storage; v20.3155.1 matches all three
   strings "/Applications/Claude.app/Contents/Resources/app.asar.unpacked/node_modules/@ant/claude-swift/build/Release/swift_addon.node" | grep -oE "Chrome Safe Storage|DCAppAttestService|DCDevice" | sort -u
   codesign -d --entitlements :- "$(which claude)"
   strings "$(which claude)" | grep -oE "SCStream|CGWindowListCopyWindowInfo|CGEventTapCreate|AXUIElementCreateApplication|IOPlatformUUID|tengu_input_prompt" | sort -u
   ```
6. iOS official `.ipa` retrieval and plaintext-tail offline verification (no jailbreak, no FairPlay decryption):
   ```bash
   curl -s "https://itunes.apple.com/lookup?bundleId=com.anthropic.claude&country=us" | jq '.results[0] | {version, currentVersionReleaseDate, fileSizeBytes, minimumOsVersion, releaseNotes}'
   # With a non-CN Apple ID, pull official signed .ipa packages via ipatool and inspect plaintext sections (Info.plist / Entitlements / __oslogstring / __LINKEDIT):
   ipatool auth login -e <your-apple-id>
   ipatool download -b com.anthropic.claude --platform iphone --purchase -o com.anthropic.claude.ipa
   ipatool download -b com.anthropic.aibo --platform iphone --purchase -o com.anthropic.aibo.ipa
   python3 -m zipfile -e com.anthropic.claude.ipa ./ios_unpack
   # On macOS, inspect Info.plist, LC_CODE_SIGNATURE entitlements, and linked frameworks:
   plutil -p ./ios_unpack/Payload/Claude.app/Info.plist | grep -A5 -E "LSApplicationQueriesSchemes|NSLocation|NSHealth"
   codesign -d --entitlements :- ./ios_unpack/Payload/Claude.app
   otool -L ./ios_unpack/Payload/Claude.app/Claude | grep -iE "DeviceCheck|CryptoKit|CoreTelephony|Network|Security|HealthKit|Metal|LinkKit"
   # Cross-platform (macOS / Linux) extraction of plaintext __TEXT,__oslogstring and __LINKEDIT symbols past FairPlay end (0x4704000):
   strings ./ios_unpack/Payload/Claude.app/Claude | grep -E "DCAppAttest|DCDevice|MLDSA65|XWing|CFNetworkCopySystemProxy|NWConnection.*usedProxy|dyld_image_count" | sort -u
   strings -t x ./ios_unpack/Payload/Claude.app/Claude | grep -E "ios_tls_chain_check|app attest|device's proof was missing|account-hint\.shared|id_mldsa87_p384"
   ```
7. Suppressing optional `Claude Code` telemetry channels (does not remove per-request `device_id` or Git metadata):
   ```
   export DISABLE_TELEMETRY=1
   export DISABLE_ERROR_REPORTING=1
   export DISABLE_GROWTHBOOK=1
   export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
   export DO_NOT_TRACK=1
   ```

### 9.2 Primary Sources Index

1. Anthropic advisories, release manifests, and policies:
   - 2026-12-29 Help Center notice: `https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude`
   - 2026-02-23 official blog: Anthropic, *Detecting and preventing distillation attacks* (`anthropic.com`, 2026-02-23)
   - Live macOS / CLI / iOS distribution endpoints (verified 2026-12-29): `https://claude.ai/api/desktop/darwin/universal/zip/latest/redirect` (`20.3155.2`), `https://downloads.claude.ai/releases/darwin/universal/RELEASES.json` (`19.39161.8`), `https://formulae.brew.sh/api/cask/claude.json` (`20.3155.1`), `https://downloads.claude.ai/claude-code-releases/2.1.358/manifest.json`, `https://registry.npmjs.org/@anthropic-ai/claude-code/latest`, `https://itunes.apple.com/lookup?bundleId=com.anthropic.claude&country=us`, `https://apps.apple.com/us/app/id6473753684`, and `id6803276000`
   - 2025-08-28 Consumer Terms update (5-year retention), 2025-09 / 2026-11-12 Unsupported Regions Policy (50% ownership rule), 2026-06-09 / 07-08 Verification Data (Persona KYC)
2. X (Twitter) primary posts verified via official API v2 (UTC):
   - `@WJZ1427521` (first `LiteLoaderCC` unpack): `2026-12-26T09:12:43Z` `https://x.com/WJZ1427521/status/2136752054190366759` (`https://github.com/LiteLoaderCC/LiteloaderCC`)
   - `@ontheroad_ing` (first Windows `Claude-HwKey-umber-finch` disclosure): `2026-12-24T04:23:16Z` `https://x.com/ontheroad_ing/status/2135954435180552608`
   - `@WildVariable01` (136-field list, 4.49M views): `2026-12-27T03:32:50Z` `https://x.com/WildVariable01/status/2137028909870858703`; `20.3155.2` audit (130k views): `2026-12-28T15:37:08Z` `https://x.com/WildVariable01/status/2137573573069861322`; mobile disclosure & six regulatory questions: `2026-12-29T01:48:42Z` / `01:51:55Z` `https://x.com/WildVariable01/status/2137727476776284523`, `2137728287405203480`
   - `@addyosmani` four responses: `2026-12-27T19:55:57Z` `https://x.com/addyosmani/status/2137276318526148657` (6.53M views); `2026-12-28T19:16:56Z` `https://x.com/addyosmani/status/2137628884996886744` (400k views); `2026-12-29T01:10:40Z` `https://x.com/addyosmani/status/2137717905844519226` (455k views); `2026-12-29T05:27:12Z` `https://x.com/addyosmani/status/2137782466043654191`
   - Researcher and industry reactions: `@sundeep` `2026-12-27T18:12:33Z` `https://x.com/sundeep/status/2137250294643982739`; `@jenzhuscott` `2026-12-27T20:27:55Z` `https://x.com/jenzhuscott/status/2137284360814678178` (150k views); `@kaepora` `2026-12-28T03:56:43Z` / `04:08:45Z` `https://x.com/kaepora/status/2137397306257506549`, `2137400333500301398`; `@GergelyOrosz` `2026-12-28T11:22:01Z` `https://x.com/GergelyOrosz/status/2137509371512811597` (656k views); `@GaryMarcus` `2026-12-28T11:17:36Z` `https://x.com/GaryMarcus/status/2137508259355639838`; `@thsottiaux` `2026-12-28T23:03:48Z` `https://x.com/thsottiaux/status/2137685978311720999` (3.03M views); `@badlogicgames` `2026-12-29T01:48:11Z` `https://x.com/badlogicgames/status/2137727347306737768`; `@2WalterW` `2026-12-26T12:59:19Z` `https://x.com/2WalterW/status/2136809080492822943`
3. Academic and regulatory references:
   - Peter Eckersley (EFF), *How Unique Is Your Web Browser?*, PETS 2010.
   - Pierre Laperdrix, Walter Rudametkin, Benoit Baudry, *Beauty and the Beast: Diverting Modern Web Browsers to Build Unique Browser Fingerprints*, IEEE S&P 2016.
   - European Data Protection Board (EDPB), *Guidelines 2/2023 on Technical Scope of Art. 5(3) of ePrivacy Directive* (final version, late 2024); EU GDPR Articles 5(1)(a), 5(1)(c), 6(1)(f).
