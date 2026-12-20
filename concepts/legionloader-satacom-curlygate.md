---
title: "LegionLoader (Satacom / CurlyGate) & Stage-7 Chrome ABE"
type: entity
tags:
  - malware/legionloader
  - malware/satacom
  - reverse-engineering
  - chrome-abe
  - halos-gate
sources:
  - raw/case-clickfix-framextv-source-2026-12-19.md
created: 2026-12-19
updated: 2026-12-19
---

# LegionLoader (Satacom / CurlyGate) & Stage-7 Chrome ABE

**LegionLoader** (also tracked as **Satacom** / **CurlyGate**) is the 64-bit MSVC Stage-6 payload uncovered during [[case-clickfix-framextv-legionloader]], delivered via a 7-stage loader chain initiated by [[clickfix-social-engineering-technique]].

## Multi-Stage Unpacking Chain (Deterministic Verification)
| Stage | Artifact | Key Technical & Cryptographic Mechanism |
| :--- | :--- | :--- |
| **Stage 1a/1b** | `tak.txt`, `J68.ps1` | 16-word dictionary nibble PowerShell decoding (`[Array]::IndexOf`, `(-shl 4) -bor`) + `CreateDelegate`. |
| **Stage 2** | `stage2_decoded.ps1` | Negative-offset integer string arrays, WPF `CloudTrust Auth` decoy, `Add-Type` C# `KF4771` (`VirtualAlloc`/`VirtualProtect`/`CreateThread`), AES-256-CBC decryption of `trjtr.bba` (`Key`: `ugb+FsJPyDLspYq+5ej6nRU9EUNuv48Up14FNcrseWE=`). |
| **Stage 3** | `stage3_decrypted.bin` | x64 PIC reflective loader: PEB walk, CRC32 API hashing (`0xEDB88320`), 32-round XTEA decryption (`key @ 0x8d`: `dc1e54ccf5b840a5279c625c67a14fe0`). |
| **Stage 4** | `stage4_unpacked.exe` | 8.32 MB MinGW crypter masquerading as `Schemafresh Logic` / `Routine Viewer Pro`, 2 TLS callbacks, 37-state dispatcher, Threadpool trampoline `0x14004cb70` (`48 ff e2` = `jmp rdx`). |
| **Stage 4b** | `0x27b9e6a0000` (`8 KB` RWX) | **Halo's Gate / NTDLL EDR Hook-Check Stub** captured live via Volatility 3 `malfind` (`PID 6704`): verifies NTDLL syscall prologue `4c 8b d1 b8` (`mov r10, rcx; mov eax, SSN`). |
| **Stage 5** | `0x27b9e6b0000` (`569 KB` RWX) | VMware SVGA Anti-VM check (`0x8961f`, `PCI\VEN_15AD`) + Windows CryptoAPI `CALG_AES_256` (`0x6610`) + full byte reversal (`flags=0x3`). |
| **Stage 6** | `stage6_final_malware.exe` | **LegionLoader** (`SHA-256`: `63256d30bae07111b89ce4f97479f39ead4cb7911cd0ff836b770f247f33ec07`, compiled `2026-12-14 21:46:41 UTC`). |
| **Stage 7** | `stage7_chrome_abe_shellcode.bin` | `6,640 B` PIC shellcode encrypted by custom 48-round 64-bit Feistel (`0x140038300`, key `01579a9a8e53e206465e9fc8745625b2`). |

## Stage-6 Deep Reverse Engineering Highlights
- **Refuting `capa` HC-128 False Positive:** Automated `capa` flagged `HC-128`; manual disassembly proved `0x140038420` is standard **SHA-256** (`sigma0`/`sigma1` bit rotations + round constants `K` at `0x1400771c0`).
- **Dynamic API Resolution & API Hammering:** 296 KERNEL32 IAT imports sit inside dead-code opaque predicates; real runtime calls dispatch through table `0x140078b58`.
- **RC4 C2 Protocol (`0x140037ca0`):** Uses opaque predicates (`0x8888`/`0x74747`) and 31-byte key `10dda87d124c6c60368b7b814dad0279c3c7f03e86d58df8d9458523b24ea1` (`0x140076490`).
  - Beacon `POST /nfront.php` to `goldeneggnovato[.]com` (`45.155.69[.]216`), Vivaldi 5.3 User-Agent, WinHTTP JA3 `a0e9f5d64349fb13191bc781f81f42e1`.
  - Decrypted live beacon JSON: `{"44EFF14D": "Windows 10.0.19045", "23811AAC": "C7070664", "34585126": 3639706137, "998012F2": "0", "A17BA684": false}`.
  - Response pipeline (`0x140004220` Base64 -> `0x14000424a` RC4 -> `0x14000427a` JSON) crashed (`0xC0000005`) on FakeNet-NG dummy HTML.
  - Secondary C2 endpoint: `/nback.php`; AMSI bypass strings (`AmsiScanBuffer`, `AmsiScanString`); masqueraded files `Svie24xHm5.png` and `jaw9Bytr4W.png`.

## Stage-7 Chrome-Exclusive App-Bound Encryption (ABE) Bypass
- Targets **Google Chrome exclusively** (zero Edge/Brave CLSIDs present):
  - CLSID `0xe5`: `{708860E0-F641-4611-8895-7D867DD3675B}` (`IElevator`)
  - IID v1 `0x105`: `{463ABECF-410D-407F-8AF5-0DF35A005CC8}`
  - IID v2 (UTF-16LE): `{1BF5208B-295F-4992-B5F4-3A9BB6494838}` (`IElevator2Chrome` for Chrome 144+)
- Extracts decrypted Chrome v20 master key via injected `chrome.exe` over `\\.\pipe\<GUID>` with world-accessible SDDL `D:(A;;GA;;;WD)`.

## Related Pages
- [[case-clickfix-framextv-legionloader]]
- [[clickfix-social-engineering-technique]]
- [[clickfix-framextv-ioc-and-detections]]
