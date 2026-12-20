---
title: "ClickFix Social Engineering Technique (T1204.004)"
type: concept
tags:
  - dfir/technique
  - mitre/T1204-004
  - clickfix
  - social-engineering
sources:
  - raw/case-clickfix-framextv-source-2026-12-19.md
created: 2026-12-19
updated: 2026-12-19
---

# ClickFix Social Engineering Technique (T1204.004)

**ClickFix** (`MITRE ATT&CK T1204.004` - Malicious Copy and Paste) is a social-engineering initial-access technique that tricks victims into manually copying a malicious command from a fraudulent verification page (commonly masquerading as Cloudflare Turnstile) and executing it via the Windows Run dialog (`Win+R`).

## Observed Delivery Architecture (Case FrameXTV)
In [[case-clickfix-framextv-legionloader]], ClickFix delivery relied on a multi-hop malvertising Traffic Direction System (TDS) and server-side gating:
1. Entry streaming site (`framextv[.]app`) loads Ad-Maven popunder scripts from shared CloudFront CDN (`d7oc8z3lu6svo.cloudfront[.]net/?lzcod=1736074/1736075`).
2. TDS redirect hops (`werefilledwit[.]org` -> `tcliktrc[.]online` -> `mangatrafficpro[.]pics`) XOR-decode the lure destination using hardcoded 20-byte key `uWv8jXtaPqA5NJDddE38`.
3. Lure FQDN `8v1mow.otakumediaconsult[.]bond` runs TinyGo WebAssembly (`clickfix_inner_1_0.wasm`, export `main.calcHash`, HMAC-SHA256) alongside `FingerprintJS`, `ThumbmarkJS`, and dual-stack IPv4/IPv6 checks (`html_blob_2.js`). OS and geofencing checks are enforced **server-side** before returning the XOR-encoded/reversed command.
4. Clipboard hijack stages a 222-byte obfuscated `cmd.exe` one-liner using variable concatenation (`set s=rl& set w=cu` -> `curl`) and decimal-encoded IPv4 (`1578783670` -> `94.26.83[.]182`).

## High-Value Forensic Artifacts
- **Registry `RunMRU`:** `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU` preserves the exact pasted command (`a`, `MRUList=a`).
- **Process Lineage (Sysmon EID 1 / Security EID 4688):** Authentic `Win+R` produces `explorer.exe -> cmd.exe -> curl.exe -> powershell.exe` (verified in Run-3b: `4348 -> 2740 -> 5208`).
- **Prefetch (`.pf`):** When `SysMain` is active, decompressed `CURL.EXE-669CD8D3.pf` directly references dropped payload `\USERS\FT\APPDATA\LOCAL\TEMP\TAK.TXT`.
- **PowerShell EID 4104 & NTFS `$UsnJrnl:$J`:** Captures decoded Stage-2 scripts and sub-second lifecycle (`0x80000200 File delete | Close`) of ephemeral `Add-Type` C# compilation files (`0vuvzfdl.0.cs`, `.dll`, `.cmdline`).
- **NTFS `$MFT`:** Cross-checking `$STANDARD_INFORMATION` against `$FILE_NAME` validates whether dropped scripts were timestomped (`MFT#112197` & `MFT#112198`: `NO_TIMESTOMP`).

## Primary Mitigation (MITRE D3FEND `D3-EAL` / CIS v8 2.5 & 4.1)
Disable the `Win+R` Run dialog for standard users via Group Policy:
```text
HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoRun = 1
```
Pair with PowerShell Constrained Language Mode (`D3-SPP`), Script Block Logging 4104 (`D3-SBA`), and blocking raw-IP `curl.exe` execution from `cmd.exe`.

## Related Pages
- [[case-clickfix-framextv-legionloader]]
- [[legionloader-satacom-curlygate]]
- [[clickfix-framextv-ioc-and-detections]]
