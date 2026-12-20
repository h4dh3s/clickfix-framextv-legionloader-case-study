---
title: "Case Study: ClickFix framextv.app -> LegionLoader (Phases 1-13)"
type: synthesis
tags:
  - dfir/case-study
  - clickfix
  - legionloader
  - volatility3
  - ntfs
sources:
  - raw/case-clickfix-framextv-source-2026-12-19.md
created: 2026-12-19
updated: 2026-12-19
---

# Case Study: ClickFix (`framextv[.]app`) -> LegionLoader (`CASE-2026-12-19-CLICKFIX-FRAMEXTV`)

Complete end-to-end synthesis of the 13-phase defensive DFIR investigation and malware reverse engineering case triggered by a CrowdStrike Falcon EDR ClickFix alert on Windows 10 host `DESKTOP-HS743MH`.

## Core Findings Summary
1. **Initial Access via Malvertising TDS & ClickFix (`T1204.004`):** Detailed in [[clickfix-social-engineering-technique]]. User visited `framextv[.]app`, routed through Ad-Maven CloudFront CDN -> `werefilledwit[.]org` -> `tcliktrc[.]online` -> `mangatrafficpro[.]pics` (XOR `uWv8jXtaPqA5NJDddE38`) -> `8v1mow.otakumediaconsult[.]bond` (TinyGo WASM `main.calcHash` + server-side OS/geo gating).
2. **7-Stage Malware Chain & New EDR-Evasion Discovery:** Detailed in [[legionloader-satacom-curlygate]]. Deterministic unpacking verified every stage from decimal-IP `curl` (`1578783670` = `94.26.83[.]182`) through Stage-2 AES-256-CBC, Stage-3 XTEA, Stage-4 Threadpool crypter + **live-dumped `8 KB` Halo's Gate RWX stub** (`4c 8b d1 b8`), Stage-5 VMware SVGA Anti-VM + CryptoAPI AES-256 byte-reversal, Stage-6 **LegionLoader (Satacom / CurlyGate)** RC4 C2 (`goldeneggnovato[.]com/nfront.php` & `/nback.php`), to Stage-7 48-round Feistel Chrome-exclusive ABE `IElevator` shellcode.
3. **Deep Host, NTFS & Volatile Memory Forensics (Phases 12-13):**
   - Authentic `Win+R` (`Shell.Application.FileRun()`): `explorer.exe (4348) -> cmd.exe (2740) -> curl.exe (5208)`, `RunMRU` (`a`, `MRUList=a`), and decompressed `CURL.EXE-669CD8D3.pf` directly referencing `\USERS\FT\APPDATA\LOCAL\TEMP\TAK.TXT`.
   - Raw NTFS `$MFT` (`347,136` records): `MFT#112197` (`tak.txt`, `11:09:19.383Z`) & `MFT#112198` (`J68.ps1`, `11:09:19.430Z`) confirmed `$SI == $FN` (`NO_TIMESTOMP`).
   - NTFS `$UsnJrnl:$J` (`USN Journal ID 0x01dc10618bd280ab`, `69` ClickFix records): recovered sub-second creation and `0x80000200` deletion of all 7 ephemeral `Add-Type` files (`0vuvzfdl.0.cs`, `.dll`, `.cmdline`, etc.).
   - Live Active RWX Memory (`run4_stage4_stage5_rwx_live.vmem.zst`, `Volatility 3 malfind --pid 6704`): extracted both `569 KB` Stage-5 shellcode (live YARA match + bit-for-bit SHA-256 match) and `8 KB` Halo's Gate stub.
4. **Detections, IOCs & Limitations:** Detailed in [[clickfix-framextv-ioc-and-detections]]. Zero unsupported threat-actor attribution (`Unknown Adversary`); live internet C2 follow-on tasking intentionally not fetched to maintain strict containment.

## Deliverables & External Links
- **GitHub Repository:** `https://github.com/h4dh3s/clickfix-framextv-legionloader-case-study` (non-evidence portfolio release; raw forensic artifacts & memory dumps retained strictly offline).
- **Local Unified DOCX Report (16 pages):** `<CASE_DIR>/final_docx_deliverable/DFIR_END_TO_END_REPORT_CLICKFIX_FRAMEXTV_LEGIONLOADER_FINAL.docx`
- **Local Forensic Lab (`2.7 GB`, 35 Q&A):** `<CASE_DIR>/project_forensic_lab/`
- **Local RE Lab (`18 MB`, 15 encrypted samples):** `<CASE_DIR>/project_re_lab/`
- **Vault Export:** [[DFIR-Report-ClickFix-FrameXTV-LegionLoader]]
