# DFIR Case Study: ClickFix (`framextv[.]app`) -> LegionLoader (Satacom / CurlyGate) + Stage-7 Chrome ABE

**Case ID:** `CASE-2026-12-19-CLICKFIX-FRAMEXTV`  
**Attribution:** `Unknown Adversary` (payload attributed to **LegionLoader / Satacom / CurlyGate**; zero speculative actor attribution)  
**Environment:** Isolated FLARE-VM Lab (`DESKTOP-HS743MH`, user `ft` — simulated victim workstation, no production/client data)  
**License:** [MIT License](LICENSE) *(YARA, Sigma, Suricata, and SIEM/EDR hunting queries are free to adapt and deploy)*

### Start Here — Quick Links
- **[Publication DFIR Report (Markdown)](reports/publication_dfir_report_v11/PUBLICATION_DFIR_REPORT_CLICKFIX_LEGIONLOADER.md)** — Full 12-tactic ATT&CK breakdown, Diamond Model, timeline, and evidence references
- **[Unified End-to-End Report (DOCX, 16 Pages)](reports/final_docx/DFIR_END_TO_END_REPORT_CLICKFIX_FRAMEXTV_LEGIONLOADER_FINAL.docx)** — Print-ready consolidated report covering Phases 1 through 13
- **[Detection Rules (YARA / Sigma / Suricata)](reports/publication_dfir_report_v11/detections/)** — `7` YARA rules (`0 / 4,102` System32 FP), `5` Sigma rules, `6` proposed Suricata rules
- **[Atomic & Computed IOCs (CSV)](reports/publication_dfir_report_v11/iocs/atomic_and_computed_iocs.csv)** — Defanged domains, IPs, SHA-256 hashes, `imphash`, and WinHTTP JA3
- **[MITRE ATT&CK Navigator Layer (JSON)](reports/publication_dfir_report_v11/mitre_attack/clickfix_legionloader_attack_navigator_layer.json)** — `17` exclusively validated observed techniques

> **Evidence Retention Notice:** All raw forensic acquisitions (VMware `.vmem.zst` memory dumps, EVTX, ProcMon, Registry hives, raw `$MFT`, `$UsnJrnl`, PCAPs) and encrypted malware binaries are retained strictly offline/locally and excluded from GitHub. Companion hands-on labs (`DFIR Forensic Lab` and `Malware RE Lab`) are currently kept **Private / Coming Soon**.

---

## Executive Summary (10-Second Briefing)

| Dimension | Confirmed Finding |
| :--- | :--- |
| **Initial Access** | Malvertising TDS from `framextv[.]app` (Ad-Maven CloudFront CDN -> `mangatrafficpro[.]pics` XOR redirect -> `8v1mow.otakumediaconsult[.]bond` TinyGo WASM gated lure) delivering a fake Cloudflare **ClickFix** (`T1204.004`) clipboard command executed via `Win+R`. |
| **Final Payload** | 7-stage in-memory loader chain (PowerShell -> `Add-Type` AES-256-CBC -> PIC XTEA -> MinGW Threadpool crypter + `8 KB` **Halo's Gate** RWX stub -> VMware SVGA Anti-VM + CryptoAPI AES-256 byte-reversal) unpacking **LegionLoader (Satacom / CurlyGate)** and an embedded 48-round Feistel **Stage-7 Google Chrome ABE** shellcode. |
| **Primary Impact** | Active C2 check-in via WinHTTP RC4 `POST /nfront.php` to `goldeneggnovato[.]com` (`45.155.69[.]216`, Vivaldi 5.3 UA) and targeted Google Chrome App-Bound Encryption master-key extraction via COM `IElevator` over `\\.\pipe\<GUID>` (`D:(A;;GA;;;WD)`). |
| **Top Mitigation** | Disable `Win+R` for standard users via GPO (`HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoRun = 1`, MITRE D3FEND `D3-EAL`), enforce PowerShell CLM + Script Block Logging `4104`, and deploy the validated `0 / 4,102`-FP YARA & Sigma detections. |

---

## Visual Summary

### ClickFix Social Engineering Lure (`EVD-03b` — Fake Cloudflare Human Verification Modal)
![ClickFix Human Verification Modal](reports/publication_dfir_report_v11/evidence_screenshots/EVD-03b_clickfix_human_verification_modal_annotated.png)

### High-Level Attack Timeline
![Attack Timeline](reports/publication_dfir_report_v11/visuals/attack_timeline_graphic.png)

### Diamond Model of Intrusion Analysis
![Diamond Model](reports/publication_dfir_report_v11/visuals/diamond_model_graphic.png)

### Validated MITRE ATT&CK Coverage (`17` Confirmed Techniques)
![MITRE ATT&CK Matrix](reports/publication_dfir_report_v11/visuals/mitre_attack_matrix.png)

---

## Key Technical Findings

1. **Malvertising TDS & Server-Side TinyGo WASM Gating (`T1204.004`):** Browsing `framextv[.]app` triggered Ad-Maven CloudFront scripts (`d7oc8z3lu6svo.cloudfront[.]net/?lzcod=1736074/1736075`) redirecting through `werefilledwit[.]org` -> `tcliktrc[.]online` -> `mangatrafficpro[.]pics` (XOR key `uWv8jXtaPqA5NJDddE38`) -> `8v1mow.otakumediaconsult[.]bond`. Reverse engineering `clickfix_inner_1_0.wasm` (`287,717` B, TinyGo `main.calcHash` HMAC-SHA256) and `html_blob_2.js` proved OS/geofencing is enforced server-side.
2. **7-Stage In-Memory Loader & Live Halo's Gate Discovery:** Clipboard execution (`cmd.exe -> curl 1578783670` = `94.26.83[.]182`) dropped `tak.txt`/`J68.ps1`, launching Stage-2 WPF `CloudTrust Auth` + `Add-Type` `KF4771` + AES-256-CBC (`trjtr.bba`), Stage-3 x64 PIC CRC32/XTEA, Stage-4 MinGW crypter (`Routine Viewer Pro`, Threadpool `jmp rdx` at `0x14004cb70`), Stage-5 VMware SVGA Anti-VM (`PCI\VEN_15AD`) + CryptoAPI `CALG_AES_256` byte-reversal, and Stage-6 **LegionLoader**. Live Volatility 3 `malfind --pid 6704` also uncovered an **`8 KB` unbacked RWX Halo's Gate / NTDLL hook-check stub** (`0x27b9e6a0000`) checking `4c 8b d1 b8`.
3. **Decrypted Live C2 Beacon & Chrome-Exclusive ABE Bypass:** Decrypted the 140-byte RC4 `POST /nfront.php` beacon to `goldeneggnovato[.]com` (`45.155.69[.]216`, Vivaldi 5.3 UA, WinHTTP JA3 `a0e9f5d64349fb13191bc781f81f42e1`), refuted `capa`'s `HC-128` false positive (`0x140038420` is standard SHA-256), and unpacked the 48-round Feistel Stage-7 shellcode exclusively targeting Google Chrome `IElevator` COM CLSID/IIDs over `\\.\pipe\<GUID>` (`D:(A;;GA;;;WD)`).
4. **Deep NTFS & Host Forensics (Phases 12–13):** Verified `$SI == $FN` (`NO_TIMESTOMP`) across `347,136` raw `$MFT` records (`MFT#112197`/`112198`), recovered all 7 deleted ephemeral `Add-Type` files from `$UsnJrnl:$J` (`69` ClickFix records, `0x80000200`), confirmed authentic `Win+R` `explorer.exe -> cmd.exe -> curl.exe` + `RunMRU`, and parsed decompressed `CURL.EXE-669CD8D3.pf` directly referencing `TAK.TXT`.
5. **Validated Detections & Enterprise YARA Benchmark:** `7/7` YARA true positives + live RAM match, benchmarked at **`0 / 4,102` false positives (`0.000%`)** across genuine Windows `C:\Windows\System32` binaries; `5/5` Sigma YAML validated; `6/6` proposed Suricata PCRE validated.

---

## Repository Contents

| Directory / File | Contents |
| :--- | :--- |
| [reports/final_docx/](reports/final_docx/) | Unified 16-page end-to-end Word report ([DFIR_END_TO_END_REPORT_CLICKFIX_FRAMEXTV_LEGIONLOADER_FINAL.docx](reports/final_docx/DFIR_END_TO_END_REPORT_CLICKFIX_FRAMEXTV_LEGIONLOADER_FINAL.docx)), reproducible builder ([build_master_docx.py](reports/final_docx/build_master_docx.py)), and [SHA256SUMS_DOCX.txt](reports/final_docx/SHA256SUMS_DOCX.txt). |
| [reports/publication_dfir_report_v11/](reports/publication_dfir_report_v11/) | The DFIR Report-aligned publication ([PUBLICATION_DFIR_REPORT_CLICKFIX_LEGIONLOADER.md](reports/publication_dfir_report_v11/PUBLICATION_DFIR_REPORT_CLICKFIX_LEGIONLOADER.md)), [QUALITY_CONTROL_AUDIT.md](reports/publication_dfir_report_v11/QUALITY_CONTROL_AUDIT.md), [visuals/](reports/publication_dfir_report_v11/visuals/), annotated [evidence_screenshots/](reports/publication_dfir_report_v11/evidence_screenshots/) (`EVD-01`..`EVD-04`), [timeline/](reports/publication_dfir_report_v11/timeline/), [iocs/](reports/publication_dfir_report_v11/iocs/), [detections/](reports/publication_dfir_report_v11/detections/), and [mitre_attack/](reports/publication_dfir_report_v11/mitre_attack/). |
| [reports/core_investigation/](reports/core_investigation/) | Core Phase 1–8 DFIR report ([DFIR_REPORT_CLICKFIX_FRAMEXTV_LEGIONLOADER.md](reports/core_investigation/DFIR_REPORT_CLICKFIX_FRAMEXTV_LEGIONLOADER.md)), [STAGE6_DEEP_RE_CRYPTO_AND_ABE_ADDENDUM.md](reports/core_investigation/STAGE6_DEEP_RE_CRYPTO_AND_ABE_ADDENDUM.md), 47 CSV IOCs ([iocs_clickfix_legionloader.csv](reports/core_investigation/iocs_clickfix_legionloader.csv)), STIX 2.1 bundle ([stix21_clickfix_legionloader.json](reports/core_investigation/stix21_clickfix_legionloader.json)), and SIEM/EDR queries ([CrowdStrike CQL](reports/core_investigation/crowdstrike_hunt_queries.txt), [Splunk SPL](reports/core_investigation/splunk_spl_clickfix_legionloader.txt), [Elastic KQL/EQL](reports/core_investigation/elastic_kql_eql_clickfix_legionloader.txt)). |
| [reports/gap_closure_addenda/](reports/gap_closure_addenda/) | Phase 12 ([GAP_CLOSURE_PHASE12_REPORT.md](reports/gap_closure_addenda/GAP_CLOSURE_PHASE12_REPORT.md)) & Phase 13 ([GAP_CLOSURE_PHASE13_REPORT.md](reports/gap_closure_addenda/GAP_CLOSURE_PHASE13_REPORT.md)) technical addenda documenting `$MFT`, `$UsnJrnl`, `RunMRU`, `Prefetch`, live RWX `malfind`, TinyGo WASM, passive OSINT pivots, and System32 YARA benchmark. |
| [concepts/](concepts/) | Synthesized knowledge-base notes: [ClickFix (`T1204.004`)](concepts/clickfix-social-engineering-technique.md), [LegionLoader & Chrome ABE](concepts/legionloader-satacom-curlygate.md), [IOC & Detection Reference](concepts/clickfix-framextv-ioc-and-detections.md), and [Case Synthesis](concepts/case-clickfix-framextv-legionloader.md). |
| [LICENSE](LICENSE) | MIT License permitting open reuse of detection rules, queries, scripts, and reporting structure. |

