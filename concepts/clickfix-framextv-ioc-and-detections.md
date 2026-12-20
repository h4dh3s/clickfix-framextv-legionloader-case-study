---
title: "IOC Register & Detection Engineering: ClickFix FrameXTV / LegionLoader"
type: source
tags:
  - dfir/iocs
  - detection-engineering
  - yara
  - sigma
  - suricata
sources:
  - raw/case-clickfix-framextv-source-2026-12-19.md
created: 2026-12-19
updated: 2026-12-19
---

# IOC Register & Detection Engineering: ClickFix FrameXTV / LegionLoader

Consolidated Atomic & Computed Indicators, passive OSINT infrastructure pivots, and validated detection rules from [[case-clickfix-framextv-legionloader]].

## Key Atomic Indicators (Defanged)
| Indicator | Type | Role / Context | Notes |
| :--- | :--- | :--- | :--- |
| `framextv[.]app` | Domain | Initial streaming entry site | Registered `2026-12-18`; OVH `edge2` `57.129.186[.]224` |
| `d7oc8z3lu6svo.cloudfront[.]net` | Domain | Ad-Maven popunder TDS CDN | **Shared CDN** (`432` urlscan hits) — do not block globally without URI context (`lzcod=1736074/1736075`) |
| `werefilledwit[.]org`, `tcliktrc[.]online`, `mangatrafficpro[.]pics` | Domain | Malvertising TDS redirect chain | `mangatrafficpro` uses XOR key `uWv8jXtaPqA5NJDddE38` |
| `8v1mow.otakumediaconsult[.]bond` | Domain | ClickFix lure hosting TinyGo WASM | Passive siblings: `6gr5`, `cfha`, `xbaviz.otakumediaconsult[.]bond` |
| `94.26.83[.]182` (`1578783670`) | IPv4 | Stage-1 & Stage-3 staging server (Caddy/Go) | Serves `/58?h2p4ME`, `/J68.ps1`, `/yrjrs/trjtr.bba` |
| `goldeneggnovato[.]com` | Domain | Stage-6 LegionLoader C2 | Endpoints: `POST /nfront.php`, `/nback.php` |
| `45.155.69[.]216` | IPv4 | Stage-6 LegionLoader C2 VPS (Nginx) | Passive co-hosted hunt pivots: `tophelmetcams[.]com` (Shodan), `cantrimbaskets[.]com` (urlscan) |

## Key Computed Indicators
- **TinyGo WASM (`clickfix_inner_1_0.wasm`):** `bc19bea63da3df73ee58f97eb3beb22a5d0e72fb2c82aa1a8e99f513284d0d62`
- **Stage-4 Crypter (`stage4_unpacked.exe`):** `fd0590cd5e1c3b206e93e739c258dd7bcd5a9606f2bce958d67e586c46d9111d`
- **Stage-4b Halo's Gate RWX Stub (`8 KB`):** `c3cebbbcaee3061ec8a0b94716824961613d1caff8822f9959d212cfb2ea8f3f`
- **Stage-5 Shellcode (`569 KB`):** `b4019f735ab09c50ed1f6d9998bd5c4b41700bd9cd19e168efc35c56a0b0943b`
- **Stage-6 LegionLoader (`stage6_final_malware.exe`):** `63256d30bae07111b89ce4f97479f39ead4cb7911cd0ff836b770f247f33ec07`
- **Stage-7 Chrome ABE Shellcode (`6,640 B`):** `c318d3e2460fe620db1b618a50067336ec5af3657f3e15fe6b07654cfaed236d`
- **WinHTTP TLS JA3 Fingerprint (Stage-6):** `a0e9f5d64349fb13191bc781f81f42e1`

## Detection Engineering Validation Summary
- **YARA (`7` custom rules, `clickfix_legionloader.yar`):**
  - True Positives: **`7 / 7`** across Stages 1–7, plus live RAM match on Volatility 3 `malfind` dump (`PID 6704`).
  - Enterprise False-Positive Benchmark: **`0 / 4,102` (`0.000%` FP)** scanned across genuine Microsoft Windows `C:\Windows\System32` `.exe`/`.dll` binaries in `4.94s`.
- **Sigma (`5` rules):** Validated `5 / 5` YAML schema (`PyYAML`); covers `Win+R` `explorer.exe -> cmd.exe -> curl.exe`, decimal IP execution, PowerShell dictionary-nibble / `Add-Type`, Stage-4 spoofed VersionInfo, and Chrome ABE named pipe.
- **Suricata / Snort (`6` rules, `[PROPOSED]`):** Validated `6 / 6` PCRE regex & SID structure; awaits live sensor engine playback.
- **MITRE ATT&CK Navigator:** `17` exclusively validated observed techniques (zero speculative entries).
- **SIEM / EDR Queries:** CrowdStrike CQL (`5`), Splunk SPL + CIM (`5`), Elastic KQL/EQL (`6`).

## Related Pages
- [[case-clickfix-framextv-legionloader]]
- [[clickfix-social-engineering-technique]]
- [[legionloader-satacom-curlygate]]
