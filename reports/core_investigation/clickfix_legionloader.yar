rule ClickFix_Stage1_DictionaryNibble_PowerShell {
    meta:
        description = "Detects ClickFix Stage-1 PowerShell loader using 16-word dictionary nibble encoding and CreateDelegate ScriptBlock execution"
        author = "Sentinel-0x / L3 SOC DFIR Lab"
        date = "2026-12-19"
        reference = "Case 2026-12-19_clickfix_framextv (J68.ps1)"
        mitre_attack = "T1059.001, T1027.010, T1204.004"
        confidence = "High"
    strings:
        $s1 = "RemoveEmptyEntries" ascii wide
        $s2 = "CreateDelegate([Func[string, scriptblock]])" ascii wide
        $s3 = "[Array]::IndexOf(" ascii wide
        $s4 = "-shl" ascii wide
        $s5 = "-bor" ascii wide
        $s6 = "[System.Text.Encoding]::UTF8.GetString(" ascii wide
    condition:
        filesize < 2MB and all of them
}

rule ClickFix_Stage2_CloudTrust_WPF_Decoy_ShellcodeLoader {
    meta:
        description = "Detects ClickFix Stage-2 PowerShell WPF CloudTrust Auth Cloudflare decoy with AES-256-CBC shellcode loader"
        author = "Sentinel-0x / L3 SOC DFIR Lab"
        date = "2026-12-19"
        reference = "Case 2026-12-19_clickfix_framextv (stage2_decoded.ps1)"
        mitre_attack = "T1059.001, T1055, T1027, T1564.003"
        confidence = "High"
    strings:
        $xaml1 = "PresentationFramework" ascii wide
        $xaml2 = "Windows.Markup.XamlReader" ascii wide
        $xaml3 = "#F38020" ascii wide
        $xaml4 = "DispatcherTimer" ascii wide
        $aes1 = "System.Security.Cryptography.Aes" ascii wide
        $aes2 = "CipherMode]::CBC" ascii wide
        $api1 = "Marshal]::Copy(" ascii wide
        $api2 = "VirtualAlloc(" ascii wide
        $api3 = "VirtualProtect(" ascii wide
        $api4 = "CreateThread(" ascii wide
    condition:
        filesize < 500KB and (all of ($xaml*) and all of ($aes*) and 3 of ($api*))
        or (all of ($xaml*) and all of ($aes*) and $api1)
}

rule ClickFix_Stage3_XTEA_PIC_ReflectiveLoader {
    meta:
        description = "Detects Stage-3 x64 position-independent shellcode stub using CRC32 API hashing and 32-round XTEA decryption"
        author = "Sentinel-0x / L3 SOC DFIR Lab"
        date = "2026-12-19"
        reference = "Case 2026-12-19_clickfix_framextv (stage3_decrypted.bin)"
        mitre_attack = "T1140, T1620"
        confidence = "High"
    strings:
        // Entry get-PC delta stub: jmp +0x15; push rax; call +0xa; sub rax, 8; add [rsp], rax; pop rax; ret
        $stub_entry = { EB 15 50 E8 0A 00 00 00 48 83 E8 08 48 01 04 24 58 C3 }
        // CRC32 polynomial 0xEDB88320
        $crc32_poly = { 81 E1 20 83 B8 ED }
        // XTEA delta 0x9E3779B9 and 32 rounds (0x20)
        $xtea_delta = { C7 44 24 18 B9 79 37 9E }
        $xtea_rounds = { C7 44 24 14 20 00 00 00 }
    condition:
        $stub_entry at 0 and $crc32_poly and $xtea_delta and $xtea_rounds
}

rule ClickFix_Stage4_Threadpool_StateMachine_Crypter {
    meta:
        description = "Detects Stage-4 MinGW-w64 bloated PE64 crypter using CreateThreadpoolWork jmp-rdx trampoline"
        author = "Sentinel-0x / L3 SOC DFIR Lab"
        date = "2026-12-19"
        reference = "Case 2026-12-19_clickfix_framextv (stage4_unpacked.exe / Routine Viewer Pro)"
        mitre_attack = "T1027.001, T1027.002, T1055"
        confidence = "High"
    strings:
        $imp1 = "CreateThreadpoolWork" ascii
        $imp2 = "SubmitThreadpoolWork" ascii
        $imp3 = "WaitForThreadpoolWorkCallbacks" ascii
        $mingw = "Mingw-w64 runtime failure:" ascii
        $trampoline = { 48 FF E2 66 66 66 66 2E 0F 1F 84 00 00 00 00 00 }
        $ver1 = "Schemafresh Logic" wide
        $ver2 = "Routine Viewer Pro" wide
    condition:
        uint16(0) == 0x5A4D and all of ($imp*) and $mingw and ($trampoline or any of ($ver*))
}

rule ClickFix_Stage5_AntiVM_AES256_ByteReverse_Shellcode {
    meta:
        description = "Detects Stage-5 reflective PE shellcode using CryptoAPI CALG_AES_256 (0x6610) decryption and byte reversal"
        author = "Sentinel-0x / L3 SOC DFIR Lab"
        date = "2026-12-19"
        reference = "Case 2026-12-19_clickfix_framextv (stage5_rdx_0x24b85d60000.bin)"
        mitre_attack = "T1497.001, T1140, T1620"
        confidence = "High"
    strings:
        // CryptoAPI PLAINTEXTKEYBLOB header + CALG_AES_256 (0x6610) + key len 0x20
        $aes_blob = { C6 45 B0 08 C6 45 B1 02 66 C7 45 B2 00 00 C7 45 B4 10 66 00 00 C7 45 B8 20 00 00 00 }
        // Entry pop rcx; push rbp; mov rbp, rsp; and rsp, -16; sub rsp, 0x20; call +5
        $loader_ep = { 59 55 48 89 E5 48 83 E4 F0 48 83 EC 20 E8 05 00 00 00 }
    condition:
        $aes_blob and $loader_ep
}

rule Malware_LegionLoader_Satacom_Stage6_PE64 {
    meta:
        description = "Detects unpacked LegionLoader (Satacom / CurlyGate) x64 PE payload delivered via ClickFix"
        author = "Sentinel-0x / L3 SOC DFIR Lab"
        date = "2026-12-19"
        reference = "Case 2026-12-19_clickfix_framextv (stage6_final_malware.exe, C2 goldeneggnovato.com/nfront.php)"
        mitre_attack = "T1071.001, T1027, T1573.001"
        confidence = "High"
    strings:
        $h1 = "Winhttp.H" ascii
        $h2 = "Crypt32.H" ascii
        $imp1 = "EnumSystemFirmwareTables" ascii
        $imp2 = "Wow64SetThreadContext" ascii
        $imp3 = "GetSystemDefaultUILanguage" ascii
        $imp4 = "GlobalMemoryStatusEx" ascii
        $imp5 = "QueueUserAPC" ascii
    condition:
        uint16(0) == 0x5A4D and filesize > 300KB and filesize < 1MB and all of ($h*) and all of ($imp*)
}
