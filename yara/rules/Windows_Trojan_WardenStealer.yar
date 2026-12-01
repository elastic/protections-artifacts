rule Windows_Trojan_WardenStealer_0fe9081a {
    meta:
        author = "Elastic Security"
        id = "0fe9081a-558d-4f04-8451-527f20f88f08"
        fingerprint = "13272e2b589f8b04347cebf0eceb3e7b81fba49ac5aa78da6d87738ee955dcea"
        creation_date = "2026-10-27"
        last_modified = "2026-11-09"
        threat_name = "Windows.Trojan.WardenStealer"
        reference_sample = "41eb1d1de5f7a86bc24b106c6ce139a0e88912f605406e72c9bfb655a1b98640"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $str1 = "ConnectixCPU" ascii fullword
        $str2 = "VBoxVBoxVBox" ascii fullword
        $str3 = "XenVMMXenVMM" ascii fullword
        $str4 = "Linux KVM Hv" ascii fullword
        $str5 = "MiniVisor" ascii fullword
        $str6 = "NoirVisor ZT" ascii fullword
        $str7 = "Neko ProjectX" ascii fullword
        $str8 = "Compaq FX!32" ascii fullword
        $str9 = "Jailhouse" ascii fullword
        $str10 = "GetSystemFirmwareTable" ascii fullword
        $str11 = "GetUserDefaultLocaleName" ascii fullword
        $str12 = "RtlGetCompressionWorkSpaceSize" ascii fullword
    condition:
        all of them
}

rule Windows_Trojan_WardenStealer_d1454cfe {
    meta:
        author = "Elastic Security"
        id = "d1454cfe-b499-46d6-85d3-a21c73207b2c"
        fingerprint = "4757b3d28f6ac5662750a803b18b852b00ec54414796da3b9d4ff732823b0b3c"
        creation_date = "2026-10-27"
        last_modified = "2026-11-09"
        threat_name = "Windows.Trojan.WardenStealer"
        reference_sample = "41eb1d1de5f7a86bc24b106c6ce139a0e88912f605406e72c9bfb655a1b98640"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $str1 = "certutil.exe -urlcache -split" ascii fullword
        $str2 = "RobloxCookies.dat" ascii fullword
        $str3 = "aster_app_bound_encrypted_key" ascii fullword
        $str4 = "config\\config.vdf" ascii fullword
        $str5 = "bitcoincash:" ascii fullword
        $str6 = "tokens.txt" ascii fullword
    condition:
        5 of them
}

rule Windows_Trojan_WardenStealer_e558f57d {
    meta:
        author = "Elastic Security"
        id = "e558f57d-54e5-4b6d-aba8-6099576f3b3c"
        fingerprint = "e776f1f0a6a9b5c6e528fbe0728d5527f99c0b1a96f89e8411d068d343489c82"
        creation_date = "2026-10-27"
        last_modified = "2026-11-09"
        threat_name = "Windows.Trojan.WardenStealer"
        reference_sample = "41eb1d1de5f7a86bc24b106c6ce139a0e88912f605406e72c9bfb655a1b98640"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $seq1 = { 48 83 EC 58 44 8B 41 ?? 48 8D 44 24 ?? 41 83 F8 00 75 ?? 48 83 C4 58 C3 }
        $seq2 = { 56 48 83 EC 40 4C 8B 19 49 8B 13 4D 8B 43 ?? 4D 8B 4B ?? 49 8B 73 ?? 49 C7 03 00 00 00 00 48 8D 4C 24 ?? 48 83 FA 00 }
        $seq3 = { 56 57 48 83 EC 28 89 CF 48 89 D6 FF 15 ?? ?? ?? ?? 48 83 F8 00 74 ?? 49 89 F0 48 89 C1 89 FA 48 83 C4 28 5F 5E 48 FF 25 }
        $seq4 = { 40 55 48 83 EC 20 48 8B EA 80 7D ?? 00 74 ?? B9 03 00 00 00 E8 ?? ?? ?? ?? 90 48 83 C4 20 5D C3 }
        $seq5 = { 48 8B 5E ?? 48 8B 46 ?? 49 89 DA 49 31 C2 4D 85 D2 74 ?? EB ?? 48 89 F9 E8 ?? ?? ?? ?? 48 83 C7 30 EB }
        $seq6 = { 4C 8B 15 ?? ?? ?? ?? 4C 8B 0D ?? ?? ?? ?? 48 8B 0D ?? ?? ?? ?? 49 C1 C1 3A 49 29 C9 4D 31 D1 4D 01 F9 41 FF E1 }
        $seq7 = { 48 83 EC 58 49 89 D0 4C 8B 11 48 8D 54 24 ?? 4D 85 D2 4C 8D 4C 24 ?? 75 ?? 48 83 C4 58 C3 }
    condition:
        2 of them
}

