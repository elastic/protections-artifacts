rule Windows_Trojan_ACRStealer_f9728d76 {
    meta:
        author = "Elastic Security"
        id = "f9728d76-0b57-4a4f-93de-9d8590301416"
        fingerprint = "d1308f5a32426666fce76a4777becbfc6f90ffa12b8ef2b8ee7ab2f9ede203b5"
        creation_date = "2025-05-01"
        last_modified = "2026-01-06"
        threat_name = "Windows.Trojan.ACRStealer"
        reference_sample = "120316ecaf06b76a564ce42e11f7074c52df6d79b85d3526c5b4e9f362d2f1c2"
        severity = 100
        arch_context = "x86, arm64"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $a1 = { 55 8B EC 51 0F B6 45 ?? 83 F8 30 7C ?? 0F B6 4D ?? 83 F9 39 7E ?? 0F B6 55 ?? 83 FA 41 7C ?? 0F B6 45 ?? 83 F8 5A 7E ?? 0F B6 4D ?? 83 F9 61 7C ?? 0F B6 55 ?? 83 FA 7A 7E ?? 0F B6 45 ?? 83 F8 2B 74 ?? 0F B6 4D ?? 83 F9 2F 74 ?? C7 45 ?? ?? ?? ?? ?? EB ?? C7 45 }
        $a2 = "Error: no GetSystemMetrics" ascii fullword
        $a3 = "Error: no user32.dll" ascii fullword
        $a4 = { 8B ?? 24 C7 ?? ?? ?? ?? ?? 8B ?? F8 5? E8 ?? ?? ?? ?? 83 C4 04 8B ?? FC 5? FF 15 ?? ?? ?? ?? 33 C0 E9 }
        $a5 = { 89 45 F8 8B 45 F8 8B 88 A4 00 00 00 89 4D F4 8B 55 F8 }
    condition:
        3 of them
}

rule Windows_Trojan_ACRStealer_c277e9de {
    meta:
        author = "Elastic Security"
        id = "c277e9de-5e4b-4647-82c1-9c92a11f3ce3"
        fingerprint = "dbd22f25821f72ae943da5761ffcb8d0572730e2b37afafbccb743bc75dc4818"
        creation_date = "2026-10-30"
        last_modified = "2026-11-09"
        threat_name = "Windows.Trojan.ACRStealer"
        reference_sample = "c3fcb1c93c17c6359ed914250c8184dd0b496dd80fb14644bf736cb4228f693f"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $a1 = { 69 ?? 93 A7 A4 C6 01 ?? BA 95 0A 22 27 [12] 69 ?? B7 C1 7C 51 }
        $a2 = { 69 ?? 93 A7 A4 C6 01 ?? BA 95 0A 22 27 [14] 69 ?? B7 C1 7C 51 }
        $a3 = { 69 ?? 93 A7 A4 C6 01 ?? BA 95 0A 22 27 [16] 69 ?? B7 C1 7C 51 }
        $a4 = { 69 ?? 93 A7 A4 C6 BA 95 0A 22 27 89 ?? F7 E2 01 ?? 69 ?? B7 C1 7C 51 }
        $a5 = { 69 45 ?? 93 A7 A4 C6 89 44 24 ?? 69 ?? ?? B7 C1 7C 51 }
        $a6 = { 69 ?? 93 A7 A4 C6 BA 95 0A 22 27 89 ?? F7 E2 89 ?? 01 ?? 69 ?? B7 C1 7C 51 }
        $a7 = { 69 ?? 93 A7 A4 C6 01 ?? E9 [18] 69 ?? B7 C1 7C 51 }
        $b1 = { 0F A4 ?? 01 31 ?? 81 E? FF 07 FF FF 81 C? 00 01 00 00 }
        $b2 = { 0F A4 ?? 01 31 ?? 25 FF 07 FF FF 05 00 01 00 00 }
        $b3 = { 0F A4 ?? 01 33 ?? 81 E? FF 07 FF FF 81 C? 00 01 00 00 }
    condition:
        any of ($a*) and any of ($b*)
}

