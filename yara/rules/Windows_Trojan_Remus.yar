rule Windows_Trojan_Remus_7a39fb15 {
    meta:
        author = "Elastic Security"
        id = "7a39fb15-e7d0-47a6-a817-f79dcdb82ed5"
        fingerprint = "4d7cec94236113c06a6a1e65882363bb930ce0a8ac2d2c687499e87df2f20d5a"
        creation_date = "2026-04-08"
        last_modified = "2026-08-06"
        threat_name = "Windows.Trojan.Remus"
        reference_sample = "0a8f734f10400f7ae8fef591147e78dab6350089683be84c1cb6c82113cb1319"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $a1 = "# REMUS LOG" ascii fullword
        $b1 = { 48 83 EC 10 4C 89 14 24 4C 89 5C 24 08 4D 31 DB 4C 8D 54 24 18 49 29 C2 4D 0F 42 DA 65 4C 8B 1C 25 10 00 00 00 4D 39 DA 73 ?? 66 ?? ?? ?? ?? ?? 4D 8D 9B 00 F0 FF FF 45 84 1B 4D 39 DA }
        $b2 = { 81 3C D1 7C 65 E0 52 74 ?? 48 FF C2 48 39 D0 75 EF }
        $b3 = { 41 89 D0 41 83 E0 55 41 83 F0 55 41 89 D1 41 81 E1 AA }
        $b4 = { 69 D2 00 00 00 49 C1 EA 18 30 D1 }
    condition:
        2 of them
}

rule Windows_Trojan_Remus_65396083 {
    meta:
        author = "Elastic Security"
        id = "65396083-d0db-44ef-b394-dfddc4d25586"
        fingerprint = "fc12d8c9abc93d20f343200e68c7e6254959b523a5b15c2c82482e148aee8d84"
        creation_date = "2026-11-16"
        last_modified = "2026-12-02"
        threat_name = "Windows.Trojan.Remus"
        reference_sample = "364b0e2b14abd1587f699f0ca719dc774a5ae4bc9f909317c89d42e1d2cf48a3"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $a1 = { 84 1B 10 48 D3 FA F7 E2 C3 C8 3D A2 25 D6 13 74 D6 23 E3 19 69 0F 33 EA 7A 6B BE 35 2B F2 EC F8 }
        $b1 = { 41 FF ?? 75 ?? 44 0F B7 ?? 02 48 83 C1 02 66 45 85 ?? 75 }
        $b2 = { 65 48 8B 10 31 C0 85 C9 0F 94 C0 4C 8D 05 ?? ?? ?? ?? 41 FF 24 C0 4C 8B ?? 18 49 83 ?? 10 31 C0 }
        $b3 = { 65 48 8B 18 31 C0 85 F6 0F 94 C0 48 8D 0D ?? ?? ?? ?? FF 24 C1 48 8B 43 18 48 83 C0 10 31 FF }
        $b4 = { 66 31 54 4C ?? 8B 4C 24 ?? 83 F9 ?? 72 ?? 48 8D 4C 24 ?? 31 D2 41 B8 00 08 00 00 FF D0 }
        $b5 = { 66 89 54 4C ?? 8B 4C 24 ?? 83 F9 ?? 72 ?? 48 8D 4C 24 ?? 31 D2 FF D0 }
        $b6 = { 66 89 54 4C ?? 8B 4C 24 ?? 83 F9 ?? 72 ?? 48 8D 4C 24 ?? 31 D2 41 B8 00 08 00 00 FF D0 }
        $b7 = { 66 89 54 4C ?? FF 44 24 ?? 8B 4C 24 ?? 83 F9 ?? 72 ?? 48 8D 4C 24 ?? 31 D2 FF D0 }
        $b8 = { 44 89 C0 D1 E8 41 83 E0 01 41 F7 D8 41 21 D0 41 31 C0 45 89 C1 41 D1 E9 41 83 E0 01 41 F7 D8 41 21 D0 44 89 C0 44 31 C8 44 0F B7 01 48 83 C1 02 66 45 85 C0 0F 85 ?? ?? ?? ?? F7 D0 59 C3 }
    condition:
        $a1 and 2 of ($b*)
}

