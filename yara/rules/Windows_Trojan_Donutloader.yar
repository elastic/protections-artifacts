rule Windows_Trojan_Donutloader_f40e3759 {
    meta:
        author = "Elastic Security"
        id = "f40e3759-2531-4e21-946a-fb55104814c0"
        fingerprint = "a6b9ccd69d871de081759feca580b034e3c5cec788dd5b3d3db033a5499735b5"
        creation_date = "2021-09-15"
        last_modified = "2022-01-13"
        threat_name = "Windows.Trojan.Donutloader"
        severity = 100
        arch_context = "x86, arm64"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $x64 = { 06 B8 03 40 00 80 C3 4C 8B 49 10 49 8B 81 30 08 00 00 }
        $x86 = { 04 75 EE 89 31 F0 FF 46 04 33 C0 EB 08 83 21 00 B8 02 }
    condition:
        any of them
}

rule Windows_Trojan_Donutloader_5c38878d {
    meta:
        author = "Elastic Security"
        id = "5c38878d-ca94-4fd9-a36e-1ae5fe713ca2"
        fingerprint = "3b55ec6c37891880b53633b936d10f94d2b806db1723875e4ac95f8a34d97150"
        creation_date = "2021-09-15"
        last_modified = "2021-01-13"
        threat_name = "Windows.Trojan.Donutloader"
        severity = 100
        arch_context = "x86, arm64"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $a = { 24 48 03 C2 48 89 44 24 28 41 8A 00 84 C0 74 14 33 D2 FF C1 }
    condition:
        any of them
}

rule Windows_Trojan_Donutloader_21e801e0 {
    meta:
        author = "Elastic Security"
        id = "21e801e0-b016-48b2-81f5-930e7d3dd318"
        fingerprint = "8b971734d471f281e7c48177096359e8f43578a12e42f6203f55d5e79d9ed09d"
        creation_date = "2024-01-21"
        last_modified = "2024-02-08"
        threat_name = "Windows.Trojan.Donutloader"
        reference_sample = "c3bda62725bb1047d203575bbe033f0f95d4dd6402c05f9d0c69d24bd3224ca6"
        severity = 100
        arch_context = "x86, arm64"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $a = { 48 89 45 F0 48 8B 45 F0 48 81 C4 D0 00 00 00 5D C3 55 48 81 EC 60 02 00 00 48 8D AC 24 80 00 00 00 48 89 8D F0 01 00 00 48 89 95 F8 01 00 00 4C 89 85 00 02 00 00 4C 89 8D 08 02 00 00 48 C7 85 }
    condition:
        all of them
}

rule Windows_Trojan_Donutloader_7cd8368b {
    meta:
        author = "Elastic Security"
        id = "7cd8368b-5fa6-419e-baae-719c38d3fb6f"
        fingerprint = "93020e9b297a0670f7dfa46a14d3e4291633d62893783736400b951160bc6c94"
        creation_date = "2026-10-27"
        last_modified = "2026-11-09"
        threat_name = "Windows.Trojan.Donutloader"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $instance_01 = { 8B 07 2D 3C 02 00 00 50 8D 87 3C 02 00 00 50 8D 47 14 50 8D 47 04 50 }
        $instance_02 = { 8B 03 2D 40 02 00 00 50 8D 83 40 02 00 00 50 8D 43 14 50 8D 43 04 50 }
        $instance_03 = { 8B 45 ?? 05 40 02 00 00 89 44 24 ?? 8B 45 ?? ( 89 C1 | 8B C8 ) 83 C1 04 ( 89 C2 | 8B D0 ) 83 C2 14 8B 74 24 ?? 8B 38 81 C7 C0 FD FF FF }
        $instance_04 = { 8D 83 40 02 00 00 8D 4B 04 8D 53 14 BF C0 FD FF FF 03 3B 57 50 52 51 }
        $instance_05 = { 8B 45 ?? 05 3C 02 00 00 89 44 24 ?? 8B 45 ?? ( 89 C1 | 8B C8 ) 83 C1 04 ( 89 C2 | 8B D0 ) 83 C2 14 8B 74 24 ?? 8B 38 81 C7 C4 FD FF FF }
        $instance_06 = { 8D 83 3C 02 00 00 8D 4B 04 8D 53 14 BF C4 FD FF FF 03 3B 57 50 52 51 }
        $instance_07 = { 8B 45 ?? 05 40 02 00 00 89 45 ?? 8B 45 ?? 8B 00 2D 40 02 00 00 8B 55 ?? 8D 4A 14 8B 55 ?? 83 C2 04 89 44 24 ?? 8B 45 ?? 89 44 24 ?? 89 4C 24 04 89 14 24 }
        $instance_08 = { 8B 06 2D 40 02 00 00 89 44 24 ?? 8D 86 40 02 00 00 89 44 24 ?? 8D 46 14 89 44 24 04 8D 46 04 89 04 24 }
        $instance_09 = { 8B 45 ?? 05 3C 02 00 00 89 45 ?? 8B 45 ?? 8B 00 2D 3C 02 00 00 8B 55 ?? 8D 4A 14 8B 55 ?? 83 C2 04 89 44 24 ?? 8B 45 ?? 89 44 24 ?? 89 4C 24 04 89 14 24 }
        $instance_10 = { 8B 03 2D 3C 02 00 00 89 44 24 ?? 8D 83 3C 02 00 00 89 44 24 ?? 8D 43 14 89 44 24 04 8D 43 04 89 04 24 }
        $instance_11 = { 8D 82 40 02 00 00 8D 4A 04 8B 14 24 83 C2 14 BE C0 FD FF FF 8B 3C 24 03 37 56 50 52 51 }
        $instance_12 = { 8D 82 3C 02 00 00 8D 4A 04 8B 14 24 83 C2 14 BE C4 FD FF FF 8B 3C 24 03 37 56 50 52 51 }
        $instance_13 = { 8B 45 ?? 2D 40 02 00 00 89 44 24 ?? 8D 85 40 02 00 00 89 44 24 ?? 8D 45 14 89 44 24 04 8D 45 04 89 04 24 }
        $instance_14 = { 89 4C 24 ?? 2D 3C 02 00 00 89 44 24 ?? 8D 81 3C 02 00 00 89 44 24 ?? 8D 41 14 89 44 24 04 8D 41 04 89 04 24 }
        $instance_15 = { 8B 06 2D 40 02 00 00 50 8D 86 40 02 00 00 50 8D 46 14 50 8D 46 04 50 }
        $instance_16 = { 8B 06 2D 3C 02 00 00 50 8D 86 3C 02 00 00 50 8D 46 14 50 8D 46 04 50 }
        $instance_17 = { 8D 83 3C 02 00 00 8D 4B 04 8D 53 14 BE C4 FD FF FF 03 33 56 50 52 51 }
        $instance_18 = { 8D 85 40 02 00 00 8D 4D 04 8D 55 14 BE C0 FD FF FF 03 75 ?? 56 50 52 51 }
        $instance_19 = { 8D 85 3C 02 00 00 8D 4D 04 8D 55 14 BE C4 FD FF FF 03 75 ?? 56 50 52 51 }
        $instance_20 = { 8B 06 2D 3C 02 00 00 89 44 24 ?? 8D 86 3C 02 00 00 89 44 24 ?? 8D 46 14 89 44 24 04 8D 46 04 89 04 24 }
        $maru_01 = { C6 06 80 83 FD 0C 72 ?? 53 8D 44 24 ?? 57 50 E8 ?? ?? ?? ?? 6A 10 33 F8 33 DA 8D 44 24 ?? 6A 00 50 E8 ?? ?? ?? ?? 83 C4 18 8B 44 24 ?? 8B 74 24 ?? C1 E0 03 46 89 44 24 ?? 89 74 24 ?? 53 }
        $maru_02 = { C6 06 80 83 FF 0C 72 ?? 55 8D 44 24 ?? 53 50 E8 ?? ?? ?? ?? 6A 10 33 D8 33 EA 8D 44 24 ?? 6A 00 50 E8 ?? ?? ?? ?? 83 C4 18 8B 44 24 ?? 8B 74 24 ?? C1 E0 03 46 6A 10 89 44 24 ?? 5F }
        $maru_03 = { C6 44 04 ?? 80 83 7C 24 ?? 0C 72 ?? 8B 4C 24 ?? 8B 54 24 ?? ( 89 E0 | 8B C4 ) 89 50 08 89 48 04 8D 4C 24 ?? 89 08 }
        $maru_04 = { C6 07 80 83 FB 0C 72 ?? 8D 5C 24 04 ( 89 D9 | 8B CB ) ( 89 F2 | 8B D6 ) 8B 3C 24 57 E8 ?? ?? ?? ?? 83 C4 04 31 D7 31 C6 6A 10 6A 00 53 E8 ?? ?? ?? ?? 83 C4 0C EB ?? 8B 3C 24 8D 4C 24 04 89 69 0C }
        $maru_05 = { C6 00 80 83 7D ?? 0B 76 ?? 8B 45 ?? 8B 55 ?? 89 44 24 04 89 54 24 ?? 8D 45 ?? 89 04 24 E8 ?? ?? ?? ?? 31 45 ?? 31 55 ?? C7 44 24 ?? 10 00 00 00 C7 44 24 04 00 00 00 00 8D 45 ?? 89 04 24 }
        $maru_06 = { C6 44 1D ?? 80 8D 4D ?? 76 ?? 89 74 24 04 89 7C 24 ?? 89 0C 24 E8 ?? ?? ?? ?? 8D 4D ?? C7 44 24 ?? 10 00 00 00 31 C6 31 C0 89 0C 24 31 D7 89 44 24 04 E8 ?? ?? ?? ?? 8B 45 ?? BB 01 00 00 00 C1 E0 03 }
        $maru_07 = { C6 07 80 84 DB 89 6C 24 ?? 0F 84 ?? ?? ?? ?? 8B 44 24 04 8B 6C 24 ?? 8B 4C 24 ?? 8B 54 24 ?? C7 44 24 ?? 00 00 00 00 C7 04 24 1A 00 00 00 }
        $maru_08 = { C6 44 24 ?? 80 89 74 24 04 C1 E3 03 89 7C 24 ?? 89 2C 24 89 5C 24 ?? E8 ?? ?? ?? ?? 83 C4 3C 5B 31 F0 31 FA 5E 5F 5D C3 }
        $maru_09 = { C6 07 80 83 FE 0C 0F 82 ?? ?? ?? ?? 0F 10 44 24 ?? ( 8B FB | 89 DF ) C7 44 24 ?? 00 00 00 00 ( 8B DD | 89 EB ) ( 8B D5 | 89 EA ) 8B 6C 24 ?? 0F 11 44 24 ?? 8B 44 24 ?? 8B 4C 24 ?? 8B 74 24 ?? 89 44 24 ?? 8B 44 24 ?? 89 44 24 14 }
        $maru_10 = { C6 07 80 84 DB 74 ?? ( 89 E7 | 8B FC ) ( 89 F9 | 8B CF ) ( 89 F2 | 8B D6 ) 8B 5C 24 ?? 53 E8 ?? ?? ?? ?? 83 C4 04 31 D3 31 C6 6A 10 6A 00 57 E8 ?? ?? ?? ?? 83 C4 0C EB ?? 8B 5C 24 ?? C1 E5 03 }
        $maru_11 = { C6 44 34 ?? 80 83 FE 0C 0F 82 ?? ?? ?? ?? 88 5C 24 ?? 89 7C 24 ?? 31 C0 66 66 66 66 66 66 2E 0F 1F 84 00 00 00 00 00 8B 4C 84 ?? 89 4C 84 14 40 83 F8 04 75 ?? 8B 44 24 14 }
        $maru_12 = { C6 44 1C ?? 80 83 FB 0B 77 ?? 8D 04 F5 00 00 00 00 89 44 24 ?? BB 01 00 00 00 89 7C 24 04 89 6C 24 ?? 8D 44 24 ?? 89 04 24 E8 ?? ?? ?? ?? 31 C7 31 D5 85 DB 75 ?? 8B 44 24 ?? 0F B6 04 30 83 FE 40 }
    condition:
        any of ($instance_*) and any of ($maru_*)
}

rule Windows_Trojan_Donutloader_ff8e9a53 {
    meta:
        author = "Elastic Security"
        id = "ff8e9a53-11bd-4148-834a-411be7b27774"
        fingerprint = "b09de9b70adaaf2aae995b90af8226207c17ff0095f30d6a0da6e6c07c026906"
        creation_date = "2026-10-27"
        last_modified = "2026-11-09"
        threat_name = "Windows.Trojan.Donutloader"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $instance_01 = { 44 8B 0F 4C 8D 87 3C 02 00 00 41 81 E9 3C 02 00 00 48 8D 57 14 48 8D 4F 04 }
        $instance_02 = { 44 8B 0E 4C 8D 86 40 02 00 00 41 81 E9 40 02 00 00 48 8D 56 14 48 8D 4E 04 }
        $instance_03 = { 48 8B 84 24 ?? ?? ?? ?? 48 05 40 02 00 00 48 89 44 24 ?? 48 8B 8C 24 ?? ?? ?? ?? 48 83 C1 04 48 8B 94 24 ?? ?? ?? ?? 48 83 C2 04 48 83 C2 10 4C 8B 44 24 ?? 48 8B 84 24 ?? ?? ?? ?? 8B 00 48 2D 40 02 00 00 }
        $instance_04 = { 4C 8D 83 40 02 00 00 48 8D 4B 04 48 8D 53 14 41 B9 C0 FD FF FF 44 03 0B }
        $instance_05 = { 48 8B 84 24 ?? ?? ?? ?? 48 05 3C 02 00 00 48 89 44 24 ?? 48 8B 8C 24 ?? ?? ?? ?? 48 83 C1 04 48 8B 94 24 ?? ?? ?? ?? 48 83 C2 04 48 83 C2 10 4C 8B 44 24 ?? 48 8B 84 24 ?? ?? ?? ?? 8B 00 48 2D 3C 02 00 00 }
        $instance_06 = { 4C 8D 83 3C 02 00 00 48 8D 4B 04 48 8D 53 14 41 B9 C4 FD FF FF 44 03 0B }
        $instance_07 = { 48 8B 85 ?? ?? ?? ?? 48 05 40 02 00 00 48 89 85 ?? ?? ?? ?? 48 8B 85 ?? ?? ?? ?? 8B 00 44 8D 80 C0 FD FF FF 48 8B 85 ?? ?? ?? ?? 48 8D 50 14 48 8B 85 ?? ?? ?? ?? 48 83 C0 04 }
        $instance_08 = { 48 8D 53 14 48 8D 4B 04 4C 8D 83 40 02 00 00 44 8D 88 C0 FD FF FF }
        $instance_09 = { 48 8B 85 ?? ?? ?? ?? 48 05 3C 02 00 00 48 89 85 ?? ?? ?? ?? 48 8B 85 ?? ?? ?? ?? 8B 00 44 8D 80 C4 FD FF FF 48 8B 85 ?? ?? ?? ?? 48 8D 50 14 48 8B 85 ?? ?? ?? ?? 48 83 C0 04 }
        $instance_10 = { 48 8D 53 14 48 8D 4B 04 4C 8D 83 3C 02 00 00 44 8D 88 C4 FD FF FF }
        $instance_11 = { 4C 8D 86 40 02 00 00 48 8D 4E 04 48 8D 56 14 41 B9 C0 FD FF FF 44 03 0E }
        $instance_12 = { 4C 8D 86 3C 02 00 00 48 8D 4E 04 48 8D 56 14 41 B9 C4 FD FF FF 44 03 0E }
        $instance_13 = { 4D 8D 85 3C 02 00 00 49 8D 4D 04 49 8D 55 14 41 B9 C4 FD FF FF 45 03 4D 00 }
        $instance_14 = { 48 8D 53 14 48 8D 4B 04 44 8D 88 C0 FD FF FF 4C 8D 83 40 02 00 00 }
        $instance_15 = { 48 8D 53 14 48 8D 4B 04 44 8D 88 C4 FD FF FF 4C 8D 83 3C 02 00 00 }
        $maru_01 = { C6 03 80 83 FE 0C 72 ?? ( 48 8B D7 | 48 89 FA ) 48 8D 4C 24 ?? E8 ?? ?? ?? ?? 33 D2 48 8D 4C 24 ?? 48 33 F8 44 8D 42 10 E8 ?? ?? ?? ?? 8D 04 ED 00 00 00 00 41 FF C6 }
        $maru_02 = { C6 03 80 83 FF 0C 72 ?? ( 48 8B D6 | 48 89 F2 ) 48 8D 4C 24 ?? E8 ?? ?? ?? ?? 33 D2 48 8D 4C 24 ?? 48 33 F0 44 8D 42 10 E8 ?? ?? ?? ?? ( 8B C5 | 89 E8 ) BF 10 00 00 00 C1 E0 03 89 44 24 ?? 41 FF C6 83 FF 10 }
        $maru_03 = { C6 03 80 83 FD 0C 72 ?? ( 48 8B D7 | 48 89 FA ) 48 8D 4C 24 ?? E8 ?? ?? ?? ?? 33 D2 48 8D 4C 24 ?? 48 33 F8 44 8D 42 10 E8 ?? ?? ?? ?? 42 8D 04 F5 00 00 00 00 FF C6 }
        $maru_04 = { C6 44 04 ?? 80 83 7C 24 ?? 0C 72 ?? 48 8B 54 24 ?? 48 8D 4C 24 ?? E8 ?? ?? ?? ?? 48 33 44 24 ?? 48 89 44 24 ?? 48 8D 4C 24 ?? 31 D2 41 B8 10 00 00 00 E8 ?? ?? ?? ?? 8B 44 24 ?? C1 E0 03 }
        $maru_05 = { C6 07 80 41 83 FF 0C 72 ?? 48 8D 7C 24 ?? ( 48 89 F9 | 48 8B CF ) ( 48 89 F2 | 48 8B D6 ) E8 ?? ?? ?? ?? 48 31 C6 ( 48 89 F9 | 48 8B CF ) 31 D2 41 B8 10 00 00 00 E8 ?? ?? ?? ?? 48 8D 4C 24 ?? 44 89 71 0C }
        $maru_06 = { C6 44 05 ?? 80 83 7D ?? 0B 76 ?? 48 8B 55 ?? 48 8D 45 ?? ( 48 89 C1 | 48 8B C8 ) E8 ?? ?? ?? ?? 48 31 45 ?? 48 8D 45 ?? 41 B8 10 00 00 00 BA 00 00 00 00 ( 48 89 C1 | 48 8B C8 ) E8 ?? ?? ?? ?? 8B 45 ?? C1 E0 03 89 45 ?? C7 45 ?? 10 00 00 00 }
        $maru_07 = { 42 C6 44 2C ?? 80 83 FE 0B 76 ?? ( 48 89 DA | 48 8B D3 ) ( 48 89 E9 | 48 8B CD ) E8 ?? ?? ?? ?? 41 B8 10 00 00 00 31 D2 ( 48 89 E9 | 48 8B CD ) 48 31 C3 E8 ?? ?? ?? ?? 8D 04 FD 00 00 00 00 BE 01 00 00 00 89 44 24 ?? EB ?? FF C6 }
        $maru_08 = { 41 C6 06 80 45 84 ED 0F 84 ?? ?? ?? ?? 8B 4C 24 ?? 44 8B 74 24 ?? 8B 54 24 ?? 44 8B 64 24 ?? ( 48 89 D8 | 48 8B C3 ) 48 C1 E8 20 45 31 C9 41 BA 1A 00 00 00 ( 41 89 D8 | 44 8B C3 ) 0F 1F 40 00 41 C1 C0 18 41 01 C0 41 31 C8 }
        $maru_09 = { C6 44 24 ?? 80 C1 E3 03 ( 48 89 FA | 48 8B D7 ) ( 48 89 E9 | 48 8B CD ) 89 5C 24 ?? E8 ?? ?? ?? ?? 48 31 F8 48 83 C4 30 5B 5E 5F 5D 41 5C C3 }
        $maru_10 = { C6 07 80 83 FB 0C 0F 82 ?? ?? ?? ?? 0F 28 44 24 ?? ( 4C 8B D6 | 49 89 F2 ) 66 0F 7F 44 24 ?? 41 BF 02 00 00 00 44 8B 5C 24 ?? ( 8B D6 | 89 F2 ) 8B 5C 24 ?? 8B 7C 24 ?? 44 8B 44 24 ?? 49 C1 EA 20 }
        $maru_11 = { C6 07 80 84 DB 74 ?? 48 8D 7C 24 ?? ( 48 89 F9 | 48 8B CF ) ( 48 89 F2 | 48 8B D6 ) E8 ?? ?? ?? ?? 48 31 C6 ( 48 89 F9 | 48 8B CF ) 31 D2 41 B8 10 00 00 00 E8 ?? ?? ?? ?? 41 C1 E6 03 }
        $maru_12 = { C6 44 24 ?? 80 C1 E3 03 ( 48 89 F2 | 48 8B D6 ) ( 48 89 E9 | 48 8B CD ) 89 5C 24 ?? E8 ?? ?? ?? ?? 48 31 F0 48 83 C4 38 5B 5E 5F 5D 41 5C 41 5D C3 }
        $maru_13 = { 41 C6 06 80 41 83 FC 0C 0F 82 ?? ?? ?? ?? 31 C0 66 66 66 66 2E 0F 1F 84 00 00 00 00 00 8B 4C 84 ?? 89 4C 84 ?? 48 FF C0 48 83 F8 04 }
        $maru_14 = { 42 C6 44 34 ?? 80 83 FB 0B 77 ?? 8D 04 F5 00 00 00 00 89 44 24 ?? BB 01 00 00 00 }
    condition:
        any of ($instance_*) and any of ($maru_*)
}

