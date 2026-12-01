rule Windows_Trojan_Cruciferra_729405e2 {
    meta:
        author = "Elastic Security"
        id = "729405e2-49cc-414e-baa3-b81d04cc2c11"
        fingerprint = "9aca4ba5d0e765dbb26d090e5731d7c2393366d8c422fb0967378a3125a8e966"
        creation_date = "2026-10-11"
        last_modified = "2026-11-09"
        threat_name = "Windows.Trojan.Cruciferra"
        reference_sample = "1d36e2bb7662fc84a485cc531e212dc61971b29ba2d549e3065d9de074a3bdba"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $seq1 = { 4C 8B F3 4C 33 76 ?? 49 BF 22 AE 28 D7 98 2F 8A 42 4D 33 F7 83 FD 01 0F 86 }
        $seq2 = { 33 D2 85 FF 0F 8E ?? ?? ?? ?? 39 78 ?? 7C ?? 8B CA 4C 8B 44 CE ?? 41 B9 C5 9D 1C 81 45 33 D2 45 8B 58 ?? 45 85 DB 7E ?? 41 8B DA 41 0F B7 5C 58 ?? 83 FB 41 7C ?? 83 FB 5A 7E }
        $seq3 = { 44 03 C1 45 33 D8 41 C1 C3 10 41 03 D3 33 CA C1 C1 0C 44 03 C1 45 33 D8 41 C1 C3 08 41 03 D3 33 CA C1 C1 07 45 8B CA 46 33 44 8F 10 41 FF C2 41 83 FA 18 }
        $seq4 = { 48 8B 52 08 48 8B 01 FF 50 58 48 8B F8 48 8B CE 48 8B D7 }
        $seq5 = { 45 69 F6 0D 66 19 00 41 81 C6 5F F3 6E 3C 41 FF C5 41 83 FD 30 }
        $seq6 = { B8 1D 3C E9 A7 80 39 00 74 ?? 48 8D 51 01 0F B6 09 33 C1 C1 C0 0D 69 C0 A9 D2 B7 C5 8B C8 C1 E9 0F 33 C1 80 3A 00 48 8B CA 75 }
        $seq7 = { 41 8B DA 41 0F B7 5C 58 0C 83 FB 41 7C ?? 83 FB 5A 7E ?? EB ?? 83 C3 20 0F B7 DB 0F B7 EB 44 33 CD 45 69 C9 93 01 00 01 41 FF C2 45 3B DA 7F }
    condition:
        2 of them
}

