rule Linux_Trojan_Sansar_11eea454 {
    meta:
        author = "Elastic Security"
        id = "11eea454-f727-48e4-bdd9-90180030f467"
        fingerprint = "d77326708fcfbd6aa6edeb1f5f25188be4540a38f542e5e5b57ba940919dfa6b"
        creation_date = "2026-11-11"
        last_modified = "2026-11-30"
        threat_name = "Linux.Trojan.Sansar"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "linux"
    strings:
        $a1 = { 8A 0A 88 4C 24 ?? 44 8A 5C 24 ?? 8D 48 01 44 89 DB D2 EB 34 07 89 C1 41 D2 E3 41 08 DB 89 F0 83 E0 1F 46 32 1C 10 44 88 1C 37 48 FF C6 48 FF C2 }
    condition:
        all of them
}

