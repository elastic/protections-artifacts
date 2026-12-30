rule Windows_Trojan_BabaDeda_8063edab {
    meta:
        author = "Elastic Security"
        id = "8063edab-b285-4b64-8415-90e4c87e4204"
        fingerprint = "5bd80e0453a287b47cf3d01e9b2276598d1e333a7f3592629d54fc14a674b7d5"
        creation_date = "2026-12-18"
        last_modified = "2026-12-28"
        threat_name = "Windows.Trojan.BabaDeda"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $a1 = { B9 DA DE BA BA 48 39 48 ?? 74 ?? 48 8B 44 24 ?? B9 DA DE BA BA 48 89 48 ?? }
        $a2 = { 48 6B 44 24 ?? 07 48 6B 4C 24 ?? 03 48 03 C1 48 89 44 24 ?? 48 8B 04 24 48 8B 4C 24 ?? 48 39 48 08 }
        $a3 = { 48 6B 00 0B 48 8B 4C 24 30 48 6B 49 20 05 48 03 C1 }
        $a4 = { 48 8B 44 24 30 C7 40 14 07 00 00 00 48 8B 44 24 30 C6 40 10 01 48 8B 44 24 30 8A 40 11 }
    condition:
        2 of them
}

