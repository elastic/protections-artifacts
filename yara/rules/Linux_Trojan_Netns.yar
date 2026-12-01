rule Linux_Trojan_Netns_c94a4b17 {
    meta:
        author = "Elastic Security"
        id = "c94a4b17-9257-4274-b35b-f6d582500e3b"
        fingerprint = "1ddc868927fac5630fbfdf12c2e1fb191cb13fa0edaa41cb7f2d134dc35cc8a2"
        creation_date = "2026-11-11"
        last_modified = "2026-11-30"
        threat_name = "Linux.Trojan.Netns"
        reference_sample = "df8ab6fd699e6ae90e63e9696bae8f01342708bafc2ed88af414337e4f237194"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "linux"
    strings:
        $a1 = { 66 89 85 ?? ?? ?? ?? 48 C7 85 ?? ?? ?? ?? 08 07 00 00 48 C7 85 ?? ?? ?? ?? 00 00 00 00 48 8D 95 ?? ?? ?? ?? 8B 85 ?? ?? ?? ?? 41 B8 10 00 00 00 48 89 D1 BA 14 00 00 00 BE 01 00 00 00 89 C7 E8 }
    condition:
        all of them
}

