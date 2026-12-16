rule Windows_Trojan_SuomiRAT_221e408c {
    meta:
        author = "Elastic Security"
        id = "221e408c-c001-491a-bb37-98889c1412c8"
        fingerprint = "325596eaf9ddb8e8ffc997a64f4792278b7ee0e82361415270a2b731e41b3a2e"
        creation_date = "2026-12-08"
        last_modified = "2026-12-14"
        description = "Detects SuomiRAT loader stage"
        threat_name = "Windows.Trojan.SuomiRAT"
        reference_sample = "8232e7c54717dd64532a0942a2e16d59c9713ba73ad4028922b039527515d0b1"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $str1 = "map.ok" ascii fullword
        $str2 = "reloc.ok" ascii fullword
        $str3 = "siat.ok" ascii fullword
        $str4 = "siat.fail" ascii fullword
        $str5 = "imp.ok" ascii fullword
        $str6 = "tls.ok" ascii fullword
        $str7 = "entry.ok" ascii fullword
        $seq1 = { 0F B6 14 01 83 F2 93 88 14 03 48 83 C0 01 49 39 C0 75 ED }
        $seq2 = { 75 F3 48 98 45 31 C0 4C 8D 8D 9F 00 00 00 EB 23 }
    condition:
        4 of them
}

rule Windows_Trojan_SuomiRAT_297a9050 {
    meta:
        author = "Elastic Security"
        id = "297a9050-a0a1-4b87-8cdf-c32abe0eda59"
        fingerprint = "8714c548366c51df0691bcc26cf14aace318dfaa673ce63f7d8e74620eae6330"
        creation_date = "2026-12-08"
        last_modified = "2026-12-14"
        description = "Detects SuomiRAT payload stage"
        threat_name = "Windows.Trojan.SuomiRAT"
        reference_sample = "c8bd6be6e00ad33f3e8247e3464aafdbd5dd7797ec79bfa2d7c44f71648cefed"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $str1 = "/opt/eu/implant/target/x86_64-pc-windows-gnu/phantom/"
        $str2 = "crates/platform/src/worm.rs" ascii fullword
        $str3 = "crates/loader/src/bof.rs" ascii fullword
        $str4 = "azurecloudsyncwinmicrosystelecdnapiedgecorenetwebapplinkbasestatops"
        $str5 = "c2.protocol.v2.rs" ascii fullword
        $str6 = "persist_scanpersist_removepersist"
        $str7 = "SIAT_TAB" ascii fullword
        $seq1 = { 0F B6 0B 84 C9 0F 84 D5 00 00 00 BA 01 00 00 00 EB 16 0F 1F 84 }
        $seq2 = { 48 63 41 3C 48 01 C8 44 8B 98 88 00 00 00 45 85 DB 74 6D 8B B8 8C 00 00 00 }
        $seq3 = { 49 8B 47 08 45 31 E4 B9 ?? ?? ?? ?? 31 D2 48 F7 F1 41 80 3F }
    condition:
        (4 of ($str*) or 2 of ($seq*))
}

