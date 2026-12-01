rule Windows_Trojan_CloudHaze_e1d955e8 {
    meta:
        author = "Elastic Security"
        id = "e1d955e8-5233-466d-9175-430f0bcdd011"
        fingerprint = "9bbb1574078aa5303e81d44b8d0ed68fd85f1400b19bbc750e6043d232089d8d"
        creation_date = "2026-10-19"
        last_modified = "2026-11-02"
        threat_name = "Windows.Trojan.CloudHaze"
        reference_sample = "1a7f0e2e962a6e6c80b08e77d88dfa50ec8ce2d1f1efd4dd26d3fb14b94d4399"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $seq1 = { 46 8A 2C 3F 45 31 F6 89 E8 44 00 E8 41 0F 98 C6 49 FF C6 48 89 D9 4C 89 F2 }
        $seq2 = { 4C 8B 3C 5F 4C 8B 64 5F 08 48 8B 74 5F 10 4C 8B 74 5F 18 48 8B 44 5F 20 48 89 44 24 78 48 8B 6C 5F 28 }
        $seq3 = { 48 81 C7 B0 14 00 00 B9 90 00 00 00 31 C0 F3 AB 48 81 C6 40 02 00 00 }
        $seq4 = { 48 8B 44 24 60 48 89 44 24 40 48 8B 44 24 70 48 89 44 24 38 48 89 7C 24 28 48 89 8C 24 B8 01 00 00 48 89 4C 24 20 }
        $seq5 = { 48 89 85 68 07 00 00 48 8B 81 78 02 00 00 48 89 85 80 07 00 00 48 8B 81 80 02 00 00 48 89 85 88 07 00 00 48 8B 81 90 02 00 00 48 89 85 90 07 00 00 48 8B 81 98 02 00 00 48 89 85 98 07 00 00 48 8B 81 B0 04 00 00 48 89 85 A0 07 00 00 }
        $str6 = "--check--check-gui" ascii fullword
    condition:
        3 of them
}

