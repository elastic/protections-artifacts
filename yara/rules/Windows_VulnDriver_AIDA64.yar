rule Windows_VulnDriver_AIDA64_9ea4f9f2 {
    meta:
        author = "Elastic Security"
        id = "9ea4f9f2-f9b9-49cd-837d-f05740b754ac"
        fingerprint = "d83240610fee1a5bd24466c8a8103acf2b0111c1723fb4a149ee2c52d6c363bf"
        creation_date = "2026-04-02"
        last_modified = "2026-06-25"
        description = "Subject: LAVALYS"
        threat_name = "Windows.VulnDriver.AIDA64"
        reference_sample = "065a34b786b0ccf6f88c136408943c3d2bd3da14357ee1e55e81e05d67a4c9bc"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 4C 41 56 41 4C 59 53 }
        $str1 = "LLKD.pdb"
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $str1
}

rule Windows_VulnDriver_AIDA64_85f0aea6 {
    meta:
        author = "Elastic Security"
        id = "85f0aea6-4709-4d70-b1a5-c7844ecf8bf4"
        fingerprint = "da7a8c318cf06eab653e89e794f0eabdd95b30f5b103e6c0f15bec343cde0885"
        creation_date = "2026-07-22"
        last_modified = "2026-08-11"
        description = "Subject: FinalWire"
        threat_name = "Windows.VulnDriver.AIDA64"
        reference_sample = "7790ab2136def33afc6c86d64da81c2e1bc25d34e33282c987961cdaa87e4330"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 46 69 6E 61 6C 57 69 72 65 }
        $str1 = "e:\\work\\visualc\\llkd\\driver.nt\\amd64\\LLKD.pdb"
        $str2 = "\\DosDevices\\AIDA64Driver" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $str1 and $str2
}

rule Windows_VulnDriver_AIDA64_d51bc10f {
    meta:
        author = "Elastic Security"
        id = "d51bc10f-e6a4-40e8-9e7c-14b0786ac9aa"
        fingerprint = "3a933daacd2efccf8607bf694e2d59df041d01c2f2206b7bd3cc5b80c6c4a4e0"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: FinalWire"
        threat_name = "Windows.VulnDriver.AIDA64"
        reference_sample = "33bc9a17a0909e32a3ae7e6f089b7f050591dd6f3f7a8172575606bec01889ef"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 46 69 6E 61 6C 57 69 72 65 }
        $str1 = "LLKD.pdb"
        $seq1 = { 41 C7 44 24 30 3E 00 00 C0 E9 43 28 00 00 C7 42 30 0D 00 00 C0 E9 37 28 00 00 44 3B EB 74 32 8B 0E E8 6E F3 FF FF 3B C3 74 0E 41 C7 44 24 30 0D 00 00 C0 E9 19 28 00 00 0F B7 16 EC 0F B6 C8 89 4E 04 4D 89 6C 24 38 41 89 5C 24 30 E9 00 28 00 00 }
        $seq2 = { 48 89 5C 24 08 57 48 83 EC 30 48 8B F9 48 8D 15 28 07 00 00 48 8D 4C 24 20 FF 15 6D 09 00 00 48 8D 1D 1E 1A 00 00 48 83 7B F8 00 74 17 48 8B 0B BA 04 00 00 00 FF 15 81 09 00 00 48 83 63 F8 00 48 83 23 00 }
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $str1 and $seq1 and $seq2
}

