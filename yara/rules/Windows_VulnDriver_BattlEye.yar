rule Windows_VulnDriver_BattlEye_8378b1d6 {
    meta:
        author = "Elastic Security"
        id = "8378b1d6-4085-4fd4-91ff-f7ac95c2d958"
        fingerprint = "b24caa3d6e7d367f35d628c5bf1fbeea8a8e8bac6b9289dae60eb63b51530c18"
        creation_date = "2026-07-25"
        last_modified = "2026-08-11"
        description = "Subject: BattlEye Innovations e.K."
        threat_name = "Windows.VulnDriver.BattlEye"
        reference_sample = "2b120de80a5462f8395cfb7153c86dfd44f29f0776ea156ec4a34fa64e5c4797"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 42 61 74 74 6C 45 79 65 20 49 6E 6E 6F 76 61 74 69 6F 6E 73 20 65 2E 4B 2E }
        $serial = { 06 03 23 C3 20 4D F4 50 1E A1 5B 73 39 0D D8 56 }
        $seq1 = { 44 89 0C 24 41 81 F9 90 65 00 00 7D 1B 33 C9 0F 01 D0 48 C1 E2 20 48 0B D0 48 8B C2 48 C1 EA 20 0F 01 D1 41 FF C1 EB D8 49 8B 0A 49 2B C8 48 B8 0B D7 A3 70 3D 0A D7 A3 48 F7 E9 48 03 D1 48 C1 FA 06 48 8B C2 48 C1 E8 3F 48 03 C2 EB 02 }
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $serial and $seq1
}

rule Windows_VulnDriver_BattlEye_10fdbac7 {
    meta:
        author = "Elastic Security"
        id = "10fdbac7-f981-463b-80b7-49503a10e9c8"
        fingerprint = "4424480ec0507784d6fc1e437f9cd071e3432b9ef3c3ff6a3fd12991e23eb74f"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: BattlEye Innovations e.K."
        threat_name = "Windows.VulnDriver.BattlEye"
        reference_sample = "2b120de80a5462f8395cfb7153c86dfd44f29f0776ea156ec4a34fa64e5c4797"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 42 61 74 74 6C 45 79 65 20 49 6E 6E 6F 76 61 74 69 6F 6E 73 20 65 2E 4B 2E }
        $seq1 = { 40 48 1D 17 DE 48 1B BC EB 48 57 3D 35 49 62 46 B2 49 03 0D CC 49 38 C6 97 4B 58 6E B2 4B 61 2A E9 4B 84 84 F1 4B 8A 86 27 4C 2A 05 37 4C B0 4D D9 4C FB 46 31 4F E2 F9 BC 4F D7 C5 59 4F 0D 9F 79 4E 5E 14 37 4D 1C 96 18 4D 44 0E 26 50 A7 89 D3 4E 4B EB 8C 51 D9 18 8C 50 07 98 49 51 97 CA 95 52 A1 73 C5 52 90 48 55 52 43 75 18 52 44 7C F2 51 05 75 66 52 90 48 55 52 61 67 8E 50 F2 18 E0 51 B9 1B 70 50 18 1B 02 53 38 86 18 54 C6 C4 E8 53 82 C5 EE 54 A9 18 49 54 53 59 27 56 1E 08 77 54 A9 18 49 54 5A 6F 46 54 59 1E 40 54 F8 D6 14 56 55 6E }
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $seq1
}

