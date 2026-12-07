rule Windows_VulnDriver_Jungo_85d513ad {
    meta:
        author = "Elastic Security"
        id = "85d513ad-240a-43db-9057-4c0cdd9f77b0"
        fingerprint = "6bd2154c94180f113943edcf7c97193179df4a0186abb2e6b9be8099079d739a"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Jungo Connectivity, Version: <= 12.6.0.0"
        threat_name = "Windows.VulnDriver.Jungo"
        reference_sample = "072f16148483afeeb0c37c745421df83f26d8359da95dc1219a700742cf010f7"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 53 6D 69 74 68 73 20 4D 65 64 69 63 61 6C }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 77 00 69 00 6E 00 64 00 72 00 76 00 72 00 31 00 32 00 36 00 30 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x0b][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x05][\x00-\x00][\x0c-\x0c][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x06-\x06][\x00-\x00][\x0c-\x0c][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00])/
        $str1 = "windrvr1260.pdb"
        $str2 = "IOCTL_WD_DEBUG_DUMP"
        $str3 = "WinDriver Device Driver (x64)" wide
        $str4 = "WinDriver Device Driver 12.6.0" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2 and $str3 and $str4
}

rule Windows_VulnDriver_Jungo_f044db58 {
    meta:
        author = "Elastic Security"
        id = "f044db58-cd89-4485-8b15-7b0b7b18727f"
        fingerprint = "0b936134dcf0da1f5cb86dc8c84704064fbf96545c759e601e36f94f91911e64"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Jungo Connectivity Ltd., Version: <= 12.6.0.0"
        threat_name = "Windows.VulnDriver.Jungo"
        reference_sample = "7203e3a3621f52785840e79da262d03b2ad179a406f448ad83bbbbd32ba64dd0"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 4A 75 6E 67 6F 20 43 6F 6E 6E 65 63 74 69 76 69 74 79 20 4C 74 64 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 77 00 69 00 6E 00 64 00 72 00 76 00 72 00 31 00 32 00 36 00 30 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x0b][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x05][\x00-\x00][\x0c-\x0c][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x06-\x06][\x00-\x00][\x0c-\x0c][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00])/
        $str1 = "windrvr1260.pdb"
        $str2 = "IOCTL_WD_DEBUG_DUMP"
        $str3 = "WinDriver Device Driver (x64)" wide
        $str4 = "WinDriver Device Driver 12.6.0" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2 and $str3 and $str4
}

rule Windows_VulnDriver_Jungo_5f0e1006 {
    meta:
        author = "Elastic Security"
        id = "5f0e1006-e6a6-417d-b485-a75ba72e24fa"
        fingerprint = "d8650d789cdae096638aa26fea6a68263fcb7da56981cba8cbc1226c03edaf33"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Jungo Connectivity Ltd., Version: <= 12.8.1.0"
        threat_name = "Windows.VulnDriver.Jungo"
        reference_sample = "fb007d649728eace633ce12eb4287cc3ecf47fbfe1f9a875a7e8e992fa36b972"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 4A 75 6E 67 6F 20 43 6F 6E 6E 65 63 74 69 76 69 74 79 20 4C 74 64 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 77 00 69 00 6E 00 64 00 72 00 76 00 72 00 31 00 32 00 38 00 31 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x0b][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x07][\x00-\x00][\x0c-\x0c][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x08-\x08][\x00-\x00][\x0c-\x0c][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00]|[\x08-\x08][\x00-\x00][\x0c-\x0c][\x00-\x00][\x00-\x00][\x00-\x00][\x01-\x01][\x00-\x00])/
        $str1 = "windrvr1281.pdb"
        $str2 = "WinDriver Device Driver (x64)" wide
        $str3 = "WinDriver Device Driver 12.8.1" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2 and $str3
}

rule Windows_VulnDriver_Jungo_51b63634 {
    meta:
        author = "Elastic Security"
        id = "51b63634-78df-4524-8799-ecd0ee4d43d0"
        fingerprint = "2c25c340d2c6d2c29858b1162bc62d9eb305db8322f3d37015be749fa7b6aecc"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Jungo Connectivity Ltd., Version: <= 14.1.1.0"
        threat_name = "Windows.VulnDriver.Jungo"
        reference_sample = "2421533941c9dab234239feb9f2a72ed13b21f3f9da9829dffe232282b1bc4b6"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 4A 75 6E 67 6F 20 43 6F 6E 6E 65 63 74 69 76 69 74 79 20 4C 74 64 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 77 00 69 00 6E 00 64 00 72 00 76 00 72 00 31 00 34 00 31 00 31 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x0d][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x0e-\x0e][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x01-\x01][\x00-\x00][\x0e-\x0e][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00]|[\x01-\x01][\x00-\x00][\x0e-\x0e][\x00-\x00][\x00-\x00][\x00-\x00][\x01-\x01][\x00-\x00])/
        $str1 = "windrvr1411.pdb"
        $str2 = "WinDriver Device Driver (x64)" wide
        $str3 = "WinDriver Device Driver 14.1.1" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2 and $str3
}

rule Windows_VulnDriver_Jungo_48f6b75a {
    meta:
        author = "Elastic Security"
        id = "48f6b75a-ef3e-4c94-a75b-75184c753043"
        fingerprint = "c24be593240f431b343c0f6c774651e328e86dbacc09b45a3a58b73c965dc6e1"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Jungo Connectivity Ltd., Version: <= 12.8.0.0"
        threat_name = "Windows.VulnDriver.Jungo"
        reference_sample = "b8d8f642ef62d2781e2dc4d1f797c66599961b43e469d30b6ce1dce718cc5808"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 4A 75 6E 67 6F 20 43 6F 6E 6E 65 63 74 69 76 69 74 79 20 4C 74 64 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 77 00 69 00 6E 00 64 00 72 00 76 00 72 00 31 00 32 00 38 00 30 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x0b][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x07][\x00-\x00][\x0c-\x0c][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x08-\x08][\x00-\x00][\x0c-\x0c][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00])/
        $str1 = "windrvr1280.pdb"
        $str2 = "WinDriver Device Driver (x64)" wide
        $str3 = "WinDriver Device Driver 12.8.0" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2 and $str3
}

rule Windows_VulnDriver_Jungo_b68bc860 {
    meta:
        author = "Elastic Security"
        id = "b68bc860-6972-4d88-8323-a3bef27879aa"
        fingerprint = "9eeb3d96934856d5e4843566d51b15cf1ebdfef15e9d0f1a907e0075020618f4"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Jungo Connectivity Ltd., Version: <= 12.5.1.0"
        threat_name = "Windows.VulnDriver.Jungo"
        reference_sample = "d217dbb7738ae0a9b8c054d553c94d9d3de9e08d5e98b007c041f4efe766d241"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 4A 75 6E 67 6F 20 43 6F 6E 6E 65 63 74 69 76 69 74 79 20 4C 74 64 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 77 00 69 00 6E 00 64 00 72 00 76 00 72 00 31 00 32 00 35 00 31 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x0b][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x04][\x00-\x00][\x0c-\x0c][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x05-\x05][\x00-\x00][\x0c-\x0c][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00]|[\x05-\x05][\x00-\x00][\x0c-\x0c][\x00-\x00][\x00-\x00][\x00-\x00][\x01-\x01][\x00-\x00])/
        $str1 = "windrvr1251.pdb"
        $str2 = "IOCTL_WD_DEBUG_DUMP"
        $str3 = "WinDriver Device Driver (x64)" wide
        $str4 = "WinDriver Device Driver 12.5.1" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2 and $str3 and $str4
}

