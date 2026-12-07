rule Windows_VulnDriver_Libwasys_0b74345a {
    meta:
        author = "Elastic Security"
        id = "0b74345a-52be-4578-9bd1-83891ebc8309"
        fingerprint = "6b45e6c04981c78d303fc1349c72401beaa18c0ca75ab023f5bc7f9a91e0ade5"
        creation_date = "2026-07-26"
        last_modified = "2026-08-11"
        description = "Subject: OPSWAT, Inc., Version: <= 10.3.85.0"
        threat_name = "Windows.VulnDriver.Libwasys"
        reference_sample = "04fda396f42384d9295fe306336ee4a685a0c341debdc27ddf9169f0336b46a6"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 4F 50 53 57 41 54 2C 20 49 6E 63 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 6C 00 69 00 62 00 77 00 61 00 73 00 79 00 73 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x09][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x02][\x00-\x00][\x0a-\x0a][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x03-\x03][\x00-\x00][\x0a-\x0a][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x54][\x00-\x00]|[\x03-\x03][\x00-\x00][\x0a-\x0a][\x00-\x00][\x00-\x00][\x00-\x00][\x55-\x55][\x00-\x00])/
        $str1 = "LibWasys.pdb"
        $str2 = "OESIS V4 Kernel Driver" wide
        $str3 = "OESIS V4 Helper Driver (x64)" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2 and $str3
}

rule Windows_VulnDriver_Libwasys_3da7c366 {
    meta:
        author = "Elastic Security"
        id = "3da7c366-6bd6-48db-a163-c58de24bbd9e"
        fingerprint = "26ee91320b2af30ce68828e999c62dd6a7d53ed97a0a8513ce0d4b1c496c5d8f"
        creation_date = "2026-07-26"
        last_modified = "2026-08-11"
        description = "Name: libwasys.sys, Version: <= 10.3.26.2"
        threat_name = "Windows.VulnDriver.Libwasys"
        reference_sample = "6f91bd4935ec882b1278682530bc8ff47acec55a67f524038175afdd5ed8dec4"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 6C 00 69 00 62 00 77 00 61 00 73 00 79 00 73 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x09][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x02][\x00-\x00][\x0a-\x0a][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x03-\x03][\x00-\x00][\x0a-\x0a][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x19][\x00-\x00]|[\x03-\x03][\x00-\x00][\x0a-\x0a][\x00-\x00][\x00-\x01][\x00-\x00][\x1a-\x1a][\x00-\x00]|[\x03-\x03][\x00-\x00][\x0a-\x0a][\x00-\x00][\x02-\x02][\x00-\x00][\x1a-\x1a][\x00-\x00])/
        $str1 = "LibWasys.pdb"
        $str2 = "OESIS V4 Kernel Driver" wide
        $str3 = "OESIS V4 Helper Driver (x64)" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $original_file_name and $version and $str1 and $str2 and $str3
}

rule Windows_VulnDriver_Libwasys_cd6c9b68 {
    meta:
        author = "Elastic Security"
        id = "cd6c9b68-7d65-4281-a064-9f817e9ad8fb"
        fingerprint = "87fd0cd2a8c8265e56305c7d765d790b73dc5c33713dff7d5d293bee7e8d4025"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        threat_name = "Windows.VulnDriver.Libwasys"
        reference_sample = "0153d1dc1828ca5a685d0c39270246069bdfae3c16aea4a7575c2fbce3adddf7"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $dispatch = { 81 F8 00 E0 00 80 0F 84 [4] 41 81 F8 04 E0 00 80 0F 84 [4] 41 81 F8 08 E0 00 80 0F 84 [4] 41 81 F8 10 E0 00 80 74 ?? 41 81 F8 14 E0 00 80 74 ?? 41 81 F8 18 E0 00 80 74 ?? 41 81 F8 1C E0 00 80 74 ?? 41 81 F8 20 E0 00 80 0F 85 }
        $pdb = "libwasys.pdb"
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $dispatch and $pdb
}

rule Windows_VulnDriver_Libwasys_49c9a18f {
    meta:
        author = "Elastic Security"
        id = "49c9a18f-43ff-4094-b664-89289a046cb9"
        fingerprint = "ccc874b99accf4c9152d810e69dd801e9afa680303dafe3d7547513acd0050db"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        threat_name = "Windows.VulnDriver.Libwasys"
        reference_sample = "24a4dd32b633781c8c1193c9b445388ca7277799941a36ba9977b84382125e5c"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $dispatch = { 44 8B 41 18 41 81 E8 00 E0 22 00 74 ?? 41 83 E8 04 74 ?? 41 83 E8 04 74 ?? 41 83 E8 04 74 ?? 41 83 E8 04 74 ?? 41 83 F8 04 75 ?? }
        $sddl = "D:P(A;;GA;;;BU)(A;;GA;;;LS)(A;;GA;;;SY)" wide
        $pdb = "LibWasys.pdb" nocase
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and 2 of them
}

