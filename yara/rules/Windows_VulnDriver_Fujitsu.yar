rule Windows_VulnDriver_Fujitsu_aadfba70 {
    meta:
        author = "Elastic Security"
        id = "aadfba70-43f0-4c07-a1be-fb5a0900675d"
        fingerprint = "f47aaee6c58be96724c00ef49cad8e43a4ea44c07bd29442d644421901afb64d"
        creation_date = "2026-05-22"
        last_modified = "2026-07-13"
        description = "Subject: FUJITSU LIMITED , Version: <= 2.0.0.0"
        threat_name = "Windows.VulnDriver.Fujitsu"
        reference_sample = "04a85e359525d662338cae86c1e59b1d7aa9bd12b920e8067503723dc1e03162"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 46 55 4A 49 54 53 55 20 4C 49 4D 49 54 45 44 20 }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 41 00 44 00 56 00 36 00 34 00 44 00 52 00 56 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x02-\x02][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00])/
        $str1 = "ADV64DRV.pdb"
        $str2 = "MicrosoftR WindowsR Operating System" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2
}

rule Windows_VulnDriver_Fujitsu_12b515fc {
    meta:
        author = "Elastic Security"
        id = "12b515fc-7b47-4c6d-bef6-65b9d2876a08"
        fingerprint = "5ddc5208088596c72f24067cc267e0c16ffd5f808a4674af63ff83d799795808"
        creation_date = "2026-05-22"
        last_modified = "2026-07-13"
        description = "Subject: FUJITSU LIMITED, Version: <= 1.0.0.0"
        threat_name = "Windows.VulnDriver.Fujitsu"
        reference_sample = "30ee861d6d34db31ed57273fe1b3e08c30260c46fbca2cc00725d08ffd1013f6"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 46 55 4A 49 54 53 55 20 4C 49 4D 49 54 45 44 }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 66 00 6A 00 66 00 77 00 75 00 70 00 67 00 64 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00])/
        $str1 = "fjfwupgd-x64.pdb"
        $str2 = "Fujitsu Firmware Update Tool Driver" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2
}

rule Windows_VulnDriver_Fujitsu_86b3fa91 {
    meta:
        author = "Elastic Security"
        id = "86b3fa91-90f0-4b63-9293-a6137d490122"
        fingerprint = "feaaf7d6487c058cc970eb34614d845a78a3d2404b1d395bb24a6fe5a2f7525b"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: FUJITSU CLIENT COMPUTING LIMITED, Version: <= 2.3.40.0"
        threat_name = "Windows.VulnDriver.Fujitsu"
        reference_sample = "1955a346d1e414f354c69fe86a846450403d456739f8adeef17281056f8b71da"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 46 55 4A 49 54 53 55 20 43 4C 49 45 4E 54 20 43 4F 4D 50 55 54 49 4E 47 20 4C 49 4D 49 54 45 44 }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 66 00 62 00 69 00 6F 00 73 00 64 00 72 00 76 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x02][\x00-\x00][\x02-\x02][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x03-\x03][\x00-\x00][\x02-\x02][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x27][\x00-\x00]|[\x03-\x03][\x00-\x00][\x02-\x02][\x00-\x00][\x00-\x00][\x00-\x00][\x28-\x28][\x00-\x00])/
        $str1 = "fbiosdrv.pdb"
        $str2 = "Fujitsu BIOS Driver" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2
}

rule Windows_VulnDriver_Fujitsu_9a731eeb {
    meta:
        author = "Elastic Security"
        id = "9a731eeb-3603-498a-857b-93d223d866b2"
        fingerprint = "69ce6916dca0cf3efff58045d5038584ab031b71ee4d168ce42c5a3e304bef93"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: FUJITSU LIMITED, Version: <= 1.2.1.0"
        threat_name = "Windows.VulnDriver.Fujitsu"
        reference_sample = "23a99ab2bd0ad069a088a2b256bf45ff96082e33ed2580ae06eeca06c053bec8"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 46 55 4A 49 54 53 55 20 4C 49 4D 49 54 45 44 }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 66 00 62 00 69 00 6F 00 73 00 64 00 72 00 76 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x01][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x02-\x02][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00]|[\x02-\x02][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\x00][\x00-\x00][\x01-\x01][\x00-\x00])/
        $str1 = "fbiosdrv.pdb"
        $str2 = "Fujitsu BIOS Driver" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2
}

rule Windows_VulnDriver_Fujitsu_60ea40d3 {
    meta:
        author = "Elastic Security"
        id = "60ea40d3-509f-451c-b9f2-7150197e6218"
        fingerprint = "5bb7da90dc4b8e4b972bd8ef106465a9a219a443643f308a169f4cdcc5b1d621"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: FUJITSU LIMITED, Version: <= 1.2.2.0"
        threat_name = "Windows.VulnDriver.Fujitsu"
        reference_sample = "23b2615f9417d6545ad595492a4423f1330bbc7cde32a95a219b63b4c28ea8de"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 46 55 4A 49 54 53 55 20 4C 49 4D 49 54 45 44 }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 66 00 62 00 69 00 6F 00 73 00 64 00 72 00 76 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x01][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x02-\x02][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x01][\x00-\x00]|[\x02-\x02][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\x00][\x00-\x00][\x02-\x02][\x00-\x00])/
        $str1 = "fbiosdrv.pdb"
        $str2 = "Fujitsu BIOS Driver" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2
}

rule Windows_VulnDriver_Fujitsu_617a77e3 {
    meta:
        author = "Elastic Security"
        id = "617a77e3-8557-465e-8629-49adf0a78c36"
        fingerprint = "7faa16f837807b1353c2471fc9e8f3608c29eed7fc3f873dd096c05d3fecfc72"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: FUJITSU CLIENT COMPUTING LIMITED, Version: <= 2.2.32.0"
        threat_name = "Windows.VulnDriver.Fujitsu"
        reference_sample = "5c4772d82a13d4169df33c35d411d8c62ea4ee4ee52e7d5508d81844421ad06b"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 46 55 4A 49 54 53 55 20 43 4C 49 45 4E 54 20 43 4F 4D 50 55 54 49 4E 47 20 4C 49 4D 49 54 45 44 }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 66 00 62 00 69 00 6F 00 73 00 64 00 72 00 76 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x01][\x00-\x00][\x02-\x02][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x02-\x02][\x00-\x00][\x02-\x02][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x1f][\x00-\x00]|[\x02-\x02][\x00-\x00][\x02-\x02][\x00-\x00][\x00-\x00][\x00-\x00][\x20-\x20][\x00-\x00])/
        $str1 = "fbiosdrv.pdb"
        $str2 = "Fujitsu BIOS Driver" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2
}

rule Windows_VulnDriver_Fujitsu_88e3a257 {
    meta:
        author = "Elastic Security"
        id = "88e3a257-c3f6-40af-b699-8b9b4ab428f6"
        fingerprint = "7143e762a7c60f18662a52bdc091314d5cb54fa2117ed7ec0be82e75ae8c9403"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: FUJITSU CLIENT COMPUTING LIMITED, Version: <= 2.4.0.0"
        threat_name = "Windows.VulnDriver.Fujitsu"
        reference_sample = "6e06493619cf1358bd2c5aafd375e78bba233b835e9d9ef21eafee30c23a62d9"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 46 55 4A 49 54 53 55 20 43 4C 49 45 4E 54 20 43 4F 4D 50 55 54 49 4E 47 20 4C 49 4D 49 54 45 44 }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 66 00 62 00 69 00 6F 00 73 00 64 00 72 00 76 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x03][\x00-\x00][\x02-\x02][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x04-\x04][\x00-\x00][\x02-\x02][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00])/
        $str1 = "fbiosdrv.pdb"
        $str2 = "Fujitsu BIOS Driver" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2
}

