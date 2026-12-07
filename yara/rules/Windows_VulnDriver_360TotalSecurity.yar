rule Windows_VulnDriver_360TotalSecurity_eb97a62a {
    meta:
        author = "Elastic Security"
        id = "eb97a62a-6a29-4103-b59e-706b8e124dcf"
        fingerprint = "26d4e96485ea0619225b83ac2e6f71c5cb44716901e6995985780cfe3d453481"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Microsoft Windows Hardware Compatibility Publisher, Version: <= 2.1.0.1463"
        threat_name = "Windows.VulnDriver.360TotalSecurity"
        reference_sample = "08b9b779132fe1de4eaa653005cb448c7efec4dae1acb036ad8ead0083f47880"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 4D 69 63 72 6F 73 6F 66 74 20 57 69 6E 64 6F 77 73 20 48 61 72 64 77 61 72 65 20 43 6F 6D 70 61 74 69 62 69 6C 69 74 79 20 50 75 62 6C 69 73 68 65 72 }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 33 00 36 00 30 00 42 00 6F 00 78 00 36 00 34 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x02-\x02][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x01-\x01][\x00-\x00][\x02-\x02][\x00-\x00]([\x00-\xff][\x00-\x00]|[\x00-\xff][\x01-\x04]|[\x00-\xb6][\x05-\x05])[\x00-\x00][\x00-\x00]|[\x01-\x01][\x00-\x00][\x02-\x02][\x00-\x00][\xb7-\xb7][\x05-\x05][\x00-\x00][\x00-\x00])/
        $str1 = "360Box64.pdb"
        $str2 = "360Box64" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2
}

rule Windows_VulnDriver_360TotalSecurity_7c583db4 {
    meta:
        author = "Elastic Security"
        id = "7c583db4-3ec3-4f43-83c8-91baa657a1e9"
        fingerprint = "38d8aac4614db9544efd3ec0c0e87f1657c69ba4a4aba1f3b8e5962196d9748d"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Microsoft Windows Hardware Compatibility Publisher, Version: <= 6.9.1.2719"
        threat_name = "Windows.VulnDriver.360TotalSecurity"
        reference_sample = "1c738be5e36be196c23c0d092ed1dd2e81b00158475e0f361105e0cdc9726d0c"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 4D 69 63 72 6F 73 6F 66 74 20 57 69 6E 64 6F 77 73 20 48 61 72 64 77 61 72 65 20 43 6F 6D 70 61 74 69 62 69 6C 69 74 79 20 50 75 62 6C 69 73 68 65 72 }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 33 00 36 00 30 00 46 00 73 00 46 00 6C 00 74 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x05][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x08][\x00-\x00][\x06-\x06][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x09-\x09][\x00-\x00][\x06-\x06][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00]|[\x09-\x09][\x00-\x00][\x06-\x06][\x00-\x00]([\x00-\xff][\x00-\x00]|[\x00-\xff][\x01-\x09]|[\x00-\x9e][\x0a-\x0a])[\x01-\x01][\x00-\x00]|[\x09-\x09][\x00-\x00][\x06-\x06][\x00-\x00][\x9f-\x9f][\x0a-\x0a][\x01-\x01][\x00-\x00])/
        $str1 = "360FsFlt.pdb"
        $str2 = "360 Total Security" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2
}

