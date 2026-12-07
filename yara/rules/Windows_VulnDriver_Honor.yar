rule Windows_VulnDriver_Honor_a30a845a {
    meta:
        author = "Elastic Security"
        id = "a30a845a-7ca3-48b8-8429-33453ac8d728"
        fingerprint = "b4fac93fcbe11fe9c098e1e68d41ee23d359aff30612ddbffd8fce4eb4ed1654"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Honor Device Co., Ltd., Version: <= 1.0.0.1"
        threat_name = "Windows.VulnDriver.Honor"
        reference_sample = "ebcb856723bd023c7ecb40fc71b3ff2ed3795fa08313f397569866167655dadf"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 48 6F 6E 6F 72 20 44 65 76 69 63 65 20 43 6F 2E 2C 20 4C 74 64 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 48 00 4E 00 4F 00 73 00 32 00 45 00 63 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00]|[\x00-\x00][\x00-\x00][\x01-\x01][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\x00][\x00-\x00])/
        $str1 = "HNOs2Ec10x64.pdb"
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1
}

