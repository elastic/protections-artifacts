rule Windows_VulnDriver_Quanta_3f37fb6d {
    meta:
        author = "Elastic Security"
        id = "3f37fb6d-ef48-4a42-8986-a70f40eb3294"
        fingerprint = "e8ca5602852e36ad4e41faacc29777e41190e4ebaa5ca835df550c45099f94f9"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: QUANTA COMPUTER INC., Version: <= 1.0.0.1"
        threat_name = "Windows.VulnDriver.Quanta"
        reference_sample = "29eff643548103a94873608d88be2ea0659556aa3288c591538d5f9a198de6f9"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 51 55 41 4E 54 41 20 43 4F 4D 50 55 54 45 52 20 49 4E 43 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 43 00 6F 00 6E 00 74 00 72 00 6F 00 6C 00 43 00 65 00 6E 00 74 00 65 00 72 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00]|[\x00-\x00][\x00-\x00][\x01-\x01][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\x00][\x00-\x00])/
        $str1 = "ControlCenter.pdb"
        $str2 = "Control Center Driver" wide
        $str3 = "ControlCenter.sys" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2 and $str3
}

