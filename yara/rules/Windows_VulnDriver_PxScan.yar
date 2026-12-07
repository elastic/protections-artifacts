rule Windows_VulnDriver_PxScan_ef104a5e {
    meta:
        author = "Elastic Security"
        id = "ef104a5e-d93f-41bf-906e-1679e4b20bdb"
        fingerprint = "922516fe05dcf951a1ed6277c3ff5675c60a28bfc6f6f975f7f04866c816a1ae"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Prevx, Version: <= 3.0.5.220"
        threat_name = "Windows.VulnDriver.PxScan"
        reference_sample = "b854c4c2c860b8cf00808ba07b9ebbfff66d483b8a2aa15a94211e57b84ee1f2"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 50 72 65 76 78 }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 70 00 78 00 73 00 63 00 61 00 6E 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x02][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x03-\x03][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x04][\x00-\x00]|[\x00-\x00][\x00-\x00][\x03-\x03][\x00-\x00][\x00-\xdb][\x00-\x00][\x05-\x05][\x00-\x00]|[\x00-\x00][\x00-\x00][\x03-\x03][\x00-\x00][\xdc-\xdc][\x00-\x00][\x05-\x05][\x00-\x00])/
        $str1 = "pxscan.pdb"
        $str2 = "Prevx 3.0" wide
        $str3 = "Prevx Scanner" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2 and $str3
}

