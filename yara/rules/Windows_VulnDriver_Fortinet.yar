rule Windows_VulnDriver_Fortinet_5f8fe070 {
    meta:
        author = "Elastic Security"
        id = "5f8fe070-4ecd-4f03-a55a-a24a6940391e"
        fingerprint = "8d040d3ad3932c549c1a19d29c97b88b71d4b4fa27dccec1937156a3d6225fcf"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Fortinet, Inc., Version: <= 2025.4.30.0"
        threat_name = "Windows.VulnDriver.Fortinet"
        reference_sample = "6f131b58dfe47cb7fc721f1023e55242a6f2043fa337467338844fdf338f010f"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 46 6F 72 74 69 6E 65 74 2C 20 49 6E 63 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 46 00 6F 00 72 00 74 00 69 00 6D 00 6F 00 6E 00 33 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff]([\x00-\xff][\x00-\x00]|[\x00-\xff][\x01-\x06]|[\x00-\xe8][\x07-\x07])[\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x03][\x00-\x00][\xe9-\xe9][\x07-\x07][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x04-\x04][\x00-\x00][\xe9-\xe9][\x07-\x07][\x00-\xff][\x00-\xff][\x00-\x1d][\x00-\x00]|[\x04-\x04][\x00-\x00][\xe9-\xe9][\x07-\x07][\x00-\x00][\x00-\x00][\x1e-\x1e][\x00-\x00])/
        $str1 = "Fortimon3.pdb"
        $str2 = "Fortinet FortiClient" wide
        $str3 = "FortiClient File System Filter Driver" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2 and $str3
}

