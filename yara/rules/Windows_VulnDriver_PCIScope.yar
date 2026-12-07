rule Windows_VulnDriver_PCIScope_2f10dacb {
    meta:
        author = "Elastic Security"
        id = "2f10dacb-29aa-4bf2-a8ff-2310ea31ca92"
        fingerprint = "b2ee29b0664e8597b6975977cd3edf6fbeb81116dd03a178a2b163d55e3b8dbb"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: APSoft e. K., Version: <= 4.0.32.0"
        threat_name = "Windows.VulnDriver.PCIScope"
        reference_sample = "34cdbf48f5a51ca9553c14f007aaa1b67c24e1334d8cb29e80f07c80c5dc07e7"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 41 50 53 6F 66 74 20 65 2E 20 4B 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 50 00 53 00 4B 00 44 00 36 00 34 00 2E 00 53 00 59 00 53 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x03][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x04-\x04][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x1f][\x00-\x00]|[\x00-\x00][\x00-\x00][\x04-\x04][\x00-\x00][\x00-\x00][\x00-\x00][\x20-\x20][\x00-\x00])/
        $str1 = "PSKD64.pdb"
        $str2 = "\\Device\\MOBRIDG"
        $str3 = "\\Device\\PSKD64"
        $str4 = "\\DosDevices\\PSKD64"
        $str5 = "_except_handler3"
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2 and $str3 and $str4 and $str5
}

rule Windows_VulnDriver_PCIScope_7c07f6db {
    meta:
        author = "Elastic Security"
        id = "7c07f6db-2e91-4936-8c8e-e35ade2dab90"
        fingerprint = "489c992070e6c2a4e302b94f0610490b10442e8a57e41272b96c108193613297"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Name: PSKD64.SYS, Version: <= 4.0.32.0"
        threat_name = "Windows.VulnDriver.PCIScope"
        reference_sample = "c8f0bbec0ef8bcab26675ed671dac50a4dff547d2c62963e1baeb1fe88b53a9f"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 50 00 53 00 4B 00 44 00 36 00 34 00 2E 00 53 00 59 00 53 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x03][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x04-\x04][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x1f][\x00-\x00]|[\x00-\x00][\x00-\x00][\x04-\x04][\x00-\x00][\x00-\x00][\x00-\x00][\x20-\x20][\x00-\x00])/
        $str1 = "PSKD64.pdb"
        $str2 = "\\Device\\MOBRIDG"
        $str3 = "\\Device\\PSKD64"
        $str4 = "\\DosDevices\\PSKD64"
        $str5 = "_except_handler3"
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $original_file_name and $version and $str1 and $str2 and $str3 and $str4 and $str5
}

