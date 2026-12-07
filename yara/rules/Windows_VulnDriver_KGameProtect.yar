rule Windows_VulnDriver_KGameProtect_2dc007f4 {
    meta:
        author = "Elastic Security"
        id = "2dc007f4-25de-44be-a01c-edbe8dec1e99"
        fingerprint = "4bbf24b57dd9d45b781364dd2c0724522dc995d0a7c0f237b63f0f745672fb39"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Microsoft Windows Hardware Compatibility Publisher, Version: <= 2.7.1.7"
        threat_name = "Windows.VulnDriver.KGameProtect"
        reference_sample = "6c1d596d18213e24f0c88d58ea7f3ca24114eded806b6198a8abc701251126ee"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 4D 69 63 72 6F 73 6F 66 74 20 57 69 6E 64 6F 77 73 20 48 61 72 64 77 61 72 65 20 43 6F 6D 70 61 74 69 62 69 6C 69 74 79 20 50 75 62 6C 69 73 68 65 72 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x06][\x00-\x00][\x02-\x02][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x07-\x07][\x00-\x00][\x02-\x02][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00]|[\x07-\x07][\x00-\x00][\x02-\x02][\x00-\x00][\x00-\x06][\x00-\x00][\x01-\x01][\x00-\x00]|[\x07-\x07][\x00-\x00][\x02-\x02][\x00-\x00][\x07-\x07][\x00-\x00][\x01-\x01][\x00-\x00])/
        $str1 = "kgameprotect.pdb"
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $version and $str1
}

