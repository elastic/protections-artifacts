rule Windows_VulnDriver_Mbamchameleon_c1c7b973 {
    meta:
        author = "Elastic Security"
        id = "c1c7b973-b8d8-4d7f-b367-3f0e5935aa47"
        fingerprint = "36c3ae176cb2b7994407b73e11638d6657de5af8820f2c9ab530cf483940dfab"
        creation_date = "2026-05-22"
        last_modified = "2026-07-20"
        description = "Subject: Malwarebytes Corporation, Version: <= 3.0.0.155"
        threat_name = "Windows.VulnDriver.Mbamchameleon"
        reference_sample = "0025d232ed0ff9a572f8004094cfe21f62070db832398345425554334e036da6"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 4D 61 6C 77 61 72 65 62 79 74 65 73 20 43 6F 72 70 6F 72 61 74 69 6F 6E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 6D 00 62 00 61 00 6D 00 63 00 68 00 61 00 6D 00 65 00 6C 00 65 00 6F 00 6E 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x02][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x03-\x03][\x00-\x00][\x00-\x9a][\x00-\x00][\x00-\x00][\x00-\x00]|[\x00-\x00][\x00-\x00][\x03-\x03][\x00-\x00][\x9b-\x9b][\x00-\x00][\x00-\x00][\x00-\x00])/
        $str1 = "MbamChameleon.pdb"
        $str2 = "Malwarebytes Chameleon" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2
}

rule Windows_VulnDriver_Mbamchameleon_e3d68fb2 {
    meta:
        author = "Elastic Security"
        id = "e3d68fb2-172b-4035-82b2-53a5056375df"
        fingerprint = "431158f33d5bfcc1f6e7dcf2518cdfede17a3ddcc85445efa14b3bd00b442082"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Microsoft Windows Hardware Compatibility Publisher, Version: <= 3.2.0.456"
        threat_name = "Windows.VulnDriver.Mbamchameleon"
        reference = "https://xusheng.dev/posts/byotc/main/"
        reference_sample = "d86b9b20788b6bff70a1a4c4111b2ea33b9ec705cc6b8fe869362fc3899820a3"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 4D 69 63 72 6F 73 6F 66 74 20 57 69 6E 64 6F 77 73 20 48 61 72 64 77 61 72 65 20 43 6F 6D 70 61 74 69 62 69 6C 69 74 79 20 50 75 62 6C 69 73 68 65 72 }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 6D 00 62 00 61 00 6D 00 63 00 68 00 61 00 6D 00 65 00 6C 00 65 00 6F 00 6E 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x02][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x01][\x00-\x00][\x03-\x03][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x02-\x02][\x00-\x00][\x03-\x03][\x00-\x00]([\x00-\xff][\x00-\x00]|[\x00-\xc7][\x01-\x01])[\x00-\x00][\x00-\x00]|[\x02-\x02][\x00-\x00][\x03-\x03][\x00-\x00][\xc8-\xc8][\x01-\x01][\x00-\x00][\x00-\x00])/
        $str1 = "MbamChameleon.pdb"
        $str2 = "Malwarebytes Chameleon" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2
}

