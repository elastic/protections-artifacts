rule Windows_VulnDriver_Atools2_9f173b60 {
    meta:
        author = "Elastic Security"
        id = "9f173b60-49b9-4191-9ba4-25f9f113a445"
        fingerprint = "169d8f715a082d5df65a342750afc3082940f4519d2de01664491da7aba52298"
        creation_date = "2026-05-22"
        last_modified = "2026-06-25"
        description = "Subject: Antiy Labs, Version: <= 2.0.25.709"
        threat_name = "Windows.VulnDriver.Atools2"
        reference_sample = "7026b3aeccd0c647614fb357a887b7c3963661d024355998dbbec363fd5f3854"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 41 6E 74 69 79 20 4C 61 62 73 }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 41 00 74 00 6F 00 6F 00 6C 00 73 00 32 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x02-\x02][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x18][\x00-\x00]|[\x00-\x00][\x00-\x00][\x02-\x02][\x00-\x00]([\x00-\xff][\x00-\x00]|[\x00-\xff][\x01-\x01]|[\x00-\xc4][\x02-\x02])[\x19-\x19][\x00-\x00]|[\x00-\x00][\x00-\x00][\x02-\x02][\x00-\x00][\xc5-\xc5][\x02-\x02][\x19-\x19][\x00-\x00])/
        $str1 = "Kernel Call Services" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1
}

rule Windows_VulnDriver_Atools2_98001a17 {
    meta:
        author = "Elastic Security"
        id = "98001a17-e24a-4566-8ddf-3369ebaf0a0b"
        fingerprint = "20a556aee42199baf79c2bb85b252f13f9f8b53f67262d3df1a48a4f15451082"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Antiy Labs, Version: <= 2.0.26.819"
        threat_name = "Windows.VulnDriver.Atools2"
        reference_sample = "f85af685660a28e3cd18e2c9ef6b1fbb440ae0c5934e625e8a055e1f158c3e56"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 41 6E 74 69 79 20 4C 61 62 73 }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 41 00 74 00 6F 00 6F 00 6C 00 73 00 32 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x02-\x02][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x19][\x00-\x00]|[\x00-\x00][\x00-\x00][\x02-\x02][\x00-\x00]([\x00-\xff][\x00-\x00]|[\x00-\xff][\x01-\x02]|[\x00-\x32][\x03-\x03])[\x1a-\x1a][\x00-\x00]|[\x00-\x00][\x00-\x00][\x02-\x02][\x00-\x00][\x33-\x33][\x03-\x03][\x1a-\x1a][\x00-\x00])/
        $str1 = "Kernel Call Services" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1
}

