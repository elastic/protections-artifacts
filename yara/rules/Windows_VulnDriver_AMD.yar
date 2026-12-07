rule Windows_VulnDriver_AMD_f780a65b {
    meta:
        author = "Elastic Security"
        id = "f780a65b-6c29-472d-8757-d0e3b547ab06"
        fingerprint = "45a2ced25699dfdbc3a5eff44b5659719a47e41d47437bf13caeb4f769a41e79"
        creation_date = "2026-04-02"
        last_modified = "2026-06-25"
        description = "Subject: Advanced Micro Devices, Inc., Version: <= 4.2.0.0"
        threat_name = "Windows.VulnDriver.AMD"
        reference_sample = "070ff602cccaaef9e2b094e03983fd7f1bf0c0326612eb76593eabbf1bda9103"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 41 64 76 61 6E 63 65 64 20 4D 69 63 72 6F 20 44 65 76 69 63 65 73 2C 20 49 6E 63 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 41 00 4F 00 44 00 44 00 72 00 69 00 76 00 65 00 72 00 32 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x03][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x01][\x00-\x00][\x04-\x04][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x02-\x02][\x00-\x00][\x04-\x04][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00])/
        $str1 = "AODDriver2.pdb"
        $str2 = "AMD OverDrive Service Driver" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and $subject_name and $original_file_name and $version and $str1 and $str2
}

rule Windows_VulnDriver_AMD_2a24c7eb {
    meta:
        author = "Elastic Security"
        id = "2a24c7eb-060c-4080-93bd-b2cc20b3b1ec"
        fingerprint = "0aa5d7d8e12f5356e9f7e6794ad3dc16bb16f934aad4c331156f737b798067af"
        creation_date = "2026-04-02"
        last_modified = "2026-06-25"
        description = "Subject: Advanced Micro Devices Inc., Version: <= 1.0.0.0"
        threat_name = "Windows.VulnDriver.AMD"
        reference_sample = "0cf84400c09582ee2911a5b1582332c992d1cd29fcf811cb1dc00fcd61757db0"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 41 64 76 61 6E 63 65 64 20 4D 69 63 72 6F 20 44 65 76 69 63 65 73 20 49 6E 63 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 50 00 44 00 46 00 57 00 4B 00 52 00 4E 00 4C 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00])/
        $str1 = "USB-C Power Delivery Firmware Update Tool Kernel Driver" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1
}

rule Windows_VulnDriver_AMD_e4d6777c {
    meta:
        author = "Elastic Security"
        id = "e4d6777c-1861-42ec-a01d-088a6279acf9"
        fingerprint = "8a0e1046a815c99a8e7fb513e3d1b5ae8d99de34319d4e7ba591a3d255aafee0"
        creation_date = "2026-04-02"
        last_modified = "2026-06-25"
        description = "Subject: Advanced Micro Devices, Inc."
        threat_name = "Windows.VulnDriver.AMD"
        reference_sample = "478bcb750017cb6541f3dd0d08a47370f3c92eec998bc3825b5d8e08ee831b70"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 41 64 76 61 6E 63 65 64 20 4D 69 63 72 6F 20 44 65 76 69 63 65 73 2C 20 49 6E 63 2E }
        $str1 = "AODDriver.pdb"
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $str1
}

rule Windows_VulnDriver_AMD_a1044971 {
    meta:
        author = "Elastic Security"
        id = "a1044971-ad33-41bc-8bef-b9e6a3c5c631"
        fingerprint = "1160e799afb1acfeac59c70d29f7784162f603e965706be0f7041db10ce9b59e"
        creation_date = "2026-04-02"
        last_modified = "2026-06-25"
        description = "Subject: Advanced Micro Devices Inc., Version: <= 1.1.0.0"
        threat_name = "Windows.VulnDriver.AMD"
        reference_sample = "5df689a62003d26df4aefbaed41ec1205abbf3a2e18e1f1d51b97711e8fcdf00"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 41 64 76 61 6E 63 65 64 20 4D 69 63 72 6F 20 44 65 76 69 63 65 73 20 49 6E 63 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 50 00 44 00 46 00 57 00 4B 00 52 00 4E 00 4C 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x01-\x01][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00])/
        $str1 = "USB-C Power Delivery Firmware Update Utility Driver" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1
}

rule Windows_VulnDriver_AMD_56ed3bd0 {
    meta:
        author = "Elastic Security"
        id = "56ed3bd0-35ff-43d0-bf02-1d020cfdf91e"
        fingerprint = "170345fcf9f34d7430cbbcabb453e28c576acd530d46122251bfb6a7d694d048"
        creation_date = "2026-07-22"
        last_modified = "2026-08-11"
        description = "Subject: Advanced Micro Devices Inc., Version: <= 1.1.3.0"
        threat_name = "Windows.VulnDriver.AMD"
        reference_sample = "177227f68cc28ee7726381b95f7d2215da35be3750157ebcb7e113201059026c"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 41 64 76 61 6E 63 65 64 20 4D 69 63 72 6F 20 44 65 76 69 63 65 73 20 49 6E 63 2E }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x01-\x01][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x02][\x00-\x00]|[\x01-\x01][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\x00][\x00-\x00][\x03-\x03][\x00-\x00])/
        $str1 = "BiosToolCommonDriver.pdb"
        $str2 = "AMD Field Fusing" wide
        $str3 = "the AMD driver to access CPU registers" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $version and $str1 and $str2 and $str3
}

rule Windows_VulnDriver_AMD_265d91dc {
    meta:
        author = "Elastic Security"
        id = "265d91dc-fa3d-4754-ab22-3dcf6faada9b"
        fingerprint = "9bdd46776432e21d44f27ffb1249676d9fbab31f480a0737abfd61da816da1c2"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Advanced Micro Devices, Inc., Version: <= 9.0.0.4"
        threat_name = "Windows.VulnDriver.AMD"
        reference_sample = "1c188041dc8e425a1fff057a3f1433ea306085483337aafeaf24980eb6fc0ac9"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 41 64 76 61 6E 63 65 64 20 4D 69 63 72 6F 20 44 65 76 69 63 65 73 2C 20 49 6E 63 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 61 00 74 00 69 00 64 00 73 00 6D 00 78 00 78 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x08][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x00][\x00-\x00][\x09-\x09][\x00-\x00][\x00-\x03][\x00-\x00][\x00-\x00][\x00-\x00]|[\x00-\x00][\x00-\x00][\x09-\x09][\x00-\x00][\x04-\x04][\x00-\x00][\x00-\x00][\x00-\x00])/
        $str1 = "IOCTL_SIOCTL_ATIF_SURPRISEUNDOCK_SUPPORTED"
        $str2 = "IOCTL_DCMDRVR_READ_RIO_ROMBUFFER"
        $str3 = "ATI DSM Dynamic Driver" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2 and $str3
}

rule Windows_VulnDriver_AMD_7b0f2cdb {
    meta:
        author = "Elastic Security"
        id = "7b0f2cdb-b859-4677-8c38-f879671073c8"
        fingerprint = "410316f0be2eb6a0480a23b4507df5f024ff8b853fa7906aa11211460d6a3058"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Advanced Micro Devices Inc., Version: <= 1.7.16.219"
        threat_name = "Windows.VulnDriver.AMD"
        reference_sample = "891007bc9f3b55ae168fa60ccbb831ccdb5dce4da4a591d000806d5a2c6115c3"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 41 64 76 61 6E 63 65 64 20 4D 69 63 72 6F 20 44 65 76 69 63 65 73 20 49 6E 63 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 61 00 6D 00 64 00 74 00 6F 00 6F 00 6C 00 73 00 36 00 34 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x06][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x07-\x07][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\x0f][\x00-\x00]|[\x07-\x07][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\xda][\x00-\x00][\x10-\x10][\x00-\x00]|[\x07-\x07][\x00-\x00][\x01-\x01][\x00-\x00][\xdb-\xdb][\x00-\x00][\x10-\x10][\x00-\x00])/
        $str1 = "amdtools64.pdb"
        $str2 = "AMD Tools Driver" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2
}

rule Windows_VulnDriver_AMD_c6f2558b {
    meta:
        author = "Elastic Security"
        id = "c6f2558b-a740-4bc5-b8ae-52d574123c4f"
        fingerprint = "b2ab97e5af478173f1b92e15a2de76fa63a9511bdd164e435174de2e0b05b436"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: Advanced Micro Devices INC., Version: <= 1.8.0.0"
        threat_name = "Windows.VulnDriver.AMD"
        reference_sample = "972f286eced30a038d62d18f0a08065ebb50647c3dea1422d5eaa6c4b2a6f04d"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 41 64 76 61 6E 63 65 64 20 4D 69 63 72 6F 20 44 65 76 69 63 65 73 20 49 4E 43 2E }
        $original_file_name = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 00 00 00 41 00 4D 00 44 00 52 00 79 00 7A 00 65 00 6E 00 4D 00 61 00 73 00 74 00 65 00 72 00 44 00 72 00 69 00 76 00 65 00 72 00 2E 00 73 00 79 00 73 00 00 00 }
        $version = /V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00{0,4}\xbd\x04\xef\xfe[\x00-\xff]{4}([\x00-\xff][\x00-\xff][\x00-\x00][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x00-\x07][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]|[\x08-\x08][\x00-\x00][\x01-\x01][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00][\x00-\x00])/
        $str1 = "AMDRyzenMasterDriver.pdb"
        $str2 = "IOCTL_WRITE_FUNCTION0"
        $str3 = "IOCTL_WRITE_FUNCTION1"
        $str4 = "AMD Ryzen Master Service Driver" wide
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $original_file_name and $version and $str1 and $str2 and $str3 and $str4
}

