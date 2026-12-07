rule Windows_VulnDriver_Pwdrvio_d377b60d {
    meta:
        author = "Elastic Security"
        id = "d377b60d-9492-432e-94a9-7f8381698e10"
        fingerprint = "5d888a140612597b933112d7b2118b83dca661ae92a7d226653989a4764eeb20"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: MiniTool Solution Ltd"
        threat_name = "Windows.VulnDriver.Pwdrvio"
        reference_sample = "0489b3dec6a33e50d8a48a8dad3f5b923a81f7300e4a71358d90d2879bac9aa2"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 4D 69 6E 69 54 6F 6F 6C 20 53 6F 6C 75 74 69 6F 6E 20 4C 74 64 }
        $str1 = "i:\\winnative.root\\diskaccess\\diskaccess\\driver\\objfre_wlh_AMD64\\amd64\\RawDiskAccessDriver.pdb"
        $seq = { 48 83 EC 60 48 8B B2 B8 00 00 00 48 8B FA 48 85 F6 0F 84 07 01 00 00 48 8B 46 30 48 85 C0 0F 84 FA 00 00 00 48 8B 58 20 48 85 DB 0F 84 ED 00 00 00 48 8B 4A 08 F6 41 0A 05 74 06 4C 8B 41 18 EB 1F }
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $str1 and $seq
}

