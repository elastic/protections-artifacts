rule Windows_VulnDriver_IoDrv_6c5d9868 {
    meta:
        author = "Elastic Security"
        id = "6c5d9868-31af-49da-bd32-5f433d0e56c6"
        fingerprint = "f409e3897e1d2b1f5f481c9ec29140975afbac806c2b931143f1d745a5c3e5cb"
        creation_date = "2026-10-29"
        last_modified = "2026-12-02"
        description = "Subject: TOPSTAR OVERSEAS ELECTRONICS Co.,Ltd"
        threat_name = "Windows.VulnDriver.IoDrv"
        reference_sample = "266d2027a8fc999773c88defd4591d02b8819cf6b07699182319338270b399d2"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $subject_name = { 06 03 55 04 03 [2] 54 4F 50 53 54 41 52 20 4F 56 45 52 53 45 41 53 20 45 4C 45 43 54 52 4F 4E 49 43 53 20 43 6F 2E 2C 4C 74 64 }
        $str1 = "IoDrv.pdb"
        $str2 = "IOCTL_IODRV_UNMAPPHYSADDR"
        $str3 = "IOCTL_IODRV_MAPPHYSTOLIN"
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and int16(uint32(0x3C) + 0x18) == 0x020b and $subject_name and $str1 and $str2 and $str3
}

