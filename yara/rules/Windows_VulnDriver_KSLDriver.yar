rule Windows_VulnDriver_KSLDriver_2e61716d {
    meta:
        author = "Elastic Security"
        id = "2e61716d-152d-4c6f-967e-aa0ea839a168"
        fingerprint = "d0911a0217f5e1460f8fc1244c79feb6ff27e4ccb92abfe12ab331a05bf778cc"
        creation_date = "2026-10-30"
        last_modified = "2026-12-02"
        threat_name = "Windows.VulnDriver.KSLDriver"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $original_filename = { 4F 00 72 00 69 00 67 00 69 00 6E 00 61 00 6C 00 46 00 69 00 6C 00 65 00 6E 00 61 00 6D 00 65 [1-8] 4B 00 53 00 4C 00 44 00 72 00 69 00 76 00 65 00 72 00 2E 00 73 00 79 00 73 00 }
        $product_name = { 50 00 72 00 6F 00 64 00 75 00 63 00 74 00 4E 00 61 00 6D 00 65 00 00 00 00 00 4D 00 69 00 63 00 72 00 6F 00 73 00 6F 00 66 00 74 00 20 00 4D 00 61 00 6C 00 77 00 61 00 72 00 65 00 20 00 50 00 72 00 6F 00 74 00 65 00 63 00 74 00 69 00 6F 00 6E 00 }
        $file_ver = { 46 00 69 00 6C 00 65 00 56 00 65 00 72 00 73 00 69 00 6F 00 6E 00 00 00 00 00 31 00 2E 00 31 00 2E 00 30 00 30 00 31 00 33 00 2E 00 30 00 }
        $file_desc = { 46 00 69 00 6C 00 65 00 44 00 65 00 73 00 63 00 72 00 69 00 70 00 74 00 69 00 6F 00 6E 00 00 00 00 00 4B 00 53 00 4C 00 44 00 72 00 69 00 76 00 65 00 72 00 }
    condition:
        all of them
}

