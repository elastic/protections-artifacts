rule Windows_Trojan_MasonRAT_355fc865 {
    meta:
        author = "Elastic Security"
        id = "355fc865-a038-4682-8c47-3389b12078c8"
        fingerprint = "1b66ce8cfdc929219c883eda95c94b9d168c4f89a4361997cb5a27e8d07405f4"
        creation_date = "2026-12-16"
        last_modified = "2026-12-28"
        threat_name = "Windows.Trojan.MasonRAT"
        reference_sample = "12efa74feb6371e19878b3e3b003d84caa78e4c6a9eb998c9afee6982afec5d4"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $identity_name = "MasonRAT" ascii wide fullword
        $identity_group = "MasonGroup" wide fullword
        $plugin_camera = "GETWCamPlu" wide fullword
        $plugin_sound = "GETWsoundPlu" wide fullword
        $legacy_files = "FileManagerSplitFileManagerSplit" wide fullword
        $legacy_install = "InstallngC" wide fullword
        $encoded_name = "TWFzb25SQVQ=" wide
        $encoded_group = "TWFzb25Hcm91cA==" wide
        $encoded_camera = "R0VUV0NhbVBsdQ==" wide
        $encoded_sound = "R0VUV3NvdW5kUGx1" wide
    condition:
        (all of ($identity_*) and (all of ($plugin_*) or all of ($legacy_*))) or all of ($encoded_*)
}

