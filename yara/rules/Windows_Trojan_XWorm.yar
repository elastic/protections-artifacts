rule Windows_Trojan_XWorm_732e6c12 {
    meta:
        author = "Elastic Security"
        id = "732e6c12-9ee0-4d04-a6e4-9eef874e2716"
        fingerprint = "afbef8e590105e16bbd87bd726f4a3391cd6a4489f7a4255ba78a3af761ad2f0"
        creation_date = "2023-04-03"
        last_modified = "2024-10-15"
        threat_name = "Windows.Trojan.XWorm"
        reference_sample = "bf5ea8d5fd573abb86de0f27e64df194e7f9efbaadd5063dee8ff9c5c3baeaa2"
        severity = 100
        arch_context = "x86, arm64"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $str1 = "startsp" ascii wide fullword
        $str2 = "injRun" ascii wide fullword
        $str3 = "getinfo" ascii wide fullword
        $str4 = "Xinfo" ascii wide fullword
        $str5 = "openhide" ascii wide fullword
        $str6 = "WScript.Shell" ascii wide fullword
        $str7 = "hidefolderfile" ascii wide fullword
    condition:
        all of them
}

rule Windows_Trojan_XWorm_b7d6eaa8 {
    meta:
        author = "Elastic Security"
        id = "b7d6eaa8-f4e6-42e6-95b2-ce67f513d6c5"
        fingerprint = "0c68cb5c8425cccc6af66c33a14e14e5f16d91835209bd38cddf38fad07a40fa"
        creation_date = "2024-09-10"
        last_modified = "2024-10-15"
        threat_name = "Windows.Trojan.XWorm"
        reference_sample = "6fc4ff3f025545f7e092408b035066c1138253b972a2e9ef178e871d36f03acd"
        severity = 100
        arch_context = "x86, arm64"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $str1 = "XWorm V" wide
        $str2 = "XLogger" ascii fullword
        $str3 = "<Xwormmm>" wide fullword
        $str4 = "ActivatePong" ascii fullword
        $str5 = "ReportWindow" ascii fullword
        $str6 = "ConnectServer" ascii fullword
    condition:
        4 of them
}

rule Windows_Trojan_XWorm_7078e1c8 {
    meta:
        author = "Elastic Security"
        id = "7078e1c8-2f18-4116-8c55-e47b8e948ed7"
        fingerprint = "23304deeddcf211b7b9abc1446d8975a3ef4713e60d0363a1e1d6d69a9e5b514"
        creation_date = "2024-10-10"
        last_modified = "2024-10-24"
        threat_name = "Windows.Trojan.XWorm"
        reference_sample = "034c8a18c15521069af36595357d9c8413a33544af8d3ea5f0ac7d471841e0ec"
        severity = 50
        arch_context = "x86, arm64"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $a1 = { 28 00 00 0A 72 5D 01 00 70 17 6F 29 00 00 0A 7E 21 00 00 04 28 2A 00 00 0A 09 6F 2B 00 00 0A 09 28 2C 00 00 0A 2C 0F 09 73 2D 00 00 0A 13 04 11 04 6F 2E 00 00 0A 20 E8 03 00 00 28 1F 00 00 0A }
    condition:
        all of them
}

rule Windows_Trojan_XWorm_0af26e5a {
    meta:
        author = "Elastic Security"
        id = "0af26e5a-ca7f-44b6-97a3-d148ed23c590"
        fingerprint = "192903e5f953040bc6ccf691868e0c43c0e57e841ee22dc42c0956864e386be9"
        creation_date = "2026-12-16"
        last_modified = "2026-12-28"
        threat_name = "Windows.Trojan.XWorm"
        reference_sample = "033ce1aeffbcb404c1f92886640573cd12440e5d03b96e3e1511eadbf857988d"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $anchor_error = "Err HWID" wide fullword
        $anchor_plugin = "savePlugin" wide fullword
        $protocol_chat = "Xchat" wide fullword
        $protocol_offline = "OfflineGet" wide fullword
        $protocol_url = "Urlhide" wide fullword
        $protocol_uac = "UACFunc" ascii wide fullword
    condition:
        all of ($anchor_*) and (($protocol_chat and $protocol_offline) or ($protocol_url and $protocol_uac))
}

rule Windows_Trojan_XWorm_2eea70dd {
    meta:
        author = "Elastic Security"
        id = "2eea70dd-3110-45d3-b53f-6b6dcb79aada"
        fingerprint = "2739b1245f243512301e54df07596a7d3ef9e82969351ff3cf844f63a4dcc75c"
        creation_date = "2026-12-16"
        last_modified = "2026-12-28"
        threat_name = "Windows.Trojan.XWorm"
        reference_sample = "033ce1aeffbcb404c1f92886640573cd12440e5d03b96e3e1511eadbf857988d"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $chat = "Xchat" wide fullword
        $offline_get = "OfflineGet" wide fullword
        $offline_keylogger = "OfflineKeylogger" wide fullword
        $url = "Urlhide" wide fullword
        $uac = "UACFunc" ascii wide fullword
    condition:
        $chat and $url and $uac and ($offline_get or $offline_keylogger)
}

rule Windows_Trojan_XWorm_041f28c2 {
    meta:
        author = "Elastic Security"
        id = "041f28c2-5683-412a-983c-1ceb9a8e1353"
        fingerprint = "05f7ae84eb29a57e55f95ff2814c98254a7f107e55428b063f3b11ec51b60678"
        creation_date = "2026-12-16"
        last_modified = "2026-12-28"
        threat_name = "Windows.Trojan.XWorm"
        reference_sample = "033ce1aeffbcb404c1f92886640573cd12440e5d03b96e3e1511eadbf857988d"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $offline = "OfflineKeylogger Not Enabled" wide fullword
        $plugins = "Plugins Removed!" wide fullword
        $plugin_error = "Plugin Error!" wide fullword
        $hwid_error = "Err HWID" wide fullword
    condition:
        all of them
}

