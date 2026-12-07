rule Windows_Trojan_SalatStealer_03d2a4ee {
    meta:
        author = "Elastic Security"
        id = "03d2a4ee-8197-454b-9126-be17f55d25f0"
        fingerprint = "aea05696530ed05d7310cd3ed5bc3f4fe4c50d50960de54bd0a0f94770b9b008"
        creation_date = "2026-02-11"
        last_modified = "2026-03-17"
        threat_name = "Windows.Trojan.SalatStealer"
        reference_sample = "2fff2a112d0283b6ecc2f73366b31d305cbebb8d06c88ceba060dc76eb7f5a4c"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $a1 = "main.getGeckoCookies" ascii fullword
        $a2 = "main.getChromeAutofils" ascii fullword
        $a3 = "main.runKeylogger" ascii fullword
        $a4 = "salat/task.go" ascii fullword
        $a5 = "salat/screenshot.CaptureRect" ascii fullword
    condition:
        all of them
}

rule Windows_Trojan_SalatStealer_cdaa25e6 {
    meta:
        author = "Elastic Security"
        id = "cdaa25e6-bf1e-4324-a134-8f6a7b358204"
        fingerprint = "a5336f43cebea44fedabccf3515ae1e294cc4af7340ab1d589c574665d1d29a9"
        creation_date = "2026-11-10"
        last_modified = "2026-12-02"
        threat_name = "Windows.Trojan.SalatStealer"
        reference_sample = "8eb29131d1446ae252e7cb98ab45cc65869b30e3e18c3e06f9e9a315a9862f91"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $a1 = "OpusElvMigrate"
        $a2 = "OpusUpdate"
        $a3 = "opus-installscript"
        $a4 = "User-Agent: salat/2.0"
        $b1 = "Clients/DiscordTokens.txt"
        $b2 = "Clients/SteamTokens.txt"
        $b3 = "[crypto] zipping wallets"
        $b4 = "src/makelog/invdump/elevator.rs"
        $b5 = "get_chrome(root)"
    condition:
        2 of ($a*) and 2 of ($b*)
}

