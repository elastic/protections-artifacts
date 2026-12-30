rule Windows_Trojan_Winos_464b8a2e {
    meta:
        author = "Elastic Security"
        id = "464b8a2e-851c-45eb-89fe-ea265b01514a"
        fingerprint = "ba62f818338b287546259ed7a224cc2bdc90dbac7c21851d122c9bdf04d0e36c"
        creation_date = "2025-05-08"
        last_modified = "2026-12-28"
        threat_name = "Windows.Trojan.Winos"
        reference_sample = "ea57f741eeb76fb77cd84fbb1ff7b33d00772b751d20cbc0ce8dc3278db141af"
        severity = 100
        arch_context = "x86, arm64"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $a1 = "CLSID\\{%.8X-%.4X-%.4X-%.2X%.2X-%.2X%.2X%.2X%.2X%.2X%.2X}" wide fullword
        $a2 = "d33f351a4aeea5e608853d1a56661059\x00" ascii wide
        $a3 = "%s-%04d%02d%02d-%02d%02d%02d.dmp" ascii wide fullword
        $a4 = "tracerpt.exe" ascii wide fullword
        $a5 = "Software\\Tencent\\Plugin\\VAS" wide fullword
        $a6 = "onlyloadinmyself" wide fullword
        $a7 = "IpDatespecial" wide fullword
        $a8 = "IpDates_info\x00" ascii wide
        $a9 = "Console\\0" wide fullword
        $a10 = "Console\\1" wide fullword
    condition:
        4 of them
}

rule Windows_Trojan_Winos_a60d5880 {
    meta:
        author = "Elastic Security"
        id = "a60d5880-a262-4969-b253-afd62c12239d"
        fingerprint = "cf050833c79a1366abd1f0c0256d46d6bc3aeafb2fa1d747e1af522c05fa5200"
        creation_date = "2025-11-25"
        last_modified = "2026-01-06"
        threat_name = "Windows.Trojan.Winos"
        reference_sample = "227e0b3b3fc053df623109e3f100ae7c5a9659bb05bf7db35878ad867f26904e"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $a1 = { 48 8B ?? 24 [1-4] 48 89 44 24 ?? 48 8B 44 24 ?? 0F B7 00 3D 4D 5A 00 00 74 }
        $a2 = { 44 89 44 24 18 48 89 54 24 10 48 89 4C 24 08 48 83 EC 68 48 8B 44 24 78 48 89 05 }
        $a3 = { 33 D2 48 8D 0D [2] 00 00 E8 [2] 00 00 48 8B 00 48 89 ?? 24 }
        $a4 = { 44 89 4C 24 20 4C 89 44 24 18 48 89 54 24 10 48 89 4C 24 08 48 81 EC ?8 02 00 00 BA ?? 00 00 00 48 8D ?C 24 }
        $a5 = { 89 54 24 10 48 89 4C 24 08 48 83 EC ?8 48 8B 44 24 ?0 48 8D 0D [2] 00 00 48 89 08 48 8B 44 24 ?0 8B 4C 24 ?? 89 48 }
        $a6 = { 8B 44 24 [2] 8? C0 48 8B 54 24 ?? 48 8D 4C 24 20 E8 [4] 8B 44 24 ?? 4? 8? C0 48 8B 54 24 ?? 48 8D 4C 24 20 E8 }
        $a7 = { FE AA CA 48 8B 4? 24 ?0 89 0? 48 8B 4? 24 ?? 48 8B 4? 24 ?? 48 89 48 08 48 8B 4? 24 ?0 48 8B 4? 24 }
        $a8 = { C1 E0 05 8B 4C 24 ?? C1 E9 1B 0? C? 69 C0 23 BB D9 44 89 44 24 ?? 8B 44 24 ?? C1 E8 0B }
    condition:
        4 of them
}

rule Windows_Trojan_Winos_8da8c378 {
    meta:
        author = "Elastic Security"
        id = "8da8c378-6594-439f-9ad8-8323564c07d2"
        fingerprint = "b17624486cd5f605e8c261b3d49e8f347ad7fe2b1fd82410f1d9517a80b588c8"
        creation_date = "2026-03-25"
        last_modified = "2026-05-05"
        threat_name = "Windows.Trojan.Winos"
        reference_sample = "014ef95c17d2cca28356ce51366d9927e4db4c706fa3c2cf1b6bb284dc9722d1"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $a0 = "[CmdHandler] cmdUsdtHijackStart failed. bufferSize=" fullword
        $a1 = "[CmdHandler] Error in USDT hijack thread:" fullword
        $a2 = "[CmdHandler] heart beat failed. re-online" fullword
        $a3 = "[CmdHandler] maybe is not root plugin." fullword
        $a4 = "[CmdHandler] received re-online command from console." fullword
        $a5 = "Received dup connection command from console, The progress will dup connection." fullword
        $a6 = "[CmdHandler] failed to allocate memory for token user information." fullword
        $a7 = "handle cmdExecuteCommand failed. bufferSize=" fullword
        $a8 = "[KeyboardRecord] Failed to disable offline keyboard" fullword
        $a9 = ".?AVKeyboardRecord@@" fullword
    condition:
        5 of them
}

rule Windows_Trojan_Winos_09712296 {
    meta:
        author = "Elastic Security"
        id = "09712296-a5f4-496a-bdfa-41c69f80ee37"
        fingerprint = "74083db8d9e8b14f20747c247d97cae9dc100ee108622e409bf1c3c1091150e4"
        creation_date = "2026-12-15"
        last_modified = "2026-12-28"
        threat_name = "Windows.Trojan.Winos"
        reference_sample = "552979404ae8a580371c2994ca352718dfe33353c33f1b82a6b2a3433535d670"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $socket_tcp = ".?AVCTcpSocket@@\x00"
        $socket_base = ".?AVISocketBase@@\x00"
        $manager_kernel = ".?AVCKernelManager@@\x00"
        $plugin_marker = "plugmark\x00"
        $plugin_manager = ".?AVCManager@@\x00"
        $manager_login = ".?AVCLoginManager@@\x00"
    condition:
        all of ($socket_*) and (1 of ($manager_*) or all of ($plugin_*))
}

rule Windows_Trojan_Winos_cdb430a2 {
    meta:
        author = "Elastic Security"
        id = "cdb430a2-b8a6-41ac-b7ce-8aa950fb9ea8"
        fingerprint = "19b3a1fb316f0f1a21bd023a4f259fac849c239a82eec26d5e7c1e4a8c40c68b"
        creation_date = "2026-12-15"
        last_modified = "2026-12-28"
        threat_name = "Windows.Trojan.Winos"
        reference_sample = "0cd0ff669e4935405658f314f1754e2730a6706333ab5d3fca4b0654b68c2b7c"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $endpoint_1f = "p1:\x00o1:" wide fullword
        $endpoint_1r = "o1:\x00p1:" wide fullword
        $endpoint_2f = "p2:\x00o2:" wide fullword
        $endpoint_2r = "o2:\x00p2:" wide fullword
        $endpoint_3f = "p3:\x00o3:" wide fullword
        $endpoint_3r = "o3:\x00p3:" wide fullword
        $schema_f = "bb:\x00bz:" wide fullword
        $schema_r = "bz:\x00bb:" wide fullword
    condition:
        2 of ($endpoint_*) and 1 of ($schema_*)
}

rule Windows_Trojan_Winos_127b6467 {
    meta:
        author = "Elastic Security"
        id = "127b6467-fa3e-4973-8b6f-7e5fc48542c4"
        fingerprint = "d0f80a8a8581ccd3f27a140df326dc59a52f9b8575a16939c8681e9bc1a4671b"
        creation_date = "2026-12-15"
        last_modified = "2026-12-28"
        threat_name = "Windows.Trojan.Winos"
        reference_sample = "8509942897b037d3476c3d08be13911790e190e8ec10ee219618ef6939b227ee"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $schema_version = "|bb:" wide
        $schema_keylogger = "|jp:" wide
        $loader_inbound = "RemoteController_Inbound_Rule" wide fullword
        $loader_outbound = "RemoteController_Outbound_Rule" wide fullword
        $loader_write = "Failed to write shellcode to file." wide fullword
        $loader_watchdog = "ServiceController" wide fullword
    condition:
        all of ($schema_*) and 1 of ($loader_*)
}

rule Windows_Trojan_Winos_ef62263b {
    meta:
        author = "Elastic Security"
        id = "ef62263b-1c27-4d7f-9e8b-f5a43b91fc87"
        fingerprint = "b1f09d0e186ead00c5f36d555d456c3647a518e8da4ac8df1a092d2a71b9c5dc"
        creation_date = "2026-12-16"
        last_modified = "2026-12-28"
        threat_name = "Windows.Trojan.Winos"
        reference_sample = "c70da37a86b1ee1fc8f152b0075e70cd1f18fb4c8818c77c96620b642a016a43"
        severity = 100
        arch_context = "x86"
        scan_context = "file, memory"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $a1 = { C7 85 ?? ?? ?? ?? 7B 76 55 5F C7 85 ?? ?? ?? ?? 21 6A 57 57 C7 85 ?? ?? ?? ?? 2E 00 64 00 C7 85 ?? ?? ?? ?? 6C 00 6C 00 C7 85 ?? ?? ?? ?? 5F 00 62 00 C7 85 ?? ?? ?? ?? 69 00 6E 00 }
    condition:
        all of them
}

