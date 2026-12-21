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

