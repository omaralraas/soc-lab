rule QuillBeacon_Implant
{
    meta:
        description = "QuillBeacon HTTP implant (Meridian Freight lab, INC-A): config marker, C2 path and UAC-bypass strings"
        author = "SOC Lab"
        date = "2026-12-10"
        mitre_attack = "T1071.001, T1548.002, T1003.001"
        hash_sha256 = "88a8cccf1402de2accc7ff68c028b073e5d2357421d20f83a95ce9c17a372987"
    strings:
        $cfg     = "QBCN_CFG_V2" ascii
        $mutex   = "Global\\QB-7731-mtx" ascii
        $uri1    = "/api/v2/telemetry" ascii
        $uri2    = "/api/v2/upload" ascii
        $ua      = "MSIE 8.0; Windows NT 6.1; Trident/4.0" ascii
        $uac1    = "ms-settings\\Shell\\Open\\command" ascii nocase
        $uac2    = "DelegateExecute" ascii
        $lolbin  = "comsvcs.dll" ascii nocase
        // 'QBCN' magic followed by the XOR-encoded config ("c2=" XOR "qb!")
        $xcfg    = { 51 42 43 4E 12 50 1C }
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and
        ($cfg or $xcfg or $mutex) and 3 of ($uri*, $ua, $uac*, $lolbin)
}
