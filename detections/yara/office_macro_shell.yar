rule Office_Macro_AutoOpen_Shell
{
    meta:
        description = "OOXML document with a VBA project that auto-runs and launches a shell / PowerShell"
        author = "SOC Lab"
        date = "2026-12-10"
        mitre_attack = "T1566.001, T1204.002, T1059.001"
    strings:
        $vba      = "vbaProject.bin" ascii
        $auto1    = "Workbook_Open" ascii nocase
        $auto2    = "AutoOpen" ascii nocase
        $auto3    = "Document_Open" ascii nocase
        $shell    = "Shell" ascii
        $ps       = "powershell" ascii nocase
        $hidden   = /-w(indowstyle)? hidden/ nocase
        $enc      = /-e(nc|ncodedcommand)? [A-Za-z0-9+\/=]{40,}/ nocase
    condition:
        uint32(0) == 0x04034B50 and $vba and 1 of ($auto*) and $shell and $ps and ($hidden or $enc)
}
