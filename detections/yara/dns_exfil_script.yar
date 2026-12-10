rule PowerShell_DNS_Exfiltration_Script
{
    meta:
        description = "PowerShell that reads a file, base32-encodes it and leaks it in DNS TXT lookups"
        author = "SOC Lab"
        date = "2026-12-10"
        mitre_attack = "T1048.003, T1071.004"
    strings:
        $read   = "ReadAllBytes" ascii nocase
        $dns    = "Resolve-DnsName" ascii nocase
        $txt    = "-Type TXT" ascii nocase
        $server = "-Server" ascii nocase
        $b32    = "abcdefghijklmnopqrstuvwxyz234567" ascii
    condition:
        filesize < 100KB and $read and $dns and $txt and ($server or $b32)
}
