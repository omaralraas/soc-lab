rule PowerShell_Downloader_With_Persistence
{
    meta:
        description = "PowerShell script that downloads a file and makes it persistent (Run key or scheduled task)"
        author = "SOC Lab"
        date = "2026-12-10"
        mitre_attack = "T1105, T1547.001, T1053.005"
    strings:
        $wc     = "Net.WebClient" ascii nocase
        $dl1    = "DownloadFile" ascii nocase
        $dl2    = "DownloadString" ascii nocase
        $dl3    = "Invoke-WebRequest" ascii nocase
        $run    = "CurrentVersion\\Run" ascii nocase
        $task   = "schtasks" ascii nocase
        $start  = "Start-Process" ascii nocase
    condition:
        filesize < 200KB and ($wc or $dl3) and 1 of ($dl*) and ($run or $task) and $start
}
