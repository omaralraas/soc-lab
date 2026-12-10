rule PHP_Webshell_Request_To_Exec
{
    meta:
        description = "PHP file that passes request input straight into an OS command function"
        author = "SOC Lab"
        date = "2026-12-10"
        mitre_attack = "T1505.003"
    strings:
        $php    = "<?php" ascii nocase
        $in     = /\$_(REQUEST|GET|POST|COOKIE)\s*\[/ ascii
        $exec   = /(shell_exec|system|passthru|exec|popen|proc_open)\s*\(\s*\$_(REQUEST|GET|POST|COOKIE)/ ascii nocase
    condition:
        $php at 0 and $in and $exec and filesize < 100KB
}
