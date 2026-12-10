# Solutions · 10 YARA

## 1. Inventory
Malicious: `msteamsupd.exe`, `Q4_Payroll_Adjustment.xlsm`, `a.ps1`, `dnsx.ps1`, `img.php`.
Benign look-alikes: `teams_addin.exe`, `Invoice_Tracker.xlsx`, `track.php`, `Get-Inventory.ps1`.
Implant SHA256: `88a8cccf1402de2accc7ff68c028b073e5d2357421d20f83a95ce9c17a372987`.

Why encoded: the files imitate a webshell, a PowerShell download cradle and an implant. Windows Defender
would quarantine them (or the whole repo folder) the moment git wrote them to disk. Storing them XOR(0x5A) +
base64 makes them inert text; `labctl.samples.load()` decodes them in memory and YARA scans the bytes
(`rules.match(data=...)`), so nothing malware-like ever touches your disk. The pcap carries the stager and
implant gzip-compressed for the same reason.

## 2. Self-test
```
PASS  MALICIOUS msteamsupd.exe               -> QuillBeacon_Implant
PASS  MALICIOUS Q4_Payroll_Adjustment.xlsm   -> Office_Macro_AutoOpen_Shell
PASS  MALICIOUS a.ps1                        -> PowerShell_Downloader_With_Persistence
PASS  MALICIOUS dnsx.ps1                     -> PowerShell_DNS_Exfiltration_Script
PASS  MALICIOUS img.php                      -> PHP_Webshell_Request_To_Exec
PASS  benign    teams_addin.exe              -> no match   (and the 3 other benign samples)
```
One rule per malicious file, zero false positives. CI runs the same check (`tests/test_detections.py`).

## 3. Read `QuillBeacon_Implant`
```
uint16(0) == 0x5A4D and filesize < 2MB and
($cfg or $xcfg or $mutex) and 3 of ($uri*, $ua, $uac*, $lolbin)
```
- `uint16(0) == 0x5A4D` - first two bytes are "MZ" (little-endian 0x5A4D): only Windows PE files. Cheap
  and fast, so YARA skips most files immediately.
- `filesize < 2MB` - the family is small. Limits cost and false positives on huge installers.
- `($cfg or $xcfg or $mutex)` - at least one **family-unique** marker (config tag, encoded config, mutex name).
- `3 of (...)` - plus several **behaviour** strings (C2 paths, the old MSIE user agent, UAC-bypass registry
  path, comsvcs). "3 of" survives small changes between versions, where "all of" breaks when the author
  edits one string, and a single generic string (`comsvcs.dll`) would false-positive on legitimate tools.

## 4. Decode the config
```python
import re
from labctl import samples
data = samples.load("msteamsupd.exe")
print([s for s in re.findall(rb"[ -~]{8,}", data)][:14])        # readable strings
i = data.find(b"QBCN\x12\x50\x1c") + 4                          # the encoded copy (offset 0x6c3)
blob = data[i:data.find(b"\x00", i)]
print(bytes(b ^ b"qb!"[j % 3] for j, b in enumerate(blob)).decode())
```
Output:
```
c2=sync.cloudmetrics-api.test;uri=/api/v2/telemetry;sleep=60;jitter=10;id=WS-FIN-07
```
The first `QBCN` you find is the plain string `QBCN_CFG_V2`. The encoded copy starts with
`12 50 1C` because `"c2="` XOR `"qb!"` = `0x63^0x71, 0x32^0x62, 0x3D^0x21` = `12 50 1C`.
The decoded config confirms threat intel and network data: C2 `sync.cloudmetrics-api.test`, 60 s sleep
with 10 % jitter (the 60.0 s ± 4 s you measured in module 05), victim id WS-FIN-07.

## 5. Hex rule
```yara
rule QuillBeacon_XOR_Config
{
    meta:
        description = "QuillBeacon config blob: 'QBCN' magic followed by the config XOR-encoded with the 3-byte key 'qb!'"
        author = "SOC Lab student"
        mitre_attack = "T1071.001"
    strings:
        // 'QBCN' + ("c2=" XOR "qb!") = 51 42 43 4E | 12 50 1C
        $blob = { 51 42 43 4E 12 50 1C }
    condition:
        uint16(0) == 0x5A4D and $blob
}
```
```python
import yara
from labctl import samples
r = yara.compile(source=open("QuillBeacon_XOR_Config.yar").read())
print({n: [m.rule for m in r.match(data=samples.load(n))] for n in samples.names()})
```
Only `msteamsupd.exe` matches. YARA's `xor` modifier tries every **single-byte** key (0x01-0xFF) on a text
string. This config uses a **3-byte repeating key**, so no single byte turns `c2=sync` back into plaintext
(`$a = "c2=sync" xor` → no match). For multi-byte keys you match the known encoded bytes (as above) or
decode first, which is what a sandbox or a config extractor does.

## 6. False positives
`Bad_Any_PE` (`uint16(0) == 0x5A4D`) hits **`msteamsupd.exe` and `teams_addin.exe`**: every Windows
executable on earth. File type is a filter for speed, never a detection by itself. Always run new rules
against a "goodware" set (here the benign samples; in real life a clean Windows image) before deploying.

## 7. Pivot on the hash
(a) Zeek saw the implant cross the network (downloaded, gzip-decoded, hashed):
```spl
index=zeek sourcetype="zeek:files" sha256=88a8cccf1402de2accc7ff68c028b073e5d2357421d20f83a95ce9c17a372987
| table _time id.orig_h id.resp_h mime_type seen_bytes md5 sha256
```
<!-- expect: 10.10.20.57; 203.0.113.80; application/x-dosexec; 12152 -->

(b) Sysmon process creation (hashes are upper-case in the `Hashes` field) - it ran twice, the second time
elevated via fodhelper:
```spl
index=sysmon EventID=1 Hashes="*SHA256=88A8CCCF1402DE2ACCC7FF68C028B073E5D2357421D20F83A95CE9C17A372987*"
| stats count by Computer Image ParentImage
```
<!-- expect: WS-FIN-07.meridian.local; powershell.exe; fodhelper.exe -->

(c) Defender file creation:
```kql
DeviceFileEvents
| where SHA256 == "88a8cccf1402de2accc7ff68c028b073e5d2357421d20f83a95ce9c17a372987"
| project Timestamp, DeviceName, FolderPath, InitiatingProcessFileName
```
<!-- expect: ws-fin-07.meridian.local; msteamsupd.exe; powershell.exe -->

(d) Threat intelligence:
```kql
ThreatIntelligenceIndicator
| where FileHashValue == "88a8cccf1402de2accc7ff68c028b073e5d2357421d20f83a95ce9c17a372987"
| project ThreatType, Description, ConfidenceScore, SourceSystem
```
<!-- expect: QuillBeacon implant; 95; PartnerCERT -->

The attachment reached **5** mailboxes (4 inbox, 1 junk):
```kql
EmailAttachmentInfo
| where SHA256 == "f709218d3ab670365d9e7c79e7f2bd05a194150b3c5e2e44855c3ef51c89bdf0"
| summarize Recipients = dcount(RecipientEmailAddress), Mailboxes = make_set(RecipientEmailAddress) by FileName, SenderFromAddress
```
<!-- expect: Q4_Payroll_Adjustment.xlsm; 5; payroll-notice@meridian-freight-hr.test -->

A hash is the most precise pivot there is: one value links the network, endpoint, email and TI views of
the same file.

## 8. Scan a folder
`lab yara stacks` → `0 match(es) in 54 file(s)`: good, the configs are clean.

To scan extracted samples on disk: `lab samples extract` writes them to `samples\decoded\` (git-ignored), and
Defender may quarantine them within seconds. Safer: scan inside a Linux container whose filesystem lives in the
WSL VM, which host AV doesn't scan, e.g. copy the `.b64` files in, decode with Python there, and run `yara -r`.
Or keep scanning in memory with `labctl.yara_scan.match_bytes()`. Never disable Defender for the whole repo.
