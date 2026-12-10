# Lesson 10 - YARA: identify the files the attackers used

Logs tell you what happened. Files tell you *with what*. **YARA** is the standard tool for describing a
family of files (a malware family, a webshell, a phishing document) with text and byte patterns, and
then finding every file that matches. In this lesson you read and write YARA rules, pull a hidden
configuration out of the attackers' implant, test your rules for false positives, and use the file's
hash to find the same file in network, endpoint, email and threat-intelligence data.

## What you'll learn

- Read every part of a YARA rule: meta, strings and condition
- Run the lab's YARA self-test and explain why the samples are stored encoded
- Find readable strings in a binary and decode an XOR-encoded configuration
- Write a hex-pattern rule, test it against good and bad files, and see why a file-type-only rule is useless
- Pivot on a SHA256 hash across Zeek, Sysmon, Defender, threat intelligence and email
- Scan a folder, and scan suspicious files safely

## Tools

- PowerShell in `C:\Users\omara\soc-lab`: `.\lab samples list`, `.\lab yara`, `code`
- The lab's Python prompt (`.\.venv\Scripts\python`, with `yara-python` installed)
- VS Code, for the `.yar` files you write (in a work folder `C:\Users\omara\lab-work`)
- Splunk Search & Reporting http://localhost:8000 (`admin` / `SocLab!2026`), time picker **All time**
- KQL console http://localhost:5000/kql (paste, Ctrl+Enter)
- Docs: [Writing YARA rules](https://yara.readthedocs.io/en/stable/writingrules.html)

## Time

1.5-2 hours

## Before you start

1. Open PowerShell, go to the lab folder and start the lesson:

   ```powershell
   cd C:\Users\omara\soc-lab
   .\lab lesson start 10
   ```

   `.\lab lesson start 10` starts only the services this lesson needs (Splunk and the Kusto engine for
   the hash pivots in steps 8 and 9, and the SOAR container that hosts the KQL console) and stops the
   others to save memory. It makes sure the data is loaded and prints **Ready** with the URLs. Wait for
   **Ready**. (Steps 1-7 need no running service at all: YARA runs in the lab's Python.)

2. Check what is running, still in PowerShell in `C:\Users\omara\soc-lab`:

   ```powershell
   .\lab status
   ```

   You want `soclab-splunk`, `soclab-kusto` and `soclab-soar` with `Up` next to them.

3. Make a work folder for the rules you write. It is outside the repository, so git ignores it:

   ```powershell
   New-Item -ItemType Directory -Force C:\Users\omara\lab-work
   ```

4. **Where things are typed.** Commands such as `.\lab yara` go into **PowerShell**. Lines such as
   `samples.load("msteamsupd.exe")` go into the **Python prompt** (`>>>`), which you start in PowerShell
   in `C:\Users\omara\soc-lab` with `.\.venv\Scripts\python`. A YARA rule (`rule ... { ... }`) is the
   content of a **file** you edit in **VS Code**. Typing a rule into PowerShell fails.

## New words

| Word | Meaning |
|---|---|
| **YARA rule** | A named description of a file family: **meta** (information), **strings** (patterns) and a **condition**. |
| **String** (YARA) | A pattern to look for: text (`"QBCN_CFG_V2"`), hex bytes (`{ 51 42 43 4E }`) or a regex. |
| **Condition** | Boolean logic over the strings and file properties: `$cfg and filesize < 2MB`. |
| **Magic bytes** | The first bytes of a file that give away its type. Windows programs start with `MZ`. |
| **PE file** | Portable Executable: the Windows format for `.exe` and `.dll` files. |
| **XOR** | A simple reversible scrambling: every byte is combined with a key byte. Doing it twice gives the original. |
| **Base64** | A way to write any bytes as plain letters and digits. |
| **Hash (SHA256, MD5)** | A fingerprint of a file's exact bytes. One changed byte gives a completely different hash. |
| **Pivot** | Take one value (a hash, an IP) and search for it in every other data source. |
| **False positive** | A good file (or event) that a rule wrongly matches. |
| **Goodware** | A set of known-good files used to test rules for false positives. |

---

### Step 1 - Inventory: which samples are bad, and why are they encoded?

**The idea.** The lab ships nine sample files: five the attackers used and four harmless look-alikes
(a real-looking add-in, a spreadsheet, a PHP page, an admin script). The look-alikes are there to catch
rules that are too loose. Several of the bad samples imitate real malware so well that Windows Defender
would quarantine them, so the lab stores every sample **XOR-encoded with the key 0x5A and then base64
encoded**, and decodes it only in memory.

**What we're going to do.** List the samples with their hashes, then look at what one sample looks like
on disk.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
.\lab samples list
Get-Content samples\img.php.b64
```

**What you should see.**

```text
  MALICIOUS  msteamsupd.exe                 88a8cccf1402de2accc7ff68c028b073e5d2357421d20f83a95ce9c17a372987  QuillBeacon implant dropped on WS-FIN-07 (fake, non-runnable PE)
  MALICIOUS  Q4_Payroll_Adjustment.xlsm     f709218d3ab670365d9e7c79e7f2bd05a194150b3c5e2e44855c3ef51c89bdf0  Phishing attachment with auto-open macro
  MALICIOUS  a.ps1                          0c5abe5227ed4771d3d9fe83fd4500d4b98678e2b2ffffd83ebcd51b5fae66f4  Stage-2 PowerShell downloader served by files.dropzone-share.test
  MALICIOUS  dnsx.ps1                       8e51762d8ee879951cb9b2838cd3ffef26feb50c22604a8e29b3b8c428d0dcf3  DNS-tunnel exfiltration script used on SRV-FILE-01
  MALICIOUS  img.php                        6027ee1dab2e7edcc58e79d6d63b3511bc4bd0639cf180633dcded6533ddc8c6  PHP webshell planted on WEB-01
  benign     teams_addin.exe                ab6415080e73b81b6f93fd0601218188a22fc8260ebe025a509427ee4bdb7729  Benign fake PE (false-positive check)
  benign     Invoice_Tracker.xlsx           3e46b11262595ea7b06d979c885093f1d9bda1b3a22b04cc46fe34d467ca708e  Benign spreadsheet without macros
  benign     track.php                      496ef95f63a544fac18a2b64429bbd5c013d384e0c85f80903a3d1c8ef933241  Benign PHP page from WEB-01
  benign     Get-Inventory.ps1              63397471a45398c979f55dd88c7a1c3a2ceb4e4c624752b90d8fac60d8d0a3f0  Benign IT admin script
ZmUqMipQdXV6Mzc7PT96KD8pMyA/ejI/Nio/KFAzPHIzKSk/LnJ+BQgfCw8fCQ4BfTl9B3NzIXo/
OTI1enhmKig/ZHh6dHopMj82NgU/Ij85cn4FCB8LDx8JDgF9OX0Hc3p0enhmdSooP2R4YXonUGVk
UA==
```

**What just happened.** **Malicious:** `msteamsupd.exe` (the QuillBeacon implant), `Q4_Payroll_Adjustment.xlsm`
(the phishing attachment), `a.ps1` (the PowerShell stager), `dnsx.ps1` (the DNS exfiltration script) and
`img.php` (the webshell). **Benign look-alikes:** `teams_addin.exe`, `Invoice_Tracker.xlsx`, `track.php`,
`Get-Inventory.ps1`. The implant's SHA256 is
**`88a8cccf1402de2accc7ff68c028b073e5d2357421d20f83a95ce9c17a372987`**; you use it in step 8.

On disk, `img.php` is just letters: there is no `<?php`, nothing a virus scanner recognises. If git wrote
the real webshell, PowerShell cradle and implant to disk, Defender would quarantine them (or the whole repo
folder) right away. `labctl.samples.load()` decodes them in memory and YARA scans the bytes
(`rules.match(data=...)`), so nothing malware-like ever touches your disk. The network capture carries the
stager and implant gzip-compressed for the same reason.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\lab samples list` | Print every sample: malicious or benign, name, SHA256, description (from `samples\manifest.json`). |
| `Get-Content samples\img.php.b64` | Print the encoded webshell exactly as it is stored in git (3 lines). |
| `.b64` | Base64 text of the XOR(0x5A)-scrambled file. |

**How this leads to the next step.** Nine files, five bad. Does the lab's own rule set tell them apart?

---

### Step 2 - The YARA self-test

**The idea.** A rule set is only trustworthy if it is tested both ways: every bad file must match
**something**, and no good file may match **anything**. The lab's `.\lab yara` does exactly that with
the rules in `detections\yara\`. CI runs the same check (`tests\test_detections.py`).

**What we're going to do.** Run the self-test and read the result for each sample.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
.\lab yara
```

**What you should see.**

```text
PASS  MALICIOUS msteamsupd.exe               -> QuillBeacon_Implant
PASS  MALICIOUS Q4_Payroll_Adjustment.xlsm   -> Office_Macro_AutoOpen_Shell
PASS  MALICIOUS a.ps1                        -> PowerShell_Downloader_With_Persistence
PASS  MALICIOUS dnsx.ps1                     -> PowerShell_DNS_Exfiltration_Script
PASS  MALICIOUS img.php                      -> PHP_Webshell_Request_To_Exec
PASS  benign    teams_addin.exe              -> no match
PASS  benign    Invoice_Tracker.xlsx         -> no match
PASS  benign    track.php                    -> no match
PASS  benign    Get-Inventory.ps1            -> no match
```

**What just happened.** One rule per malicious file, and **zero false positives**: every benign sample
says `no match`. `PASS` means "the result is what it should be" (a match for malicious, no match for
benign). If a rule were too loose and hit `teams_addin.exe`, that line would say `FAIL`.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\lab yara` | Compile every `detections\yara\*.yar`, decode each sample in memory, scan it. |
| `PASS` / `FAIL` | Whether the outcome matches the sample's label. |
| `MALICIOUS` / `benign` | The label from `samples\manifest.json`. |
| `-> QuillBeacon_Implant` | Which rule(s) matched; `no match` if none. |

**How this leads to the next step.** `QuillBeacon_Implant` matched the implant and *not* the look-alike
`teams_addin.exe`, which is also a Windows program. Its condition is the reason.

---

### Step 3 - Read the QuillBeacon rule, every line

**The idea.** A strong rule combines three kinds of checks: a cheap **file-type** check that skips most
files immediately, at least one **family-unique** marker (something only this malware has), and several
**behaviour** strings, of which only *some* must be present, so the rule survives small changes between
versions.

**What we're going to do.** Open the rule and explain every line of it.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
code detections\yara\quillbeacon_implant.yar
```

**What you should see.** VS Code shows:

```yara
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
```

**What just happened.** Read the condition as four requirements, all ANDed:

1. `uint16(0) == 0x5A4D`: the first two bytes are `MZ`, so only Windows PE files. Cheap and fast: YARA
   skips most files after reading two bytes.
2. `filesize < 2MB`: the family is small (this sample is 12,152 bytes). That limits scanning cost and
   false positives on huge installers.
3. `($cfg or $xcfg or $mutex)`: at least one **family-unique** marker (the config tag, the encoded
   config, the mutex name). No legitimate program has these.
4. `3 of ($uri*, $ua, $uac*, $lolbin)`: at least three of the six **behaviour** strings (C2 paths, an
   ancient Internet Explorer user agent, the UAC-bypass registry path, comsvcs). "3 of" survives an
   author changing one or two strings, where "all of" would break. A single generic string such as
   `comsvcs.dll` alone would also hit legitimate admin tools.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `rule QuillBeacon_Implant { ... }` | A rule and its name (the name is what a match reports). |
| `meta:` + `key = "value"` | Information only; never affects matching. The lab reads `mitre_attack` for the coverage map (lesson 11). |
| `strings:` | The patterns. Each has a `$name`. |
| `$cfg = "QBCN_CFG_V2" ascii` | A plain text string, as single-byte ASCII. |
| `"Global\\QB-7731-mtx"` | In YARA text strings `\\` means one backslash. |
| `nocase` | Match in any upper/lower case. |
| `// ...` | A comment. |
| `$xcfg = { 51 42 43 4E 12 50 1C }` | A hex string: these exact seven bytes (you decode them in step 5). |
| `condition:` | When the rule matches. |
| `uint16(0) == 0x5A4D` | Read 2 bytes at offset 0 as a little-endian number: `M`=0x4D, `Z`=0x5A gives 0x5A4D. |
| `filesize < 2MB` | The file is smaller than 2 megabytes. |
| `$uri*` | Wildcard: every string whose name starts with `$uri` (`$uri1`, `$uri2`). |
| `3 of (...)` | At least 3 of the listed strings are present. |

**How this leads to the next step.** The rule looks for `QBCN_CFG_V2` and some encoded bytes after
`QBCN`. Look inside the implant yourself to see where those come from.

---

### Step 4 - Find the readable strings in the implant

**The idea.** The fastest look into an unknown binary is its **strings**: runs of printable characters.
Programs keep their URLs, user agents, registry paths and error messages as plain text, and that is
exactly what rule writers look for. A run of at least 8 printable bytes filters out random noise.

**What we're going to do.** Load the implant in memory and list its readable strings.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`, start the Python prompt:

```powershell
.\.venv\Scripts\python
```

The prompt changes to `>>>`. Type these lines, one at a time:

```python
import re
from labctl import samples
data = samples.load("msteamsupd.exe")
len(data), data[:2]
strings = re.findall(rb"[ -~]{8,}", data)
len(strings)
strings[:14]
```

**What you should see.**

```text
>>> len(data), data[:2]
(12152, b'MZ')
>>> len(strings)
15
>>> strings[:14]
[b'!This program cannot be run in DOS mode.', b'DQBCN_CFG_V2', b'sync.cloudmetrics-api.test', b'/api/v2/telemetry', b'/api/v2/upload', b'Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)', b'Global\\QB-7731-mtx', b'T*cmd.exe /c %s', b'?CSoftware\\Classes\\ms-settings\\Shell\\Open\\command', b'DelegateExecute', b'fodhelper.exe', b'hUIcomsvcs.dll', b'MiniDump', b' "K_/U u`']
```

**What just happened.** The implant is 12,152 bytes and starts with `MZ` (a PE file). Its 15 strings read
like a summary of the incident: the config tag `QBCN_CFG_V2`, the C2 host `sync.cloudmetrics-api.test`, the
C2 paths, an old MSIE user agent, the mutex, `cmd.exe /c %s` (how it runs commands, lesson 09 step 8), the
`ms-settings` UAC bypass via `fodhelper.exe`, and `comsvcs.dll` + `MiniDump` (the LSASS dump). A stray
byte that happens to be printable sometimes sticks to the front (`DQBCN...`, `hUIcomsvcs.dll`).

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\.venv\Scripts\python` (PowerShell) | Start the lab's Python. Start it in `C:\Users\omara\soc-lab`, or `labctl` is not found. |
| `import re` | Load Python's regular-expression module. |
| `from labctl import samples` | Load the lab's sample decoder. |
| `samples.load("msteamsupd.exe")` | Read `samples\msteamsupd.exe.b64`, base64-decode, XOR with 0x5A: the real bytes, in memory only. |
| `len(data), data[:2]` | Size in bytes, and the first two bytes. |
| `rb"[ -~]{8,}"` | A bytes regex: 8 or more characters from space to `~` (all printable ASCII). |
| `re.findall(...)` | Every match, as a list. |
| `strings[:14]` | The first 14 of them. |

**How this leads to the next step.** The *config* is not fully in the strings: there is a host name,
but no sleep time or victim ID. The rule hinted that a second, encoded copy follows `QBCN`.

---

### Step 5 - Decode the XOR-encoded config

**The idea.** Malware often hides its configuration by XOR-ing it with a short key. XOR with the same key
twice gives back the original, so once you know (or guess) the key, decoding is one line. Here the key
is the 3-byte string `qb!`, repeated over the whole config. A good guess for the first plaintext bytes
helps: configs usually start with a known keyword, like `c2=`.

**What we're going to do.** Find both places where `QBCN` occurs, pick the encoded copy, decode it, and
check where the bytes `12 50 1C` come from.

**Do it.** At the Python `>>>` prompt (continuing from step 4):

```python
[hex(m.start()) for m in re.finditer(rb"QBCN", data)]
data[0x498:0x498+11]
data[0x6c3:0x6c3+7]
i = data.find(b"QBCN\x12\x50\x1c") + 4
blob = data[i:data.find(b"\x00", i)]
len(blob)
bytes(b ^ b"qb!"[j % 3] for j, b in enumerate(blob)).decode()
hex(ord("c") ^ ord("q")), hex(ord("2") ^ ord("b")), hex(ord("=") ^ ord("!"))
```

**What you should see.**

```text
>>> [hex(m.start()) for m in re.finditer(rb"QBCN", data)]
['0x498', '0x6c3']
>>> data[0x498:0x498+11]
b'QBCN_CFG_V2'
>>> data[0x6c3:0x6c3+7]
b'QBCN\x12P\x1c'
>>> len(blob)
83
>>> bytes(b ^ b"qb!"[j % 3] for j, b in enumerate(blob)).decode()
'c2=sync.cloudmetrics-api.test;uri=/api/v2/telemetry;sleep=60;jitter=10;id=WS-FIN-07'
>>> hex(ord("c") ^ ord("q")), hex(ord("2") ^ ord("b")), hex(ord("=") ^ ord("!"))
('0x12', '0x50', '0x1c')
```

**What just happened.** `QBCN` occurs twice. The first, at offset 0x498, is just the plain tag
`QBCN_CFG_V2`. The second, at offset **0x6c3**, is followed by 83 scrambled bytes ending at a zero byte.
XOR-ing them with `qb!` gives the config:

```text
c2=sync.cloudmetrics-api.test;uri=/api/v2/telemetry;sleep=60;jitter=10;id=WS-FIN-07
```

C2 server `sync.cloudmetrics-api.test`, path `/api/v2/telemetry`, a check-in every **60 s with 10 %
jitter** (the 60.0 s ± 4 s you measured on the network in lessons 05 and 07), victim ID **WS-FIN-07**.
The last line proves why the hint searched for `QBCN\x12\x50\x1c`: `"c2="` XOR `"qb!"` is
`0x63^0x71, 0x32^0x62, 0x3D^0x21` = **`12 50 1C`**. (Python prints the byte 0x50 as `P`, because 0x50 is
the letter P.)

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `re.finditer(rb"QBCN", data)` | Every place `QBCN` occurs. |
| `hex(m.start())` | Its offset, in hexadecimal. |
| `data[0x498:0x498+11]` | The 11 bytes starting at offset 0x498. |
| `b"QBCN\x12\x50\x1c"` | `QBCN` followed by three bytes given in hex (`\x12` = byte 0x12). |
| `data.find(...) + 4` | Offset of that sequence, plus 4 to skip `QBCN`: where the encoded config starts. |
| `data[i:data.find(b"\x00", i)]` | Everything from there up to the next zero byte. |
| `enumerate(blob)` | Each byte `b` with its position `j`. |
| `b"qb!"[j % 3]` | The key byte for position `j`: q, b, !, q, b, !... (`%` = remainder). |
| `b ^ key` | XOR. |
| `bytes(...).decode()` | Turn the decoded bytes into text. |
| `ord("c") ^ ord("q")` | The number of the letter `c` XOR the number of `q`. |

**How this leads to the next step.** You know the exact encoded bytes that follow the magic. That is
enough for a precise rule of your own.

---

### Step 6 - Write a hex rule and test it on all nine samples

**The idea.** When you cannot match readable text, match the bytes. A hex string `{ 51 42 43 4E 12 50 1C }`
is `QBCN` plus the first three encoded config bytes: a pattern that only this family's encoded config
produces. Always test a new rule against **every** sample, good and bad. And know your tool's limits:
YARA's `xor` modifier only tries **single-byte** keys, so it cannot find a config scrambled with a
3-byte key.

**What we're going to do.** Write `QuillBeacon_XOR_Config` in VS Code, compile it in Python, scan all
nine samples, then show that the `xor` modifier finds nothing.

**Do it.** Open a **second** PowerShell window (leave Python running in the first), then:

```powershell
code C:\Users\omara\lab-work\QuillBeacon_XOR_Config.yar
```

In **VS Code**, paste this into the new, empty file and save (Ctrl+S):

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

Back at the Python `>>>` prompt:

```python
import yara
r = yara.compile(filepath=r"C:\Users\omara\lab-work\QuillBeacon_XOR_Config.yar")
{n: [m.rule for m in r.match(data=samples.load(n))] for n in samples.names()}
x = yara.compile(source='rule XorTry { strings: $a = "c2=sync" xor condition: $a }')
{n: [m.rule for m in x.match(data=samples.load(n))] for n in samples.names()}
```

**What you should see.**

```text
>>> {n: [m.rule for m in r.match(data=samples.load(n))] for n in samples.names()}
{'msteamsupd.exe': ['QuillBeacon_XOR_Config'], 'Q4_Payroll_Adjustment.xlsm': [], 'a.ps1': [], 'dnsx.ps1': [], 'img.php': [], 'teams_addin.exe': [], 'Invoice_Tracker.xlsx': [], 'track.php': [], 'Get-Inventory.ps1': []}
>>> {n: [m.rule for m in x.match(data=samples.load(n))] for n in samples.names()}
{'msteamsupd.exe': [], 'Q4_Payroll_Adjustment.xlsm': [], 'a.ps1': [], 'dnsx.ps1': [], 'img.php': [], 'teams_addin.exe': [], 'Invoice_Tracker.xlsx': [], 'track.php': [], 'Get-Inventory.ps1': []}
```

If the file has a typo, `yara.compile` raises a `yara.SyntaxError` with the line number; fix the file in
VS Code, save, and run the `r = ...` line again.

**What just happened.** Your rule matches **only** `msteamsupd.exe`: precise, no false positives.

The `xor` test matched nothing, not even the implant. YARA's `xor` modifier tries every **single-byte**
key on the text `c2=sync`. This config uses a **3-byte repeating key** (`q`, `b`, `!`), so no single byte
turns the encoded bytes back into `c2=sync`. For multi-byte keys you either match the known encoded bytes
(as your rule does) or decode first, which is what a sandbox or a config extractor does.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `code C:\Users\omara\lab-work\QuillBeacon_XOR_Config.yar` | Create/open the rule file in your work folder. |
| `rule QuillBeacon_XOR_Config` | The rule's name. |
| `meta:` | Description, author, ATT&CK (T1071.001 = C2 over web protocols). |
| `$blob = { 51 42 43 4E 12 50 1C }` | `51 42 43 4E` = `QBCN`; `12 50 1C` = encoded `c2=`. |
| `uint16(0) == 0x5A4D and $blob` | A PE file that contains those 7 bytes. |
| `yara.compile(filepath=r"...")` | Compile the rule from the file. `r"..."` keeps the backslashes as they are. |
| `samples.names()` | The nine sample names. |
| `r.match(data=samples.load(n))` | Scan the in-memory bytes of sample `n`. |
| `{n: [...] for n in ...}` | A dictionary: sample name → list of matching rule names. |
| `yara.compile(source='...')` | Compile a rule given as text instead of a file. |
| `$a = "c2=sync" xor` | Look for `c2=sync` XOR-ed with any single-byte key. |

**How this leads to the next step.** Your rule is precise because it combines the file type with a
family-unique pattern. What happens with the file-type check alone?

---

### Step 7 - False positives: a rule built on file type alone

**The idea.** `uint16(0) == 0x5A4D` is a *filter* that makes scanning fast. On its own it describes
"every Windows program on earth". A rule like that floods analysts with alerts on good files. That is
why every new rule is run against **goodware** before it is deployed.

**What we're going to do.** Write the deliberately bad rule `Bad_Any_PE` and scan the nine samples.

**Do it.** At the Python `>>>` prompt:

```python
bad = yara.compile(source="rule Bad_Any_PE { condition: uint16(0) == 0x5A4D }")
{n: [m.rule for m in bad.match(data=samples.load(n))] for n in samples.names()}
samples.load("teams_addin.exe")[:2]
```

**What you should see.**

```text
>>> {n: [m.rule for m in bad.match(data=samples.load(n))] for n in samples.names()}
{'msteamsupd.exe': ['Bad_Any_PE'], 'Q4_Payroll_Adjustment.xlsm': [], 'a.ps1': [], 'dnsx.ps1': [], 'img.php': [], 'teams_addin.exe': ['Bad_Any_PE'], 'Invoice_Tracker.xlsx': [], 'track.php': [], 'Get-Inventory.ps1': []}
>>> samples.load("teams_addin.exe")[:2]
b'MZ'
```

**What just happened.** `Bad_Any_PE` hits **`msteamsupd.exe` and `teams_addin.exe`**: the implant and the
harmless add-in, because both start with `MZ`. On a real network it would hit every `.exe` and `.dll`.
File type is a filter for speed, never a detection by itself. Always run new rules against a goodware
set (here the four benign samples; in real life a clean Windows installation and your company's own
software) before deploying.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `rule Bad_Any_PE { condition: ... }` | A rule with no strings, only a condition. |
| `uint16(0) == 0x5A4D` | First two bytes are `MZ`. |
| `samples.load("teams_addin.exe")[:2]` | Show the benign add-in's first two bytes: also `MZ`. |

**How this leads to the next step.** YARA answered "what is this file?". The file's **hash** answers
"where else has this exact file been?": on the wire, on disk, in mail and in threat intelligence.

---

### Step 8 - Pivot on the hash: network and endpoint (Splunk)

**The idea.** A SHA256 hash is the most precise pivot there is: one value identifies one exact file.
Zeek computes hashes of files it sees crossing the network (`files.log`), Sysmon records the hash of every
program it sees start (the `Hashes` field, in upper case), and you can find both without ever opening the
file. Close the Python prompt first if you like: type `exit()`.

**What we're going to do.** Search Zeek's file log and Sysmon's process events for the implant's hash
from step 1.

**Do it.** In the Splunk search bar (time picker **All time**), first the network:

```spl
index=zeek sourcetype="zeek:files" sha256=88a8cccf1402de2accc7ff68c028b073e5d2357421d20f83a95ce9c17a372987
| table _time id.orig_h id.resp_h mime_type seen_bytes md5 sha256
```
<!-- expect: 10.10.20.57; 203.0.113.80; application/x-dosexec; 12152 -->

then the endpoint:

```spl
index=sysmon EventID=1 Hashes="*SHA256=88A8CCCF1402DE2ACCC7FF68C028B073E5D2357421D20F83A95CE9C17A372987*"
| stats count by Computer Image ParentImage
```
<!-- expect: WS-FIN-07.meridian.local; powershell.exe; fodhelper.exe -->

**What you should see.**

```text
_time                          id.orig_h    id.resp_h     mime_type              seen_bytes  md5                               sha256
-----------------------------  -----------  ------------  ---------------------  ----------  --------------------------------  ----------------------------------------------------------------
2026-12-09T09:31:46.094+00:00  10.10.20.57  203.0.113.80  application/x-dosexec  12152       8acfee1f94e177e1cb25ad3afea3f050  88a8cccf1402de2accc7ff68c028b073e5d2357421d20f83a95ce9c17a372987
```

```text
Computer                  Image                                                                    ParentImage                                                count
------------------------  -----------------------------------------------------------------------  ---------------------------------------------------------  -----
WS-FIN-07.meridian.local  C:\Users\j.harlow\AppData\Roaming\Microsoft\Teams\update\msteamsupd.exe  C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe  1
WS-FIN-07.meridian.local  C:\Users\j.harlow\AppData\Roaming\Microsoft\Teams\update\msteamsupd.exe  C:\Windows\System32\fodhelper.exe                          1
```

**What just happened.** (a) **Zeek** saw the implant cross the network at 09:31:46: downloaded by
**10.10.20.57** (WS-FIN-07) from **203.0.113.80**, a Windows executable (`application/x-dosexec`) of
**12,152 bytes**, the same size you measured in step 4. Zeek decompressed the gzip download and hashed the
real file. (b) **Sysmon** saw it run **twice** on WS-FIN-07: first started by PowerShell (the stager), then
again from `fodhelper.exe`, the elevated second run after the UAC bypass.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `index=zeek sourcetype="zeek:files"` | Zeek's `files.log`: one row per file seen in network traffic. |
| `sha256=88a8cc...` | Exact match on the hash (Zeek writes it in lower case). |
| `id.orig_h` / `id.resp_h` | The connection's originator (the client) and responder (the server). |
| `mime_type`, `seen_bytes` | File type Zeek detected from the content; how many bytes it saw. |
| `Hashes="*SHA256=88A8CC...*"` | Sysmon stores `MD5=...,SHA256=...,IMPHASH=...` in one field, upper case, so wildcard both sides. |
| `\| stats count by Computer Image ParentImage` | One row per host, program path and parent. |

**How this leads to the next step.** The same hash exists in the Defender and Sentinel tables, and the
attachment's hash leads to the mailboxes. Those are in KQL.

---

### Step 9 - Pivot on the hash: Defender, threat intelligence and email (KQL)

**The idea.** Defender records file creations with their SHA256 (`DeviceFileEvents`). Sentinel's
`ThreatIntelligenceIndicator` table holds indicators from partners: if a hash is listed, you get
context (malware family, confidence) for free. And Defender for Office records every email attachment's
hash (`EmailAttachmentInfo`), so one hash tells you who received the phishing file.

**What we're going to do.** Run three KQL queries for the implant hash, and two for the attachment hash
(`f709218d3ab670365d9e7c79e7f2bd05a194150b3c5e2e44855c3ef51c89bdf0`, from step 1).

**Do it.** In the KQL console (http://localhost:5000/kql), one query at a time, Ctrl+Enter each. (c)
Defender file creation:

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

The attachment, who received it:

```kql
EmailAttachmentInfo
| where SHA256 == "f709218d3ab670365d9e7c79e7f2bd05a194150b3c5e2e44855c3ef51c89bdf0"
| summarize Recipients = dcount(RecipientEmailAddress), Mailboxes = make_set(RecipientEmailAddress) by FileName, SenderFromAddress
```
<!-- expect: Q4_Payroll_Adjustment.xlsm; 5; payroll-notice@meridian-freight-hr.test -->

and where it landed:

```kql
EmailAttachmentInfo
| where SHA256 == "f709218d3ab670365d9e7c79e7f2bd05a194150b3c5e2e44855c3ef51c89bdf0"
| join kind=inner (EmailEvents | project NetworkMessageId, RecipientEmailAddress, DeliveryLocation) on NetworkMessageId, RecipientEmailAddress
| summarize count() by DeliveryLocation
```
<!-- expect: Inbox/folder; Junk folder; 4 -->

**What you should see.**

```text
Timestamp               DeviceName                FolderPath                                                               InitiatingProcessFileName
----------------------  ------------------------  -----------------------------------------------------------------------  -------------------------
2026-12-09T09:31:47.5Z  ws-fin-07.meridian.local  C:\Users\j.harlow\AppData\Roaming\Microsoft\Teams\update\msteamsupd.exe  powershell.exe
```

```text
ThreatType           Description              ConfidenceScore  SourceSystem
-------------------  -----------------------  ---------------  ------------
QuillBeacon implant  QuillBeacon x64 implant  95               PartnerCERT
```

```text
FileName                    SenderFromAddress                        Recipients  Mailboxes
--------------------------  ---------------------------------------  ----------  ------------------------------------------------------------------
Q4_Payroll_Adjustment.xlsm  payroll-notice@meridian-freight-hr.test  5           ["j.harlow@meridianfreight.com", "p.nakamura@meridianfreight...", ...]
```

```text
DeliveryLocation  count_
----------------  ------
Inbox/folder      4
Junk folder       1
```

**What just happened.** (c) **Defender** saw PowerShell write the implant to
`...\Teams\update\msteamsupd.exe` at 09:31:47.5, about 1.5 seconds after Zeek saw the download finish.
(d) **Threat intelligence** knows the hash: "QuillBeacon x64 implant", confidence **95**, from
**PartnerCERT**. That one row turns "unknown executable" into "known malware family".

The attachment reached **5** mailboxes from `payroll-notice@meridian-freight-hr.test`: **4** in the inbox,
**1** in junk. All five recipients must be checked, not only j.harlow who opened it. One value linked the
network, endpoint, email and threat-intelligence views of the same file.

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `DeviceFileEvents \| where SHA256 == "..."` | Defender file events for this exact file (lower case, exact match). |
| `InitiatingProcessFileName` | The process that wrote the file. |
| `ThreatIntelligenceIndicator \| where FileHashValue == "..."` | Look the hash up in the TI table. |
| `ConfidenceScore`, `SourceSystem` | How sure the source is (0-100), and who provided it. |
| `EmailAttachmentInfo` | One row per attachment per recipient. |
| `dcount(RecipientEmailAddress)` | Number of distinct recipients. |
| `make_set(...)` | The list of distinct recipient addresses. |
| `join kind=inner (EmailEvents \| project ...) on NetworkMessageId, RecipientEmailAddress` | Add each message's `DeliveryLocation` from `EmailEvents`, matching on message ID and recipient. |
| `summarize count() by DeliveryLocation` | How many landed in each folder. |

**How this leads to the next step.** So far YARA scanned bytes in memory. Sometimes you must scan real
files in a folder: a web root, a share, a disk image.

---

### Step 10 - Scan a folder, and scan suspicious files safely

**The idea.** `.\lab yara` followed by a folder name scans every file under that folder with the lab's rules. Scanning a
folder you expect to be clean is also a false-positive test. Scanning *malicious* files on a Windows
machine is different: Windows Defender may quarantine them while you work, and you must never disable
Defender for a whole folder to make that stop.

**What we're going to do.** Scan the `stacks` folder (the lab's configuration files), then compare the
safe ways to scan the samples.

**Do it.** In PowerShell, in `C:\Users\omara\soc-lab`:

```powershell
.\lab yara stacks
```

Then, at the Python `>>>` prompt (start it with `.\.venv\Scripts\python` if you closed it), scan two
samples in memory with the lab's rules:

```python
from labctl import samples
from labctl.yara_scan import match_bytes
match_bytes(samples.load("img.php"))
match_bytes(samples.load("track.php"))
```

**What you should see.**

```text
0 match(es) in 56 file(s).
```

```text
>>> match_bytes(samples.load("img.php"))
['PHP_Webshell_Request_To_Exec']
>>> match_bytes(samples.load("track.php"))
[]
```

**What just happened.** **0 matches in 56 files**: the configuration files are clean, and the lab's rules
do not misfire on ordinary text and YAML. In memory, the webshell matches its rule and the harmless PHP
page matches nothing.

To scan the samples **as files on disk**, you have three options, from safest to least safe:

1. **Keep scanning in memory** with `labctl.yara_scan.match_bytes()`, as above. Nothing touches the disk.
2. **Scan inside a Linux container**: its filesystem lives in Docker's WSL virtual machine, which Windows
   Defender does not scan. Copy the `.b64` files in, decode them with Python *inside* the container, and
   run the `yara` command-line tool there with `-r` (recursive) on that folder.
3. `.\lab samples extract` writes the decoded samples to `samples\decoded\` (git-ignored). Defender may
   quarantine some within seconds; that is expected, because they imitate malware.

Never disable Defender for the whole repository to make option 3 "work".

**The command, piece by piece.**

| Piece | What it does |
|---|---|
| `.\lab yara stacks` | Compile the lab rules and scan every file under `stacks\`, printing each match and a total. |
| `0 match(es) in 56 file(s).` | Number of rule matches, and of files scanned. |
| `from labctl.yara_scan import match_bytes` | The lab's "scan these bytes with all lab rules" helper. |
| `match_bytes(data)` | Sorted list of the lab rules that match `data`. |

**How this leads to the next step.** That completes the file side of the incident. The next lesson puts
everything you have detected so far onto one map: MITRE ATT&CK.

---

## What you learned

- A YARA rule = meta + strings + condition. Strong rules combine a cheap file-type check, a family-unique
  marker and "N of" several behaviour strings.
- The lab's samples are stored XOR(0x5A) + base64 and decoded only in memory; `.\lab yara` proves every
  bad sample matches and no benign one does.
- Strings show a binary's purpose; the QuillBeacon config is XOR-encoded with the 3-byte key `qb!`
  (`c2=` → `12 50 1C`) and gives C2, 60 s sleep, 10 % jitter, victim WS-FIN-07.
- YARA's `xor` modifier only tries single-byte keys; match the encoded bytes or decode first.
- A file-type-only rule (`Bad_Any_PE`) hits good and bad PE files alike: always test against goodware.
- One SHA256 links Zeek `files.log`, Sysmon `Hashes`, `DeviceFileEvents`, threat intelligence and email
  attachments (5 mailboxes: 4 inbox, 1 junk).

## Practice on your own

**1. The stager `a.ps1` also crossed the network. Find it in Zeek using only its hash from
`.\lab samples list`.** (Splunk.)

<details><summary>Answer</summary>

```spl
index=zeek sourcetype="zeek:files" sha256=0c5abe5227ed4771d3d9fe83fd4500d4b98678e2b2ffffd83ebcd51b5fae66f4
| table _time id.orig_h id.resp_h mime_type seen_bytes
```
<!-- expect: 10.10.20.57; 203.0.113.80; text/plain; 537 -->

09:31:43, from 203.0.113.80 to 10.10.20.57, 537 bytes of `text/plain`: three seconds before the implant
itself (09:31:46).
</details>

**2. Where did the phishing attachment land on disk, and which program wrote it?** (KQL, hash from step 1.)

<details><summary>Answer</summary>

```kql
DeviceFileEvents
| where SHA256 == "f709218d3ab670365d9e7c79e7f2bd05a194150b3c5e2e44855c3ef51c89bdf0"
| project Timestamp, DeviceName, FolderPath, InitiatingProcessFileName
```
<!-- expect: ws-fin-07.meridian.local; OUTLOOK.EXE -->

On WS-FIN-07 at 09:31:18, written by `OUTLOOK.EXE` into Outlook's temporary attachment folder
(`...\INetCache\Content.Outlook\...`): j.harlow opened it from the mail.
</details>

**3. Which other file hash does the threat-intelligence table know?**

<details><summary>Answer</summary>

```kql
ThreatIntelligenceIndicator
| where isnotempty(FileHashValue)
| project FileHashValue, Description, ConfidenceScore
```
<!-- expect: Loader used by a ransomware affiliate; 75 -->

Two hashes: the QuillBeacon implant (95) and a "Loader used by a ransomware affiliate" (75). The second
does not appear anywhere in this scenario's data: a TI feed always holds far more than one incident.
</details>

**4. Write a rule `PHP_Exec_From_Request` that matches `img.php` but not `track.php`, and test it in
memory.** (Hint: look at `samples.load("img.php")` first.)

<details><summary>Answer</summary>

`samples.load("img.php")` shows a four-line PHP file that takes the request parameter `c`
(`$_REQUEST['c']`) and runs it as a shell command. `track.php` also starts with `<?php` but reads
`$_GET['id']`. At the Python `>>>` prompt (after `import yara` and `from labctl import samples`):

```python
w = yara.compile(source='rule PHP_Exec_From_Request { strings: $php = "<?php" $req = "$_REQUEST" $c = "[\'c\']" condition: $php at 0 and $req and $c }')
{n: [m.rule for m in w.match(data=samples.load(n))] for n in samples.names()}
```

```text
{'msteamsupd.exe': [], 'Q4_Payroll_Adjustment.xlsm': [], 'a.ps1': [], 'dnsx.ps1': [], 'img.php': ['PHP_Exec_From_Request'], 'teams_addin.exe': [], 'Invoice_Tracker.xlsx': [], 'track.php': [], 'Get-Inventory.ps1': []}
```

Only `img.php` matches. `$php at 0` means "`<?php` at offset 0" (the file starts with it). The `\'`
inside the Python text become plain `'` in the rule. On real servers attackers rename the parameter, so
a production rule would also look for the command-execution functions themselves.
</details>

## Clean up

When you are done with this lesson, in PowerShell in `C:\Users\omara\soc-lab`:

```powershell
.\lab lesson stop 10
```

This stops the services this lesson started, resets the lesson state and frees the memory. Your data is
kept, so the next start is quick. `.\lab lesson stop 10 --wipe` also deletes the stored data, so the next
start rebuilds everything from scratch (slower). Your rule files in `C:\Users\omara\lab-work` are not
touched.

## Next lesson

[11 - MITRE ATT&CK: map the attack, measure your coverage](11-mitre-attack.md)
