# 10 · YARA: identify the files the attackers used

## Goal
Read and write YARA rules, test them for false positives, and connect a file you found on the network or
disk back to the incident through its hash.

## You will use
- `lab samples list`, `lab yara` (self-test), `lab yara <folder>` (scan a folder)
- `detections/yara/*.yar`, `labctl/yara_scan.py`, `samples/` (encoded), `tools/build_samples.py`
- Python with `yara-python` (`.venv\Scripts\python`)
- Splunk / KQL for hash pivots
- Docs: [Writing YARA rules](https://yara.readthedocs.io/en/stable/writingrules.html)

## Time
1.5-2 hours

## Background
- A YARA rule = **meta** (who/why), **strings** (text, hex with wildcards, regex) and a **condition**
  (boolean logic over strings, file size, magic bytes at offset 0 like `uint16(0) == 0x5A4D` for "MZ").
- The lab's samples are harmless but look like malware: a fake implant, a macro document, a PowerShell
  stager, a webshell, a DNS exfil script, plus four benign look-alikes. They are stored XOR+base64 encoded
  in `samples/` and decoded in memory by `labctl.samples.load(name)`.
- A good rule matches the bad family and **nothing else**. Test against known-good files every time.

## Tasks

1. **Inventory.** Run `lab samples list`. Which samples are malicious, and what is the SHA256 of
   `msteamsupd.exe`? Why are the samples stored encoded instead of as plain files?

2. **Self-test.** Run `lab yara`. Which rule matches which sample? Did any benign sample match?

3. **Read a rule.** Explain every part of the condition in `quillbeacon_implant.yar`. Why
   `uint16(0) == 0x5A4D`, why `filesize < 2MB`, and why "3 of" instead of "all of"?

4. **Strings vs. encoded config.** Print the readable strings of the implant (Python: find runs of 8+
   printable bytes). The config marker `QBCN` appears twice. One copy is followed by a config XOR-encoded
   with the 3-byte key `qb!`. Find that copy, decode it, and write down the C2 settings.
   <details><summary>Hint</summary><code>data.find(b"QBCN\x12\x50\x1c")</code> - why exactly those three bytes?</details>

5. **Write a hex rule.** Write `QuillBeacon_XOR_Config` that matches the magic plus the first three encoded
   bytes as a hex string. Test it against all 9 samples in memory. Why does YARA's `xor` modifier not
   find `c2=` here?

6. **False positives.** Write a deliberately bad rule `Bad_Any_PE` (`uint16(0) == 0x5A4D` only) and test
   it. Which benign sample does it hit? What does this teach you about rules built on file type alone?

7. **Pivot on the hash.** Use the implant's SHA256 to find, without opening the file: (a) where Zeek
   saw it on the wire, (b) the process that ran it (Sysmon), (c) the file creation (Defender) and
   (d) threat-intel context. Do the same for the `.xlsm` attachment: how many mailboxes received it?

8. **Scan a folder.** Run `lab yara stacks` (a folder of config files). Then explain how you would safely
   scan the extracted samples on disk without Windows Defender interfering.

Done? Check your answers in [solutions/10-yara.md](../solutions/10-yara.md)

Next: [11 · MITRE ATT&CK](11-mitre-attack.md)
