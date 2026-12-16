# Setting up on Windows 11

## What you need

* Windows 11 (Home is fine), 16 GB RAM, about 25 GB free disk space for Docker images
* **Docker Desktop** with the WSL2 backend
* Python 3.11+ (`py -3.12`). The `.\lab` launcher creates its own `.venv` on first run.
* Git, VS Code, and the GitHub CLI `gh` (lessons 01 and 14)
* Optional: an NVIDIA GPU with 6 GB or more for the free local AI model in lesson 13

All of them install from PowerShell with `winget` (then restart the PC once, for Docker Desktop):

```powershell
winget install -e --id Docker.DockerDesktop
winget install -e --id Git.Git
winget install -e --id Python.Python.3.12
winget install -e --id GitHub.cli
winget install -e --id Microsoft.VisualStudioCode
```

## 1. The hypervisor must be on

Docker Desktop (WSL2) needs Windows' hypervisor. If Docker never reaches "Engine running" and
`wsl -d docker-desktop` says `HCS_E_HYPERV_NOT_INSTALLED`, the hypervisor is off. In
**Terminal (Admin)**:

```powershell
bcdedit /set "{current}" hypervisorlaunchtype auto
dism.exe /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart
```

Then **Start → Restart**. Shut down with Fast Startup can skip the change.

### Keeping VirtualBox fast: two boot entries

VirtualBox runs faster with the hypervisor off. To pick at boot instead of toggling, keep the
default entry for Docker and add a second entry for VirtualBox:

```powershell
bcdedit /copy "{current}" /d "Windows 11 - VirtualBox mode"
# copy the {GUID} it prints:
bcdedit /set "{GUID}" hypervisorlaunchtype off
bcdedit /timeout 5
```

VirtualBox 7.x also runs while the hypervisor is on, just slower.

## 2. Give Docker enough memory: `%USERPROFILE%\.wslconfig`

```ini
[wsl2]
memory=10GB
swap=8GB
kernelCommandLine = sysctl.vm.max_map_count=262144
```

Create the file in Notepad (`notepad $HOME\.wslconfig`) and paste the lines above. `memory=10GB` suits a
16 GB PC. `max_map_count` is required by the Wazuh indexer (OpenSearch). After saving, run `wsl --shutdown`
and restart Docker Desktop. `.\lab doctor` checks both settings.

## 3. Download the lab and run it

```powershell
cd $HOME
git clone https://github.com/omaralraas/soc-lab.git
cd soc-lab
.\lab doctor
.\lab lesson start 00
```

`.\lab doctor` checks Docker, memory, ports and images, and fixes nothing behind your back: it says what
to change. The first start pulls images (Splunk is about 8 GB, Kusto about 5 GB, Wazuh about 8 GB, Zeek/Suricata about
1.5 GB). It also downloads the ET Open Suricata rules once.

## 4. PowerShell notes

* `.\lab` runs `lab.cmd`, which works even when script execution policy blocks `.ps1` files.
* In PowerShell, quote queries with **single quotes** so `$` and `"` survive:
  `.\lab spl 'index=sysmon EventID=1 | stats count by Image'`
* Times in every tool are **UTC**. The scenario day is "yesterday" (UTC), so search
  *All time* or *Last 7 days*.

## 5. Windows Defender

The repo contains harmless files that *look* malicious (a fake implant, a webshell, a macro
document). They are stored XOR + base64 encoded and decoded only in memory, so Defender
ignores them. If you run `.\lab samples extract`, Defender may quarantine the decoded copies.
That's expected, and a good moment to look at the detection in Windows Security.

## 6. Optional: Sysmon on your own PC

The lab gives you realistic Sysmon data without installing anything. To see Sysmon on your own
machine (a system driver, so admin rights are needed), install it from Microsoft Sysinternals with a
community config such as SwiftOnSecurity's or Olaf Hartong's sysmon-modular, then compare your events
with the lab's in Event Viewer → Applications and Services Logs → Microsoft → Windows → Sysmon.
