# Setting up on Linux (and macOS)

The lessons are written for Windows and PowerShell, but the lab itself runs on Linux too: the CI
tests every engine on Ubuntu. Wherever a lesson says `.\lab`, type `./lab`. A few lesson steps use
PowerShell-only commands (for example decoding base64); use your shell's equivalent or install
PowerShell (`pwsh`) for Linux.

## What you need

* 16 GB RAM and about 25 GB free disk space for Docker images
* Docker Engine with the compose plugin (or Docker Desktop), with your user in the `docker` group
* Python 3.11+ with `venv` (on Debian/Ubuntu: `sudo apt install python3-venv`)
* Git, plus VS Code and the GitHub CLI `gh` for lessons 01 and 14

## Wazuh needs one kernel setting

The Wazuh indexer (OpenSearch) refuses to start without it:

```bash
sudo sysctl -w vm.max_map_count=262144
echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-soc-lab.conf   # keep it after a reboot
```

## Download the lab and run it

```bash
git clone https://github.com/omaralraas/soc-lab.git
cd soc-lab
./lab doctor              # checks Docker, memory, ports and images; the first run creates .venv
./lab lesson start 00
```

Then open `lessons/00-setup-and-tour.md`.

## macOS

Untested. Docker Desktop works the same way, but some of the images may be built for x86-64 only, so
on Apple Silicon expect slow emulation or containers that don't start.
