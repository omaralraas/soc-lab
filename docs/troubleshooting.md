# Troubleshooting

Run `.\lab doctor` first. It checks Docker, memory, `vm.max_map_count`, images and ports.

| Symptom | Cause / fix |
|---|---|
| Docker never says "Engine running"; `HCS_E_HYPERV_NOT_INSTALLED` | Hypervisor off. See [setup-windows.md](setup-windows.md#1-the-hypervisor-must-be-on). |
| Laptop crawls, containers restart | Too many stacks at once. `.\lab status`, then `.\lab down wazuh` (or splunk/kusto). |
| `lab start splunk` waits a long time | First start takes 3–5 min (Ansible provisioning). `docker logs -f soclab-splunk` |
| Splunk search finds the index but no fields | Check sourcetype/props. Windows JSON relies on the `[source::WinEventLog...]` override in `stacks/splunk/apps/soclab/default/props.conf` (exercise 03). |
| Splunk says data is already loaded | `.\lab load splunk --force` wipes the lab indexes and reloads. |
| Splunk license expired (after 60 days) | Settings → Licensing → change to **Free** (no alerts/auth), or request a free 6-month Splunk developer license, or `.\lab down splunk --wipe` and start again. |
| KQL: `Failed to resolve table` | Stack up but not loaded: `.\lab load kusto`. |
| KQL console (5000) says Kusto not reachable | `.\lab start sentinel`. The console itself is the `soclab-soar` container (`.\lab up soar`). |
| Wazuh indexer keeps restarting | `vm.max_map_count` too low (see `.\lab doctor`) or not enough RAM. Stop other stacks. |
| Wazuh rule edits have no effect | Run `.\lab wazuh rules`. It copies the rules in and runs Wazuh's config test before restarting. A plain `docker restart` does **not** pick up edits. |
| `lab wazuh rules` says the config test failed | Your XML is broken. The message has the line number. Nothing was restarted, so the old rules still run. |
| No Wazuh alerts after `lab wazuh replay` | Wait ~30 s; search `wazuh-alerts-*` for "Last 24 hours" *of real time* (replay timestamps are when they were ingested). |
| SOAR gets no Splunk/Wazuh alerts | The SOAR must be up: `.\lab up soar` (or `.\lab soar` in a terminal). Containers reach it at `host.docker.internal:5000`. |
| Edited a playbook, nothing changed | Playbooks load at start: `docker restart soclab-soar`. |
| Web console (Ask AI, SOAR) behaves like an older version | The container loads the lab's Python code when it starts. After any update: `docker restart soclab-soar`. |
| `lab ai` is slow | First call loads the model (~20 s). With a GPU each answer takes ~5–20 s; on CPU only, 30–90 s. |
| `lab ai`: "No AI backend available" | `.\lab start ai` (local, free), or for Claude: `ant auth login` (or set `ANTHROPIC_API_KEY`). |
| Port already in use | Another program uses 8000/8080/8443/5000. Stop it or change the port in `stacks/<stack>/compose.yml`. |
| `pytest` skips many tests | Engine tests skip when their stack is down. Start the stack and load it, then rerun. |
| Start completely fresh | `.\lab down all --wipe`, delete `data\out`, then `.\lab start splunk`. |
