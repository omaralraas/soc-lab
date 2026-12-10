#!/usr/bin/env python3
"""Wazuh -> SOC lab SOAR. Wazuh calls: custom-soclab-soar.py <alert_file> <api_key> <hook_url> [...]"""
import json
import sys
import urllib.request


def main():
    alert_file, hook_url = sys.argv[1], sys.argv[3]
    with open(alert_file, encoding="utf-8") as f:
        alert = json.load(f)
    req = urllib.request.Request(hook_url, data=json.dumps(alert).encode(), headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=10).read()
    except Exception as e:  # never crash integratord; the SOAR may simply not be running
        with open("/var/ossec/logs/integrations.log", "a") as log:
            log.write(f"custom-soclab-soar: {e}\n")

if __name__ == "__main__":
    main()
