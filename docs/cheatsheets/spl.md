# SPL cheat sheet (with lab examples)

Search **All time** (the scenario is yesterday, UTC). Commands are piped left to right.

## Find events
```spl
index=sysmon EventID=1 Image="*\\powershell.exe"          # wildcard, escaped backslash
`sysmon` EventID=3 DestinationPort=80                      # lab macro = index=sysmon sourcetype=sysmon:json
`winsec` EventID IN (4624, 4625) LogonType=3               # Windows Security events
index=linux "Failed password"                              # raw text search
NOT Image="*\\svchost.exe"   OR   (A OR B)                 # boolean logic (AND is implicit)
```

## Shape results
```spl
| table _time Computer User Image CommandLine
| stats count, dc(Computer) AS hosts, values(User) AS users BY Image
| top limit=10 DestinationIp            | rare ParentImage
| sort - count                          | head 20
| eval cmd_len=len(CommandLine), is_ps=if(match(Image, "(?i)powershell"), 1, 0)
| where cmd_len > 200                   | search hosts > 1
| rex field=_raw "from (?<src>\d+\.\d+\.\d+\.\d+)"
| rename id.orig_h AS src               | fields - _raw
| timechart span=1h count BY Computer
| transaction src maxspan=5m            # group related events (slow; prefer stats)
| streamstats current=f last(_time) AS prev BY src | eval gap=_time-prev     # beacon intervals
| dedup Computer Image
```

## Enrich
```spl
| lookup soclab_threat_intel indicator AS QueryName OUTPUT threat confidence
| `ti_match(DestinationIp)`              # lab macro -> ti_threat, ti_confidence
| `asset_enrich(src_ip)`                 # -> asset_host, asset_owner, asset_criticality
| inputlookup soclab_assets.csv           # (start of search) read a lookup
```

## Fast counting
```spl
| tstats count WHERE index=* BY index sourcetype
| metadata type=sourcetypes index=zeek
```

## Gotchas
* Field names are case-sensitive (`EventID` ≠ `eventid`); values are not (`Image=*POWERSHELL*` works).
* Zeek fields contain dots: in `eval`/`where` quote them, e.g. `where 'id.resp_p'=53`.
* `stats` drops raw events; use `eventstats` to add a stat while keeping events.
* Never use `| delete` outside the lab (it needs the `can_delete` role for good reason).
