# Optional: the real Microsoft Sentinel and Defender XDR

You don't need a cloud account for this lab. The KQL engine here is Microsoft's own Kusto engine
(the Azure Data Explorer emulator), and the tables use the real Sentinel and Defender column names. When you
want the real portals for your CV or interviews:

## Free and low-cost options

* **Log Analytics demo workspace.** Microsoft hosts a demo workspace with sample Sentinel-style
  data (Azure portal → search "Log Analytics demo"). It's free with a Microsoft account and good for KQL practice on
  different data.
* **Azure free account.** New accounts get trial credit, and a new Sentinel workspace has a free
  trial period for ingested data. Create a Log Analytics workspace, enable Microsoft Sentinel,
  and keep ingestion small. Check current pricing and set a **budget alert** first.
* **Azure Data Explorer free cluster.** A free, cloud-hosted Kusto cluster you can load the
  lab's CSVs into (`data/out/kusto/*.csv`) to query from the web UI.
* **Defender XDR.** It needs a Microsoft 365 E5/Defender trial tenant. Advanced hunting there
  uses the same `Device*`, `Email*` and `Alert*` tables you practise here.

## Moving the lab's content to a real workspace

* `detections/sentinel/*.yaml` use the same format as the Azure-Sentinel GitHub repository.
  In Sentinel go to **Analytics → Import**, or paste the query into a new scheduled rule and copy the
  entity mappings.
* KQL generated from Sigma (`detections/generated/kql/`) runs on Defender advanced hunting
  as-is for `Device*` tables. The `Sysmon` and `SystemEvents` parsers are lab functions; in a real
  workspace use the community Sysmon parser for the `Event` table.
* Watchlists: `_GetWatchlist()` works the same. Create watchlists named `HighValueAssets` and
  `Identities` from `stacks/splunk/apps/soclab/lookups/*.csv`.

Real cloud resources cost money. Delete the resource group when you're done.
