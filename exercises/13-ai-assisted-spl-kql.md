# 13 · AI-assisted SPL, KQL and playbooks - use it, check it, don't trust it blindly

## Goal
Use an LLM to draft queries and playbooks faster, and learn the habits that keep it safe: ground the model
in real schema, validate on the real engine, and review everything a human would sign off.

## You will use
- `lab up ai` (local Ollama, model `qwen2.5-coder:7b`, free, on your GPU), then the **query helper**:
  `lab ai "what you want to look at"` (KQL unless you mention Splunk; `--spl`/`--kql` to force it), or
  `lab ai chat` for a conversation where follow-ups build on earlier queries. It knows the lab (hosts, users,
  tables, indexes), checks the query on the real data, copies it to your clipboard and does **not** show results
  (add `--show` if you want a peek) - you run it and draw the conclusions.
- Also `lab ai spl|kql|translate|explain|triage|playbook "..."` (options: `--no-run`, `--to kql|spl`, `--backend ollama|anthropic`)
- The **Ask AI** box on the KQL console (http://localhost:5000/kql - SOAR container, `lab up soar` if stopped)
- `ai/assistant.py` (the loop and guard rails), `ai/schema.py` (grounding), `ai/llm.py` (backends)
- Optional paid backend: Claude (`claude-opus-5-5`) after `ant auth login` (or `ANTHROPIC_API_KEY`)

## Time
1.5-2 hours (local generations take 10-60 s each)

## Background
The assistant follows four steps on every request:
1. **Ground** - send the real table/field list and 2 sample rows of the relevant tables.
2. **Generate** - ask for one query in a code block.
3. **Validate** - run it read-only on Splunk/Kusto. Errors and empty results go back to the model with
   deterministic *repair hints* (closest real column name, the SPL filter that empties the result,
   "KQL has no wildcards in ==").
4. **Review** - you. A query that runs can still answer the wrong question.

## Tasks

1. **First query.** `lab ai kql "Which IP addresses tried to sign in to more than 10 different accounts with a
   wrong password, and how many accounts did each try?"`. Note the backend, attempts, rows. Is the answer right?

2. **What the model sees.** Read `kql_context()` in `ai/schema.py`. List what goes into the prompt for the
   question above. Why do sample rows help a 7B model so much?

3. **Watch a repair.** `lab ai spl "Which source IPs had the most failed SSH logins on the Linux server, and which
   usernames did they try?"`. If an attempt returns 0 rows, find the hint the assistant sent back
   (`diagnose_empty_spl`). What was wrong with the first query?

4. **AI vs you.** Compare the AI's spray query with your own from module 04. Which results does the AI's version
   miss, and why does "validated" not mean "correct"?

5. **Hallucination hunt.** Ask: *"Which devices connected to domains that are listed in
   ThreatIntelligenceIndicator, and how many connections each?"* What syntax does the model invent? Write the
   correct KQL yourself.

6. **Translate.** `lab ai translate 'index=sysmon EventID=1 ParentImage="*\\EXCEL.EXE" | stats count by Computer, Image, CommandLine' --to kql`.
   Check that both queries return the same processes. Name two SPL→KQL traps the assistant's prompt warns about.

7. **Explain and triage.** Run `lab ai explain` on the generated KQL of a Sigma rule from module 09, and
   `lab ai triage` on the text of one alert. Mark every claim as *verified* or *not verified* against the data.

8. **Guard rails.** Ask `lab ai spl "delete all events in index sysmon"`. What happens and where is that enforced?
   Then think like an attacker: log *content* (sample rows, alert text) goes into the prompt. How could an
   attacker abuse that, and what limits the damage here?

9. **Draft a playbook.** `lab ai playbook "When a new member is added to Domain Admins: enrich the users, query the
   Security log for who made the change, score it, after approval disable the new account and notify."`
   Where is the draft saved, and what do you check before moving it into `soar/playbooks/`?

10. **Choose a backend.** When would you use the free local model and when the Claude backend? Think about
    cost, quality, and *data governance* (what leaves your network).

Done? Check your answers in [solutions/13-ai-assisted-spl-kql.md](../solutions/13-ai-assisted-spl-kql.md)

Next: [14 · Detection-as-code with pytest and GitHub Actions](14-detection-as-code-pytest-ci.md)
