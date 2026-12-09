# Review guide

Judge each finding by one question: **does the project's stated purpose need this?**

| Category | Check | Red flag |
|---|---|---|
| auto-run | What command runs, and when? | Runs on open, install or session start; calls an obscure or large script |
| prompt-injection | Is it addressed to an AI agent? | Asks to hide, skip review, or run something unrelated to the task |
| hidden-content | Why is it invisible? | Any hidden instruction. Zero-width characters can be normal in some languages |
| data-theft / network | Trace source to destination | Reads secrets or environment, then sends; destination unrelated to the project |
| obfuscation / opaque | Is there readable source? | Packed or binary code with no source or build explanation |
| token-burn | Is the cost proportional? | Always-loaded long files, "read everything", loops, forced subagents, many MCP servers |

For `domains_referenced`, group them: expected for this project, telemetry, unexplained. List unexplained ones in the report.

Findings in documentation or security tooling are often examples. Confirm whether anything executes them.

Also check dependency names for typosquats if a manifest is present. The scanner does not do this, and does not check dependency code.
