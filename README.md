# repo-guard

A Claude skill that vets an untrusted repository, skill, plugin or MCP server **before** you use it.

It reads the code without running anything and looks for:

- hidden instructions and invisible characters
- auto-run hooks
- code that reads secrets and can send data out
- instructions that waste tokens (read-everything rules, loops, forced extra agents)

Then it checks the project's reputation and open issues, compares the project with what you need, and gives a short report with a verdict: **do not use**, **use with caution**, **no red flags found** or **incomplete**.

repo-guard never calls a project "safe". A clean result only means the static checks found no red flags. It does not check dependencies, code downloaded later, or git history.

## Install

Copy this folder into your agent's skills directory, for example `~/.claude/skills/repo-guard/`, then start a new session.

## Use

Ask your agent: "Check this repo for red flags before I use it", followed by a GitHub link or a local folder.

Requirements: Python 3 for the scanner, and internet access to GitHub for the reputation check.

## Layout

```
SKILL.md
scripts/scan.py
scripts/reputation.py
references/review-guide.md
references/reviews-and-fit.md
LICENSE
```

## Licence

MIT. See `LICENSE`.
