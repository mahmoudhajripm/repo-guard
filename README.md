# repo-guard 🛡️

**Check a repository before you let Claude (or yourself) use it.**

- **Hidden code:** auto-run hooks, invisible instructions, packed or binary code
- **Data theft:** credential access, environment dumps, suspicious destinations
- **Token waste:** huge instruction files, forced loops, "read everything", extra agents

Read-only, standard library only, no dependencies. The scanner runs before the AI reads the target, and by default prints locations rather than file contents.

## Install (Claude Code)

```
/plugin marketplace add YOUR_GITHUB_USERNAME/repo-guard
/plugin install repo-guard@repo-guard
```

Or copy `skills/repo-guard` into `~/.claude/skills/`.

Then ask: *"Use repo-guard on https://github.com/owner/project"*

## Command line

```
python3 -I skills/repo-guard/scripts/scan.py <https URL or directory> [--json] [--excerpts]
```

Exit codes: 0 no red flags, 1 review, 2 block, 3 incomplete. Needs Python 3.8+ (and git for URLs).

## Limits

Static pattern checks only. They can miss new or well-disguised attacks and can flag harmless code. Dependencies, submodules, remote downloads and git history are not analysed. **A clean result is not proof of safety.** Run unknown code in a sandbox.

## Scanning repo-guard itself

It reports BLOCK on its own source, because the rules and test fixtures contain the attack patterns they look for. That is expected for security tooling: review the lines.

## Tests

```
python3 -m unittest discover -s tests
```

---

## Français

Vérifiez un dépôt **avant** de l'utiliser : code caché, vol ou envoi de données, gaspillage de tokens. Analyse statique en lecture seule : un résultat propre ne garantit pas la sécurité.

## العربية

<div dir="rtl">

افحص أي مستودع قبل استعماله: الشيفرة المخفية، وسرقة البيانات أو إرسالها، وإهدار الرموز (tokens). الفحص ساكن وللقراءة فقط، والنتيجة النظيفة لا تضمن الأمان.

</div>

## License

MIT © Mahmoud Hajri
