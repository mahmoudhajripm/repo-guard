# repo-guard 🛡️

**Check a repository before you let Claude (or yourself) use it.**

- **Hidden code:** auto-run hooks, invisible instructions, packed or binary code
- **Data theft:** credential access, environment dumps, suspicious destinations
- **Reputation and reviews:** project age, maintenance, issue complaints, outside feedback
- **Fit:** compares what the project really does with what you need, before you install it
- **Token waste:** huge instruction files, forced loops, "read everything", extra agents

Read-only, standard library only, no dependencies. The scanner runs before the AI reads the target, and by default prints locations rather than file contents.

## Install (Claude Code)

```
/plugin marketplace add mahmoudhajripm/repo-guard
/plugin install repo-guard@repo-guard
```

Or copy `skills/repo-guard` into `~/.claude/skills/`.

Then ask: *"Use repo-guard on https://github.com/owner/project. I need it to ..."*

## Command line

```
python3 -I skills/repo-guard/scripts/scan.py <https URL or directory> [--json] [--excerpts]
python3 -I skills/repo-guard/scripts/reputation.py https://github.com/owner/repo
```

Exit codes: 0 no red flags, 1 review, 2 block, 3 incomplete. Needs Python 3.9+, tested on 3.9 to 3.13 (and git for URLs).

## Limits

Static pattern checks only. They can miss new or well-disguised attacks and can flag harmless code. Dependencies, submodules, remote downloads and git history are not analysed. Reputation uses GitHub's public API without a token (about 60 requests per hour, so roughly 12 checks). Stars and reviews can be faked. **A clean result is not proof of safety.** Run unknown code in a sandbox.

## Scanning repo-guard itself

It reports BLOCK on its own source, because the rules and test fixtures contain the attack patterns they look for. That is expected for security tooling: review the lines.

## Daily threat watch

A GitHub workflow (`.github/workflows/threat-watch.yml`) runs every day and opens an issue with new reports from independent sources:

- **US:** GitHub Advisory Database (reviewed and malware advisories), CISA Known Exploited Vulnerabilities
- **EU:** ENISA European Vulnerability Database
- **JP:** JVN iPedia (JPCERT/CC and IPA)
- **China:** CNVD is read by hand, never automatically

A CVE reported by more than one region is flagged, and a source that fails is listed, so a blind spot is visible. Nothing changes the rules automatically. To update them, ask Claude: *Review this threat watch with repo-guard*. It follows `skills/repo-guard/references/threat-review.md` and proposes changes for you to approve.

The skill itself stays offline and read-only. Only this maintainer tooling (`tools/threat_watch.py`) reaches the network. GitHub pauses scheduled workflows after 60 days without repository activity, so check the Actions tab now and then.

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

## Contact

**Mahmoud Hajri**, Senior Digital & AI Transformation Advisor.

LinkedIn: https://www.linkedin.com/in/mahmoud-hajri/

## License

MIT © Mahmoud Hajri
