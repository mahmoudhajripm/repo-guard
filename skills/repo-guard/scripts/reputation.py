#!/usr/bin/env python3
"""repo-guard: public reputation facts for a GitHub repository.

Calls only api.github.com, sends no credentials. Standard library only.
Issue text is written by strangers, so it is never printed: only counts,
issue numbers and links.
Run as:  python3 -I reputation.py https://github.com/owner/repo
"""
import datetime, json, re, sys, urllib.error, urllib.request

API = "https://api.github.com"
URL = re.compile(r"^https://github\.com/([A-Za-z0-9-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")

COMPLAINTS = {
    "security": r"malware|malicious|virus|trojan|backdoor|steal|stolen|exfiltrat|scam|phishing|suspicious|credential|prompt injection",
    "cost": r"token (usage|cost|burn|consum)|too many tokens|burns? tokens|expensive|rate limit|context window",
    "broken": r"not working|doesn'?t work|does not work|broken|crash|fails? to|cannot install|can'?t install",
}

def get(path):
    req = urllib.request.Request(API + path, headers={"User-Agent": "repo-guard", "Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as res:
            return json.load(res)
    except (urllib.error.URLError, ValueError, OSError):
        return None

def age_days(stamp, now):
    when = datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    return (now - when).days

def collect(url, fetch=get, now=None):
    m = URL.match(url)
    if not m or m.group(2) in (".", ".."):
        return {"status": "UNAVAILABLE", "reason": "not a https://github.com/owner/repo address"}
    owner, name = m.groups()
    base = "/repos/%s/%s" % (owner, name)
    repo = fetch(base)
    if not isinstance(repo, dict) or "stargazers_count" not in repo:
        return {"status": "UNAVAILABLE", "reason": "GitHub did not answer (private, missing, offline or rate limited)"}
    now = now or datetime.datetime.now(datetime.timezone.utc)
    user = fetch("/users/" + owner)
    people = fetch(base + "/contributors?per_page=100")
    release = fetch(base + "/releases/latest")
    issues = fetch(base + "/issues?state=all&per_page=100&sort=updated")

    facts = {
        "stars": repo["stargazers_count"],
        "forks": repo.get("forks_count"),
        "repo_age_days": age_days(repo["created_at"], now),
        "days_since_last_push": age_days(repo["pushed_at"], now),
        "archived": bool(repo.get("archived")),
        "is_fork": bool(repo.get("fork")),
        "license": (repo.get("license") or {}).get("spdx_id"),
        "owner_account_age_days": age_days(user["created_at"], now) if isinstance(user, dict) and "created_at" in user else None,
        "contributors": len(people) if isinstance(people, list) else None,
        "has_release": isinstance(release, dict) and "tag_name" in release,
    }
    complaints, checked = {k: [] for k in COMPLAINTS}, None
    if isinstance(issues, list):
        real = [i for i in issues if "pull_request" not in i]
        checked = len(real)
        for i in real:
            text = "%s\n%s" % (i.get("title") or "", i.get("body") or "")
            for kind, pat in COMPLAINTS.items():
                if re.search(pat, text, re.I):
                    complaints[kind].append({"number": int(i["number"]), "state": "open" if i.get("state") == "open" else "closed",
                                             "url": "https://github.com/%s/%s/issues/%d" % (owner, name, int(i["number"]))})

    warnings = []
    def warn(cond, text):
        if cond:
            warnings.append(text)
    owner_age = facts["owner_account_age_days"]
    warn(owner_age is not None and owner_age < 90, "Owner account is less than 90 days old")
    warn(facts["repo_age_days"] < 30, "Repository is less than 30 days old")
    warn(facts["repo_age_days"] < 30 and facts["stars"] > 500, "Very fast star growth: stars may be bought")
    warn(facts["archived"], "Archived: no longer maintained")
    warn(facts["days_since_last_push"] > 365, "No update for over a year")
    warn(not facts["license"] or facts["license"] == "NOASSERTION", "No clear license")
    warn(facts["is_fork"], "This is a fork: compare with the original")
    warn(bool(complaints["security"]), "Issues mention security words: read them")
    return {"status": "OK", "repository": "%s/%s" % (owner, name), "facts": facts, "issues_checked": checked,
            "complaint_matches": {k: v[:8] for k, v in complaints.items()},
            "complaint_totals": {k: len(v) for k, v in complaints.items()}, "warnings": warnings,
            "note": "Keyword matches are not proof. Stars can be faked. Issue comments and outside reviews are not covered."}

def main():
    if len(sys.argv) != 2:
        print("usage: reputation.py https://github.com/owner/repo")
        return 2
    result = collect(sys.argv[1])
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "OK" else 3

if __name__ == "__main__":
    sys.exit(main())
