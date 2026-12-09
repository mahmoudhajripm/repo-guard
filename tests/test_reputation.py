import datetime, json, os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "skills", "repo-guard", "scripts"))
import reputation

NOW = datetime.datetime(2026, 1, 31, tzinfo=datetime.timezone.utc)

def fake(path):
    if path.startswith("/users/"):
        return {"created_at": "2026-01-01T00:00:00Z"}
    if "/contributors" in path:
        return [{}]
    if "/releases/" in path:
        return None
    if "/issues" in path:
        return [{"number": 3, "state": "open", "title": "Is this malware? ZZMARKER", "body": None},
                {"number": 4, "state": "open", "title": "malware", "pull_request": {}}]
    return {"stargazers_count": 900, "created_at": "2026-01-20T00:00:00Z", "pushed_at": "2026-01-21T00:00:00Z", "license": None}

class ReputationTests(unittest.TestCase):
    def test_warnings_and_complaints(self):
        r = reputation.collect("https://github.com/a/b", fake, NOW)
        self.assertEqual(r["complaint_totals"]["security"], 1)
        self.assertEqual(len(r["warnings"]), 5, r["warnings"])
        self.assertNotIn("ZZMARKER", json.dumps(r))

    def test_bad_address(self):
        for url in ("https://evil.example/a/b", "https://github.com/a/..", "https://github.com/a/b?x=1"):
            self.assertEqual(reputation.collect(url, fake, NOW)["status"], "UNAVAILABLE")

    def test_offline(self):
        self.assertEqual(reputation.collect("https://github.com/a/b", lambda p: None, NOW)["status"], "UNAVAILABLE")

if __name__ == "__main__":
    unittest.main()
