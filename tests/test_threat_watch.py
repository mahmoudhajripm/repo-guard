import datetime as dt, os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import threat_watch as tw

NOW = dt.datetime(2026, 12, 10, 6, 0, tzinfo=dt.timezone.utc)
CUT = NOW - dt.timedelta(hours=26)

JVN = b"""<?xml version="1.0" encoding="UTF-8"?>
<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns="http://purl.org/rss/1.0/"
 xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:sec="http://jvn.jp/rss/mod_sec/">
<channel><title>x</title></channel>
<item rdf:about="https://jvndb.jvn.jp/en/contents/2026/JVNDB-2026-046230.html">
 <title>MCP server flaw in Example Tool</title>
 <link>https://jvndb.jvn.jp/en/contents/2026/JVNDB-2026-046230.html</link>
 <description>desc</description><sec:identifier>JVNDB-2026-046230</sec:identifier>
 <sec:references source="CVE" id="CVE-2026-11550">https://www.cve.org/CVERecord?id=CVE-2026-11550</sec:references>
 <sec:cvss version="3.0" score="4.9" type="Base" severity="Medium" vector="x"/>
 <dc:date>2026-12-09T20:57+09:00</dc:date></item>
<item rdf:about="https://jvndb.jvn.jp/en/contents/2026/JVNDB-2026-000001.html">
 <title>Old unrelated item</title><link>https://evil.example/x</link><description>d</description>
 <sec:identifier>JVNDB-2026-000001</sec:identifier><dc:date>2026-11-01T10:57+09:00</dc:date></item>
</rdf:RDF>"""


class Parsers(unittest.TestCase):
    def test_euvd_dates_and_ids(self):
        rows = [{"id": "EUVD-2026-102427", "description": "BeyondTrust Remote Support flaw",
                 "dateUpdated": "Dec 9, 2026, 9:55:27\u202fAM", "baseScore": 9.3,
                 "aliases": "CVE-2026-102764\nGHSA-pf95-v8m2-73q8",
                 "enisaIdVendor": [{"vendor": {"name": "BeyondTrust"}}]},
                {"id": "BAD", "dateUpdated": "Dec 9, 2026, 3:55:27 AM"},
                {"id": "EUVD-2026-1", "dateUpdated": "Oct 1, 2026, 3:55:27 AM"}]
        out = tw.parse_euvd(rows, CUT, "exploited")
        self.assertEqual([i["id"] for i in out], ["EUVD-2026-102427"])
        self.assertEqual(out[0]["cves"], {"CVE-2026-102764"})

    def test_kev_window(self):
        doc = {"vulnerabilities": [
            {"cveID": "CVE-2026-0001", "vendorProject": "V", "product": "P", "vulnerabilityName": "N",
             "dateAdded": "2026-12-09", "knownRansomwareCampaignUse": "Known"},
            {"cveID": "CVE-2025-0002", "dateAdded": "2025-01-01"}]}
        out = tw.parse_kev(doc, CUT)
        self.assertEqual([i["id"] for i in out], ["CVE-2026-0001"])
        self.assertIn("ransomware", out[0]["severity"])

    def test_ghsa_relevance(self):
        rows = [{"ghsa_id": "GHSA-cfgh-jmpq-rvwx", "summary": "Prompt injection in MCP server",
                 "severity": "high", "updated_at": "2026-12-10T01:00:00Z",
                 "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "x"}}]},
                {"ghsa_id": "GHSA-cfgh-jmpq-rvwc", "summary": "Plain bug", "severity": "low",
                 "updated_at": "2026-12-10T01:00:00Z", "vulnerabilities": []}]
        out = tw.parse_ghsa(rows, CUT, "reviewed")
        self.assertEqual([i["relevant"] for i in out], [True, False])
        self.assertEqual([i["relevant"] for i in tw.parse_ghsa(rows, CUT, "malware")], [True, False])

    def test_jvn_window_and_link_check(self):
        out = tw.parse_jvn(JVN, CUT)
        self.assertEqual([i["id"] for i in out], ["JVNDB-2026-046230"])
        self.assertTrue(out[0]["relevant"])
        old = tw.parse_jvn(JVN, dt.datetime(2026, 10, 1, tzinfo=dt.timezone.utc))
        self.assertEqual(old[1]["url"], "https://jvndb.jvn.jp/en/")  # foreign link replaced


class Safety(unittest.TestCase):
    def test_clean_neutralises_untrusted_text(self):
        s = tw.clean("ping @octocat ![x](https://evil.example/p.png) <script> `rm` " + "a" * 500)
        self.assertNotIn("@octocat", s)
        self.assertNotIn("https://", s)
        self.assertNotIn("<script>", s)
        self.assertLessEqual(len(s), 400)

    def test_report_flags_failures_and_cross_region(self):
        kev = tw.parse_kev({"vulnerabilities": [{"cveID": "CVE-2026-11550", "dateAdded": "2026-12-09"}]}, CUT)
        jvn = tw.parse_jvn(JVN, CUT)
        text, n, f = tw.render(kev + jvn, [("ENISA EUVD", "URLError: down")], NOW, 26)
        self.assertEqual((n, f), (2, 1))
        self.assertIn("Sources that failed", text)
        self.assertIn("CVE-2026-11550", text)
        self.assertIn("Untrusted data", text)

    def test_empty_window(self):
        text, n, f = tw.render([], [], NOW, 26)
        self.assertEqual((n, f), (0, 0))
        self.assertIn("No relevant new reports", text)


if __name__ == "__main__":
    unittest.main()


class Pagination(unittest.TestCase):
    def test_next_link_only_github_advisories(self):
        ok = '<https://api.github.com/advisories?after=abc>; rel="next", <https://api.github.com/advisories?before=x>; rel="prev"'
        self.assertEqual(tw.next_link(ok), "https://api.github.com/advisories?after=abc")
        self.assertIsNone(tw.next_link('<https://evil.example/x>; rel="next"'))
        self.assertIsNone(tw.next_link(None))

    def test_malware_is_summarised_unless_about_agents(self):
        rows = [{"ghsa_id": "GHSA-cfgh-jmpq-rvwx", "summary": "Malware in opencode-skills-collection",
                 "severity": "critical", "updated_at": "2026-12-10T01:00:00Z",
                 "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "opencode-skills-collection"}}]},
                {"ghsa_id": "GHSA-cfgh-jmpq-rvwc", "summary": "Malware in tvhome-lite",
                 "severity": "critical", "updated_at": "2026-12-10T01:00:00Z",
                 "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "tvhome-lite"}}]}]
        items = tw.parse_ghsa(rows, CUT, "malware")
        self.assertEqual([i["relevant"] for i in items], [True, False])
        text, n, f = tw.render(items, [], NOW, 26)
        self.assertEqual(n, 1)
        self.assertIn("1 malicious-package advisories", text)
        self.assertNotIn("tvhome", text)
