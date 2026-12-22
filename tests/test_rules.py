"""Each rule finds what it should, and stays quiet on the safe way of doing the same thing."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from securecode.__main__ import main  # noqa: E402
from securecode.report import to_json, to_sarif  # noqa: E402
from securecode.scanner import scan_path, scan_text  # noqa: E402


def rules(code: str, path: str = "app.py") -> list[str]:
    return [f.rule for f in scan_text(code, path)]


class RuleTest(unittest.TestCase):
    def test_hardcoded_secrets(self):
        self.assertEqual(rules('DB_PASSWORD = "Sup3rS3cretPassw0rd"'), ["SC001"])
        self.assertEqual(rules('settings = {"api_key": "a8f7d6s5a4f3"}'), ["SC001"])
        for safe in ['DB_PASSWORD = os.environ["DB_PASSWORD"]', 'PASSWORD = "changeme"', 'token = ""', 'password_hint = "your dog\'s name"', 'SECRET = "<set me>"']:
            self.assertEqual(rules(safe), [], safe)

    def test_real_looking_keys_in_any_file(self):
        self.assertEqual(rules("aws_access_key_id = AKIAIOSFODNN7EXAMPLE", "config.ini"), ["SC002"])
        self.assertEqual(rules("-----BEGIN RSA PRIVATE KEY-----", "id_rsa.txt"), ["SC002"])
        self.assertEqual(rules('const t = "ghp_' + "a" * 36 + '"', "app.js"), ["SC002"])

    def test_weak_hashes(self):
        self.assertEqual(rules("hashlib.md5(b'x')"), ["SC003"])
        self.assertEqual(rules("hashlib.new('sha1', b'x')"), ["SC003"])
        self.assertEqual(rules("hashlib.md5(b'x', usedforsecurity=False)"), [])
        self.assertEqual(rules("hashlib.sha256(b'x')"), [])

    def test_deserialization(self):
        self.assertEqual(rules("pickle.loads(data)"), ["SC004"])
        self.assertEqual(rules("yaml.load(text)"), ["SC004"])
        self.assertEqual(rules("yaml.load(text, Loader=yaml.SafeLoader)"), [])
        self.assertEqual(rules("yaml.safe_load(text)"), [])

    def test_sql_injection(self):
        self.assertEqual(rules("cur.execute(f\"SELECT * FROM t WHERE id = {i}\")"), ["SC005"])
        self.assertEqual(rules("cur.execute(\"DELETE FROM t WHERE id = %s\" % i)"), ["SC005"])
        self.assertEqual(rules("q = \"SELECT * FROM t WHERE n = '\" + n + \"'\"\ncur.execute(q)"), ["SC005"])
        self.assertEqual(rules("cur.execute(\"SELECT * FROM t WHERE id = ?\", (i,))"), [])
        self.assertEqual(rules("log.execute(f\"hello {name}\")"), [], "not SQL")
        # Fixed text split over lines with + (or %) puts nothing in from outside: not an injection.
        self.assertEqual(rules("cur.execute(\"SELECT a, b \" + \"FROM t \" + \"WHERE id = ?\", (i,))"), [])
        self.assertEqual(rules("q = \"SELECT a \" + \"FROM t\"\ncur.execute(q)"), [])
        self.assertEqual(rules("cur.execute(\"SELECT %s FROM t\" % (\"a\",))"), [])
        self.assertEqual(rules("cur.execute(\"SELECT a \" + \"FROM t WHERE n = \" + n)"), ["SC005"], "one value from outside is enough")

    def test_commands_eval_tls(self):
        self.assertEqual(rules("subprocess.run(cmd, shell=True)"), ["SC006"])
        self.assertEqual(rules("os.system(user_cmd)"), ["SC006"])
        self.assertEqual(rules("subprocess.run(['ls', path])"), [])
        self.assertEqual(rules("eval(text)"), ["SC007"])
        self.assertEqual(rules("eval('1 + 1')"), [])
        self.assertEqual(rules("requests.get(url, verify=False)"), ["SC008"])
        self.assertEqual(rules("ctx = ssl._create_unverified_context()"), ["SC008"])

    def test_settings_and_tempfiles_and_random(self):
        self.assertEqual(sorted(rules("app.run(host='0.0.0.0', debug=True)")), ["SC009", "SC010"])
        self.assertEqual(rules("name = tempfile.mktemp()"), ["SC011"])
        self.assertEqual(rules("def make_token():\n    return random.random()"), ["SC012"])
        self.assertEqual(rules("def shuffle_cards(cards):\n    random.shuffle(cards)"), [])

    def test_ignore_comments(self):
        self.assertEqual(rules("eval(text)  # securecode: ignore SC007"), [])
        self.assertEqual(rules("# securecode: ignore\neval(text)"), [])
        self.assertEqual(rules("eval(text)  # securecode: ignore SC001"), ["SC007"], "only the rule named")

    def test_broken_python_is_skipped_not_fatal(self):
        self.assertEqual(rules("def (:"), [])

    def test_folder_reports_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "app.py").write_text("import pickle\npickle.loads(b)\n")
            (Path(d) / "node_modules").mkdir()
            (Path(d) / "node_modules" / "x.py").write_text("eval(x)\n")
            found = scan_path(d)
            self.assertEqual([(f.rule, f.file, f.line) for f in found], [("SC004", "app.py", 2)])
            sarif = json.loads(to_sarif(found))
            r = sarif["runs"][0]
            self.assertEqual((sarif["version"], r["results"][0]["ruleId"], r["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"]), ("2.1.0", "SC004", 2))
            self.assertIn("external/cwe/cwe-502", r["tool"]["driver"]["rules"][0]["properties"]["tags"])
            self.assertEqual(json.loads(to_json(found, d))["summary"]["high"], 1)
            self.assertEqual(main(["scan", d, "--fail-on", "high", "--out", str(Path(d) / "r.json"), "--format", "json"]), 1)
            self.assertEqual(main(["scan", d, "--fail-on", "critical", "--out", str(Path(d) / "r.json")]), 0)

    def test_the_example_app(self):
        found = {f.rule for f in scan_path(Path(__file__).resolve().parent.parent / "examples")}
        self.assertEqual(found, {"SC001", "SC003", "SC004", "SC005", "SC006", "SC007", "SC009", "SC012"})


if __name__ == "__main__":
    unittest.main()
