"""Tests for scan.py. Run: python3 -m unittest discover -s tests

Every fake key is assembled at run time so that no literal key-shaped
string sits in this file for another scanner to flag.
"""

import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import scan  # noqa: E402

PATTERNS = scan.load_patterns(os.path.join(ROOT, "patterns.json"))

FAKE_AWS = "AK" + "IA" + "Q3EGRSTUVWXY2345"
FAKE_GROQ = "gs" + "k_" + "a1B2c3D4e5F6g7H8i9J0" * 2 + "k1L2m3N4o5P6"
FAKE_OPENROUTER = "sk-" + "or-v1-" + "0123456789abcdef" * 4
FAKE_GITHUB = "gh" + "p_" + "Zy9Xw8Vu7Ts6Rq5Po4Nm3Lk2Ji1Hg0Fe9Dc8"


def names(findings):
    return {f.pattern for f in findings}


class PatternTests(unittest.TestCase):
    def test_detects_known_keys(self):
        cases = {
            "AWS Access Key ID": f'aws_access_key_id = "{FAKE_AWS}"',
            "Groq API Key": f"GROQ_API_KEY={FAKE_GROQ}",
            "OpenRouter API Key": f"key: {FAKE_OPENROUTER}",
            "GitHub Personal Token": f"token={FAKE_GITHUB}",
            "Private Key Header": "-----BEGIN " + "RSA PRIVATE KEY-----",
            "Connection String": "DATABASE_URL=postgres://app:" + "s3cretpw@db.internal:5432/app",
        }
        for want, line in cases.items():
            with self.subTest(want=want):
                self.assertIn(want, names(scan.scan_line("f.py", 1, line, PATTERNS)))

    def test_never_reports_the_full_value(self):
        found = scan.scan_line("f.py", 1, f"k={FAKE_GROQ}", PATTERNS)
        self.assertTrue(found)
        for f in found:
            self.assertNotIn(FAKE_GROQ, f.redacted)
            self.assertTrue(f.redacted.startswith(FAKE_GROQ[:4]))

    def test_allow_marker_and_placeholders_are_skipped(self):
        self.assertEqual([], scan.scan_line("f.py", 1, f"k={FAKE_AWS}  # corelink-scan:allow", PATTERNS))
        self.assertEqual([], scan.scan_line("f.py", 1, "AKIAIOSFODNN7EXAMPLE", PATTERNS))
        self.assertEqual([], scan.scan_line("f.py", 1, "api_key = ${API_KEY_FROM_ENV_VAR}", PATTERNS))

    def test_local_dev_urls_are_skipped(self):
        for line in ("postgres://postgres:" + "devpass@localhost:5432/x",
                     "redis://u:" + "devpass@127.0.0.1:6379"):
            with self.subTest(line=line):
                self.assertEqual([], scan.scan_line("Makefile", 1, line, PATTERNS))

    def test_clean_line(self):
        self.assertEqual([], scan.scan_line("f.py", 1, "print('hello world')", PATTERNS))


class DiffTests(unittest.TestCase):
    def test_only_added_lines_with_right_numbers(self):
        diff = "\n".join([
            "diff --git a/app.py b/app.py",
            "--- a/app.py",
            "+++ b/app.py",
            "@@ -10,0 +11,2 @@",
            "+x = 1",
            f"+KEY = '{FAKE_AWS}'",
            "@@ -20 +22 @@",
            f"-OLD = '{FAKE_GITHUB}'",
            "+y = 2",
        ])
        found = scan.scan_diff(diff, PATTERNS, [])
        self.assertEqual([("app.py", 12, "AWS Access Key ID")], [(f.path, f.line, f.pattern) for f in found])

    def test_deleted_file_is_ignored(self):
        diff = "\n".join(["--- a/gone.py", "+++ /dev/null", "@@ -1 +0,0 @@", f"-{FAKE_AWS}"])
        self.assertEqual([], scan.scan_diff(diff, PATTERNS, []))

    def test_excluded_paths(self):
        diff = "\n".join(["+++ b/fixtures/keys.txt", "@@ -0,0 +1 @@", f"+{FAKE_AWS}"])
        self.assertEqual([], scan.scan_diff(diff, PATTERNS, ["fixtures/*"]))


class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = self.tmp.name
        run = lambda *a: subprocess.run(["git", *a], cwd=self.repo, check=True, capture_output=True)
        run("init", "-q", "-b", "main")
        run("config", "user.email", "t@example.invalid")
        run("config", "user.name", "t")
        with open(os.path.join(self.repo, "clean.txt"), "w") as f:
            f.write("nothing here\n")
        run("add", ".")
        run("commit", "-qm", "base")
        self.base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo, check=True,
                                   capture_output=True, text=True).stdout.strip()
        with open(os.path.join(self.repo, "config.py"), "w") as f:
            f.write(f"GROQ = '{FAKE_GROQ}'\n")
        run("add", ".")
        run("commit", "-qm", "leak")
        self.run_git = run

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, *args, env=None):
        return subprocess.run([sys.executable, os.path.join(ROOT, "scan.py"), *args], cwd=self.repo,
                              capture_output=True, text=True, env={**os.environ, **(env or {})})

    def test_diff_mode_fails_and_redacts(self):
        res = self.scan("--diff", self.base)
        self.assertEqual(1, res.returncode, res.stderr)
        self.assertIn("config.py:1", res.stdout)
        self.assertNotIn(FAKE_GROQ, res.stdout)

    def test_fail_on_none_passes(self):
        self.assertEqual(0, self.scan("--all", "--fail-on", "none").returncode)

    def test_github_mode_writes_summary_outputs_and_sarif(self):
        summary = os.path.join(self.repo, "..summary.md")
        output = os.path.join(self.repo, "..output.txt")
        sarif = os.path.join(self.repo, "..out.sarif")
        res = self.scan("--all", "--github", "--sarif", sarif,
                        env={"GITHUB_STEP_SUMMARY": summary, "GITHUB_OUTPUT": output})
        self.assertEqual(1, res.returncode)
        self.assertIn("::error file=config.py,line=1", res.stdout)
        for path in (summary, output, sarif):
            with open(path) as f:
                body = f.read()
            self.assertNotIn(FAKE_GROQ, body)
        with open(output) as f:
            self.assertIn("findings=1", f.read())
        with open(summary) as f:
            self.assertIn("usecorelink.com", f.read())

    def test_staged_mode(self):
        with open(os.path.join(self.repo, "new.env"), "w") as f:
            f.write(f"OPENROUTER={FAKE_OPENROUTER}\n")
        self.run_git("add", "new.env")
        res = self.scan("--staged")
        self.assertEqual(1, res.returncode)
        self.assertIn("new.env:1", res.stdout)
        self.assertNotIn("config.py", res.stdout)


if __name__ == "__main__":
    unittest.main()
