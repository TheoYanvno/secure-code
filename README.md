# 🧪 SecureCode

Static application security testing: SecureCode reads Python source code, finds security flaws, and explains each one with why it matters and how to fix it, right in a developer's workflow.

## What it does

- **Syntax-aware rules.** Python files are parsed into their syntax tree, so the rules look at real calls and arguments (`subprocess.run(..., shell=True)`, `cursor.execute(f"SELECT …{x}")`) instead of matching text. Every text file (code, config, `.env`) is also checked for keys that look real.
- **Twelve small, explainable rules**, each mapped to a CWE with a severity, a reason and a fix:

| Rule | Finds | CWE | Severity |
|---|---|---|---|
| SC001 | Hardcoded passwords and secrets | 798 | high |
| SC002 | Real-looking AWS, GitHub, Slack, Stripe or Google keys, and private keys | 798 | critical |
| SC003 | MD5 and SHA-1 used for security | 327 | medium |
| SC004 | Unsafe deserialization (`pickle`, `marshal`, `yaml.load`) | 502 | high |
| SC005 | SQL built from f-strings, `%`, `+` or `.format()` | 89 | high |
| SC006 | Commands run through a shell (`shell=True`, `os.system`) | 78 | high |
| SC007 | `eval` or `exec` on dynamic input | 95 | high |
| SC008 | TLS certificate checks turned off (`verify=False`) | 295 | high |
| SC009 | Debug mode left on | 489 | low |
| SC010 | Listening on every network interface (`0.0.0.0`) | 1327 | low |
| SC011 | Insecure temporary files (`tempfile.mktemp`) | 377 | medium |
| SC012 | `random` used to make tokens, codes or passwords | 330 | medium |

- **Quiet on the safe version.** Parameterized SQL, argument lists without a shell, `yaml.safe_load`, `hashlib.sha256`, secrets read from the environment and placeholders like `"changeme"` aren't flagged.
- **Output for people and for tools:** readable text, JSON, and SARIF 2.1.0 for GitHub code scanning (with CWE tags and security-severity scores).
- **A GitHub Actions check** (`.github/workflows/securecode.yml`) that runs the tests, uploads the findings to code scanning, and fails the build on anything high or critical.
- **A React report viewer** (`dashboard/dist/index.html`): open a JSON report to filter findings by severity, search by file, rule or CWE, and read each finding's code, reason and fix. The report never leaves the browser.
- **Suppressions** for a reviewed false positive: `# securecode: ignore SC007` on the line (or the line above).

## Run it (Windows, macOS or Linux)

Python 3.10 or newer; no packages to install.

```
python -m securecode scan path\to\project
python -m securecode scan . --format json --out report.json
python -m securecode scan . --format sarif --out securecode.sarif
python -m securecode scan . --exclude "tests/*" --fail-on high
python -m securecode rules
```

Try it on the deliberately insecure example: `python -m securecode scan examples`. Open `dashboard/dist/index.html` in a browser and choose `examples/sample-report.json` to see the viewer.

Tests: `python -m unittest discover tests`. To rebuild the viewer: `npm install` then `npm run build`.

## What's next

- C# rules with Roslyn
- More languages' secrets and configuration files
- A baseline file, so a project can adopt it and fail only on new findings

## Built with

Python (`ast`, standard library only), SARIF 2.1.0, GitHub Actions, React and esbuild

## Responsible use

Built for learning and defense. Run it only on code you own or are authorized to review.

## Credits

Built with help from AI coding tools; every feature is reviewed and tested before it ships.

## License

MIT. See [LICENSE](LICENSE).
