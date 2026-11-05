# 🧪 SecureCode

Static application security testing: read source code, find security flaws and explain each one with a fix, right in a developer's workflow.

**Status:** in planning. Code is on the way.

## Planned features

- Small, explainable rules for hardcoded secrets, weak cryptography, risky deserialization, unsafe SQL and insecure settings
- Syntax-aware parsing instead of only regular expressions
- Findings mapped to CWE with file, line, severity, reason and fix
- SARIF and JSON output and a GitHub Actions check

## Built with

Python, Python AST, Roslyn for C#, GitHub Actions, SARIF

## Responsible use

Built for learning and defense. Run it only on systems, networks and accounts you own or are authorized to test.

## Credits

Built with help from AI coding tools; every feature is reviewed and tested before it ships.

## License

MIT. See [LICENSE](LICENSE).
