"""The rule catalog: each rule is small, explainable, and mapped to a CWE, with why it matters and how to fix it."""
from __future__ import annotations

from dataclasses import dataclass

SEVERITIES = ["low", "medium", "high", "critical"]


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    cwe: int
    severity: str
    why: str
    fix: str

    @property
    def cwe_url(self) -> str:
        return f"https://cwe.mitre.org/data/definitions/{self.cwe}.html"


RULES = {r.id: r for r in [
    Rule("SC001", "Hardcoded password or secret", 798, "high",
         "A secret written in the code is readable by anyone who can read the repository, and lives on in its history.",
         "Read it from an environment variable or a secrets manager (os.environ['DB_PASSWORD']), and rotate the one that was committed."),
    Rule("SC002", "Cloud or service key in the code", 798, "critical",
         "This looks like a real access key or private key. Keys pushed to a repository are found by scanners within minutes.",
         "Revoke the key now, then load a new one from the environment or a secrets manager. Removing it from the code doesn't remove it from history."),
    Rule("SC003", "Weak hash for security", 327, "medium",
         "MD5 and SHA-1 have practical collision attacks and are far too fast for passwords.",
         "Use hashlib.sha256 for integrity, and hashlib.scrypt, bcrypt or argon2 for passwords. If it isn't for security, pass usedforsecurity=False."),
    Rule("SC004", "Unsafe deserialization", 502, "high",
         "pickle, marshal and yaml.load can run code while loading. Loading data someone else controls can take over the program.",
         "Use json, or yaml.safe_load. Only unpickle data you created and protected yourself."),
    Rule("SC005", "SQL built from strings", 89, "high",
         "Building a query with f-strings, % or + lets input change the query itself (SQL injection).",
         "Use parameters: cursor.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,))."),
    Rule("SC006", "Command run through a shell", 78, "high",
         "shell=True, os.system and os.popen pass the command to a shell, where input can add commands of its own.",
         "Pass a list of arguments without a shell: subprocess.run([\"ping\", \"-c\", \"1\", host], check=True)."),
    Rule("SC007", "eval or exec on dynamic input", 95, "high",
         "eval and exec run any Python they're given. With input from outside, that's remote code execution.",
         "Use ast.literal_eval for data, or a lookup table of allowed operations."),
    Rule("SC008", "TLS certificate checks turned off", 295, "high",
         "Without certificate checks, anyone on the network can pretend to be the server and read or change the traffic.",
         "Remove verify=False. For an internal certificate authority, pass its bundle: verify='/path/to/ca.pem'."),
    Rule("SC009", "Debug mode on", 489, "low",
         "Debug mode shows stack traces and settings to visitors, and Flask's debugger can run code.",
         "Read it from the environment, off by default: app.run(debug=os.environ.get('APP_DEBUG') == '1')."),
    Rule("SC010", "Listening on every network interface", 1327, "low",
         "Binding to 0.0.0.0 exposes the service to every network the machine is on, not just this computer.",
         "Bind to 127.0.0.1 unless it must be reachable, and put it behind a firewall or reverse proxy when it must."),
    Rule("SC011", "Insecure temporary file", 377, "medium",
         "tempfile.mktemp returns a name another process can create first, so it may write into an attacker's file.",
         "Use tempfile.mkstemp() or tempfile.NamedTemporaryFile()."),
    Rule("SC012", "Predictable random value for a secret", 330, "medium",
         "The random module is predictable; tokens, passwords or codes made with it can be guessed.",
         "Use the secrets module: secrets.token_urlsafe(32), secrets.randbelow(n)."),
]}


def at_least(severity: str, floor: str) -> bool:
    return SEVERITIES.index(severity) >= SEVERITIES.index(floor)
