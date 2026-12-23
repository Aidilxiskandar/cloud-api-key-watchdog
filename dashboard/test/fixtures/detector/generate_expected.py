"""Regenerate expected.json from the ORIGINAL Python detector (dashboard-server/app.py).

The Flask server was removed in v1.2.0; its last version is read from git history
(commit 974304c) unless dashboard-server/app.py exists locally.

Usage (any Python 3.12+; app.py's third-party imports are NOT needed):
    python -I dashboard/test/fixtures/detector/generate_expected.py

Only the detector definitions are extracted from app.py (via ast), so Flask etc. are not
imported and app.py is never modified. All secrets in the corpus are FAKE.

NOTE: detector.js now deliberately differs from app.py (quoted AWS secret values are
detected; placeholder values such as xxx... are ignored; see the header of
public/js/detector.js). After regenerating, remove the two placeholder findings
(dot.env line 12, false_positives.js line 5) from expected.json again.
"""
import ast
import json
import math
import os
import random
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORPUS = HERE / "corpus"
REPO = HERE.parents[3]
APP = REPO / "dashboard-server" / "app.py"
APP_COMMIT = "974304c"  # last commit with the Flask server
WANTED = {
    "_SECRET_PATTERNS", "_SEVERITY", "_FALSE_POSITIVES", "_TEXT_EXTENSIONS",
    "_should_scan", "_entropy", "_is_common_string", "_STRING_LITERAL",
    "_ENTROPY_THRESHOLD", "_scan_text",
}
FUZZ_SEED = 20261223
FUZZ_COUNT = 1500


def original_source() -> str:
    if APP.exists():
        return APP.read_text(encoding="utf-8")
    import subprocess
    return subprocess.run(
        ["git", "-C", str(REPO), "show", f"{APP_COMMIT}:dashboard-server/app.py"],
        check=True, capture_output=True, text=True,
    ).stdout


def load_detector() -> dict:
    tree = ast.parse(original_source())
    keep = []
    for node in tree.body:
        names = set()
        if isinstance(node, ast.FunctionDef):
            names = {node.name}
        elif isinstance(node, ast.Assign):
            names = {t.id for t in node.targets if isinstance(t, ast.Name)}
        if names & WANTED:
            keep.append(node)
    namespace = {"re": re, "math": math, "os": os}
    exec(compile(ast.Module(body=keep, type_ignores=[]), str(APP), "exec"), namespace)
    return namespace


# Files whose bytes need exact control (line separators, Unicode edge cases).
SPECIAL_FILES = {
    "crlf.env": (
        "# CRLF file, FAKE values\r\n"
        "AWS_KEY=AKIAFAKEFAKEFAKE0008\r\n"
        "TOKEN='q8Zr4mXl9Kp2Wv7Tn3Bc6Hd1'\r\n"
        "\r\n"
        "old_mac_line=ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE0005\r"
        "last=AKIAFAKEFAKEFAKE0009\r\n"
    ),
    "separators.txt": (
        "a='Lk9Zq2Wm8Xr4Tv7Pn3BdGh6J'\x0bb='AKIAFAKEFAKEFAKE0010'\x0c"
        "c='Wq7Zr2Lm9Xk4Pv8Tn3BdGh6J'\x1cd=AKIAFAKEFAKEFAKE0011\x1de=1\x1e"
        "f='Mn3Bv8Cx2Zl7Kj4Hg9FdQw6E'\x85g=AKIAFAKEFAKEFAKE0012\u2028h=2\u2029"
        "unit_sep='Qw8Er2Ty7Ui4Op9As3DfGh6J\x1fx'\n\n\n"
    ),
    "unicode_case.py": (
        "\u017fecret = 'ABCDEFGHIJKLMNOPQRSTUV'\n"
        "ap\u0131_key = 'ABCDEFGHIJKLMNOPQRSTUV'\n"
        "AP\u0130_KEY: ABCDEFGHIJKLMNOP\u017fQRSTUV\n"
        "api_\u212aey = 'ABCDEFGHIJKLMNOPQRSTUV'\n"
        "your-ap\u0131-key = 'fake'\n"
        "x = '\u00e9REDq8Zr4mXl9Kp2Wv7Tn3BcHdJ'\n"
        "y = '\u00e9-REDq8Zr4mXl9Kp2Wv7Tn3BcHdJ'\n"
        "z = 'q8Zr4mXl9Kp2Wv7Tn3BcHdJ_UNDERL\u0131NE'\n"
        "w = 'q8Zr4mXl\u00a09Kp2Wv7Tn3BcHdJ'\n"
        "sup = '\u00b9\u00b2\u00b3\u2074\u2075\u2076\u2077\u2078'\n"
        "circ = '\u2460\u2461\u2462\u2463\u2464\u2465\u2466\u2467'\n"
        "greek = '\u03b1\u03b2\u03b3\u03b4\u03b5\u03b6\u03b7\u03b8'\n"
        "mixed = '\u00e9\u00e8\u00ea\u00eb\u00f1\u00e7q8Zr4mXl9Kp2Wv7Tn3'\n"
        "bom = '\ufeffq8Zr4mXl9Kp2Wv7Tn3BcHdJ'\n"
        "password\u00a0=\u00a0'Zq8fK2mN9xLp4RtV7wYb'\n"
        "password\u2003=  Zq8fK2mN9xLp4RtV7wYb\n"
    ),
    # The one corpus file with astral characters: documents that columns and the
    # 120-char cut are counted in code points (Python), not UTF-16 units.
    "astral.js": (
        "const e = '\U0001F600\U0001F601'; const k = 'AKIAFAKEFAKEFAKE0013';\n"
        "const s = '\U0001F600q8Zr4mXl9Kp2Wv7Tn3BcHdJ'; const a2 = 'AKIAFAKEFAKEFAKE0014';\n"
        "const t = '\U0001F511x', api_key = 'Zq8fK2mN9xLp4RtV7wYbQ';\n"
    ),
}


# GitHub push protection rejects realistic-looking (even fake) Slack and Stripe
# tokens. Fixtures are stored "defanged" (a marker inside the prefix) and the
# tests remove the marker in memory before scanning.
DEFANG_MARK = "%DEFANG%"
_FANGS = re.compile(r"(xo)(x[baprs]-)|\b([sp])(k_(?:test|live)_)")


def defang(text: str) -> str:
    return _FANGS.sub(lambda m: (m.group(1) or m.group(3)) + DEFANG_MARK + (m.group(2) or m.group(4)), text)


def refang(text: str) -> str:
    return text.replace(DEFANG_MARK, "")


def write_special_files() -> None:
    for name, text in SPECIAL_FILES.items():
        (CORPUS / name).write_bytes(defang(text).encode("utf-8"))


def fuzz_strings(rng: random.Random) -> list:
    alphabets = [
        "ab", "abc", "abcdefgh", "0123456789abcdef",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-.{}%: ",
        "abc\u00e9\u00b2\u2460\u03b1 ",
    ]
    out = []
    for _ in range(FUZZ_COUNT):
        alphabet = rng.choice(alphabets)
        length = rng.randint(1, 140)
        out.append("".join(rng.choice(alphabet) for _ in range(length)))
    return out


def fuzz_lines(rng: random.Random, strings: list) -> list:
    keys = ["api_key", "secret", "token", "password", "name", "x"]
    seps = [" = ", ": ", "=", " : "]
    quotes = ["'", '"', "`", ""]
    lines = []
    for s in strings[:600]:
        q = rng.choice(quotes)
        lines.append(f"{rng.choice(keys)}{rng.choice(seps)}{q}{s}{q}")
    return lines


SHOULD_SCAN_PATHS = [
    ".env", "a/b/.env", "src/app.py", "README.MD", "Dockerfile", "build.Makefile",
    "x.makefile", "x.dockerfile", "api_keys", "my.secret.txt", "secrets", "id_rsa",
    "deploy/token", "image.png", "lib.min.js", "..env", "...", "a/b/", "",
    "config", "CONFIG", "terraform.tfvars", "Credentials", ".npmrc", "notes",
    "auth", ".bashrc", "x.tar.gz", "folder.d/apikey", "folder.d/file",
    "C:\\repo\\.env", "dir/.hidden", "dir/..secret", "a.R", "nb.IPYNB",
]


def main() -> None:
    det = load_detector()
    write_special_files()
    corpus = {}
    for path in sorted(CORPUS.iterdir()):
        content = refang(path.read_bytes().decode("utf-8"))
        corpus[path.name] = det["_scan_text"](content, path.name)

    rng = random.Random(FUZZ_SEED)
    strings = fuzz_strings(rng)
    lines = fuzz_lines(rng, strings)
    expected = {
        "corpus": corpus,
        "should_scan": [[p, det["_should_scan"](p)] for p in SHOULD_SCAN_PATHS],
        "entropy": [[s, det["_entropy"](s)] for s in strings],
        "is_common_string": [[s, det["_is_common_string"](s)] for s in strings],
        "fuzz_lines": [[line, det["_scan_text"](line, "fuzz.txt")] for line in lines],
    }
    out = HERE / "expected.json"
    out.write_text(defang(json.dumps(expected, ensure_ascii=True, indent=1)) + "\n", encoding="utf-8")
    print(f"wrote {out} ({len(corpus)} corpus files)")


if __name__ == "__main__":
    main()
