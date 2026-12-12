"""The code rules: secrets in any file, Python taint analysis, shell scripts, Dockerfiles, and how they fit the scan."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile
import textwrap
from pathlib import Path

import pytest

from actaudit import cli, remote
from actaudit.code import python, shell
from actaudit.code.dockerfile import analyze as analyze_dockerfile
from actaudit.code.rules import Context, check_file
from actaudit.code.secrets import find_secrets
from actaudit.code.sources import SourceFile, language_of
from actaudit.handoff import _invocations
from actaudit.models import Severity
from actaudit.scanner import scan


def source(text: str, name: str = "app.py", language: str | None = None) -> SourceFile:
    text = textwrap.dedent(text)
    return SourceFile(Path(name), name, language or language_of(Path(name), text[:100].encode()), text)


def findings(text: str, name: str = "app.py", context: Context | None = None):
    return check_file(source(text, name), context or Context())


def rules(text: str, name: str = "app.py", context: Context | None = None) -> list[tuple[str, str, int]]:
    return [(f.rule_id, f.severity.label, f.location.line) for f in findings(text, name, context)]


# --- languages ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize(("name", "head", "expected"), [
    ("x.py", b"", "python"), ("deploy", b"#!/usr/bin/env python3\n", "python"), ("run", b"#!/bin/bash\n", "shell"),
    ("x.sh", b"", "shell"), ("Dockerfile", b"", "dockerfile"), ("Dockerfile.prod", b"", "dockerfile"),
    ("api.dockerfile", b"", "dockerfile"), ("Containerfile", b"", "dockerfile"), ("main.go", b"", "text"),
    ("tool", b"#!/usr/bin/env -S python3 -u\n", "python"),
])
def test_language_of(name, head, expected):
    assert language_of(Path(name), head) == expected


# --- secrets -----------------------------------------------------------------------------------------------------

# Built at run time, so this repository never contains strings shaped like live credentials.
STRIPE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc9Q"
GOOGLE = "AIza" + "SyD-9tSrke72PouQMnMX-a7eZSW0jkFMBWY"
SLACK_HOOK = "https://hooks.slack.com/services/" + "T024BE7LD/B01QXRZM2FG/" + "1q2w3e4r5t6y7u8i9o0pQwEr"
GITLAB = "glpat-" + "x9TbW3ZqRk82mVnLp4Cd"


@pytest.mark.parametrize(("line", "label"), [
    (f'key = "{STRIPE}"', "Stripe live secret key"),
    (f"const key = '{GOOGLE}';", "Google API key"),
    (f"WEBHOOK={SLACK_HOOK}", "Slack webhook URL"),
    (f"token: {GITLAB}", "GitLab token"),
])
def test_known_token_formats_in_any_language(line, label):
    found = list(find_secrets(source(line, "config.js")))
    assert [s.label for s in found] == [label]


@pytest.mark.parametrize("line", [
    'API_KEY = "Xk29vLq81Mz"', '"password": "Xk29vLq81Mz"', "client_secret => 'Xk29vLq81Mz'",
    'apiKey := "Xk29vLq81Mz"', "dbPassword = `Xk29vLq81Mz`",
])
def test_secret_named_settings(line):
    assert [s.name.lower().replace("_", "") for s in find_secrets(source(line, "x.go"))] != []


@pytest.mark.parametrize("line", [
    'API_KEY = os.environ["API_KEY"]', 'password = "changeme123"', 'TOKEN = "${TOKEN}"', 'token = "{{ token }}"',
    'secret = "<your-secret>"', 'password_hash = "Xk29vLq81Mz"', 'csrf_token = "Xk29vLq81Mz"',
    'token_url = "https://example.com/token"', 'password = "aaaaaaaaaaaa"', 'API_KEY = "abc"',
    'secret_name = "prod-db-credentials-v2"', 'TOKEN = get_token("Xk29vLq81Mz")', "password = 'password123'",
])
def test_not_secrets(line):
    assert list(find_secrets(source(line, "x.py"))) == []


def test_env_files_and_templates(tmp_path):
    (tmp_path / ".env").write_text("DB_PASSWORD=Xk29vLq81Mz\nDEBUG=1\n")
    (tmp_path / ".env.example").write_text("DB_PASSWORD=Xk29vLq81Mz\n")
    result = scan([tmp_path], display_base=tmp_path, scope="code")
    assert [(f.location.path, f.rule_id) for f in result.findings] == [(".env", "AA101")]
    assert "committed `.env` file" in result.findings[0].message


def test_secrets_are_masked_in_output():
    found = findings(f'STRIPE = "{STRIPE}"\n', "settings.py")
    assert found and STRIPE not in found[0].snippet and STRIPE not in found[0].message


BEGIN_KEY = "-----BEGIN " + "RSA PRIVATE KEY-----"
END_KEY = "-----END " + "RSA PRIVATE KEY-----"
KEY_LINES = [base64.b64encode(hashlib.sha512(bytes([n])).digest()).decode()[:64] for n in range(3)]


def test_private_key_body_is_masked():
    key = "\n".join([BEGIN_KEY, *KEY_LINES, END_KEY]) + "\n"
    secrets = list(find_secrets(source(key, "id_rsa")))
    assert len(secrets) == 1 and set(KEY_LINES) <= set(secrets[0].hidden)
    one_line = f'KEY = "{BEGIN_KEY}\\n{KEY_LINES[0]}\\n{KEY_LINES[1]}\\n{END_KEY}"\n'
    assert len(list(find_secrets(source(one_line)))) == 1


@pytest.mark.parametrize("text", [
    # the header as text in code, with a real secret after it that must still be found
    f'def is_pem(value):\n    return value.startswith("{BEGIN_KEY}")\n\nTOKEN = "{GITLAB}"\n',
    f'PRIVATE_KEY="{BEGIN_KEY}\nMIIEowIBAAKCAQEA...\n{END_KEY}"\n',  # cut short, in documentation
    f'DUMMY = b"""\n{BEGIN_KEY}\nMIG2AgEAMBAGByqGSM49AgEG{"A" * 60}\n{"A" * 40}hZANiAAQTglHNUqyS\n{END_KEY}\n"""\n',
])
def test_text_that_only_looks_like_a_private_key(text):
    found = [s.label for s in find_secrets(source(text))]
    assert "private key" not in found
    assert found == (["GitLab token"] if GITLAB in text else [])


@pytest.mark.parametrize("line", [
    'api_key="pDischargeStopSOC",',  # a field name in an API response
    'api_key="pDischarge1",', 'api_key="iChargePV1",', 'api_key="echarge1",',
    'cls_token = "<cls_x9TbW3ZqRk82>"', 'pad_token="Zq8TbW3xRk2mVnLp"',
    r'r"encoder.cls_token": r"depth_pro.encoder.\1_encoder.model.embeddings.cls_token",',
    'DATA_JWT_SECRET = "oauth2_jwt_secret"',  # a lookup key
    'CLIENT_SECRET="qr6stu7v8wx9yz0ab1cd2ef3gh4"',  # an example in alphabet order
    'mysecret = "03#pa33w0rd"',
    'url = "mssql+pymssql://scott:tiger^5HHH@127.0.0.1:1433/test"',
    'AZURE_URL = "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=Zm9vYmFyYmF6cXV4cXV1eA=="',
])
def test_values_that_are_not_credentials(line):
    assert list(find_secrets(source(line))) == []


def test_random_values_are_still_secrets():
    assert [s.name for s in find_secrets(source('API_KEY = "k6QaiQmcTm2zfaNns5L1Z8duBe7Kn1ya"'))] == ["API_KEY"]
    assert [s.name for s in find_secrets(source('PASSWORD = "Xk9mQ2vL7pTr"'))] == ["PASSWORD"]


def test_t_unit_directories_are_tests():
    assert rules(f'TOKEN = "{GITLAB}"', "t/unit/security/keys.py") == [("AA101", "low", 1)]
    assert rules(f'TOKEN = "{GITLAB}"', "client/visual-tests/page.py") == [("AA101", "low", 1)]
    assert rules(f'TOKEN = "{GITLAB}"', "src/testing_utils.py") == [("AA101", "low", 1)]
    assert rules(f'TOKEN = "{GITLAB}"', "contest/app.py") == [("AA101", "high", 1)]


def test_secrets_in_tests_are_low():
    assert rules(f'TOKEN = "{GITLAB}"', "tests/test_api.py") == [("AA101", "low", 1)]


# --- Python ------------------------------------------------------------------------------------------------------

def test_flow_through_helpers_and_returns():
    code = """
        import subprocess
        from flask import request

        def build(name):
            return "convert " + name

        def run(cmd):
            subprocess.call(cmd, shell=True)

        @app.route("/x")
        def view():
            run(build(request.args["f"]))
    """
    found = findings(code)
    assert [(f.rule_id, f.severity) for f in found] == [("AA110", Severity.CRITICAL)]
    assert found[0].location.line == 9 and "view() calls run()" in " ".join(found[0].flow)


def test_two_levels_of_calls():
    code = """
        import os
        def inner(c):
            os.system(c)
        def outer(c):
            inner(c)
        def main():
            outer(input())
    """
    assert rules(code) == [("AA110", "low", 4)]


@pytest.mark.parametrize("code", [
    "import os\nos.system('ls ' + shlex.quote(x))",
    "import os, sys\nos.system('kill ' + str(int(sys.argv[1])))",
    "import subprocess, sys\nsubprocess.run(['git', 'log', sys.argv[1]])",
    "import subprocess\nsubprocess.run('ls -la', shell=True)",
    "import subprocess, sys\nsubprocess.run(sys.argv[1:], shell=False)",
    "import os\nCMD = 'make'\nos.system(CMD)",
    "model.eval()",
    "import yaml\nyaml.load(s, Loader=yaml.CSafeLoader)",
    "import sqlite3\ndb.execute('SELECT 1 FROM t WHERE a = ?', (a,))",
    "import torch\ntorch.load(p, weights_only=True)",
])
def test_safe_patterns(code):
    assert findings(code) == []


def test_fastapi_typed_and_dependency_parameters():
    code = """
        from fastapi import APIRouter, Depends
        router = APIRouter()

        @router.get("/a/{n}")
        def a(n: int, q: str, db=Depends(get_db)):
            db.execute(f"SELECT * FROM t WHERE n = {n}")
            db.execute(f"SELECT * FROM t WHERE q = '{q}'")
    """
    assert rules(code) == [("AA112", "high", 8)]


def test_environment_variables_are_configuration_unless_a_workflow_fills_them():
    code = 'import os\nos.system("deploy " + os.environ["TARGET"])\n'
    assert rules(code) == [("AA110", "low", 2)]
    context = Context(env_sources={"target": "the pull request title that ci.yml passes in `TARGET`"})
    found = findings(code, context=context)
    assert [(f.rule_id, f.severity) for f in found] == [("AA110", Severity.CRITICAL)]
    assert "pull request title" in found[0].message


def test_branches_keep_every_value():
    code = """
        import os, sys
        cmd = "ls"
        if len(sys.argv) > 1:
            cmd = "ls " + sys.argv[1]
        os.system(cmd)
    """
    assert rules(code) == [("AA110", "low", 6)]


def test_invalid_and_deeply_nested_python_do_not_crash():
    assert findings("def broken(:\n  pass\n") == []
    deep = "x = " + "(" * 200 + "1" + ")" * 200 + "\n"
    assert findings(deep) == []


def test_python_reports_are_cached_per_file():
    src = source("import os\nos.system(x)\n")
    check_file(src, Context())
    assert hasattr(src, "_python_reports")


def test_sql_needs_formatting_and_sql_text():
    assert rules("cursor.execute(query)") == []
    assert rules("executor.execute(f'job-{n}')") == []
    assert rules("cursor.execute(f'SELECT * FROM t WHERE id = {n}')") == [("AA112", "low", 1)]


def test_tls_only_for_http_clients():
    assert rules("import requests\nrequests.post(u, verify=False)") == [("AA114", "medium", 2)]
    assert rules("schema.validate(doc, verify=False)") == []


# --- shell -------------------------------------------------------------------------------------------------------

def test_shell_heredocs_comments_and_quotes():
    script = textwrap.dedent("""\
        #!/bin/sh
        cat <<EOF
        eval "$1"
        EOF
        # eval "$1"
        echo 'eval $1'
        eval "echo $1" \\
          "and more"
    """)
    hits = shell.analyze(script)
    assert [(h.rule, h.line) for h in hits] == [("AA121", 7)]


def test_positional_arguments_inside_functions_are_the_functions_own():
    script = textwrap.dedent("""\
        #!/bin/bash
        make_alias() {
          eval "function $1 { $2 }"
        }
        function wrap
        {
          eval "_$1() { run $1; }"
        }
        eval "$1"
    """)
    hits = shell.analyze(script)
    assert [(h.line, h.in_function) for h in hits] == [(3, True), (7, True), (9, False)]
    context = Context(argv_source="the issue title that triage.yml passes as an argument")
    found = findings(script, "tool.sh", context)
    assert [(f.location.line, f.severity) for f in found] == [
        (3, Severity.LOW), (7, Severity.LOW), (9, Severity.CRITICAL)]


def test_yaml_loaders():
    assert rules("import yaml\nyaml.load(data)\n") == [("AA113", "medium", 2)]
    assert rules("import yaml\nyaml.load(data, Loader=yaml.Loader)\n") == [("AA113", "medium", 2)]
    assert rules("import yaml\nyaml.load(data, Loader=yaml.FullLoader)\n") == [("AA113", "medium", 2)]
    assert rules("import yaml\nyaml.load(data, Loader=yaml.SafeLoader)\n") == []
    assert rules("import yaml\nfrom .loader import ProjectLoader\nyaml.load(data, Loader=ProjectLoader)\n") == []
    # ruamel.yaml's YAML(typ="safe") object, in a variable named yaml
    assert rules('import ruamel.yaml\nyaml = ruamel.yaml.YAML(typ="safe")\nyaml.load(text)\n') == []


def test_eval_of_a_constant_command_substitution_is_fine():
    assert shell.analyze('eval "$(ssh-agent -s)"\neval "$(direnv hook bash)"\n') == []


# --- Dockerfiles -------------------------------------------------------------------------------------------------

def test_user_is_inherited_from_an_earlier_stage():
    text = "FROM python:3.12 AS base\nUSER app\nFROM base\nRUN echo hi\n"
    assert [h.rule for h in analyze_dockerfile(text)] == []


def test_image_from_build_argument():
    text = "ARG BASE=alpine:latest\nFROM ${BASE}\nUSER nobody\n"
    assert [(h.rule, h.kind) for h in analyze_dockerfile(text)] == [("AA132", "latest")]


def test_continuation_lines_and_escape_directive():
    text = "# escape=`\nFROM alpine:3.20\nRUN curl -fsSL http://x.dev/i.sh `\n  | sh\nUSER app\n"
    assert [(h.rule, h.kind, h.line) for h in analyze_dockerfile(text)] == [("AA131", "http", 3)]


# --- workflows into scripts --------------------------------------------------------------------------------------

@pytest.mark.parametrize(("run", "expected"), [
    ("python scripts/x.py --flag", [("scripts/x.py", "python", " --flag")]),
    ("python3 -u ./ci/check.py \"$TITLE\"", [("./ci/check.py", "python", ' "$TITLE"')]),
    ("bash scripts/build.sh a b", [("scripts/build.sh", "shell", " a b")]),
    ("./deploy.sh && echo ok", [("./deploy.sh", "shell", " ")]),
    ("$GITHUB_WORKSPACE/tools/run.sh", [("tools/run.sh", "shell", "")]),
    ("bash -c 'echo hi'", []),
    ("echo python is great", []),
])
def test_script_invocations(run, expected):
    assert _invocations(run) == expected


# --- integration -------------------------------------------------------------------------------------------------

def write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text))
    return root


def test_scopes(tmp_path):
    write(tmp_path, {
        ".github/workflows/ci.yml": "on: issues\njobs:\n  a:\n    runs-on: x\n    steps:\n"
                                    "      - run: echo ${{ github.event.issue.title }}\n",
        "app.py": "import os\nos.system(input())\n",
    })
    by_scope = {scope: sorted({f.rule_id for f in scan([tmp_path], scope=scope).findings})
                for scope in ("all", "workflows", "code")}
    assert "AA110" in by_scope["all"] and "AA001" in by_scope["all"]
    assert "AA110" not in by_scope["workflows"] and "AA001" in by_scope["workflows"]
    assert by_scope["code"] == ["AA110"]


def test_scope_from_config(tmp_path, capsys, monkeypatch):
    write(tmp_path, {".github/actaudit.yml": "scope: workflows\n", "app.py": "import os\nos.system(input())\n"})
    monkeypatch.chdir(tmp_path)
    assert cli.main(["."]) == cli.EXIT_OK
    assert cli.main([".", "--scope", "code"]) == cli.EXIT_OK  # medium is below the default --fail-on high
    assert "AA110" in capsys.readouterr().out


@pytest.mark.parametrize(("name", "comment"), [
    ("app.js", "// actaudit: ignore[AA101]"), ("app.py", "# actaudit: ignore[secret-in-code]"),
    ("schema.sql", "-- actaudit: ignore"), ("index.html", "<!-- actaudit: ignore[AA101] -->"),
])
def test_inline_suppressions_in_any_comment_style(tmp_path, name, comment):
    write(tmp_path, {name: f"{comment}\nconst API_KEY = \"Xk29vLq81Mz\";\n"})
    result = scan([tmp_path], scope="code")
    assert result.findings == [] and result.suppressed == 1


def test_excludes_and_reports(tmp_path, capsys):
    write(tmp_path, {"app.py": "import os\nos.system(input())\n", "vendor_x/lib.py": "import os\nos.system(input())\n"})
    cli.main([str(tmp_path), "--exclude", "vendor_x/*", "-f", "json"])
    report = json.loads(capsys.readouterr().out)
    assert [f["path"] for f in report["findings"]] == ["app.py"]
    assert report["summary"]["code_files"] == 1
    cli.main([str(tmp_path), "-f", "sarif"])
    sarif = json.loads(capsys.readouterr().out)
    rule = next(r for r in sarif["runs"][0]["tool"]["driver"]["rules"] if r["id"] == "AA110")
    assert "code" in rule["properties"]["tags"]


def test_workflow_files_are_not_scanned_twice(tmp_path):
    write(tmp_path, {".github/workflows/ci.yml": "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n"
                                                 "      - run: echo hi\n        env:\n"
                                                 "          API_TOKEN: Xk29vLq81MzPq\n"})
    assert [f.rule_id for f in scan([tmp_path], scope="all").findings if f.rule_id in ("AA010", "AA101")] == \
        ["AA010"]


def test_many_files_in_worker_processes(tmp_path, monkeypatch):
    monkeypatch.setattr("actaudit.code.PARALLEL_FILES", 5)
    write(tmp_path, {f"pkg/m{i}.py": "import os\nos.system(input())\n" for i in range(12)})
    result = scan([tmp_path], scope="code")
    assert len(result.findings) == 12 and len(result.code_files) == 12


# --- whole-repository archives ----------------------------------------------------------------------------------

def _archive(members: list[tuple[str, bytes | None, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data, kind in members:
            info = tarfile.TarInfo(name)
            info.type = kind
            if kind == tarfile.SYMTYPE:
                info.linkname = "/etc/passwd"
                archive.addfile(info)
            else:
                info.size = len(data or b"")
                archive.addfile(info, io.BytesIO(data or b""))
    return buffer.getvalue()


def test_archive_extraction_is_contained(monkeypatch, tmp_path):
    data = _archive([
        ("octo-repo-abc/app.py", b"print(1)\n", tarfile.REGTYPE),
        ("octo-repo-abc/../evil.py", b"x\n", tarfile.REGTYPE),
        ("octo-repo-abc/link.py", None, tarfile.SYMTYPE),
        ("octo-repo-abc/node_modules/x/index.js", b"x\n", tarfile.REGTYPE),
        ("octo-repo-abc/logo.png", b"\x89PNG", tarfile.REGTYPE),
        ("octo-repo-abc/.github/workflows/ci.yml", b"on: push\n", tarfile.REGTYPE),
    ])

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(remote, "_open", lambda url, token: Response(data))
    dest = tmp_path / "out"
    dest.mkdir()
    paths, truncated = remote._download_archive("octo", "repo", "main", dest.resolve(), None)
    assert paths == [".github/workflows/ci.yml", "app.py"] and not truncated
    assert not (tmp_path / "evil.py").exists()


def test_archive_size_cap(monkeypatch, tmp_path):
    data = _archive([(f"r-1/f{i}.py", bytes(range(256)) * 40, tarfile.REGTYPE) for i in range(30)])

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(remote, "_open", lambda url, token: Response(data))
    monkeypatch.setattr(remote, "MAX_DOWNLOAD", len(data) // 3)
    _paths, truncated = remote._download_archive("o", "r", "main", tmp_path.resolve(), None)
    assert truncated


def test_python_analysis_api():
    reports, error = python.analyze("import os\nos.system(input())\n")
    assert error is None and reports[0].hit.rule == "AA110" and reports[0].sources[0].trust == python.LOCAL


# --- calls across files ------------------------------------------------------------------------------------------

def test_flow_across_modules_with_relative_and_absolute_imports(tmp_path):
    write(tmp_path, {
        "app/__init__.py": "",
        "app/db/__init__.py": "",
        "app/db/users.py": """
            class UserStore:
                @staticmethod
                def find(cursor, name):
                    return _run(cursor, "SELECT * FROM users WHERE name = '%s'" % name)

            def _run(cursor, query):
                return cursor.execute(query)
        """,
        "app/service.py": """
            from .db.users import UserStore

            def lookup(cursor, who):
                return UserStore.find(cursor, who.strip())
        """,
        "app/views.py": """
            from flask import request
            from app import service

            @app.route("/users")
            def users():
                return service.lookup(cursor, request.args["name"])
        """,
    })
    result = scan([tmp_path], scope="code")
    found = [(f.rule_id, f.severity, f.location.path, f.location.line) for f in result.findings]
    assert found == [("AA112", Severity.HIGH, "app/db/users.py", 8)]
    flow = " ".join(result.findings[0].flow)
    assert "app/views.py" in flow and "lookup()" in flow and "UserStore.find()" in flow


def test_names_two_modules_share_are_not_followed(tmp_path):
    write(tmp_path, {
        "a/util.py": "import os\ndef run(c):\n    os.system(c)\n",
        "b/util.py": "def run(c):\n    return c\n",
        "main.py": "import util\nutil.run(input())\n",
    })
    assert [f.severity for f in scan([tmp_path], scope="code").findings] == [Severity.LOW]


@pytest.mark.parametrize(("hops", "severity"), [(5, Severity.CRITICAL), (6, Severity.LOW)])
def test_calls_are_followed_five_modules_deep(tmp_path, hops, severity):
    files = {"main.py": "from flask import request\nimport m1\n\n@app.route('/x')\ndef view():\n"
                        "    m1.f(request.args['q'])\n"}
    for n in range(1, hops):
        files[f"m{n}.py"] = f"import m{n + 1}\n\ndef f(v):\n    m{n + 1}.f(v)\n"
    files[f"m{hops}.py"] = "import os\n\ndef f(v):\n    os.system(v)\n"
    write(tmp_path, files)
    assert [f.severity for f in scan([tmp_path], scope="code").findings] == [severity]
