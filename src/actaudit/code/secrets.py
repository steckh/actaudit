"""Credentials committed in any file: known token formats, private keys, connection strings, and literal values
given to settings whose names say they are secret."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from itertools import pairwise
from pathlib import PurePosixPath
from typing import TYPE_CHECKING
from urllib.parse import unquote

from ..credentials import TOKEN_PATTERNS, looks_random

if TYPE_CHECKING:
    from .sources import SourceFile

# Formats beyond the ones workflow files are checked for: every one has a fixed prefix, so false matches are rare.
EXTRA_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Stripe live secret key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("GitLab token", re.compile(r"\bgl(?:pat|dt|rt|ptt|cbt)-[A-Za-z0-9_-]{20,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}\b")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b")),
    ("SendGrid API key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
    ("Slack webhook URL", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{24}")),
    ("Discord webhook URL",
     re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{60,}")),
    ("Twilio API key", re.compile(r"\bSK[0-9a-f]{32}\b")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z]{34}\b")),
    ("DigitalOcean token", re.compile(r"\bdo[pro]_v1_[a-f0-9]{64}\b")),
    ("Shopify access token", re.compile(r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b")),
    ("Mailgun API key", re.compile(r"\bkey-[0-9a-f]{32}\b")),
    ("Doppler token", re.compile(r"\bdp\.(?:pt|st|sa|ct|scim|audit)\.[A-Za-z0-9]{40,}\b")),
    ("Azure storage account key", re.compile(r"AccountKey=[A-Za-z0-9+/]{86}==")),
)
PATTERNS = TOKEN_PATTERNS + EXTRA_PATTERNS
_HINT = re.compile(
    r"ghp_|github_pat_|gh[ousr]_|AKIA|ASIA|xox[abprs]-|npm_|pypi-|-----BEGIN |_live_|AIza|gl[a-z]{1,3}-|sk-|SG\.|"
    r"hooks\.slack|/webhooks/|\bSK[0-9a-f]|hf_|do[pro]_v1|shp|key-|dp\.|AccountKey="
)

# A setting whose name ends in one of these words (any case, any separator, camelCase too).
_SECRET_WORD = re.compile(
    r"(?:password|passwd|passphrase|pwd|secret|secretkey|token|authtoken|accesstoken|apitoken|apikey|accesskey|"
    r"privatekey|clientsecret|credentials?|signingkey|encryptionkey|masterkey)$"
)
# every name _SECRET_WORD accepts contains one of these; and URLs, for passwords in them
_NAME_HINT = re.compile(r"pass|pwd|secret|token|key|credential|://", re.IGNORECASE)
_NOT_SECRET_NAME = re.compile(
    r"(?:^|_)(?:csrf|xsrf|next|page|continuation|cancel|cancellation|sync|reset|refresh_?url|test|fake|dummy|mock|"
    r"example|sample|default|placeholder|max|min|num|count|len|length|type|name|field|header|param|key_?id|"
    r"file|path|url|uri|env|var|prefix|suffix|pattern|regex|format|label|hint|policy|endpoint|"
    # tokenizer vocabulary, not credentials: cls_token, pad_token, image_token
    r"cls|bos|eos|pad|unk|sep|mask|special|added|image|video|audio|eot|start|stop|end)(?:_|$)",
)
# name = "value", name: "value", "name": "value", name => 'value', name := "value", <name>value</name> is not covered
_ASSIGNMENT = re.compile(
    r"""(?P<name>[A-Za-z_][\w.-]{0,80}?)["']?\s*(?::=|=>|==?|:)\s*(?:[rbuf]{0,2})(?P<q>["'`])(?P<value>[^"'`\s]{8,200})(?P=q)"""
)
# NAME=value without quotes, in .env, .ini, .properties and similar files
_BARE_ASSIGNMENT = re.compile(
    r"^\s*(?:export\s+)?(?P<name>[A-Za-z_][\w.-]{0,80})\s*[=:]\s*(?P<value>[^\s\"'#;]{8,200})\s*(?:\s#.*)?$")
_BARE_FILES = re.compile(r"(?:^\.env(?:\..+)?$|\.(?:env|ini|properties|cfg|conf|config|toml|ya?ml)$)")
_TEMPLATE_ENV = re.compile(r"\.(?:example|sample|template|dist|default|defaults|tpl|tmpl|in)$|^\.env\.(?:test|ci)$")
# user:password@ in a URL, as in postgres://app:PASSWORD@db/app
_URL_PASSWORD = re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://(?P<user>[^\s:/@\"'<>{}$]{1,64}):(?P<value>[^\s@/\"'<>{}$]{6,128})@")

_PLACEHOLDER = re.compile(
    r"^(?:\$|%|\{|<|\[|\*|#|\\|/|\.\.?/)|\$\{|\{\{|%\(|%s|<[A-Za-z_-]+>|"
    r"your|example|changeme|change_me|replace|placeholder|dummy|fake|sample|mock|redacted|secret_?here|xxxx|"
    r"\.\.\.|todo|fixme|insert|enter|password\d*$|^pass\d*$|^test|test$|1234|abcd|qwerty|letmein|^none$|^null$|"
    r"p[a@4][s5$3z]{2}w[o0]rd|s[e3]cr[e3]t|ch[a@4]ng[e3]m[e3]|^tiger",  # scott/tiger: the classic demo login
    re.IGNORECASE,
)
# a field or lookup name rather than a credential: `pDischargeStopSOC`, `oauth2_jwt_secret`, `api-token`
_WORD = re.compile(r"^(?:[A-Za-z][a-z]{1,}\d{0,2}|[A-Z]{2,}\d{0,2}|[a-z]{2,}\d{0,2}|\d{1,2})$")
_PIECES = re.compile(r"[_.:-]|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_KEY_BODY = re.compile(r"^[A-Za-z0-9+/=]{16,}$")
# well-known, published development credentials
_PUBLIC_DEV_CREDENTIALS = ("devstoreaccount1",)
_CODE_LIKE = re.compile(  # calls, attribute paths, regex backreferences
    r"^[\w.]+\(|\)$|^\w+\.\w+\.\w+|\\\d|^(?:os|process|env|config|settings|self|this)\.", re.IGNORECASE)


@dataclass(frozen=True)
class Secret:
    line: int
    column: int
    label: str | None  # a recognised format; None when found by the setting's name
    value: str
    name: str = ""
    hidden: tuple[str, ...] = ()


def _normal(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name.rsplit(".", 1)[-1]).lower().replace("-", "_")


def _secret_name(name: str) -> bool:
    normal = _normal(name)
    return bool(_SECRET_WORD.search(normal.replace("_", ""))) and not _NOT_SECRET_NAME.search(normal)


def plausible(value: str) -> bool:
    """A literal that could be a real credential: not a placeholder, reference, path or expression."""
    if _PLACEHOLDER.search(value) or _CODE_LIKE.search(value) or len(set(value)) < 5:
        return False
    if value.isdigit() or value.lower().startswith(("http", "file:", "data:")) or _sequential(value):
        return False
    return looks_random(value)


def _identifier(value: str) -> bool:
    """Made of words: `pDischargeStopSOC`, `oauth2_jwt_secret`. A random key has short, mixed pieces."""
    pieces = [p for p in _PIECES.split(value) if p]
    if len(pieces) == 1:
        return bool(re.fullmatch(r"[a-z]{3,}\d{0,2}", value))  # one lowercase word: `echarge1`
    if len(pieces[0]) == 1 and pieces[0].islower():
        pieces = pieces[1:]  # a one-letter prefix, as in `pDischarge1` or `iChargePV1`
    return bool(pieces) and all(_WORD.match(p) for p in pieces)


def _sequential(value: str) -> bool:
    """Letters in alphabet order, as in documentation examples: `abc01de2fghijk345lmnop`."""
    letters = [c.lower() for c in value if c.isalpha()]
    if len(letters) < 8:
        return False
    runs = sum(1 for a, b in pairwise(letters) if ord(b) - ord(a) == 1)
    return runs / (len(letters) - 1) >= 0.5


def _real_key(body: Iterable[str]) -> bool:
    """A private key's base64 body: long enough, not cut short with `...`, not a zeroed dummy."""
    joined = "".join(body)
    return len(joined) >= 64 and "..." not in joined and not re.search(r"(.)\1{31,}", joined)


def find_secrets(source: SourceFile) -> Iterator[Secret]:
    name = PurePosixPath(source.display).name.lower()
    bare = bool(_BARE_FILES.search(name)) and not _TEMPLATE_ENV.search(name)
    seen: set[tuple[int, str]] = set()
    lines = source.lines
    in_key: Secret | None = None
    key_lines: list[str] = []
    any_token = _HINT.search(source.text) is not None  # one search of the file saves one per line
    for number, text in enumerate(lines, 1):
        if in_key is not None:
            if "-----END" in text:
                body = _key_pieces(text[:text.index("-----END")])
                if _real_key([*key_lines, *body]):
                    yield Secret(in_key.line, in_key.column, in_key.label, in_key.value,
                                 hidden=(*in_key.hidden, *key_lines, *body))
                in_key, key_lines = None, []
                continue
            body = _key_pieces(text)
            if body or not text.strip().strip("\"',\\n") or text.strip().startswith(("Proc-Type", "DEK-Info")):
                key_lines.extend(body)
                continue
            # not a key body after all: the header was text in code (`value.startswith("-----BEGIN ...")`)
            if _real_key(key_lines):
                yield Secret(in_key.line, in_key.column, in_key.label, in_key.value,
                             hidden=(*in_key.hidden, *key_lines))
            in_key, key_lines = None, []
        if len(text) > 4000 or any(c in text for c in _PUBLIC_DEV_CREDENTIALS):
            continue  # minified or data, or a published development credential
        if any_token and _HINT.search(text):
            for label, pattern in PATTERNS:
                for match in pattern.finditer(text):
                    if (number, match.group()) in seen or _PLACEHOLDER.search(match.group()[12:]):
                        continue
                    seen.add((number, match.group()))
                    secret = Secret(number, match.start() + 1, label, match.group(), hidden=(match.group(),))
                    if label == "private key":
                        rest = text[match.end():]
                        if "ENCRYPTED" in text:
                            continue
                        if "-----END" in rest:  # all on one line, as in "-----BEGIN ...-----\\nMIIE...\\n-----END"
                            body = _key_pieces(rest[:rest.index("-----END")])
                            if _real_key(body):
                                yield Secret(secret.line, secret.column, label, secret.value,
                                             hidden=(*secret.hidden, *body))
                            continue
                        in_key, key_lines = secret, _key_pieces(rest)
                    else:
                        yield secret
        if not _NAME_HINT.search(text):
            continue  # neither a URL nor a secret-like name: the regexes below cannot match
        for match in _URL_PASSWORD.finditer(text):
            value = match.group("value")
            if (number, value) not in seen and plausible(unquote(value)) and \
                    match.group("user").lower() not in ("user", "username"):
                seen.add((number, value))
                yield Secret(number, match.start("value") + 1, None, value, name="password in a URL",
                             hidden=(value,))
        candidates = list(_ASSIGNMENT.finditer(text))
        if bare and not candidates and not text.lstrip().startswith(("#", ";", "//")):
            candidates = [m for m in [_BARE_ASSIGNMENT.match(text)] if m]
        for match in candidates:
            key, value = match.group("name"), match.group("value")
            if (number, value) in seen or not _secret_name(key) or not plausible(value):
                continue
            if _identifier(value) and "pass" not in key.lower() and "pw" not in key.lower():
                continue
            seen.add((number, value))
            yield Secret(number, match.start("value") + 1, None, value, name=key, hidden=(value,))
    if in_key is not None and _real_key(key_lines):  # an unterminated key block is still a key
        yield Secret(in_key.line, in_key.column, in_key.label, in_key.value, hidden=(*in_key.hidden, *key_lines))


def _key_pieces(text: str) -> list[str]:
    """The base64 runs in a line of a key block, which may be quoted or hold escaped newlines."""
    pieces = re.split(r"\\n|\\r|\s\+\s|[\s\"',;()]+", text)
    found = [p for p in pieces if _KEY_BODY.match(p)]
    return found if found and sum(map(len, found)) >= len(text.strip()) // 3 else []


def secret_values(source: SourceFile) -> set[str]:
    """Every piece of text to mask when quoting `source`."""
    return {piece for secret in find_secrets(source) for piece in secret.hidden}
