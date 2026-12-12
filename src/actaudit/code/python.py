"""Python: a taint analysis over the standard library's `ast`.

Each function is walked statement by statement, tracking what every local name may hold: data from a source an
outsider controls (a web request), local input (command-line arguments, environment variables, stdin), data from
the function's own parameters, or nothing but constants. Branches merge pessimistically (a name keeps every value
it may hold). Calls to functions defined in the same file are followed through per-function summaries: which
parameters reach which dangerous call. Values passed through unknown calls keep their taint (`json.dumps(x)` is
still `x`), while known sanitisers (`shlex.quote`, `int`, hashing) clear it.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

REMOTE, CI, LOCAL = "remote", "ci", "local"  # who controls a source; ci: an outsider, through a workflow
_TRUST_ORDER = {REMOTE: 3, CI: 3, LOCAL: 1}


@dataclass(frozen=True)
class Source:
    label: str  # "request.args", "sys.argv", "environment variable PR_TITLE"
    trust: str
    line: int


@dataclass(frozen=True)
class Flow:
    """What a parameter receives from a caller: who controls it, and whether it is SQL built by formatting."""

    sources: frozenset[Source] = frozenset()
    sql: bool = False

    def __or__(self, other: Flow) -> Flow:
        return Flow(self.sources | other.sources, self.sql or other.sql)


@dataclass(frozen=True)
class Val:
    """What an expression may hold. No sources, no params and not unknown: built from constants only."""

    sources: frozenset[Source] = frozenset()
    params: frozenset[str] = frozenset()
    unknown: bool = False
    formatted: bool = False  # built by string formatting from a non-constant part
    sqlish: bool = False  # contains constant text that looks like SQL

    @property
    def constant(self) -> bool:
        return not (self.sources or self.params or self.unknown)

    def __or__(self, other: Val) -> Val:
        return Val(self.sources | other.sources, self.params | other.params, self.unknown or other.unknown,
                   self.formatted or other.formatted, self.sqlish or other.sqlish)


CONST = Val()
UNKNOWN = Val(unknown=True)
_SQL = re.compile(r"\b(?:select\s.+\sfrom|insert\s+into|update\s+\S+\s+set|delete\s+from|create\s+(?:table|index|view)|"
                  r"drop\s+(?:table|index|view|database)|alter\s+table|where\s+\S+\s*(?:=|like|in)|order\s+by|"
                  r"replace\s+into|truncate\s+table|pragma\s|exec(?:ute)?\s)", re.IGNORECASE | re.DOTALL)
_SQL_START = re.compile(r"^\s*(?:select|insert|update|delete|with|create|drop|alter|replace|truncate|pragma)\b",
                        re.IGNORECASE)


def _const_str(text: str) -> Val:
    if len(text) > 4000:
        return CONST
    return Val(sqlish=bool(_SQL_START.match(text) or _SQL.search(text)))


def join(values: Iterable[Val]) -> Val:
    out = CONST
    for value in values:
        out = out | value
    return out


# --- sources -----------------------------------------------------------------------------------------------------

_REQUEST_ATTRS = frozenset({
    "args", "form", "values", "json", "data", "files", "headers", "cookies", "get_json", "get_data", "query_string",
    "GET", "POST", "COOKIES", "body", "META", "FILES", "query_params", "path_params", "query", "match_info", "post",
    "stream", "content", "text", "form_data", "params", "path", "full_path", "url", "base_url", "host",
    "remote_addr", "view_args", "environ", "raw_post_data", "user_agent", "referrer",
})
_REQUEST_NAMES = frozenset({"request", "req", "flask.request"})
_TORNADO = frozenset({"get_argument", "get_arguments", "get_query_argument", "get_query_arguments",
                      "get_body_argument", "get_body_arguments", "get_cookie", "get_secure_cookie"})
_SANITISERS = frozenset({
    "shlex.quote", "pipes.quote", "shlex.join", "int", "float", "bool", "len", "abs", "round", "ord", "hash", "id",
    "isinstance", "callable", "uuid.UUID", "hashlib.md5", "hashlib.sha1", "hashlib.sha256", "hashlib.sha512",
    "hashlib.blake2b", "hashlib.new", "hmac.new", "re.escape", "os.path.exists", "os.path.isfile", "os.path.isdir",
    "os.getpid", "os.getcwd", "time.time", "datetime.datetime.now", "secrets.token_hex", "secrets.token_urlsafe",
    "html.escape", "markupsafe.escape", "bleach.clean", "urllib.parse.quote", "urllib.parse.quote_plus",
    "sqlalchemy.bindparam", "psycopg2.sql.Literal", "psycopg2.sql.Identifier", "sql.Identifier", "sql.Literal",
    "werkzeug.utils.secure_filename", "secure_filename", "ipaddress.ip_address", "decimal.Decimal",
})
_SAFE_METHODS = frozenset({"hexdigest", "digest", "isdigit", "isalnum", "isalpha", "startswith", "endswith",
                           "count", "index", "find", "rfind", "__len__", "bit_length"})
_ROUTE_DECORATORS = re.compile(r"(?:^|\.)(?:route|get|post|put|patch|delete|head|options|api_route|websocket|"
                               r"add_url_rule|view|endpoint|action)$")
_ROUTE_OWNERS = re.compile(r"^(?:app|bp|blueprint|router|api|ns|web|routes|application|server|\w*_?(?:bp|router|"
                           r"blueprint|app|api))$", re.IGNORECASE)
_SAFE_ANNOTATIONS = frozenset({"int", "float", "bool", "UUID", "uuid.UUID", "date", "datetime", "Decimal", "conint",
                               "PositiveInt", "NonNegativeInt", "Literal"})
_FRAMEWORK_PARAMS = frozenset({"Request", "Session", "AsyncSession", "BackgroundTasks", "Response", "WebSocket",
                               "HTTPConnection", "SecurityScopes", "Connection", "Settings", "Depends", "Security",
                               "self", "cls"})
_FLASK_SAFE_CONVERTER = re.compile(r"<(?:int|float|uuid):(\w+)>")


# --- sinks -------------------------------------------------------------------------------------------------------

@dataclass
class Hit:
    rule: str
    kind: str  # what the sink is, for the message: "os.system", "subprocess.run(shell=True)", "eval"
    line: int
    column: int
    value: Val
    function: str | None  # enclosing function, for following calls in from callers
    note: str = ""
    always: bool = False  # dangerous with any input (yaml.load without a safe loader, verify=False)
    via: list[str] = field(default_factory=list)  # call chain from the caller that supplied the source
    pending: bool = False  # a query passed in whole: a finding only if a caller builds it by formatting


_SHELL_CALLS = frozenset({"os.system", "os.popen", "os.popen2", "os.popen3", "os.popen4", "commands.getoutput",
                          "commands.getstatusoutput", "subprocess.getoutput", "subprocess.getstatusoutput",
                          "asyncio.create_subprocess_shell", "platform.popen", "popen2.popen2"})
_SUBPROCESS = frozenset({"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
                         "subprocess.Popen", "sh.Command", "invoke.run", "fabric.api.local", "fabric.api.run",
                         "fabric.api.sudo", "fabric.operations.local", "fabric.operations.run"})
_SPAWN = re.compile(r"^os\.(?:exec|spawn)[lv]p?e?$")
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "pwsh", "powershell.exe"})
_CODE_CALLS = frozenset({"eval", "exec", "compile", "builtins.eval", "builtins.exec", "PIL.ImageMath.eval",
                         "PIL.ImageMath.unsafe_eval", "PIL.ImageMath.lambda_eval"})
_TEMPLATE_CALLS = frozenset({"flask.render_template_string", "jinja2.Template", "jinja2.Environment.from_string",
                             "mako.template.Template", "django.template.Template"})
_PICKLE = frozenset({"pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "_pickle.load", "_pickle.loads",
                     "pickle.Unpickler", "marshal.load", "marshal.loads", "dill.load", "dill.loads",
                     "jsonpickle.decode", "jsonpickle.loads", "cloudpickle.load", "cloudpickle.loads",
                     "pandas.read_pickle", "pd.read_pickle", "shelve.open", "numpy.load", "np.load",
                     "joblib.load", "torch.load"})
# PyYAML's own loaders that build arbitrary objects; a project's own Loader class is usually built on SafeLoader
_YAML_UNSAFE = re.compile(r"^(?:yaml\.)?(?:C?Unsafe|C?Full|C?)Loader$")
_SQL_METHODS = frozenset({"execute", "executemany", "executescript", "raw", "mogrify", "read_sql", "read_sql_query",
                          "exec_driver_sql", "fetch", "fetchrow", "fetchval", "fetchall", "query", "run_sql",
                          "execute_sql", "extra"})
_SQL_TEXT = frozenset({"sqlalchemy.text", "sqlalchemy.sql.text", "sqlalchemy.sql.expression.text"})
_HTTP_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "request", "send", "stream",
                           "Client", "AsyncClient", "Session", "urlopen", "PoolManager", "ProxyManager", "fetch",
                           "ClientSession", "TCPConnector", "build_opener"})
_HTTP_LIBRARIES = re.compile(r"^(?:requests|httpx|aiohttp|urllib3|session|sess|s|client|http|self\.session|"
                             r"self\.client|self\._session|self\._client|\w*session|\w*client)(?:\.|$)", re.IGNORECASE)


# --- the analysis ------------------------------------------------------------------------------------------------

@dataclass
class Summary:
    """For one function: hits whose value depends on a parameter, by parameter name."""

    params: list[str]
    hits: list[Hit] = field(default_factory=list)
    returned: Val = CONST  # what it returns, in terms of its parameters


Call = tuple[str, list[Val], dict[str, Val], int, "str | None"]  # callee, args, kwargs, line, caller


class Module:
    def __init__(self, tree: ast.Module, env_sources: dict[str, str] | None = None,
                 argv_source: str | None = None, name: str = "") -> None:
        self.name = name  # dotted module name, for relative imports
        self.package = name if name.endswith(".__init__") else name.rpartition(".")[0]
        self.package = self.package.removesuffix(".__init__")
        self.aliases: dict[str, str] = {}
        self.constants: dict[str, Val] = {}
        self.functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}  # "func" or "Class.method"
        self.short: dict[str, list[str]] = {}  # method name -> qualified names
        self.env_sources = env_sources or {}  # environment variables an outsider sets, through a workflow
        self.argv_source = argv_source
        self.hits: list[Hit] = []
        self.calls: list[Call] = []  # to functions in this file
        self.external: list[Call] = []  # to functions elsewhere, with non-constant arguments
        self.summaries: dict[str | None, Summary] = {}
        self._collect(tree)

    def _collect(self, tree: ast.Module) -> None:
        for node in _statements(tree.body):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.aliases[(alias.asname or alias.name).split(".")[0]] = \
                        alias.name if alias.asname else alias.name.split(".")[0]
            elif isinstance(node, ast.ImportFrom) and (node.module or node.level):
                base = node.module or ""
                if node.level:  # from . import x / from ..pkg import y
                    parts = self.package.split(".") if self.package else []
                    parts = parts[:len(parts) - (node.level - 1)] if node.level > 1 else parts
                    base = ".".join([*parts, *([node.module] if node.module else [])])
                for alias in node.names:
                    self.aliases[alias.asname or alias.name] = f"{base}.{alias.name}" if base else alias.name
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    self.constants[node.targets[0].id] = _const_str(node.value.value)
                elif isinstance(node.value, ast.Constant):
                    self.constants[node.targets[0].id] = CONST
        self._index(tree.body, None)

    def _index(self, body: list[ast.stmt], owner: str | None) -> None:
        for node in body:
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                qualified = f"{owner}.{node.name}" if owner else node.name
                if qualified not in self.functions:
                    self.functions[qualified] = node
                    self.short.setdefault(node.name, []).append(qualified)
                self._index(node.body, None)  # nested functions: by their own name
            elif isinstance(node, ast.ClassDef):
                self._index(node.body, node.name if owner is None else f"{owner}.{node.name}")
            elif isinstance(node, ast.If | ast.Try | ast.With):
                self._index([*getattr(node, "body", []), *getattr(node, "orelse", [])], owner)

    def local(self, name: str, caller: str | None) -> str | None:
        """The qualified name of the function in this file that `name` calls, if any."""
        if name in self.functions:
            return name
        head, _, rest = name.partition(".")
        if head in ("self", "cls") and rest and "." not in rest:
            if caller and "." in caller and f"{caller.rsplit('.', 1)[0]}.{rest}" in self.functions:
                return f"{caller.rsplit('.', 1)[0]}.{rest}"
            candidates = self.short.get(rest, [])
            return candidates[0] if len(candidates) == 1 else None
        return None

    def qualname(self, node: ast.expr) -> str:
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Call):  # jinja2.Environment().from_string -> jinja2.Environment.from_string
            inner = self.qualname(node.func)
            return ".".join([inner, *reversed(parts)]) if inner else ""
        if not isinstance(node, ast.Name):
            return ""
        head = self.aliases.get(node.id, node.id)
        return ".".join([head, *reversed(parts)])


class Scope:
    """One function (or the module body) being walked."""

    def __init__(self, module: Module, function: ast.FunctionDef | ast.AsyncFunctionDef | None,
                 name: str | None = None) -> None:
        self.module = module
        self.function = function
        self.name = name
        self.env: dict[str, Val] = {}
        self.depth = 0
        self.returns = CONST
        if function is not None:
            self._bind_params(function)

    def _bind_params(self, function: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        route, safe = _route_info(self.module, function)
        args = function.args
        positional = [*args.posonlyargs, *args.args]
        every = [*positional, *args.kwonlyargs]
        defaults: dict[str, ast.expr] = dict(zip([a.arg for a in positional][len(positional) - len(args.defaults):],
                                                 args.defaults, strict=True))
        defaults.update({a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults, strict=True) if d is not None})
        for arg in every:
            annotation = ast.unparse(arg.annotation) if arg.annotation else ""
            default = defaults.get(arg.arg)
            framework = (arg.arg in ("self", "cls") or any(n in annotation for n in _FRAMEWORK_PARAMS)
                         or (isinstance(default, ast.Call) and self.module.qualname(default.func).split(".")[-1]
                             in ("Depends", "Security")))
            if route and not framework and arg.arg not in ("request", "req"):
                if arg.arg in safe or annotation.split("[")[0].split(".")[-1] in _SAFE_ANNOTATIONS:
                    self.env[arg.arg] = CONST
                else:
                    self.env[arg.arg] = Val(sources=frozenset({Source(f"URL/query parameter `{arg.arg}`", REMOTE,
                                                                      function.lineno)}))
            else:
                self.env[arg.arg] = Val(params=frozenset({arg.arg}))
        for extra in (args.vararg, args.kwarg):
            if extra is not None:
                self.env[extra.arg] = Val(params=frozenset({extra.arg}))

    # --- expressions ---

    def value(self, node: ast.expr | None) -> Val:
        if node is None:
            return CONST
        if isinstance(node, ast.Constant):
            return _const_str(node.value) if isinstance(node.value, str) else CONST
        if isinstance(node, ast.JoinedStr):
            parts = [self.value(v.value) if isinstance(v, ast.FormattedValue) else self.value(v) for v in node.values]
            out = join(parts)
            return out if out.constant else Val(out.sources, out.params, out.unknown, True, out.sqlish)
        if isinstance(node, ast.BinOp):
            left, right = self.value(node.left), self.value(node.right)
            out = left | right
            stringy = isinstance(node.op, ast.Add | ast.Mod) and (left.sqlish or right.sqlish or _is_str(node.left)
                                                                   or _is_str(node.right))
            if stringy and not out.constant:
                out = Val(out.sources, out.params, out.unknown, True, out.sqlish)
            return out
        if isinstance(node, ast.Name):
            if node.id in self.env:
                return self.env[node.id]
            if node.id in self.module.constants:
                return self.module.constants[node.id]
            return UNKNOWN
        if isinstance(node, ast.Attribute):
            source = self._source(node)
            if source is not None:
                return Val(sources=frozenset({source}))
            if isinstance(node.value, ast.Name) and node.value.id in ("self", "cls"):
                return UNKNOWN
            base = self.value(node.value)
            return base if not base.constant else UNKNOWN
        if isinstance(node, ast.Subscript):
            source = self._source(node)
            if source is not None:
                return Val(sources=frozenset({source}))
            return self.value(node.value)
        if isinstance(node, ast.Call):
            return self._call(node)
        if isinstance(node, ast.Await):
            return self.value(node.value)
        if isinstance(node, ast.IfExp):
            return self.value(node.body) | self.value(node.orelse)
        if isinstance(node, ast.BoolOp):
            return join(self.value(v) for v in node.values)
        if isinstance(node, ast.List | ast.Tuple | ast.Set):
            return join(self.value(e) for e in node.elts)
        if isinstance(node, ast.Dict):
            return join(self.value(v) for v in node.values)
        if isinstance(node, ast.Starred):
            return self.value(node.value)
        if isinstance(node, ast.ListComp | ast.SetComp | ast.GeneratorExp):
            return join(self.value(g.iter) for g in node.generators) | self.value(node.elt)
        if isinstance(node, ast.Compare | ast.UnaryOp):
            return CONST  # booleans and numbers
        if isinstance(node, ast.NamedExpr):
            value = self.value(node.value)
            self.assign(node.target, value)
            return value
        return UNKNOWN

    def _source(self, node: ast.Attribute | ast.Subscript) -> Source | None:
        line = node.lineno
        name = self.module.qualname(node.value if isinstance(node, ast.Subscript) else node)
        if isinstance(node, ast.Subscript):
            if name in ("os.environ", "os.environb"):
                return self._env_source(_literal(node.slice), line)
            if name == "sys.argv":
                return self._argv(line)
        else:
            if name in ("sys.argv",):
                return self._argv(line)
            if name in ("sys.stdin",):
                return Source("standard input", LOCAL, line)
            owner, _, attr = name.rpartition(".")
            if attr in _REQUEST_ATTRS and (owner in _REQUEST_NAMES or owner.endswith((".request", "self.request"))
                                           or owner in ("self.request",)):
                return Source(f"{owner.rsplit('.', 1)[-1]}.{attr}", REMOTE, line)
        return None

    def _argv(self, line: int) -> Source:
        if self.module.argv_source:
            return Source(self.module.argv_source, CI, line)
        return Source("command-line arguments", LOCAL, line)

    def _env_source(self, key: str | None, line: int) -> Source | None:
        """An environment variable is configuration, unless a workflow fills it with an outsider's input."""
        if key and key.lower() in self.module.env_sources:
            return Source(self.module.env_sources[key.lower()], CI, line)
        return None

    def _call(self, node: ast.Call) -> Val:
        name = self.module.qualname(node.func)
        short = name.rsplit(".", 1)[-1]
        receiver = self.value(node.func.value) if isinstance(node.func, ast.Attribute) else CONST
        args = [self.value(a) for a in node.args]
        kwargs = {k.arg or "**": self.value(k.value) for k in node.keywords}
        self.check_sinks(node, name, args, kwargs)
        line = node.lineno
        if self._imported(node.func) and self.module.local(name, self.name) is None \
                and any(not v.constant for v in (*args, *kwargs.values())):
            self.module.external.append((name, args, kwargs, line, self.name))  # followed across files later
        # sources
        if name in ("input", "raw_input", "builtins.input"):
            return Val(sources=frozenset({Source("input()", LOCAL, line)}))
        if name in ("os.getenv", "os.environ.get", "os.getenvb", "os.environ.setdefault"):
            source = self._env_source(_literal(node.args[0]) if node.args else None, line)
            return Val(sources=frozenset({source})) if source else UNKNOWN
        if name.startswith("sys.stdin.") or name in ("fileinput.input",):
            return Val(sources=frozenset({Source("standard input", LOCAL, line)}))
        if name.endswith(".parse_args") or name.endswith(".parse_known_args"):
            return Val(sources=frozenset({self._argv(line)}))
        if short in _TORNADO and name.startswith("self."):
            return Val(sources=frozenset({Source(f"request ({short})", REMOTE, line)}))
        if isinstance(node.func, ast.Attribute):
            source = self._source(node.func)
            if source is not None:  # request.get_json(), request.args.get(...) via the receiver below
                return Val(sources=frozenset({source}))
            if short in _SAFE_METHODS:
                return CONST
            if short == "format" or short == "join" or short in ("replace", "strip", "lstrip", "rstrip", "lower",
                                                                 "upper", "title", "encode", "decode", "split",
                                                                 "get", "getlist", "pop", "read", "readline",
                                                                 "readlines", "copy", "items", "values", "keys",
                                                                 "splitlines", "partition", "rpartition", "zfill",
                                                                 "ljust", "rjust", "center", "casefold", "swapcase",
                                                                 "removeprefix", "removesuffix", "format_map",
                                                                 "to_dict", "dict", "model_dump"):
                out = receiver | join(args) | join(kwargs.values())
                if short in ("format", "format_map") and not out.constant:
                    out = Val(out.sources, out.params, out.unknown, True, out.sqlish or receiver.sqlish)
                return out
        if name in _SANITISERS or (short in ("quote", "escape") and name.startswith(("shlex", "pipes"))):
            return CONST
        if name in ("str", "repr", "bytes", "list", "tuple", "dict", "set", "sorted", "reversed", "json.dumps",
                    "json.loads", "os.path.join", "os.fspath", "pathlib.Path", "Path", "base64.b64decode",
                    "base64.b64encode", "urllib.parse.unquote", "urllib.parse.unquote_plus", "textwrap.dedent",
                    "str.format", "min", "max", "next", "iter", "enumerate", "zip", "map", "filter", "getattr"):
            return join(args) | join(kwargs.values())
        callee = self.module.local(name, self.name)
        if callee is not None:
            self.module.calls.append((callee, args, kwargs, line, self.name))
            summary = self.module.summaries.get(callee)
            if summary is not None:
                return self._substitute(summary.returned, summary.params, args, kwargs)

        # anything else: whatever goes in may come out
        out = join(args) | join(kwargs.values())
        if receiver.sources:
            out = out | Val(sources=receiver.sources)
        return out if not out.constant else UNKNOWN

    def _imported(self, func: ast.expr) -> bool:
        """Whether a call goes through a name this file imports (`service.lookup`, `UserStore.find`, `lookup`)."""
        while isinstance(func, ast.Attribute):
            func = func.value
        return isinstance(func, ast.Name) and func.id in self.module.aliases and func.id not in self.env

    def _substitute(self, returned: Val, params: list[str], args: list[Val], kwargs: dict[str, Val]) -> Val:
        out = Val(returned.sources, frozenset(), returned.unknown, returned.formatted, returned.sqlish)
        bound = _bind(params, args, kwargs)
        for param in returned.params:
            out = out | bound.get(param, UNKNOWN)
        return out

    # --- sinks ---

    def check_sinks(self, node: ast.Call, name: str, args: list[Val], kwargs: dict[str, Val]) -> None:
        first = args[0] if args else kwargs.get("args", kwargs.get("cmd", kwargs.get("command")))
        line, column = node.lineno, node.col_offset + 1
        hit = self._hit
        if name in _SHELL_CALLS and first is not None:
            hit("AA110", name, node, first)
        elif name in _SUBPROCESS or name.startswith("asyncio.create_subprocess_exec"):
            shell = next((k.value for k in node.keywords if k.arg == "shell"), None)
            shell_on = shell is not None and not (isinstance(shell, ast.Constant) and not shell.value)
            command = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg in ("args",)),
                                                          None)
            if shell_on and first is not None:
                hit("AA110", f"{name}(shell=True)", node, first)
            elif isinstance(command, ast.List | ast.Tuple) and len(command.elts) >= 3:
                head = _literal(command.elts[0]) or ""
                if _basename(head) in _SHELLS:
                    for index in range(1, len(command.elts) - 1):
                        flag = _literal(command.elts[index])
                        if flag in ("-c", "/c", "/C", "-Command", "-command"):
                            hit("AA110", f"{name}([{head!r}, {flag!r}, ...])", node,
                                self.value(command.elts[index + 1]))
                            break
        elif _SPAWN.match(name) and len(args) >= 3:
            if _basename(_literal(node.args[1]) or "") in _SHELLS:
                hit("AA110", name, node, join(args[2:]))
        elif name in _CODE_CALLS and first is not None:
            hit("AA111", name.rsplit(".", 1)[-1], node, first)
        elif name in ("importlib.import_module", "__import__") and first is not None and first.sources:
            hit("AA111", name, node, first)
        elif (name in _TEMPLATE_CALLS or name.endswith(".from_string")) and first is not None:
            if first.sources or first.formatted:
                hit("AA111", name, node, first, note="template")
        elif name in _PICKLE and first is not None and not (
                node.args and isinstance(node.args[0], ast.Call)
                and self.module.qualname(node.args[0].func).endswith((".dumps", ".dump"))):  # a round trip
            if name in ("torch.load",):
                weights_only = next((k.value for k in node.keywords if k.arg == "weights_only"), None)
                if isinstance(weights_only, ast.Constant) and weights_only.value:
                    return
            if name in ("numpy.load", "np.load"):
                allow = next((k.value for k in node.keywords if k.arg == "allow_pickle"), None)
                if not (isinstance(allow, ast.Constant) and allow.value):
                    return
            hit("AA113", name, node, first)
        elif name in ("yaml.load", "yaml.load_all") and self._imported(node.func):
            loader = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "Loader"),
                                                                  None)
            loader_name = self.module.qualname(loader) if loader is not None else ""
            if (loader is None or _YAML_UNSAFE.search(loader_name)) and first is not None:
                hit("AA113", f"{name}({'Loader=' + loader_name.rsplit('.', 1)[-1] if loader_name else 'no Loader'})",
                    node, first, always=True)
        elif name in ("yaml.unsafe_load", "yaml.unsafe_load_all", "yaml.full_load", "yaml.full_load_all") \
                and first is not None:
            hit("AA113", name, node, first, always=True)
        elif isinstance(node.func, ast.Attribute) and node.func.attr in _SQL_METHODS and node.args \
                and not (isinstance(node.args[0], ast.Call) and self.module.qualname(node.args[0].func) in _SQL_TEXT):
            query = self.value(node.args[0])
            sqlish = query.sqlish or node.func.attr in ("raw", "executescript", "read_sql", "read_sql_query",
                                                        "exec_driver_sql", "mogrify")
            if query.formatted and sqlish and node.func.attr != "extra":
                params = len(node.args) > 1 or any(k.arg in ("params", "parameters", "args") for k in node.keywords)
                hit("AA112", f".{node.func.attr}()", node, query,
                    note="the query also takes parameters, but part of it is built from values" if params else "")
            elif not query.formatted and query.params and not query.sources and node.func.attr != "extra":
                hit("AA112", f".{node.func.attr}()", node, query, pending=True)
        if name in _SQL_TEXT and node.args:
            query = self.value(node.args[0])
            if query.formatted and query.sqlish:
                hit("AA112", "sqlalchemy.text()", node, query)
            elif not query.formatted and query.params and not query.sources:
                hit("AA112", "sqlalchemy.text()", node, query, pending=True)
        # TLS verification
        for keyword in node.keywords:
            if keyword.arg in ("verify", "ssl", "verify_ssl", "cert_reqs", "check_hostname") and \
                    isinstance(keyword.value, ast.Constant) and keyword.value.value in (False, "CERT_NONE"):
                short = name.rsplit(".", 1)[-1]
                if short in _HTTP_METHODS and (_HTTP_LIBRARIES.match(name) or name.split(".")[0] in
                                                ("requests", "httpx", "aiohttp", "urllib3")):
                    self.module.hits.append(Hit("AA114", f"{name}({keyword.arg}=False)", line, column, CONST,
                                                self.name, always=True))
            elif keyword.arg == "cert_reqs" and self.module.qualname(keyword.value) in ("ssl.CERT_NONE",):
                self.module.hits.append(Hit("AA114", f"{name}(cert_reqs=CERT_NONE)", line, column, CONST, self.name,
                                            always=True))
        if name in ("ssl._create_unverified_context", "ssl._create_stdlib_context"):
            self.module.hits.append(Hit("AA114", name, line, column, CONST, self.name, always=True))

    def _hit(self, rule: str, kind: str, node: ast.Call, value: Val, *, always: bool = False, note: str = "",
             pending: bool = False) -> None:
        if value.constant and not always:
            return
        self.module.hits.append(Hit(rule, kind, node.lineno, node.col_offset + 1, value, self.name, note, always,
                                    pending=pending))

    # --- statements ---

    def assign(self, target: ast.expr, value: Val) -> None:
        if isinstance(target, ast.Name):
            old = self.env.get(target.id)
            self.env[target.id] = value | old if (self.depth and old is not None) else value
        elif isinstance(target, ast.Tuple | ast.List):
            for element in target.elts:
                self.assign(element, value)
        elif isinstance(target, ast.Starred):
            self.assign(target.value, value)
        elif isinstance(target, ast.Subscript | ast.Attribute):
            base = target.value
            while isinstance(base, ast.Subscript | ast.Attribute):
                base = base.value
            if isinstance(base, ast.Name) and base.id in self.env and base.id not in ("self", "cls"):
                self.env[base.id] = self.env[base.id] | value  # d["k"] = tainted taints d

    def walk(self, body: list[ast.stmt]) -> None:
        for statement in body:
            if isinstance(statement, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
                if isinstance(statement, ast.ClassDef):
                    self.walk([s for s in statement.body if not isinstance(s, ast.FunctionDef | ast.AsyncFunctionDef)])
                for decorator in statement.decorator_list:
                    self.value(decorator)
                continue  # functions are walked on their own
            if isinstance(statement, ast.Assign):
                value = self.value(statement.value)
                for target in statement.targets:
                    self.assign(target, value)
            elif isinstance(statement, ast.AnnAssign):
                if statement.value is not None:
                    self.assign(statement.target, self.value(statement.value))
            elif isinstance(statement, ast.AugAssign):
                value = self.value(statement.value)
                current = self.value(statement.target)
                combined = current | value
                if isinstance(statement.op, ast.Add | ast.Mod) and not value.constant:
                    combined = Val(combined.sources, combined.params, combined.unknown, True, combined.sqlish)
                if isinstance(statement.target, ast.Name):
                    self.env[statement.target.id] = combined
                else:
                    self.assign(statement.target, combined)
            elif isinstance(statement, ast.Expr):
                self.value(statement.value)
            elif isinstance(statement, ast.Return):
                self.returns = self.returns | self.value(statement.value)
            elif isinstance(statement, ast.If | ast.While):
                self.value(statement.test)
                self._branch(statement.body, statement.orelse)
            elif isinstance(statement, ast.For | ast.AsyncFor):
                self.assign(statement.target, self.value(statement.iter))
                self._branch(statement.body, statement.orelse)
            elif isinstance(statement, ast.With | ast.AsyncWith):
                for item in statement.items:
                    value = self.value(item.context_expr)
                    if item.optional_vars is not None:
                        self.assign(item.optional_vars, value)
                self.walk(statement.body)
            elif isinstance(statement, ast.Try) or type(statement).__name__ == "TryStar":
                self._branch(statement.body, statement.orelse)
                for handler in statement.handlers:
                    if handler.name:
                        self.env[handler.name] = UNKNOWN
                    self._branch(handler.body, [])
                self.walk(statement.finalbody)
            elif isinstance(statement, ast.Match):
                subject = self.value(statement.subject)
                for case in statement.cases:
                    for node in ast.walk(case.pattern):
                        if isinstance(node, ast.MatchAs | ast.MatchStar) and node.name:
                            self.env[node.name] = subject
                    self._branch(case.body, [])
            else:
                for child in ast.iter_child_nodes(statement):
                    if isinstance(child, ast.expr):
                        self.value(child)

    def _branch(self, body: list[ast.stmt], orelse: list[ast.stmt]) -> None:
        self.depth += 1
        self.walk(body)
        self.walk(orelse)
        self.depth -= 1


def _statements(body: list[ast.stmt]) -> Iterator[ast.stmt]:
    """Every statement, nested ones included, without visiting expressions (most of a tree's nodes)."""
    stack = list(reversed(body))
    while stack:
        node = stack.pop()
        yield node
        for field_name in ("body", "orelse", "finalbody", "handlers", "cases"):
            children = getattr(node, field_name, None)
            if isinstance(children, list):
                stack.extend(reversed([c for c in children if isinstance(c, ast.stmt | ast.excepthandler
                                                                         | ast.match_case)]))


def _route_info(module: Module, function: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[bool, set[str]]:
    """Whether `function` handles web requests (a route decorator), and its parameters typed safe in the route."""
    for decorator in function.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        name = module.qualname(target)
        owner = name.rpartition(".")[0]
        if not _ROUTE_DECORATORS.search(name) or not owner or not _ROUTE_OWNERS.match(owner.rsplit(".", 1)[-1]):
            continue
        safe: set[str] = set()
        if isinstance(decorator, ast.Call) and decorator.args:
            path = _literal(decorator.args[0]) or ""
            safe = set(_FLASK_SAFE_CONVERTER.findall(path))
        return True, safe
    return False, set()


def _literal(node: ast.expr | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _basename(command: str) -> str:
    return command.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _is_str(node: ast.expr) -> bool:
    return isinstance(node, ast.JoinedStr) or (isinstance(node, ast.Constant) and isinstance(node.value, str))


# --- driving it --------------------------------------------------------------------------------------------------

@dataclass
class Report:
    """A sink worth reporting, after following calls from callers in the same file."""

    hit: Hit
    sources: list[Source]
    via: list[str]


def analyze(text: str, *, env_sources: dict[str, str] | None = None,
            argv_source: str | None = None) -> tuple[list[Report], str | None]:
    """The sinks reached in `text`, with where their data came from; and a syntax error message, if any."""
    result = analyze_module(text, env_sources=env_sources, argv_source=argv_source)
    return result.reports, result.error


@dataclass
class ModuleResult:
    reports: list[Report] = field(default_factory=list)
    error: str | None = None
    export: Export | None = None


def analyze_module(text: str, *, name: str = "", env_sources: dict[str, str] | None = None,
                   argv_source: str | None = None) -> ModuleResult:
    """`analyze`, plus a summary of the module for following calls into it from other files."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        return ModuleResult(error=f"not valid Python: {getattr(exc, 'msg', exc)}")
    module = Module(tree, env_sources, argv_source, name)
    try:
        for _round in range(3):  # summaries of callees feed their callers: a few rounds reach a fixed point
            module.hits, module.calls, module.external = [], [], []
            before = {name: summary.returned for name, summary in module.summaries.items()}
            for qualified, function in module.functions.items():
                scope = Scope(module, function, qualified)
                scope.walk(function.body)
                module.summaries[qualified] = Summary(_params(function), returned=scope.returns)
            Scope(module, None).walk(tree.body)
            module.summaries[None] = Summary([])
            after = {name: summary.returned for name, summary in module.summaries.items()}
            if not module.calls or after == before:
                break  # no calls between this file's functions, or nothing changed: another round adds nothing
    except RecursionError:
        return ModuleResult(error="too deeply nested to analyse")
    hits_by_function: dict[str | None, list[Hit]] = {}
    for hit in module.hits:
        hits_by_function.setdefault(hit.function, []).append(hit)
    for qualified, summary in module.summaries.items():
        summary.hits = [h for h in hits_by_function.get(qualified, []) if h.value.params]
    return ModuleResult(_reports(module), None, _export(module))


def _arg(value: Val) -> Arg:
    return Arg(value.sources, value.params, value.formatted and value.sqlish)


def _params(function: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    return [a.arg for a in [*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs]]


# --- following calls across files --------------------------------------------------------------------------------

@dataclass(frozen=True)
class Arg:
    sources: frozenset[Source]
    params: frozenset[str]  # of the exporting function
    sql: bool = False  # SQL built by formatting


@dataclass
class ExportedHit:
    hit: Hit  # its value's params are the exporting function's parameters
    via: tuple[str, ...] = ()


@dataclass
class ExportedCall:
    callee: str  # dotted, as imported: "app.dao.users.UserDAO.create"
    args: list[Arg]
    kwargs: dict[str, Arg]
    line: int
    via: tuple[str, ...] = ()


@dataclass
class Export:
    """What other files need to follow calls into (and out of) this module."""

    module: str
    params: dict[str, list[str]] = field(default_factory=dict)  # function -> its parameters
    hits: dict[str, list[ExportedHit]] = field(default_factory=dict)  # function -> sinks its parameters reach
    calls: dict[str | None, list[ExportedCall]] = field(default_factory=dict)  # function -> calls elsewhere


def _export(module: Module) -> Export:
    export = Export(module.name)
    memo: dict[str | None, tuple[list[ExportedHit], list[ExportedCall]]] = {}

    def closure(function: str | None, depth: int) -> tuple[list[ExportedHit], list[ExportedCall]]:
        if function in memo:
            return memo[function]
        memo[function] = ([], [])  # recursion guard
        summary = module.summaries.get(function)
        hits = [ExportedHit(h) for h in (summary.hits if summary else [])]
        calls = [ExportedCall(callee, [_arg(v) for v in args], {k: _arg(v) for k, v in kwargs.items()}, line)
                 for callee, args, kwargs, line, caller in module.external if caller == function]
        if depth < 4:
            for callee, args, kwargs, line, caller in module.calls:
                inner = module.summaries.get(callee)
                if caller != function or inner is None:
                    continue
                bound = _bind(inner.params, args, kwargs)
                hop = f"{function or 'module'}() calls {callee}() on line {line}"
                inner_hits, inner_calls = closure(callee, depth + 1)
                for item in inner_hits:
                    values = [bound[p] for p in item.hit.value.params if p in bound]
                    mapped = frozenset(q for v in values for q in v.params)
                    resolved = item.hit.pending and any(v.formatted and v.sqlish for v in values)
                    if mapped:
                        hit = Hit(item.hit.rule, item.hit.kind, item.hit.line, item.hit.column, Val(params=mapped),
                                  function, item.hit.note, item.hit.always,
                                  pending=item.hit.pending and not resolved)
                        hits.append(ExportedHit(hit, (hop, *item.via)))
                for call in inner_calls:
                    def through(arg: Arg, bound: dict[str, Val] = bound) -> Arg:
                        values = [bound[p] for p in arg.params if p in bound]
                        return Arg(arg.sources.union(*(v.sources for v in values)),
                                   frozenset().union(*(v.params for v in values)),
                                   arg.sql or any(v.formatted and v.sqlish for v in values))
                    calls.append(ExportedCall(call.callee, [through(a) for a in call.args],
                                              {k: through(a) for k, a in call.kwargs.items()}, call.line,
                                              (hop, *call.via)))
        memo[function] = (hits, calls)
        return hits, calls

    for function in [*module.functions, None]:
        hits, calls = closure(function, 0)
        if function is not None:
            export.params[function] = module.summaries[function].params if function in module.summaries else []
            if hits:
                export.hits[function] = hits
        calls = [c for c in calls if any(a.sources or a.params or a.sql for a in (*c.args, *c.kwargs.values()))]
        if calls:
            export.calls[function] = calls
    return export


def _reports(module: Module) -> list[Report]:
    reports: dict[tuple[str, int, int], Report] = {}

    def add(hit: Hit, sources: Iterable[Source], via: list[str]) -> None:
        key = (hit.rule, hit.line, hit.column)
        found = list(sources)
        current = reports.get(key)
        if current is None or _strength(found) > _strength(current.sources):
            reports[key] = Report(hit, found, via)

    for hit in module.hits:
        if not hit.pending:
            add(hit, hit.value.sources, [])
    # follow calls: a caller passes a source (or a formatted query) to a parameter that reaches a sink
    frontier: list[tuple[str | None, dict[str, Flow], list[str]]] = []
    for callee, args, kwargs, line, caller in module.calls:
        summary = module.summaries.get(callee)
        if summary is None:
            continue
        tainted = {p: flow for p, v in _bind(summary.params, args, kwargs).items() if (flow := _flow(v, {}))}
        if tainted:
            frontier.append((callee, tainted, [f"{caller or 'module'}() calls {callee}() on line {line}"]))
    seen: set[tuple[str | None, frozenset[str]]] = set()
    while frontier:
        name, tainted, via = frontier.pop()
        key = (name, frozenset(tainted))
        if key in seen or len(via) > 3:
            continue
        seen.add(key)
        summary = module.summaries.get(name)
        if summary is None:
            continue
        for hit in summary.hits:
            flows = [tainted[p] for p in hit.value.params if p in tainted]
            if hit.pending:
                flows = [f for f in flows if f.sql]
            if flows:
                add(hit, sorted({s for f in flows for s in f.sources}, key=lambda s: (s.line, s.label)), via)
        for callee, args, kwargs, line, caller in module.calls:
            if caller != name:
                continue
            inner = module.summaries.get(callee)
            if inner is None:
                continue
            passed = {p: flow for p, v in _bind(inner.params, args, kwargs).items() if (flow := _flow(v, tainted))
                      and (v.params & tainted.keys())}
            if passed:
                hop = f"{name}() calls {callee}() on line {line}"
                frontier.append((callee, passed, [*via, hop]))
    return sorted(reports.values(), key=lambda r: (r.hit.line, r.hit.column, r.hit.rule))


def _flow(value: Val, tainted: dict[str, Flow]) -> Flow | None:
    """What `value` carries into a callee, given what the caller's own parameters carry."""
    flow = Flow(value.sources, value.formatted and value.sqlish)
    for param in value.params:
        if param in tainted:
            flow = flow | tainted[param]
    return flow if flow.sources or flow.sql else None


def _bind(params: list[str], args: list[Val], kwargs: dict[str, Val]) -> dict[str, Val]:
    names = params[1:] if params and params[0] in ("self", "cls") and len(args) < len(params) else params
    bound = dict(zip(names, args, strict=False))
    bound.update({k: v for k, v in kwargs.items() if k in params})
    return bound


def _strength(sources: Iterable[Source]) -> int:
    return max((_TRUST_ORDER[s.trust] for s in sources), default=0)


def strongest(sources: Iterable[Source]) -> str | None:
    best = None
    for source in sources:
        if best is None or _TRUST_ORDER[source.trust] > _TRUST_ORDER[best]:
            best = source.trust
    return best


def iter_sources(reports: list[Report]) -> Iterator[Source]:
    for report in reports:
        yield from report.sources
