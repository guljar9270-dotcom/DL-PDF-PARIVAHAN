#!/usr/bin/env python3
"""Split api_src.py into one self-contained runnable server per endpoint."""
import ast
import importlib.util
import os
import pathlib
import textwrap

ROOT = pathlib.Path(os.environ.get("GEN_ROOT", pathlib.Path(__file__).resolve().parent))
API = ROOT / "api_src.py"
OUT = pathlib.Path(os.environ.get("GEN_OUT", ROOT / "standalone"))
SRC = API.read_text(encoding="utf-8")
TREE = ast.parse(SRC)

spec = importlib.util.spec_from_file_location("api_src_mod", API)
api = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api)
CATALOG = api.CATALOG

def seg(node):
    return ast.get_source_segment(SRC, node) or ""

IMPORT_CUT = 52
IMPORT_NODES = [n for n in TREE.body if n.lineno <= IMPORT_CUT]
MOD_NODES = [n for n in TREE.body if n.lineno > IMPORT_CUT]

def find_func(name):
    for n in MOD_NODES:
        if isinstance(n, ast.FunctionDef) and n.name == name:
            return n
    return None

CONST_NAMES = set()
for n in MOD_NODES:
    if isinstance(n, ast.Assign):
        for t in n.targets:
            if isinstance(t, ast.Name):
                CONST_NAMES.add(t.id)
    elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
        CONST_NAMES.add(n.target.id)

def free_names(node):
    return {s.id for s in ast.walk(node)
            if isinstance(s, ast.Name) and isinstance(s.ctx, ast.Load)}

SKIP = {"CATALOG_FILE", "DOCS_FILE", "DOCS_HTML", "_alias_for", "load_catalog",
        "CATALOG", "_used_aliases", "ALIAS_MAP", "ALIAS_BY_ENDPOINT", "VERIFIED_LIVE"}

def resolve(names, skip=SKIP):
    wanted = set(names)
    changed = True
    while changed:
        changed = False
        for name in list(wanted):
            if name in skip:
                continue
            fn = find_func(name)
            if fn is None:
                continue
            for free in free_names(fn):
                if free in wanted or free in skip:
                    continue
                if find_func(free) is not None or free in CONST_NAMES:
                    wanted.add(free)
                    changed = True
    return wanted

def runtime_nodes(wanted, forced=()):
    out, done = [], set()
    for n in MOD_NODES:
        if isinstance(n, ast.ClassDef) or (isinstance(n, ast.If) and n.lineno > 3800):
            continue
        if isinstance(n, ast.FunctionDef):
            if n.name in wanted and n.name not in done:
                out.append(n); done.add(n.name)
        elif isinstance(n, (ast.Assign, ast.AnnAssign)):
            names = [t.id for t in n.targets] if isinstance(n, ast.Assign) else [n.target.id]
            for nm in names:
                if isinstance(nm, str) and (nm in wanted or nm in forced) and nm not in done:
                    out.append(n); done.add(nm)
                    break
    return sorted(out, key=lambda x: x.lineno)

def catalog_literal(entries):
    d = {(m, e): {"method": v["method"], "path": v["path"], "safe": bool(v["safe"])}
         for (m, e), v in entries.items()}
    return "CATALOG = " + repr(d)

CLASS_HEAD = '''class Handler(BaseHTTPRequestHandler):
    server_version = "mParivahanNAPIX/1.0"

    def log_message(self, format, *args):
        print(f"{self.address_string()} - {format % args}")

    def send_json(self, status, value):
        data = json.dumps(value, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()

    def _health(self):
        self.send_json(200, {
            "ok": True,
            "endpoint": ENDPOINT,
            "method": METHOD,
            "catalog_entries": len(CATALOG),
            "credentials_configured": bool(CLIENT_ID and CLIENT_SECRET),
            "write_routes_enabled": ALLOW_WRITE_ROUTES,
        })

    def do_GET(self):
        if self.path.startswith("/health"):
            self._health()
        else:
            self.send_json(404, {"error": "This standalone file is a " + METHOD + " endpoint (" + ROUTE_PATH + "). Use /health for status."})

    def _errors(self, exc):
        if isinstance(exc, PermissionError):
            self.send_json(403, {"error": str(exc)})
        elif isinstance(exc, (ValueError, TypeError, json.JSONDecodeError, KeyError)):
            self.send_json(400, {"error": str(exc)})
        elif isinstance(exc, requests.RequestException):
            self.send_json(502, {"error": f"Upstream request failed: {exc}"})
        else:
            self.send_json(500, {"error": str(exc)})
'''

CATALOG_POST_DO = '''    def do_POST(self):
        try:
            payload = read_json(self)
            result = call_endpoint(METHOD, ENDPOINT, translate_body(ENDPOINT, payload), {}, {}, payload.get("token"))
            result.pop("url", None)
            result.pop("response_headers", None)
            result["endpoint"] = ROUTE_PATH
            self.send_json(200, result)
        except Exception as exc:
            self._errors(exc)
'''

CATALOG_GET_DO = '''    def do_GET(self):
        try:
            if self.path.startswith("/health"):
                self._health()
                return
            from urllib.parse import parse_qsl, urlsplit
            path_params = {}
            for k, v in parse_qsl(urlsplit(self.path).query):
                path_params.setdefault(k, v)
            result = call_endpoint(METHOD, ENDPOINT, {}, path_params, {}, None)
            result.pop("url", None)
            result.pop("response_headers", None)
            result["endpoint"] = ROUTE_PATH
            self.send_json(200, result)
        except Exception as exc:
            self._errors(exc)
'''

NAMED_POST_TMPL = '''    def do_POST(self):
        try:
            payload = read_json(self)
__BODY__
        except Exception as exc:
            self._errors(exc)
'''

TOKEN_GET = '''    def do_GET(self):
        try:
            force = "refresh=true" in self.path
            access_token = get_token(force_refresh=force)
            self.send_json(200, {
                "success": True,
                "access_token": access_token,
                "token_type": "Bearer",
                "expires_at": _TOKEN.get("expires_at") if _TOKEN else None,
                "hint": "Pass this token in the \\"token\\" field of the endpoint body, or omit it to auto-fetch.",
            })
        except requests.RequestException as exc:
            self.send_json(502, {"success": False, "error": f"NAPIX token endpoint unreachable: {exc}"})
        except Exception as exc:
            self.send_json(500, {"success": False, "error": str(exc)})
'''

MAIN = '''
if __name__ == "__main__":
    from http.server import ThreadingHTTPServer
    print(f"Standalone endpoint: {METHOD} {ROUTE_PATH}")
    print(f"Listening on http://{HOST}:{PORT}  (CTRL+C to stop)")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
'''

HEADER = '''#!/usr/bin/env python3
# =============================================================================
# Standalone endpoint server (auto-generated from api_src.py)
#   public route : {route}
#   real method  : {method}
#   real endpoint: {endpoint}
#
# Run:   python3 {fname}
# Then:  curl -s http://127.0.0.1:8090/health
#        curl -s -X POST http://127.0.0.1:8090 -H "Content-Type: application/json" -d '{{"<param>": "..."}}'
# This file is fully self-contained: NAPIX token + AES envelope + endpoint
# dispatch are embedded. No api_src.py / end.txt needed next to it.
# =============================================================================
'''

def emit(out_path, header, runtime, extra_top, handler_code):
    parts = [header, "# --- imports ---", "\n".join(seg(n) for n in IMPORT_NODES)]
    body = [seg(n) for n in runtime if seg(n).strip()]
    if body:
        parts.append("# --- runtime ---")
        parts.append("\n\n".join(body))
    if extra_top:
        parts.append("# --- endpoint binding ---")
        parts.append(extra_top)
    parts += ["# --- handler ---", CLASS_HEAD, handler_code, MAIN]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(parts) + "\n", encoding="utf-8")

# ---- 1) catalog ----
slim = resolve(["call_endpoint", "read_json", "translate_body"])
slim_nodes = runtime_nodes(slim, forced={"HOST", "PORT", "ALLOW_WRITE_ROUTES"})
catalog_out = OUT / "catalog"
count = 0
alias_methods = {}
for (m, ep) in CATALOG:
    alias_methods.setdefault(api._alias_for(ep), set()).add(m)
for alias in sorted(alias_methods):
    methods = sorted(alias_methods[alias])
    for m in methods:
        ep = next(e for (mm, e) in CATALOG if mm == m and api._alias_for(e) == alias)
        count += 1
        fname = f"{count:03d}_{alias.strip('/')}.py"
        if len(methods) > 1:
            fname = f"{count:03d}_{alias.strip('/')}_{m.lower()}.py"
        extra = ("METHOD = %r\nENDPOINT = %r\nROUTE_PATH = %r\n" % (m, ep, alias)
                 + catalog_literal({(m, ep): CATALOG[(m, ep)]}))
        hc = CATALOG_POST_DO if m == "POST" else CATALOG_GET_DO
        emit(catalog_out / fname,
             HEADER.format(route=alias, method=m, endpoint=ep, fname=fname),
             slim_nodes, extra, hc)
print("catalog files:", count)

# ---- 2) named routes ----
handler_cls = next(n for n in MOD_NODES if isinstance(n, ast.ClassDef) and n.name == "Handler")
do_post = next(n for n in handler_cls.body if isinstance(n, ast.FunctionDef) and n.name == "do_POST")
do_get = next(n for n in handler_cls.body if isinstance(n, ast.FunctionDef) and n.name == "do_GET")

def top_ifs(fn):
    ifs = []
    for st in fn.body:
        stack = [st]
        while stack:
            x = stack.pop()
            if isinstance(x, ast.If):
                ifs.append(x)
                stack.extend(x.body)
            elif isinstance(x, ast.Try):
                stack.extend(x.body)
    return ifs

def route_ifs(method):
    fn = do_post if method == "POST" else do_get
    tops = top_ifs(fn)
    routes = {}
    for s in {c.value for c in ast.walk(fn)
              if isinstance(c, ast.Constant) and isinstance(c.value, str)}:
        if not s.startswith("/") or s.startswith("//") or "?refresh" in s:
            continue
        # outermost If containing this string in its *test*
        owners = [t for t in tops
                  if any(isinstance(c, ast.Constant) and c.value == s
                         for c in ast.walk(t.test))]
        if owners:
            owners.sort(key=lambda t: t.lineno)
            routes.setdefault(s, []).append(owners[0])
    return routes

def collect_full():
    out = []
    for n in MOD_NODES:
        if isinstance(n, ast.ClassDef) or (isinstance(n, ast.If) and n.lineno > 3800):
            continue
        if isinstance(n, ast.Try) and 60 <= n.lineno <= 72:
            continue  # DOCS_HTML fallback block (references skipped files)
        if isinstance(n, ast.FunctionDef) and n.name in SKIP:
            continue
        if isinstance(n, ast.For) and 185 <= n.lineno <= 212:
            continue
        if isinstance(n, (ast.Assign, ast.AnnAssign)):
            names = [t.id for t in n.targets] if isinstance(n, ast.Assign) else [n.target.id]
            if any(isinstance(x, str) and x in SKIP for x in names):
                continue
        out.append(n)
    return out

full_nodes = collect_full()
full_names = {n.name for n in full_nodes if isinstance(n, ast.FunctionDef)}
full_consts = set()
for n in full_nodes:
    if isinstance(n, (ast.Assign, ast.AnnAssign)):
        names = [t.id for t in n.targets] if isinstance(n, ast.Assign) else [n.target.id]
        full_consts.update(x for x in names if isinstance(x, str))

def write_named(slug, method, route_path, tops):
    global count
    count += 1
    fname = f"{count:03d}_{slug}.py"
    # find functions the route code calls that got skipped, un-skip for this file
    needed = set()
    for top in tops:
        for c in ast.walk(top):
            if isinstance(c, ast.Call) and isinstance(c.func, ast.Name):
                if c.func.id in SKIP and c.func.id not in ("CATALOG",):
                    needed.add(c.func.id)
            if isinstance(c, ast.Name) and isinstance(c.ctx, ast.Load):
                if c.id in SKIP and c.id not in ("CATALOG_FILE", "DOCS_FILE", "DOCS_HTML"):
                    if c.id in full_names or c.id in full_consts:
                        needed.add(c.id)
    nodes = []
    for n in full_nodes:
        if isinstance(n, ast.FunctionDef) and n.name in needed:
            nodes.append(n); continue
        if isinstance(n, (ast.Assign, ast.AnnAssign)):
            names = [t.id for t in n.targets] if isinstance(n, ast.Assign) else [n.target.id]
            if any(isinstance(x, str) and x in needed for x in names):
                nodes.append(n); continue
        nodes.append(n)
    extra = ("METHOD = %r\nENDPOINT = %r\nROUTE_PATH = %r\n" % (method, "(named flow %s)" % route_path, route_path)
             + catalog_literal(CATALOG))
    body_src = textwrap.dedent("\n\n".join(seg(t) for t in tops))
    ind = "\n".join("            " + ln for ln in body_src.splitlines())
    hc = NAMED_POST_TMPL.replace("__BODY__", ind)
    if method == "GET":
        hc = TOKEN_GET if route_path == "/token" else hc
    emit(OUT / "named" / fname,
         HEADER.format(route=route_path, method=method, endpoint="(named flow)", fname=fname),
         nodes, extra, hc)

post_routes = route_ifs("POST")
get_routes = route_ifs("GET")
print("post routes:", sorted(post_routes))
print("get routes:", sorted(get_routes))
for r, tops in sorted(post_routes.items()):
    slug = r.strip("/").replace("/", "_") or "root"
    write_named(slug, "POST", r, tops)
for r, tops in sorted(get_routes.items()):
    if r == "/token":
        slug = r.strip("/").replace("/", "_") or "root"
        write_named(slug, "GET", r, tops)
print("total files:", count)
