#!/usr/bin/env python3
"""Apply the Phase 7 edits to an EXISTING checkout without overwriting newer project files.

usage:  python tools/phase7_integration/apply_phase7_integration.py [REPO_ROOT]   (default: parent of this folder)

All-or-nothing: every target file is read, every edit is computed in memory, and NOTHING is written unless all prerequisites exist and
every anchor is found (or the edit is already applied). Idempotent: running it twice changes nothing the second time. Line endings
of each file (LF/CRLF) are preserved. Docs are APPENDED (never replaced). Nothing is committed, pushed, deployed or executed.
Prerequisites (the Phase 2-6 modules and the Supabase client modules Phase 7 builds on) must already be present in the checkout; the
target at the time of preparing this patch was GitHub main e02c2ca471912c488ab1fd9884477f943a48750e, whose tree contains them.
"""
import ast
import io
import os
import re
import sys
import tokenize

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(HERE))
PREREQ = ["attack_dna.py", "campaign_intel.py", "entity_graph.py", "investigation_agent.py", "tracker.py", "config.py", "geolocate.py",
          "tor_check.py", "analyzer.py", "app.py", "contribution_client.py", "shared_intel_client.py"]
NEW_FILES = ["operator_profiles.py", "operator_detection.py", "operator_detection_store.py", "operator_shared_intel.py", "operator_detection_ui.py",
             "operator_test_support.py", "test_operator_profiles.py", "test_operator_detection.py", "test_operator_shared_intel.py", "test_phase7_integration_script.py",
             "supabase/proposals/20261202_operator_shared_intel.sql", "supabase/proposals/20261201204522_operator_shared_intel_phase7_rollback_draft.sql"]


def inc(name):
    with open(os.path.join(HERE, name), encoding="utf-8") as fh:
        return fh.read()


def once(text, old, new, applied_marker, label):
    """Replace exactly one occurrence of `old`; return (text, 'applied'|'already'); raise if the anchor is missing/ambiguous."""
    if applied_marker in text:
        return text, "already"
    n = text.count(old)
    if n != 1:
        raise RuntimeError("%s: anchor found %d times (need exactly 1)" % (label, n))
    return text.replace(old, new, 1), "applied"


def e_config(t):
    if "def offline_mode" in t:
        return t, "already"
    return t.rstrip("\n") + '''


# --- Offline mode ---------------------------------------------------------------
# Set SIH26106_OFFLINE=1 to stop the scan path from making optional outbound lookups (live IP geolocation, Tor exit-list refresh).
# Default: off (normal online behaviour is unchanged).
def offline_mode():
    import os
    return os.environ.get("SIH26106_OFFLINE", "").strip().lower() in ("1", "true", "yes", "on")
''', "applied"


def e_geo(t):
    return once(t, "    # 1. LIVE INTERNET API (ip-api.com)\n    try:\n        url =",
                "    # 1. LIVE INTERNET API (ip-api.com) -- skipped entirely in offline mode (SIH26106_OFFLINE=1)\n    try:\n        if C.offline_mode():\n"
                "            raise RuntimeError(\"offline mode\")\n        url =", "if C.offline_mode()", "geolocate.py live-API anchor")


def e_tor(t):
    t, a = once(t, "import requests\n", "import requests\n\nimport config as C\n", "import config as C", "tor_check.py import anchor")
    t, b = once(t, "    tracker.init_db()\n    conn = tracker.get_connection()\n    c = conn.cursor()\n    _ensure_table(conn)\n\n    attempted_any = False",
                "    if C.offline_mode():                 # SIH26106_OFFLINE=1: no outbound refresh; cached lists are still used\n        return False\n"
                "    tracker.init_db()\n    conn = tracker.get_connection()\n    c = conn.cursor()\n    _ensure_table(conn)\n\n    attempted_any = False",
                "if C.offline_mode()", "tor_check.py refresh anchor")
    return t, ("applied" if "applied" in (a, b) else "already")


def e_analyzer(t):
    t, a = once(t, "import entity_graph ", "import operator_detection                       # Phase 7: common operator detection (local, deterministic, fail-soft)\nimport entity_graph ",
                "import operator_detection", "analyzer.py import anchor")
    t, b = once(t, '        result["entity_graph"] = None\n    return result', '        result["entity_graph"] = None\n' + inc("analyzer_block.txt.inc") + "    return result",
                'result["operator_detection"]', "analyzer.py result anchor")
    return t, ("applied" if "applied" in (a, b) else "already")


def e_app(t):
    t, a = once(t, "import entity_graph ", "import operator_detection_ui                # Phase 7: common operator panel (display-only)\nimport entity_graph ",
                "import operator_detection_ui", "app.py import anchor")
    anchor = '            st.caption(f"SHA-256 Cryptographic Evidence Hash: `{sel_hash}`")\n'
    t, b = once(t, anchor, inc("app_panel.txt.inc") + anchor, "operator_detection_ui.render(", "app.py SHA-caption anchor")
    return t, ("applied" if "applied" in (a, b) else "already")


_MEMBER = "operator_detection"


def _offsets(text):
    """Char offset of the start of every line (ast line numbers are 1-based, col offsets are UTF-8 BYTE offsets)."""
    starts, pos = [0], 0
    for ln in text.split("\n")[:-1]:
        pos += len(ln) + 1
        starts.append(pos)
    return starts


def _abs(text, starts, lineno, col):
    line = text.split("\n")[lineno - 1]
    return starts[lineno - 1] + len(line.encode("utf-8")[:col].decode("utf-8"))


_NAME = "NEW_KEYS"
_PLAIN = ('"%s"' % _MEMBER, "'%s'" % _MEMBER)          # the ONLY accepted source spellings of the member
_SKIP_TOK = (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT)


def _bindings(tree):
    """Number of places that bind/rebind the name NEW_KEYS anywhere in the module: assignments (plain, annotated, augmented, walrus, chained,
    tuple), loop/with/comprehension targets, del, function/async-function/class definitions, exception-handler targets, import aliases
    (including `import NEW_KEYS.x`), function parameters, global/nonlocal declarations, match-pattern captures and type parameters."""
    n = 0
    for node in ast.walk(tree):
        kind = type(node).__name__
        if isinstance(node, ast.Name):
            n += node.id == _NAME and isinstance(node.ctx, (ast.Store, ast.Del))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)):
            n += node.name == _NAME
        elif isinstance(node, ast.alias):
            n += (node.asname or node.name.split(".")[0]) == _NAME
        elif isinstance(node, ast.arg):
            n += node.arg == _NAME
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            n += _NAME in node.names
        elif kind in ("MatchAs", "MatchStar", "TypeVar", "ParamSpec", "TypeVarTuple"):
            n += getattr(node, "name", None) == _NAME
        elif kind == "MatchMapping":
            n += getattr(node, "rest", None) == _NAME
    return n


_DYN_NAMES = {"globals": "globals()", "locals": "locals()", "vars": "vars()", "exec": "exec()", "eval": "eval()", "compile": "compile()",
              "__import__": "__import__()", "setattr": "setattr()", "delattr": "delattr()", "__dict__": "__dict__", "execfile": "execfile()",
              "__builtins__": "__builtins__", "builtins": "builtins", "__builtin__": "__builtin__", "_getframe": "_getframe",
              "currentframe": "currentframe"}
_DYN_ATTRS = {"__dict__": "__dict__", "__setattr__": "__setattr__", "__delattr__": "__delattr__", "modules": "sys.modules", "run_path": "runpy.run_path",
              "run_module": "runpy.run_module", "import_module": "importlib.import_module", "exec_module": "exec_module", "load_module": "load_module",
              "__import__": "__import__", "__builtins__": "__builtins__",
              "builtins": "builtins", "_getframe": "_getframe", "f_globals": "f_globals", "f_locals": "f_locals", "f_builtins": "f_builtins",
              "f_back": "f_back", "currentframe": "currentframe", "stack": "inspect.stack", "getouterframes": "getouterframes",
              "getinnerframes": "getinnerframes", "_current_frames": "_current_frames", "gi_frame": "gi_frame", "cr_frame": "cr_frame",
              "ag_frame": "ag_frame", "tb_frame": "tb_frame", "__globals__": "__globals__"}
_BUILTIN_MODS = ("builtins", "__builtin__")
_DANGER_IMPORTS = set(_DYN_NAMES) | set(_DYN_ATTRS)


_ACCESSORS = {"getattr": "getattr", "getattr_static": "getattr", "attrgetter": "attrgetter", "methodcaller": "methodcaller",
              "__getattribute__": "dunder", "__getattr__": "dunder"}
_NAME_ACCESSORS = {k: v for k, v in _ACCESSORS.items() if not k.startswith("__")}
_ALWAYS_BAD_ATTRS = {"getmembers": "inspect.getmembers", "getmembers_static": "inspect.getmembers_static"}
_SENSITIVE = set(_DYN_NAMES) | set(_DYN_ATTRS) | set(_ALWAYS_BAD_ATTRS) | set(_ACCESSORS)     # includes the accessors themselves (retrieval, then call)


def _resolve(item, kinds):
    """Accessor kind of one binding event, or None: ('kind', k) import of an accessor; ('val', expr) assignment of a Name/Attribute that is an
    accessor (given the aliases known so far); ('other', None) any other binding."""
    tag, val = item
    if tag == "kind":
        return val
    if tag == "val":
        return kinds.get(val.id) if isinstance(val, ast.Name) else _ACCESSORS.get(val.attr) if isinstance(val, ast.Attribute) else None
    return None


def _alias_kinds(tree):
    """Worklist/fixed-point alias resolution (no pass limit, so reversed chains g6 = g5; ...; g0 = getattr resolve regardless of order or length).
    Every binding of a name is collected as an event; kinds grows monotonically (each pass must add at least one new alias name, so at most
    len(names)+1 passes happen) until nothing changes. A name that is an accessor alias but ALSO has any non-accessor binding, or bindings of
    two different accessor kinds, is a conflict (ambiguous) and is reported. -> (kinds, conflicts)"""
    events, handled = {}, set()

    def ev(name, item):
        events.setdefault(name, []).append(item)
    other = ("other", None)
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for tg in node.targets:
                if isinstance(tg, ast.Name):
                    handled.add(id(tg))
                    ev(tg.id, ("val", node.value))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            handled.add(id(node.target))
            ev(node.target.id, ("val", node.value))
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                ev(a.asname or a.name, ("kind", _ACCESSORS[a.name]) if a.name in _ACCESSORS else other)
        elif isinstance(node, ast.Import):
            for a in node.names:
                ev(a.asname or a.name.split(".")[0], other)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)) and node.name:
            ev(node.name, other)
        elif isinstance(node, ast.arg):
            ev(node.arg, other)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)) and id(node) not in handled:
            ev(node.id, other)
    kinds, conflicts = dict(_ACCESSORS), []
    for _ in range(len(events) + 3):
        new = dict(kinds)
        for name, items in events.items():
            for it in items:
                k = _resolve(it, kinds)
                if k and name not in new:
                    new[name] = k
        if new == kinds:
            break
        kinds = new
    else:
        conflicts.append("alias resolution did not converge")                 # cannot happen (monotone); fail closed if it ever does
    for name, k in kinds.items():
        items = events.get(name, [])
        ks = {_resolve(it, kinds) for it in items}
        if items and ks != {k}:
            conflicts.append("conflicting alias assignment of %s" % name)
    return kinds, conflicts


def _reflection(tree):
    """Reflective attribute access. The sensitive-name list (_SENSITIVE) is the same one the direct checks use (_getframe, currentframe,
    f_globals, f_locals, f_builtins, f_back, __globals__, __dict__, *_frame, exec, eval, globals, locals, vars, setattr, delattr, ...).
    Checked call forms: getattr(obj, NAME[, default]), inspect.getattr_static, operator.attrgetter(NAME, ...) (dotted names are split),
    operator.methodcaller(NAME, ...), and X.__getattribute__/__getattr__(..., NAME) incl. object.__getattribute__(obj, NAME), also through
    ALIASES of any chain length in any order (_alias_kinds: fixed-point resolution, conflicting alias assignments abort). The accessor names
    themselves (__getattribute__, __getattr__, getattr, attrgetter, ...) are sensitive attribute names, so retrieving an accessor
    reflectively and then calling it is rejected. The attribute name must be a plain string
    literal that is not sensitive; anything else (computed, f-string, variable, starred/keyword-unpackable arguments, too few arguments) aborts.
    An accessor used any way other than a direct call or a plain alias assignment (passed to map/partial, stored in a tuple, ...) aborts.
    Ordinary calls such as getattr(os, "sep") pass."""
    kinds, found = _alias_kinds(tree)
    found = list(found)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            found += ["import of %s" % a.name for a in node.names if a.name in _ALWAYS_BAD_ATTRS]       # from inspect import getmembers [as gm]
    allowed = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            allowed.add(id(node.func))
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            allowed.add(id(node.value))
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in kinds and isinstance(node.ctx, ast.Load) and id(node) not in allowed:
            found.append("indirect use of %s (not a direct call)" % node.id)
        elif isinstance(node, ast.Attribute) and node.attr in _ACCESSORS and id(node) not in allowed:
            found.append("indirect use of .%s (not a direct call)" % node.attr)
        elif isinstance(node, ast.Attribute) and node.attr in _ALWAYS_BAD_ATTRS:
            found.append(_ALWAYS_BAD_ATTRS[node.attr])
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        kind = kinds.get(f.id) if isinstance(f, ast.Name) else _ACCESSORS.get(f.attr) if isinstance(f, ast.Attribute) else None
        if not kind:
            continue
        label = f.id if isinstance(f, ast.Name) else f.attr
        args = node.args
        if any(isinstance(a, ast.Starred) for a in args) or (kind != "methodcaller" and node.keywords):
            found.append("%s call with unresolvable arguments" % label)
            continue
        if kind == "getattr":
            names = args[1:2]
        elif kind == "dunder":
            names = args[-1:]
        elif kind == "methodcaller":
            names = args[:1]
        else:
            names = args
        if not names:
            found.append("%s call without a determinable attribute name" % label)
        for a in names:
            if not (isinstance(a, ast.Constant) and isinstance(a.value, str)):
                found.append("%s with a non-literal attribute name" % label)
            elif any(part in _SENSITIVE for part in a.value.split(".")):
                found.append("%s access to '%s'" % (label, a.value))
    return found


def _ambiguities(tree):
    """Fail-closed scan for anything that could create/modify/delete module bindings WITHOUT an ordinary binding statement and therefore
    cannot be accounted for by _bindings(): star imports; ANY reference to globals/locals/vars (direct, aliased or called), exec/eval/compile/
    __import__/execfile, setattr/delattr, __dict__, __setattr__/__delattr__, sys.modules, runpy/importlib loaders; and attribute stores/deletes
    whose attribute is NEW_KEYS (module.NEW_KEYS = ...); ANY import of builtins (import builtins [as x], from builtins import ... [as x]) and
    __builtins__ / builtins references; frame namespace access (_getframe, currentframe, f_globals, f_locals, f_back, inspect.stack, generator/
    coroutine/traceback frames, __globals__), including through aliased sys/inspect modules or `from sys import _getframe as gf`. Deliberately coarse: a file using any of these is reported as ambiguous and not edited.
    BOUNDARY: this is static inspection only. Side effects hidden inside imported or called functions (or built through other indirection)
    cannot be proven absent by the AST, so detection of arbitrary runtime behaviour is NOT claimed."""
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += ["import %s" % a.name for a in node.names if a.name.split(".")[0] in _BUILTIN_MODS]      # builtins module, any alias
        elif isinstance(node, ast.ImportFrom):
            if any(a.name == "*" for a in node.names):
                found.append("star import (from %s%s import *)" % ("." * (node.level or 0), node.module or ""))
            if (node.module or "").split(".")[0] in _BUILTIN_MODS:
                found.append("from %s import ..." % node.module)                                              # anything from builtins, any alias
            found += ["import of %s" % a.name for a in node.names if a.name in _DANGER_IMPORTS]               # from sys import _getframe as gf, ...
        elif isinstance(node, ast.Name) and node.id in _DYN_NAMES:
            found.append(_DYN_NAMES[node.id])
        elif isinstance(node, ast.Attribute):
            if node.attr in _DYN_ATTRS:
                found.append(_DYN_ATTRS[node.attr])
            elif node.attr == _NAME and isinstance(node.ctx, (ast.Store, ast.Del)):
                found.append("attribute write/delete of .%s" % _NAME)
    found += _reflection(tree)
    return sorted(set(found))


def _member_kind(text, starts, toks, elt):
    """'plain' | 'other' | 'ambiguous' for one set element. AST and TOKENS must agree: an element whose VALUE is "operator_detection" counts
    only if its source is exactly ONE ordinary string token spelled "operator_detection" or 'operator_detection' (no prefix, no triple
    quotes, no escapes, no implicit concatenation). If the AST says the value matches but the tokens do not, it is 'ambiguous'. f-strings,
    bytes literals, names, concatenations with + and other expressions have a different AST value/type and are simply 'other'."""
    if not (isinstance(elt, ast.Constant) and isinstance(elt.value, str) and elt.value == _MEMBER):
        return "other"
    lo, hi = _abs(text, starts, elt.lineno, elt.col_offset), _abs(text, starts, elt.end_lineno, elt.end_col_offset)
    inside = [tk for tk in toks if tk.type not in _SKIP_TOK and lo <= starts[tk.start[0] - 1] + tk.start[1] and starts[tk.end[0] - 1] + tk.end[1] <= hi]
    return "plain" if len(inside) == 1 and inside[0].type == tokenize.STRING and inside[0].string in _PLAIN else "ambiguous"


def _analyze(t):
    """Structural validation shared by the edit and its self-check. -> (set_node, starts, member_kinds). Raises RuntimeError (abort, nothing
    written) unless: the file parses and tokenizes; NEW_KEYS is bound exactly ONCE in the whole module; that binding is a module-level
    `NEW_KEYS = {...}` (single target) or `NEW_KEYS: ann = {...}`; its value is a non-empty set literal; no element is ambiguous."""
    try:
        tree = ast.parse(t)
        toks = list(tokenize.generate_tokens(io.StringIO(t).readline))
    except (SyntaxError, tokenize.TokenError, ValueError) as e:
        raise RuntimeError("test_evidence_integration.py: cannot parse/tokenize (%s); NEW_KEYS declaration found 0 times" % e)
    n = _bindings(tree)
    amb = _ambiguities(tree)
    if amb:
        raise RuntimeError("test_evidence_integration.py: NEW_KEYS declaration found %d times but the file uses constructs that can change module "
                           "bindings dynamically (ambiguous, nothing edited): %s" % (n, ", ".join(amb)))
    stmts = [x for x in tree.body if (isinstance(x, ast.Assign) and len(x.targets) == 1 and isinstance(x.targets[0], ast.Name) and x.targets[0].id == _NAME)
             or (isinstance(x, ast.AnnAssign) and isinstance(x.target, ast.Name) and x.target.id == _NAME and x.value is not None)]
    if n != 1 or len(stmts) != 1:
        raise RuntimeError("test_evidence_integration.py: NEW_KEYS declaration found %d times (need exactly 1 binding, a module-level literal set)" % n)
    val = stmts[0].value
    if not isinstance(val, ast.Set) or not val.elts:
        raise RuntimeError("test_evidence_integration.py: NEW_KEYS declaration found 1 times but its value is not a non-empty literal set")
    starts = _offsets(t)
    kinds = [_member_kind(t, starts, toks, x) for x in val.elts]
    if "ambiguous" in kinds:
        raise RuntimeError("test_evidence_integration.py: NEW_KEYS declaration found 1 times but a \"%s\" element is not a single plain string token "
                           "(ambiguous: implicit concatenation or escapes)" % _MEMBER)
    return val, starts, kinds


def e_evidence_test(t):
    """Add "operator_detection" to the NEW_KEYS set using the AST AND the token stream (never substring/regex matching). 'Already applied'
    means exactly one plain string token "operator_detection" is an element of the single module-level NEW_KEYS set literal. Zero, several,
    conflicting (def/class/import/except/for/with/parameter/...), nested, non-set or ambiguous declarations abort without writing, as does any
    star import or detectable dynamic namespace mutation (globals/locals/vars, exec/eval/compile, setattr/delattr, __dict__, sys.modules).
    Static inspection cannot prove that imported functions have no side effects; exhaustive detection of runtime behaviour is not claimed."""
    val, starts, kinds = _analyze(t)
    if "plain" in kinds:
        return t, "already"
    last = val.elts[-1]
    end = _abs(t, starts, last.end_lineno, last.end_col_offset)
    j = end
    while j < len(t) and t[j] in " \t\n":
        j += 1
    if j < len(t) and t[j] == ",":                      # trailing comma already present: insert after it
        new = t[:j + 1] + ' "%s"' % _MEMBER + t[j + 1:]
    else:
        new = t[:end] + ', "%s"' % _MEMBER + t[end:]
    try:                                                 # self-check: the result must pass the same validation with exactly one plain member
        _, _, k2 = _analyze(new)
        ok = k2.count("plain") == 1
    except RuntimeError:
        ok = False
    if not ok:
        raise RuntimeError("test_evidence_integration.py: NEW_KEYS declaration found 1 times but the edit could not be verified")
    return new, "applied"


def appender(name, section_file, marker):
    def f(t):
        if marker in t:
            return t, "already"
        return t.rstrip("\n") + "\n\n" + inc(section_file).strip("\n") + "\n", "applied"
    return f


EDITS = [("config.py", e_config), ("geolocate.py", e_geo), ("tor_check.py", e_tor), ("analyzer.py", e_analyzer), ("app.py", e_app),
         ("test_evidence_integration.py", e_evidence_test),
         ("README.md", appender("README.md", "README_phase7_section.md", "## Phase 7: Common Operator Detection")),
         ("REVIEW.md", appender("REVIEW.md", "REVIEW_phase7_section.md", "Phase 7: Common Operator Detection -- integrated state"))]


def main():
    missing = [p for p in PREREQ if not os.path.exists(os.path.join(ROOT, p))]
    if missing:
        print("ABORT (nothing written): prerequisites missing in %s:\n  %s" % (ROOT, "\n  ".join(missing)))
        print("Phase 7 builds on the Phase 2-6 modules and the Supabase client modules; add them first.")
        return 2
    absent_new = [p for p in NEW_FILES if not os.path.exists(os.path.join(ROOT, p))]
    if absent_new:
        print("ABORT (nothing written): unzip the patch over the repository first; missing new files:\n  " + "\n  ".join(absent_new))
        return 2
    plan = []
    try:
        for rel, fn in EDITS:
            path = os.path.join(ROOT, rel)
            if not os.path.exists(path):
                if rel == "test_evidence_integration.py":
                    plan.append((rel, None, None, "skipped (file not present)"))
                    continue
                raise RuntimeError("%s: file not found" % rel)
            with open(path, "rb") as fh:
                raw = fh.read().decode("utf-8")
            crlf = "\r\n" in raw
            new, status = fn(raw.replace("\r\n", "\n"))
            plan.append((rel, path, (new.replace("\n", "\r\n") if crlf else new).encode("utf-8"), status))
    except RuntimeError as e:
        print("ABORT (nothing written): " + str(e))
        return 3
    for rel, path, data, status in plan:
        if status == "applied":
            with open(path, "wb") as fh:
                fh.write(data)
        print("%-34s %s" % (rel, status))
    print("done. Nothing was committed, pushed, deployed or executed; review the diff yourself.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
