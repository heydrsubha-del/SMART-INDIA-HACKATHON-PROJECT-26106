"""thql.py -- Phase 8.8: Threat Hunting Query Language (THQL).

A small, deterministic, read-only SEARCH language over evidence Algorithmistic already holds. It is not a detection engine:
it never changes a score, verdict or stored record, and a match is evidence that a condition held, not a conclusion.

Pipeline: query text -> tokenizer -> recursive-descent parser -> AST -> field/operator/type validation -> bounded execution
-> structured results with per-condition provenance.  No eval/exec, no SQL built from query text (the executor works on
in-memory records; the only SQL is one fixed parameterised SELECT with a LIMIT), no regular expressions.

Datasets (a query uses exactly one; mixing is rejected):
  emails  -- this session's analysed emails (the same case list Retro-Hunt and the timeline read).
  memory  -- threat memory (tracker.py threat_intel rows, the same store Retro-Hunt hunts) via injected read-only connections.

Grammar (case-insensitive keywords):
  query      := or_expr
  or_expr    := and_expr ("OR" and_expr)*          -- AND and OR may NOT be mixed at one nesting level: use parentheses
  and_expr   := not_expr ("AND" not_expr)*
  not_expr   := "NOT" not_expr | primary
  primary    := "(" query ")" | condition
  condition  := FIELD ("=" | "!=" | "<" | "<=" | ">" | ">=") value
              | FIELD ["NOT"] "CONTAINS" string
              | FIELD ["NOT"] "IN" "(" value ("," value)* ")"
              | FIELD "EXISTS" | FIELD "NOT" "EXISTS"
  value      := "string" | 'string' | number | true | false
Precedence: parentheses > NOT > AND/OR (the latter two never share a level, so there is no implicit precedence to misread).
Missing data: a comparison on a field with no value is simply false (including !=, NOT CONTAINS, NOT IN); use NOT EXISTS to find
missing fields; an explicit NOT (...) negates the whole sub-expression. Text comparison is case-insensitive. Multi-valued fields
(e.g. recipient.address): =, CONTAINS, IN and the numeric operators match if ANY value matches; !=, NOT CONTAINS, NOT IN need
the field to exist and NO value to match.
"""
from __future__ import annotations

import ipaddress
import time
from email.utils import getaddresses, parseaddr

# ---- centralised limits ----------------------------------------------------------------------------------------------
MAX_QUERY_CHARS = 1000
MAX_TOKENS = 200
MAX_DEPTH = 8
MAX_CONDITIONS = 20
MAX_IN_ITEMS = 50
MAX_STRING_LEN = 256
MAX_RECORDS = 500            # emails examined
MAX_MEMORY_ROWS = 5000       # threat_intel rows examined per connection
MAX_RESULTS = 200
MAX_VALUES_PER_FIELD = 200
MAX_EXEC_SECONDS = 2.0
MAX_EVIDENCE_PER_RESULT = 12

_KEYWORDS = {"and", "or", "not", "in", "contains", "exists", "true", "false"}
_CMP = {"=", "!=", "<", "<=", ">", ">="}


class THQLError(ValueError):
    """Safe, analyst-readable query error (never contains stack traces or internals)."""


# ---- fields ----------------------------------------------------------------------------------------------------------
def _lc(x):
    return str(x).strip().casefold()


def _dom(x):
    s = str(x or "").strip().lower().rstrip(".")
    return s or None


def _ipn(x):
    try:
        return str(ipaddress.ip_address(str(x).strip()))
    except Exception:
        return None


def _art(rec):
    if "_thql_art" not in rec:
        try:
            import retro_hunt
            rec["_thql_art"] = retro_hunt._case_artifacts(rec)      # reuse Retro-Hunt's artifact extraction (same field labels)
        except Exception:
            rec["_thql_art"] = ([], [])
    return rec["_thql_art"]


def _domains(labels):
    def f(rec):
        return [(d, "Retro-Hunt artifact: " + lab) for raw, lab in _art(rec)[0] if (labels is None or lab in labels) for d in [_dom(raw)] if d]
    return f


def _ips(labels):
    def f(rec):
        return [(i, "Retro-Hunt artifact: " + lab) for raw, lab in _art(rec)[1] if (labels is None or lab in labels) for i in [_ipn(raw)] if i]
    return f


def _p(rec, k):
    p = rec.get("parsed")
    return p.get(k) if isinstance(p, dict) else None


def _one(v, src):
    return [(v, src)] if v not in (None, "") else []


def _atts(rec):
    a = _p(rec, "attachments")
    return [x for x in a if isinstance(x, dict) and x.get("filename") and x.get("filename") != "(additional attachments omitted)"] if isinstance(a, list) else []


def _ext(rec):
    out = []
    for a in _atts(rec):
        n = str(a["filename"]).rsplit(".", 1)
        if len(n) == 2 and n[1].strip():
            out.append((n[1].strip().lower()[:16], "parsed.attachments[].filename"))
    return out


def _rcpt(rec):
    return [(a.lower(), "parsed.to") for _, a in getaddresses([str(_p(rec, "to") or "")]) if "@" in a]


def _num(v):
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _strong(rec):
    cm = rec.get("campaign_matches")
    m = cm.get("matches") if isinstance(cm, dict) and isinstance(cm.get("matches"), list) else None
    return None if m is None else [(sum(1 for x in m if isinstance(x, dict) and x.get("classification") == "strong"), "campaign_matches.matches")]


def _shared(rec):
    eg = rec.get("entity_graph")
    s = eg.get("shared_entities") if isinstance(eg, dict) else None
    return None if not isinstance(s, list) else [(len(s), "entity_graph.shared_entities")]


def _ci(row_key, src):
    return lambda rec: _one(rec.get(row_key), src)


# name -> (type, dataset, extractor, description)
FIELDS = {
    "email.name": ("str", "emails", lambda r: _one(r.get("name"), "result.name"), "File / message name"),
    "email.scan_id": ("str", "emails", lambda r: _one(r.get("scan_id"), "result.scan_id"), "Scan identifier (SC-...)"),
    "email.hash": ("str", "emails", lambda r: _one(r.get("_evidence_hash"), "result._evidence_hash"), "SHA-256 evidence hash"),
    "email.date": ("str", "emails", lambda r: _one(_p(r, "date"), "parsed.date"), "Date header text (sender-controlled)"),
    "subject": ("str", "emails", lambda r: _one(_p(r, "subject"), "parsed.subject"), "Subject"),
    "sender.address": ("str", "emails", lambda r: _one((parseaddr(str(_p(r, "from_addr") or ""))[1] or "").lower(), "parsed.from_addr"), "From address"),
    "sender.domain": ("str", "emails", _domains({"From"}), "From domain"),
    "sender.ip": ("str", "emails", _ips({"Origin IP"}), "Estimated origin IP"),
    "reply_to.domain": ("str", "emails", _domains({"Reply-To"}), "Reply-To domain"),
    "recipient.address": ("str", "emails", _rcpt, "To addresses"),
    "recipient.domain": ("str", "emails", lambda r: [(a.rsplit("@", 1)[1], s) for a, s in _rcpt(r)], "To domains"),
    "url.domain": ("str", "emails", _domains({"Link host"}), "Hosts of links in the message"),
    "body.domain": ("str", "emails", _domains({"Body domain"}), "Domains found in the body"),
    "domain.any": ("str", "emails", _domains(None), "Any domain the message references"),
    "ip.relay": ("str", "emails", _ips({"Relay hop"}), "Relay-hop IPs"),
    "ip.resolved": ("str", "emails", _ips({"Domain resolves to"}), "IPs that referenced domains resolve to"),
    "ip.body": ("str", "emails", _ips({"IP in body"}), "IPs written in the body"),
    "ip.any": ("str", "emails", _ips(None), "Any IP the message references"),
    "attachment.present": ("bool", "emails", lambda r: [(bool(_atts(r)), "parsed.attachments")], "Has at least one attachment"),
    "attachment.count": ("num", "emails", lambda r: [(len(_atts(r)), "parsed.attachments")], "Attachment count"),
    "attachment.name": ("str", "emails", lambda r: [(str(a["filename"])[:255], "parsed.attachments[].filename") for a in _atts(r)], "Attachment file names"),
    "attachment.extension": ("str", "emails", _ext, "Attachment extensions, lower-case, no dot"),
    "attachment.risky": ("bool", "emails", lambda r: [(any(bool(a.get("risky")) for a in _atts(r)), "parsed.attachments[].risky")], "Any attachment flagged risky by extension"),
    "threat.score": ("num", "emails", lambda r: _one(_num(r.get("score")), "result.score"), "Final score (as shown in the dossier)"),
    "threat.level": ("str", "emails", lambda r: _one(r.get("level"), "result.level"), "Verdict level (as shown in the dossier)"),
    "ml.probability": ("num", "emails", lambda r: _one(_num((r.get("ml") or {}).get("prob")) if isinstance(r.get("ml"), dict) else None, "result.ml.prob"), "ML phishing probability"),
    "campaign.id": ("str", "emails", lambda r: _one(r.get("_thql_campaign"), "campaign_timeline"), "Unified Campaign Timeline campaign id"),
    "campaign.strong_matches": ("num", "emails", _strong, "Number of strong Attack DNA matches"),
    "entity.shared_count": ("num", "emails", _shared, "Entities this message shares with other analysed messages"),
    "intel.indicator": ("str", "memory", _ci("indicator", "threat_intel.indicator"), "Stored indicator"),
    "intel.type": ("str", "memory", _ci("indicator_type", "threat_intel.indicator_type"), "domain / ip / url"),
    "intel.reputation": ("num", "memory", lambda r: _one(_num(r.get("reputation")), "threat_intel.reputation"), "Stored reputation"),
    "intel.category": ("str", "memory", _ci("category", "threat_intel.category"), "Stored category"),
    "intel.first_seen": ("str", "memory", _ci("first_seen", "threat_intel.first_seen"), "First seen"),
    "intel.last_seen": ("str", "memory", _ci("last_seen", "threat_intel.last_seen"), "Last seen"),
    "intel.observations": ("num", "memory", lambda r: _one(_num(r.get("observations")), "threat_intel.observations"), "Observation count"),
    "intel.source": ("str", "memory", _ci("source", "threat_intel.source"), "Source of the stored indicator"),
}
_CONTAINS_OK = {"str"}
_NUM_OPS = {"<", "<=", ">", ">="}

EXAMPLES = (
    ("Sender domain", 'sender.domain = "example.com"'),
    ("Invoice with attachment", 'subject contains "invoice" AND attachment.present = true'),
    ("Origin IP in list", 'sender.ip IN ("192.0.2.10", "198.51.100.20")'),
    ("Risky HTML attachment", 'attachment.extension IN ("html", "htm") AND attachment.risky = true'),
    ("In a campaign and high score", "campaign.id EXISTS AND threat.score >= 70"),
    ("Either infrastructure", 'sender.domain = "example.com" OR url.domain = "example.net"'),
    ("Reply-To present, not example.com", 'reply_to.domain EXISTS AND NOT reply_to.domain = "example.com"'),
    ("Threat memory feed hits", 'intel.type = "domain" AND intel.observations >= 3'),
)


# ---- tokenizer -------------------------------------------------------------------------------------------------------
def tokenize(text):
    if not isinstance(text, str):
        raise THQLError("Query must be text.")
    if len(text) > MAX_QUERY_CHARS:
        raise THQLError("Query is too long (limit %d characters)." % MAX_QUERY_CHARS)
    toks, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c.isspace():
            i += 1
        elif c in "()":
            toks.append((c, c, i)); i += 1
        elif c == ",":
            toks.append((",", ",", i)); i += 1
        elif c in "=!<>":
            two = text[i:i + 2]
            op = two if two in ("!=", "<=", ">=") else c
            if op == "!":
                raise THQLError("Unexpected '!' at position %d (use !=)." % i)
            toks.append(("op", op, i)); i += len(op)
        elif c in "\"'":
            j, buf = i + 1, []
            while j < n and text[j] != c:
                if text[j] == "\\" and j + 1 < n and text[j + 1] in (c, "\\"):
                    buf.append(text[j + 1]); j += 2
                else:
                    buf.append(text[j]); j += 1
                if len(buf) > MAX_STRING_LEN:
                    raise THQLError("String value too long (limit %d characters)." % MAX_STRING_LEN)
            if j >= n:
                raise THQLError("Unterminated string starting at position %d." % i)
            s = "".join(buf)
            if any(ord(ch) < 32 for ch in s):
                raise THQLError("Control characters are not allowed in strings.")
            toks.append(("str", s, i)); i = j + 1
        elif c.isdigit() or (c == "-" and i + 1 < n and text[i + 1].isdigit()):
            j = i + 1
            while j < n and (text[j].isdigit() or text[j] == "."):
                j += 1
            try:
                v = float(text[i:j]) if "." in text[i:j] else int(text[i:j])
            except ValueError:
                raise THQLError("Invalid number at position %d." % i)
            if abs(v) > 1e12:
                raise THQLError("Number out of range at position %d." % i)
            toks.append(("num", v, i)); i = j
        elif c.isalpha() or c == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "._"):
                j += 1
            w = text[i:j]
            toks.append(("kw", w.lower(), i) if w.lower() in _KEYWORDS else ("field", w.lower(), i)); i = j
        else:
            raise THQLError("Unexpected character %r at position %d." % (c, i))
        if len(toks) > MAX_TOKENS:
            raise THQLError("Query is too complex (limit %d tokens)." % MAX_TOKENS)
    if not toks:
        raise THQLError("Query is empty.")
    return toks


# ---- parser (AST nodes are plain tuples) -----------------------------------------------------------------------------
# ("and"|"or", [nodes]) | ("not", node) | ("cmp", field, op, value) | ("in", field, [values], negated)
# ("contains", field, value, negated) | ("exists", field, negated)
class _Parser:
    def __init__(self, toks):
        self.t, self.i, self.conditions = toks, 0, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None, len(self.t))

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    def kw(self, w):
        k = self.peek()
        return k[0] == "kw" and k[1] == w

    def expect(self, kind, what):
        tok = self.take()
        if tok[0] != kind:
            raise THQLError("Expected %s at position %d." % (what, tok[2]))
        return tok

    def parse(self):
        node = self.expr(1)
        if self.i < len(self.t):
            raise THQLError("Unexpected %r at position %d." % (str(self.peek()[1]), self.peek()[2]))
        return node

    def expr(self, depth):
        if depth > MAX_DEPTH:
            raise THQLError("Query is nested too deeply (limit %d)." % MAX_DEPTH)
        first = self.not_expr(depth)
        op = None
        nodes = [first]
        while self.kw("and") or self.kw("or"):
            w = self.take()[1]
            if op and w != op:
                raise THQLError("Ambiguous: AND and OR at the same level need parentheses (position %d)." % self.t[self.i - 1][2])
            op = w
            nodes.append(self.not_expr(depth))
        return first if op is None else (op, nodes)

    def not_expr(self, depth):
        if self.kw("not"):
            self.take()
            if depth + 1 > MAX_DEPTH:
                raise THQLError("Query is nested too deeply (limit %d)." % MAX_DEPTH)
            return ("not", self.not_expr(depth + 1))
        return self.primary(depth)

    def primary(self, depth):
        tok = self.peek()
        if tok[0] == "(":
            self.take()
            node = self.expr(depth + 1)
            self.expect(")", "')'")
            return node
        return self.condition()

    def value(self):
        tok = self.take()
        if tok[0] in ("str", "num"):
            return tok[1]
        if tok[0] == "kw" and tok[1] in ("true", "false"):
            return tok[1] == "true"
        raise THQLError("Expected a value (text in quotes, number, true or false) at position %d." % tok[2])

    def condition(self):
        f = self.take()
        if f[0] != "field":
            raise THQLError("Expected a field name at position %d." % f[2])
        self.conditions += 1
        if self.conditions > MAX_CONDITIONS:
            raise THQLError("Too many conditions (limit %d)." % MAX_CONDITIONS)
        name = f[1]
        neg = False
        if self.kw("not"):
            self.take(); neg = True
        tok = self.peek()
        if tok[0] == "kw" and tok[1] == "exists":
            self.take()
            return ("exists", name, neg)
        if tok[0] == "kw" and tok[1] == "contains":
            self.take()
            v = self.value()
            return ("contains", name, v, neg)
        if tok[0] == "kw" and tok[1] == "in":
            self.take()
            self.expect("(", "'('")
            vals = [self.value()]
            while self.peek()[0] == ",":
                self.take()
                vals.append(self.value())
                if len(vals) > MAX_IN_ITEMS:
                    raise THQLError("IN list is too long (limit %d)." % MAX_IN_ITEMS)
            self.expect(")", "')'")
            return ("in", name, vals, neg)
        if neg:
            raise THQLError("NOT must be followed by EXISTS, CONTAINS or IN after a field (position %d)." % tok[2])
        if tok[0] == "op":
            self.take()
            return ("cmp", name, tok[1], self.value())
        raise THQLError("Expected an operator after %s at position %d." % (name, tok[2]))


def _validate(node, used):
    k = node[0]
    if k in ("and", "or"):
        for n in node[1]:
            _validate(n, used)
        return
    if k == "not":
        return _validate(node[1], used)
    field = node[1]
    if field not in FIELDS:
        raise THQLError("Unknown field '%s'. See the field list." % field[:60])
    typ = FIELDS[field][0]
    used.add(FIELDS[field][1])
    if k == "exists":
        return
    vals = {"cmp": [node[3]], "in": node[2], "contains": [node[2]]}[k]
    if k == "contains":
        if typ not in _CONTAINS_OK or not isinstance(node[2], str):
            raise THQLError("CONTAINS needs a text field and a text value (%s)." % field)
        return
    for v in vals:
        if typ == "str" and not isinstance(v, str):
            raise THQLError("Field %s is text: compare it with a quoted string." % field)
        if typ == "num" and (isinstance(v, bool) or not isinstance(v, (int, float))):
            raise THQLError("Field %s is numeric: compare it with a number." % field)
        if typ == "bool" and not isinstance(v, bool):
            raise THQLError("Field %s is true/false: compare it with true or false." % field)
    if k == "cmp":
        op = node[2]
        if op in _NUM_OPS and typ != "num":
            raise THQLError("Operator %s needs a numeric field (%s is %s)." % (op, field, typ))
        if typ == "bool" and op not in ("=", "!="):
            raise THQLError("Boolean field %s supports only = and !=." % field)


def parse(text):
    """-> (ast, dataset, normalized_text). Raises THQLError with a safe message."""
    toks = tokenize(text)
    ast = _Parser(toks).parse()
    used = set()
    _validate(ast, used)
    if len(used) > 1:
        raise THQLError("A query may use fields of one dataset only (emails or intel), not both.")
    return ast, next(iter(used)), render(ast)


def _lit(v):
    return ("true" if v else "false") if isinstance(v, bool) else (str(v) if isinstance(v, (int, float)) else '"%s"' % str(v).replace("\\", "\\\\").replace('"', '\\"'))


def render(node):
    k = node[0]
    if k in ("and", "or"):
        return "(" + (" %s " % k.upper()).join(render(n) for n in node[1]) + ")"
    if k == "not":
        return "NOT " + render(node[1])
    if k == "exists":
        return "%s %sEXISTS" % (node[1], "NOT " if node[2] else "")
    if k == "contains":
        return "%s %sCONTAINS %s" % (node[1], "NOT " if node[3] else "", _lit(node[2]))
    if k == "in":
        return "%s %sIN (%s)" % (node[1], "NOT " if node[3] else "", ", ".join(_lit(v) for v in node[2]))
    return "%s %s %s" % (node[1], node[2], _lit(node[3]))


# ---- execution -------------------------------------------------------------------------------------------------------
class _Rec:
    """Lazy, bounded per-record field values: field -> list[(value, provenance)] or None when the data is absent."""
    def __init__(self, rec):
        self.rec, self.cache = rec, {}

    def values(self, field):
        if field not in self.cache:
            try:
                got = FIELDS[field][2](self.rec)
            except Exception:
                got = None
            self.cache[field] = None if not got else list(dict.fromkeys(got))[:MAX_VALUES_PER_FIELD]
        return self.cache[field]


def _norm(v):
    return v.casefold() if isinstance(v, str) else v


def _cmp(a, op, b):
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    a, b = _norm(a), _norm(b)
    if isinstance(a, str) != isinstance(b, str):
        return False
    return {"=": a == b, "!=": a != b, "<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]


def _ev(field, cond, expected, got):
    return {"field": field, "condition": cond, "expected": expected, "matched_value": got[0], "source": got[1]}


def _eval(node, r):
    """-> (bool, [evidence]). Evidence is collected only from positive, satisfied conditions."""
    k = node[0]
    if k == "and":
        out = []
        for n in node[1]:
            ok, e = _eval(n, r)
            if not ok:
                return False, []
            out += e
        return True, out
    if k == "or":
        for n in node[1]:
            ok, e = _eval(n, r)
            if ok:
                return True, e
        return False, []
    if k == "not":
        ok, _e = _eval(node[1], r)
        return (not ok), ([] if ok else [{"field": None, "condition": "NOT " + render(node[1]), "expected": None, "matched_value": None,
                                          "source": "negated condition (absence of a match)"}])
    vals = r.values(node[1])
    if k == "exists":
        if node[2]:                                          # NOT EXISTS
            return (vals is None), ([{"field": node[1], "condition": "NOT EXISTS", "expected": None, "matched_value": None, "source": "field absent"}]
                                    if vals is None else [])
        return (vals is not None), ([_ev(node[1], "EXISTS", None, vals[0])] if vals is not None else [])
    if vals is None:
        return False, []
    if k == "cmp":
        op = node[2]
        if op == "!=":
            ok = not any(_cmp(v, "=", node[3]) for v, _s in vals)
            return ok, ([_ev(node[1], "!= " + _lit(node[3]), node[3], vals[0])] if ok else [])
        hit = next((g for g in vals if _cmp(g[0], op, node[3])), None)
        return (hit is not None), ([_ev(node[1], "%s %s" % (op, _lit(node[3])), node[3], hit)] if hit else [])
    if k == "contains":
        hit = next((g for g in vals if _norm(node[2]) in _norm(str(g[0]))), None)
        if node[3]:
            return (hit is None, [_ev(node[1], "NOT CONTAINS " + _lit(node[2]), node[2], vals[0])] if hit is None else [])
        return (hit is not None, [_ev(node[1], "CONTAINS " + _lit(node[2]), node[2], hit)] if hit else [])
    wanted = {_norm(v) for v in node[2]}                    # IN / NOT IN
    hit = next((g for g in vals if _norm(g[0]) in wanted), None)
    if node[3]:
        return (hit is None, [_ev(node[1], "NOT IN (...)", None, vals[0])] if hit is None else [])
    return (hit is not None, [_ev(node[1], "IN (%d values)" % len(node[2]), None, hit)] if hit else [])


def _ref_email(rec):
    eg = rec.get("entity_graph")
    sh = eg.get("shared_entities") if isinstance(eg, dict) and isinstance(eg.get("shared_entities"), list) else []
    ents = []
    for s in sh[:3]:
        e = s.get("entity") if isinstance(s, dict) else None
        if isinstance(e, dict):
            ents.append("%s:%s" % (str(e.get("type"))[:12], str(e.get("label"))[:60]))
    p = rec.get("parsed") if isinstance(rec.get("parsed"), dict) else {}
    return {"record_id": str(rec.get("scan_id") or rec.get("_evidence_hash") or rec.get("name") or "")[:80], "label": str(rec.get("name") or "")[:120],
            "timestamp": str(p.get("date") or "")[:80] or None, "timestamp_note": "Date header (sender-controlled)" if p.get("date") else None,
            "campaign_id": rec.get("_thql_campaign"), "related_entities": ents, "score": _num(rec.get("score")), "level": rec.get("level")}


def _ref_memory(row):
    return {"record_id": "threat_intel#%s@%s" % (row.get("id"), row.get("_db")), "label": str(row.get("indicator"))[:120],
            "timestamp": row.get("last_seen"), "timestamp_note": "last_seen in threat memory", "campaign_id": None, "related_entities": [],
            "score": None, "level": None}


def load_memory(conns):
    """Read-only, fixed parameterised SELECT; never built from query text. Failures on one connection are skipped."""
    rows = []
    for n, conn in enumerate(conns or []):
        try:
            cur = conn.cursor()
            cur.execute("SELECT id, indicator, indicator_type, reputation, category, first_seen, last_seen, observations, source "
                        "FROM threat_intel ORDER BY id LIMIT ?", (MAX_MEMORY_ROWS,))
            keys = ("id", "indicator", "indicator_type", "reputation", "category", "first_seen", "last_seen", "observations", "source")
            rows += [dict(zip(keys, r), _db="db%d" % n) for r in cur.fetchall()]
        except Exception:
            continue
    return rows


def run(text, cases=None, conns=None, campaign_map=None, max_seconds=MAX_EXEC_SECONDS):
    """Never raises. -> {"ok", "error", "query", "normalized", "dataset", "results", "examined", "matched", "truncated", "timed_out", ...}.
    cases: iterable of analysed-email result dicts (not mutated). conns: sqlite3 connections (memory dataset only).
    campaign_map: {scan_id: campaign_id} from the Unified Campaign Timeline (optional)."""
    base = {"ok": False, "error": None, "query": str(text)[:MAX_QUERY_CHARS] if isinstance(text, str) else "", "normalized": None, "dataset": None,
            "results": [], "examined": 0, "matched": 0, "truncated": False, "timed_out": False, "records_capped": False,
            "limits": {"results": MAX_RESULTS, "records": MAX_RECORDS, "memory_rows": MAX_MEMORY_ROWS, "seconds": max_seconds}}
    try:
        ast, ds, norm = parse(text)
    except THQLError as e:
        return dict(base, error=str(e))
    except Exception:
        return dict(base, error="The query could not be processed.")
    base.update(normalized=norm, dataset=ds)
    try:
        if ds == "emails":
            seq = cases[:MAX_RECORDS + 1] if isinstance(cases, (list, tuple)) else []
            recs = [dict(c, _thql_campaign=(campaign_map or {}).get(c.get("scan_id"))) for c in seq[:MAX_RECORDS] if isinstance(c, dict) and "error" not in c]
            base["records_capped"] = len(seq) > MAX_RECORDS
            ref = _ref_email
        else:
            recs = load_memory(conns)
            ref = _ref_memory
        recs.sort(key=lambda r: (str(r.get("scan_id") or r.get("_evidence_hash") or r.get("id") or ""), str(r.get("name") or r.get("indicator") or "")))
        t0 = time.monotonic()
        for rec in recs:
            if time.monotonic() - t0 > max_seconds:
                base["timed_out"] = True
                break
            base["examined"] += 1
            ok, ev = _eval(ast, _Rec(rec))
            if ok:
                base["matched"] += 1
                if len(base["results"]) < MAX_RESULTS:
                    base["results"].append(dict(ref(rec), evidence=ev[:MAX_EVIDENCE_PER_RESULT]))
                else:
                    base["truncated"] = True
        base["ok"] = True
        return base
    except Exception:
        return dict(base, error="Execution failed safely; no data was changed.")


def to_markdown(res):
    """Report-ready text: the query, bounds and every hit with its evidence references. Matching evidence, not conclusions."""
    if not isinstance(res, dict) or not res.get("ok"):
        return "### THQL query\n\nNo successful query run.\n"
    lines = ["### THQL query (Phase 8.8)", "", "Query: `%s`" % str(res["query"]).replace("`", "'"), "Normalised: `%s`" % str(res["normalized"]).replace("`", "'"),
             "Dataset: %s \u00b7 examined %d \u00b7 matched %d%s%s" % (res["dataset"], res["examined"], res["matched"],
                                                                   " \u00b7 RESULT LIST TRUNCATED" if res["truncated"] else "", " \u00b7 TIME LIMIT REACHED" if res["timed_out"] else ""),
             "", "_Matching evidence only. A match is not proof of malicious intent, common ownership or attribution._", ""]
    for r in res["results"]:
        lines.append("- **%s** (%s)%s" % (str(r["label"]).replace("*", ""), r["record_id"], " \u00b7 campaign " + r["campaign_id"] if r.get("campaign_id") else ""))
        for e in r["evidence"]:
            lines.append("  - %s %s \u2192 %s _(source: %s)_" % (e["field"] or "", e["condition"], str(e["matched_value"])[:80].replace("`", "'"), e["source"]))
    return "\n".join(lines) + "\n"
