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
Missing data: a value is missing when it is absent, None, or empty / whitespace-only text (never an empty-string value). A comparison on a
field with no value is simply false (including !=, NOT CONTAINS, NOT IN); use NOT EXISTS to find missing fields. Evaluation is three-valued (true / false / unknown). A field is
uncertain if it holds more than MAX_VALUES_PER_FIELD distinct values, has a text value longer than MAX_STRING_VALUE (only the start is
compared) or its extraction failed: a condition that finds no match there is UNKNOWN, NOT keeps it unknown, and a record matches only if
the whole query is true, so uncertainty is never evidence of absence (such records are counted as undecided); an explicit NOT (...) negates the whole sub-expression. Text comparison is case-insensitive and ignores surrounding blanks; CONTAINS is a plain substring test and its value may not be empty; inside quoted text only a backslash-escaped
quote (of the quote character in use) and a doubled backslash are escapes, and control characters are rejected. Multi-valued fields
(e.g. recipient.address): =, CONTAINS, IN and the numeric operators match if ANY value matches; !=, NOT CONTAINS, NOT IN need
the field to exist and NO value to match.
"""
from __future__ import annotations

import ipaddress
import math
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
MAX_STRING_VALUE = 4096      # longest record text value evaluated
MAX_MEMORY_CONNECTIONS = 4
MEMORY_FETCH_BATCH = 500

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
    """Retro-Hunt artifacts for one record. A failure is NOT converted into 'no artifacts': it propagates to _Rec.values(), which marks
    the field failed (so absence is never asserted from it). The failure is remembered on the record copy so it is not retried."""
    if rec.get("_thql_art_failed"):
        raise RuntimeError("artifact extraction failed")
    if "_thql_art" not in rec:
        try:
            import retro_hunt
            doms, ips = retro_hunt._case_artifacts(rec)             # reuse Retro-Hunt's artifact extraction (same field labels)
            if not isinstance(doms, list) or not isinstance(ips, list):
                raise TypeError("unexpected artifact shape")
            rec["_thql_art"] = (doms, ips)
        except Exception:
            rec["_thql_art_failed"] = True
            raise
    return rec["_thql_art"]


def _domains(labels):
    def f(rec):
        return ((d, "Retro-Hunt artifact: " + lab) for raw, lab in _art(rec)[0] if (labels is None or lab in labels) for d in [_dom(raw)] if d)
    return f


def _ips(labels):
    def f(rec):
        return ((i, "Retro-Hunt artifact: " + lab) for raw, lab in _art(rec)[1] if (labels is None or lab in labels) for i in [_ipn(raw)] if i)
    return f


def _p(rec, k):
    p = rec.get("parsed")
    return p.get(k) if isinstance(p, dict) else None


def _one(v, src):
    """A value is MISSING when it is None, empty or whitespace-only text (never silently an empty-string value)."""
    if v is None or (isinstance(v, str) and not v.strip()):
        return []
    return [(v, src)]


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
    return [(a.lower(), "parsed.to") for _, a in getaddresses([str(_p(rec, "to") or "")[:8192]]) if "@" in a][:MAX_VALUES_PER_FIELD + 1]


def _num(v):
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) else None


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
        if not node[2].strip():
            raise THQLError("CONTAINS needs a non-empty text value (an empty value would match everything).")
        return
    for v in vals:
        if isinstance(v, str) and not v.strip():
            raise THQLError("Empty text values are not allowed; empty or missing fields are found with NOT EXISTS.")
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
class _TimeUp(Exception):
    """Raised inside field extraction when the execution budget is exhausted."""


class _Rec:
    """Lazy, bounded per-record field values: field -> list[(value, provenance)], or None when the data is MISSING.
    Values of the wrong type, empty text and non-finite numbers are dropped (treated as missing). A field is UNCERTAIN when it
    has more than MAX_VALUES_PER_FIELD distinct values (`capped`), a text value longer than MAX_STRING_VALUE (`truncated`) or its
    extractor failed (`failed`). Evaluation is three-valued: on an uncertain field a condition that finds no match is UNKNOWN, not
    false, and NOT / negative operators keep it unknown, so a cap, truncation or failure can never look like evidence of absence."""
    def __init__(self, rec, deadline):
        self.rec, self.deadline, self.cache = rec, deadline, {}
        self.capped, self.failed, self.truncated = set(), set(), set()

    def uncertain(self, field):
        return field in self.capped or field in self.failed or field in self.truncated

    def values(self, field):
        if field in self.cache:
            return self.cache[field]
        if time.monotonic() > self.deadline:
            raise _TimeUp()
        typ, vals, seen = FIELDS[field][0], [], set()
        try:
            for item in (FIELDS[field][2](self.rec) or ()):
                if not (isinstance(item, tuple) and len(item) == 2):
                    continue
                v, src = item
                if typ == "str":
                    if not isinstance(v, str) or not v.strip():
                        continue
                    if len(v) > MAX_STRING_VALUE:
                        v = v[:MAX_STRING_VALUE]
                        self.truncated.add(field)                 # only the first MAX_STRING_VALUE characters are compared
                elif typ == "bool":
                    if not isinstance(v, bool):
                        continue
                elif isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
                    continue
                key = (v, str(src)[:80])
                if key in seen:
                    continue
                if len(vals) >= MAX_VALUES_PER_FIELD:
                    self.capped.add(field)
                    break
                seen.add(key)
                vals.append(key)
        except _TimeUp:
            raise
        except Exception:
            self.failed.add(field)
            vals = []
        self.cache[field] = vals or None
        return self.cache[field]


def _norm(v):
    return v.casefold().strip() if isinstance(v, str) else v


def _cmp(a, op, b):
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    a, b = _norm(a), _norm(b)
    if isinstance(a, str) != isinstance(b, str):
        return False
    return {"=": a == b, "!=": a != b, "<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]


def _ev(field, cond, expected, got):
    return {"field": field, "condition": cond, "expected": expected, "matched_value": got[0], "source": got[1]}


def _in_text(vals, neg):
    shown = ", ".join(_lit(v) for v in vals[:5]) + (", ..." if len(vals) > 5 else "")
    return "%sIN (%s)" % ("NOT " if neg else "", shown)


def _leaf(node, r):
    """-> (True | False | None, evidence). None = cannot be decided because the field is uncertain."""
    k, field = node[0], node[1]
    vals, unc = r.values(field), r.uncertain(field)
    if k == "exists":
        if vals is not None:                                   # a value was seen: definitive
            return (False, []) if node[2] else (True, [_ev(field, "EXISTS", None, vals[0])])
        if unc:
            return None, []
        return (True, [{"field": field, "condition": "NOT EXISTS", "expected": None, "matched_value": None, "source": "field absent"}]) if node[2] else (False, [])
    if vals is None:
        return (None if unc else False), []                    # missing: false (or unknown if the field could not be read fully)
    if k == "cmp":
        op = node[2]
        neg = op == "!="
        hit = next((g for g in vals if _cmp(g[0], "=" if neg else op, node[3])), None)
        cond, exp = ("!= " if neg else op + " ") + _lit(node[3]), node[3]
    elif k == "contains":
        neg = node[3]
        hit = next((g for g in vals if _norm(node[2]) in _norm(str(g[0]))), None)
        cond, exp = ("NOT " if neg else "") + "CONTAINS " + _lit(node[2]), node[2]
    else:                                                      # in
        neg = node[3]
        wanted = {_norm(v) for v in node[2]}
        hit = next((g for g in vals if _norm(g[0]) in wanted), None)
        cond, exp = _in_text(node[2], neg), None
    if hit is not None:                                        # a seen value decides it, even on an uncertain field
        return (False, []) if neg else (True, [_ev(field, cond, exp, hit)])
    if unc:
        return None, []                                        # nothing seen, but unseen values might match
    return (True, [_ev(field, cond, exp, vals[0])]) if neg else (False, [])


def _eval(node, r):
    """Three-valued (Kleene) evaluation -> (True | False | None, evidence). Only True results carry evidence. None propagates through
    NOT, and a record matches only when the whole query is True."""
    k = node[0]
    if k == "and":
        out, unknown = [], False
        for n in node[1]:
            st, e = _eval(n, r)
            if st is False:
                return False, []
            if st is None:
                unknown = True
            else:
                out += e
        return (None, []) if unknown else (True, out)
    if k == "or":
        unknown = False
        for n in node[1]:
            st, e = _eval(n, r)
            if st is True:
                return True, e
            unknown = unknown or st is None
        return (None, []) if unknown else (False, [])
    if k == "not":
        st, _e = _eval(node[1], r)
        if st is None:
            return None, []
        return (False, []) if st else (True, [{"field": None, "condition": "NOT " + render(node[1]), "expected": None, "matched_value": None,
                                              "source": "negated condition (absence of a match)"}])
    return _leaf(node, r)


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


def load_memory(conns, deadline=None):
    """Read-only. ONE fixed parameterised SELECT per connection, newest rows first, LIMIT bound as a parameter; query text is never
    part of the SQL. The connections are owned by the CALLER (who closes them) and must be dedicated to this call: `PRAGMA query_only`
    is set on each and a progress handler (removed again in `finally`) aborts a statement that outlives `deadline`. Rows are fetched in
    bounded batches with a deadline check between batches; cursors are always closed. A locked / missing / unreadable database is
    counted as failed; running out of time is reported separately and keeps the rows already read.
    -> (rows, connections_queried, connections_failed, any_connection_hit_the_row_cap, timed_out)"""
    rows, queried, failed, capped, timed_out = [], 0, 0, False, False
    keys = ("id", "indicator", "indicator_type", "reputation", "category", "first_seen", "last_seen", "observations", "source")
    for n, conn in enumerate((conns if isinstance(conns, (list, tuple)) else [])[:MAX_MEMORY_CONNECTIONS]):
        if deadline is not None and time.monotonic() > deadline:
            timed_out = True
            break
        queried += 1
        cur, handler_set, expired = None, False, {"hit": False}

        def _abort():
            if deadline is not None and time.monotonic() > deadline:
                expired["hit"] = True
                return 1                                   # non-zero aborts the running statement
            return 0
        try:
            try:
                conn.execute("PRAGMA query_only = ON")
            except Exception:
                pass
            try:
                conn.set_progress_handler(_abort, 1000)
                handler_set = True
            except Exception:
                pass
            cur = conn.cursor()
            cur.execute("SELECT id, indicator, indicator_type, reputation, category, first_seen, last_seen, observations, source "
                        "FROM threat_intel ORDER BY id DESC LIMIT ?", (MAX_MEMORY_ROWS,))
            got = 0
            while got < MAX_MEMORY_ROWS:
                if deadline is not None and time.monotonic() > deadline:
                    expired["hit"] = True
                    break
                batch = cur.fetchmany(min(MEMORY_FETCH_BATCH, MAX_MEMORY_ROWS - got))
                if not batch:
                    if deadline is not None and time.monotonic() > deadline:
                        expired["hit"] = True
                    break
                got += len(batch)
                rows += [dict(zip(keys, r), _db="db%d" % n) for r in batch]
                # fetchmany() itself can consume the remaining budget. Check after
                # every batch as well as before it, including the final capped batch.
                if deadline is not None and time.monotonic() > deadline:
                    expired["hit"] = True
                    break
            capped = capped or got >= MAX_MEMORY_ROWS
        except Exception:
            if expired["hit"]:
                pass                                       # the statement was interrupted by our own deadline: a timeout, not a bad database
            else:
                failed += 1
        finally:
            if cur is not None:
                try:
                    cur.close()
                except Exception:
                    pass
            if handler_set:
                try:
                    conn.set_progress_handler(None, 0)
                except Exception:
                    pass
        if expired["hit"]:
            timed_out = True
            break
    return rows, queried, failed, capped, timed_out


def run(text, cases=None, conns=None, campaign_map=None, max_seconds=MAX_EXEC_SECONDS):
    """Never raises. -> dict: ok, error, query, normalized, dataset, results, examined, matched, truncated (result list cut),
    timed_out, records_capped (input cut at MAX_RECORDS / MAX_MEMORY_ROWS), records_with_capped_values, records_with_extraction_errors,
    records_with_truncated_values, records_undecided (never reported as matches), memory_load_timed_out / evaluation_timed_out /
    memory_rows_loaded (timed_out is true if either; when memory loading times out, rows loaded are evaluated only as far as the one
    shared deadline allows, so `examined` can be smaller than `memory_rows_loaded`), notices, memory_sources, limits.
    cases: analysed-email result dicts (never mutated; extra fields are set on copies). conns: dedicated sqlite3 connections the
    CALLER closes (memory dataset only). campaign_map: {scan_id: campaign_id} from the Unified Campaign Timeline (optional)."""
    try:
        budget = min(max(float(max_seconds), 0.05), MAX_EXEC_SECONDS)
    except Exception:
        budget = MAX_EXEC_SECONDS
    base = {"ok": False, "error": None, "query": str(text)[:MAX_QUERY_CHARS] if isinstance(text, str) else "", "normalized": None, "dataset": None,
            "results": [], "examined": 0, "matched": 0, "truncated": False, "timed_out": False, "records_capped": False,
            "records_with_capped_values": 0, "records_with_extraction_errors": 0, "records_with_truncated_values": 0, "records_undecided": 0,
            "memory_load_timed_out": False, "evaluation_timed_out": False, "memory_rows_loaded": None,
            "notices": [], "memory_sources": None,
            "limits": {"results": MAX_RESULTS, "records": MAX_RECORDS, "memory_rows": MAX_MEMORY_ROWS, "seconds": budget}}
    try:
        ast, ds, norm = parse(text)
    except THQLError as e:
        return dict(base, error=str(e))
    except Exception:
        return dict(base, error="The query could not be processed.")
    base.update(normalized=norm, dataset=ds)
    deadline = time.monotonic() + budget
    try:
        cm = campaign_map if isinstance(campaign_map, dict) else {}
        if ds == "emails":
            seq = cases[:MAX_RECORDS + 1] if isinstance(cases, (list, tuple)) else []
            base["records_capped"] = len(seq) > MAX_RECORDS
            recs = []
            for c in seq[:MAX_RECORDS]:
                if isinstance(c, dict) and "error" not in c:
                    sid = c.get("scan_id")
                    cid = cm.get(sid) if isinstance(sid, str) else None
                    recs.append(dict(c, _thql_campaign=cid if isinstance(cid, str) else None))      # copy: the original is never touched
            ref = _ref_email
        else:
            recs, queried, failed, capped, mem_timeout = load_memory(conns, deadline)
            base["memory_sources"] = {"queried": queried, "failed": failed, "timed_out": mem_timeout}
            base["records_capped"] = capped
            base["memory_load_timed_out"] = bool(mem_timeout)        # the SAME single deadline keeps running: it is never reset or extended
            base["memory_rows_loaded"] = len(recs)
            if queried == 0:
                base["notices"].append("No threat-memory connection was available, so nothing was searched.")
            elif failed:
                base["notices"].append("%d of %d threat-memory database(s) could not be read; results may be incomplete." % (failed, queried))
            ref = _ref_memory
        recs.sort(key=lambda r: (str(r.get("scan_id") or r.get("_evidence_hash") or r.get("id") or ""), str(r.get("name") or r.get("indicator") or "")))
        for rec in recs:
            if time.monotonic() > deadline:
                base["evaluation_timed_out"] = True      # records remain that were not evaluated
                break
            r = _Rec(rec, deadline)
            try:
                state, ev = _eval(ast, r)
            except _TimeUp:
                base["evaluation_timed_out"] = True
                break
            base["examined"] += 1
            base["records_with_capped_values"] += 1 if r.capped else 0
            base["records_with_extraction_errors"] += 1 if r.failed else 0
            base["records_with_truncated_values"] += 1 if r.truncated else 0
            if state is None:
                base["records_undecided"] += 1             # not a match: the answer depends on data that was capped, truncated or unreadable
            elif state:
                base["matched"] += 1
                if len(base["results"]) < MAX_RESULTS:
                    base["results"].append(dict(ref(rec), evidence=ev[:MAX_EVIDENCE_PER_RESULT]))
                else:
                    base["truncated"] = True
        base["timed_out"] = base["memory_load_timed_out"] or base["evaluation_timed_out"]
        base["ok"] = True
        return base
    except Exception:
        return dict(base, error="Execution failed safely; no data was changed.")


def _md(x, n=160):
    """Make untrusted text inert in Markdown: one line, no markup characters."""
    t = " ".join(str(x if x is not None else "").split())[:n]
    for ch in "\\`*_[]<>#|~!":
        t = t.replace(ch, "\\" + ch)
    return t


def to_markdown(res):
    """Report-ready text: the query, bounds and every hit with its evidence references. Matching evidence, not conclusions."""
    if not isinstance(res, dict) or not res.get("ok"):
        return "### THQL query\n\nNo successful query run.\n"
    lines = ["### THQL query (Phase 8.8)", "", "Query: %s" % _md(res["query"], MAX_QUERY_CHARS), "Normalised: %s" % _md(res["normalized"], MAX_QUERY_CHARS),
             "Dataset: %s \u00b7 examined %d \u00b7 matched %d%s%s%s" % (
                 _md(res["dataset"]), res["examined"], res["matched"], " \u00b7 RESULT LIST TRUNCATED" if res["truncated"] else "",
                 (" \u00b7 MEMORY LOADING TIMED OUT (%s row(s) loaded, %d evaluated; partial)" % (res.get("memory_rows_loaded"), res["examined"])
                  if res.get("memory_load_timed_out") else (" \u00b7 EVALUATION TIMED OUT (%d evaluated; partial)" % res["examined"] if res.get("evaluation_timed_out") else "")), " \u00b7 INPUT CAPPED (partial)" if res["records_capped"] else ""),
             ]
    for n in res.get("notices") or []:
        lines.append("Notice: %s" % _md(n))
    lines += ["", "_Matching evidence only. A match is not proof of malicious intent, common ownership or attribution._", ""]
    for r in res["results"]:
        lines.append("- **%s** (%s)%s" % (_md(r["label"]), _md(r["record_id"]), " \u00b7 campaign " + _md(r["campaign_id"]) if r.get("campaign_id") else ""))
        for e in r["evidence"]:
            lines.append("  - %s %s \u2192 %s _(source: %s)_" % (_md(e["field"]), _md(e["condition"]), _md(e["matched_value"], 80), _md(e["source"])))
    return "\n".join(lines) + "\n"
