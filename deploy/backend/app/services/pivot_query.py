"""피벗 검색식 해석기.

문법
  조건   : 필드=값 | 필드!=값 | 필드>값 | 필드>=값 | 필드<값 | 필드<=값 | 값(전체 필드 검색)
           값 = *  → 필드 존재 (필드!=* → 필드 없음),  값에 * ? → 와일드카드,  공백·특수문자는 "따옴표"
  연산자 : A AND B     A·B 모두 만족
           A OR B      A·B 중 하나 이상
           A NOTAND B  A 만족 + B 제외          (= A AND NOT B)
           A NOTOR B   A 만족 또는 B 아님        (= A OR NOT B)
           AND/NOTAND 가 OR/NOTOR 보다 먼저 계산, 괄호 () 로 순서 지정, 연산자 생략 시 AND
  필드 별칭: src.*→source.*, dst.*·dest.*→destination.*, action→siem.action, user→user.name,
           host→host.name, index→_index

parse() 로 AST 를 만든 뒤, 호출자가 fields() 의 필드 형식(_field_caps)을 조회해 compile() 에 넘긴다.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

MAX_LEAVES = 20
OPS = {"AND", "OR", "NOTAND", "NOTOR"}
CMP = ("!=", ">=", "<=", "=", ">", "<")
KEYWORDISH = {"keyword", "constant_keyword", "wildcard"}
ALIAS_PREFIX = {"src.": "source.", "dst.": "destination.", "dest.": "destination."}
ALIAS_FIELD = {"action": "siem.action", "user": "user.name", "host": "host.name", "index": "_index",
               "src": "source.ip", "dst": "destination.ip", "dest": "destination.ip"}
_FIELD = r"[A-Za-z_@][\w.@-]*"
_QUOTED = r'"(?:\\.|[^"\\])*"'
_TOKEN = re.compile(
    rf"\s*(?:(?P<lp>\()|(?P<rp>\))"
    rf"|(?P<cmp>(?P<f>{_FIELD})\s*(?P<op>!=|>=|<=|=|>|<)\s*(?P<v>{_QUOTED}|[^\s()]+))"
    rf"|(?P<q>{_QUOTED})|(?P<w>[^\s()]+))")


class PivotSyntaxError(ValueError):
    pass


@dataclass
class Leaf:
    idx: int
    label: str
    field: str | None          # None = 전체 필드(문구) 검색
    op: str                    # = != > >= < <=  (문구 검색은 '=')
    value: str
    alias_from: str | None = None


@dataclass
class Node:
    kind: str                  # and | or
    items: list = field(default_factory=list)   # [(neg: bool, Leaf|Node)]


def _unquote(s: str) -> str:
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return re.sub(r"\\(.)", r"\1", s[1:-1])
    return s


def resolve_field(f: str) -> str:
    if f in ALIAS_FIELD:
        return ALIAS_FIELD[f]
    for a, b in ALIAS_PREFIX.items():
        if f.startswith(a):
            return b + f[len(a):]
    return f


def _tokens(text: str) -> list[tuple]:
    out, pos = [], 0
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise PivotSyntaxError(f"해석할 수 없는 문자: {text[pos:pos + 20]!r}")
        pos = m.end()
        if m["lp"]:
            out.append(("(",))
        elif m["rp"]:
            out.append((")",))
        elif m["cmp"]:
            out.append(("cmp", m["f"], m["op"], _unquote(m["v"]), m["cmp"].strip()))
        elif m["q"]:
            out.append(("text", _unquote(m["q"]), m["q"]))
        elif re.fullmatch(rf"{_FIELD}\s*(!=|>=|<=|=|>|<)", m["w"]):
            raise PivotSyntaxError(f"{m['w']}: 값이 비어 있음 (공백이 있는 값은 \"따옴표\")")
        elif m["w"].upper() in OPS:
            out.append(("op", m["w"].upper()))
        else:
            out.append(("word", m["w"]))
    # 연속된 따옴표 없는 단어는 하나의 문구로 합친다 (예: Failed password)
    merged = []
    for t in out:
        if t[0] == "word" and merged and merged[-1][0] == "word":
            merged[-1] = ("word", merged[-1][1] + " " + t[1])
        else:
            merged.append(t)
    return merged


class _Parser:
    def __init__(self, toks):
        self.t, self.i, self.leaves = toks, 0, []

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    def parse(self):
        if not self.t:
            raise PivotSyntaxError("검색식이 비어 있음")
        node = self.expr()
        if self.peek() is not None:
            raise PivotSyntaxError(f"예상하지 못한 위치: {self._show(self.peek())}")
        return node

    @staticmethod
    def _show(tok):
        return tok[1] if tok[0] == "op" else (tok[-1] if tok[0] in ("cmp", "text") else tok[0] if len(tok) == 1 else tok[1])

    def expr(self):                       # OR / NOTOR (낮은 우선순위)
        items = [(False, self.and_expr())]
        while (tok := self.peek()) and tok[0] == "op" and tok[1] in ("OR", "NOTOR"):
            self.take()
            items.append((tok[1] == "NOTOR", self.and_expr()))
        return items[0][1] if len(items) == 1 else Node("or", items)

    def and_expr(self):                   # AND / NOTAND / 생략(AND)
        items = [(False, self.unary())]
        while (tok := self.peek()) and tok[0] != ")" and not (tok[0] == "op" and tok[1] in ("OR", "NOTOR")):
            neg = False
            if tok[0] == "op":
                self.take()
                neg = tok[1] == "NOTAND"
            items.append((neg, self.unary()))
        return items[0][1] if len(items) == 1 else Node("and", items)

    def unary(self):
        tok = self.take()
        if tok is None:
            raise PivotSyntaxError("연산자 뒤에 조건이 없음")
        if tok[0] == "(":
            node = self.expr()
            if (end := self.take()) is None or end[0] != ")":
                raise PivotSyntaxError("괄호가 닫히지 않음")
            return node
        if tok[0] == ")":
            raise PivotSyntaxError("짝이 없는 닫는 괄호")
        if tok[0] == "op":
            raise PivotSyntaxError(f"{tok[1]} 앞에 조건이 없음")
        if len(self.leaves) >= MAX_LEAVES:
            raise PivotSyntaxError(f"조건은 최대 {MAX_LEAVES}개")
        if tok[0] == "cmp":
            _, f, op, v, raw = tok
            rf = resolve_field(f)
            if v == "":
                raise PivotSyntaxError(f"{raw}: 값이 비어 있음")
            if v == "*" and op not in ("=", "!="):
                raise PivotSyntaxError(f"{raw}: * 는 = 또는 != 와만 사용")
            leaf = Leaf(len(self.leaves), raw, rf, op, v, f if rf != f else None)
        else:
            v = tok[1]
            leaf = Leaf(len(self.leaves), tok[2] if tok[0] == "text" else v, None, "=", v)
        self.leaves.append(leaf)
        return leaf


def parse(text: str) -> tuple[Node | Leaf, list[Leaf]]:
    p = _Parser(_tokens(text))
    return p.parse(), p.leaves


def fields(leaves: list[Leaf]) -> list[str]:
    return sorted({lf.field for lf in leaves if lf.field and lf.field != "_index"})


def normalized(node, top=True) -> str:
    if isinstance(node, Leaf):
        return node.label
    word = {"and": ("AND", "NOTAND"), "or": ("OR", "NOTOR")}[node.kind]
    s = normalized(node.items[0][1], False)
    for neg, n in node.items[1:]:
        s += f" {word[1] if neg else word[0]} {normalized(n, False)}"
    return s if top else f"({s})"


# ---------- 컴파일 (OpenSearch Query DSL) ----------
def _phrase(v: str) -> str:
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _qs_escape_wild(v: str) -> str:
    # * ? 는 와일드카드로 남기고 나머지 query_string 특수문자는 이스케이프
    return re.sub(r'([+\-=&|><!(){}\[\]^"~:\\/ ])', r"\\\1", v)


def _positive(lf: Leaf, caps: dict) -> dict:
    """lf.op 의 부정(!=)을 제외한 '긍정' 조건."""
    f, v = lf.field, lf.value
    op = "=" if lf.op == "!=" else lf.op
    if f is None:   # 전체 필드 문구 검색 — 인덱스 기본값 index.query.default_field=[message] 대신 모든 필드
        return {"query_string": {"query": _phrase(v), "fields": ["*"], "lenient": True}}
    if v == "*":
        return {"exists": {"field": f}}
    if op != "=":
        rk = {">": "gt", ">=": "gte", "<": "lt", "<=": "lte"}[op]
        return {"range": {f: {rk: v}}}
    wild = any(c in v for c in "*?")
    if f == "_index":
        return {"wildcard": {"_index": v}} if wild else {"term": {"_index": v}}

    def kw():
        return ({"wildcard": {f: {"value": v, "case_insensitive": True}}} if wild
                else {"term": {f: {"value": v, "case_insensitive": True}}})

    def other():
        q = f"{_qs_escape(f)}:{_qs_escape_wild(v) if wild else _phrase(v)}"
        return {"query_string": {"query": q, "lenient": True, "analyze_wildcard": True}}

    types = caps.get(f) or {}
    kw_types = [t for t in types if t in KEYWORDISH]
    if not types or not kw_types:
        return other()
    if len(kw_types) == len(types):
        return kw()
    # 인덱스별 형식 혼재(예: source.ip = ip/keyword) → _index 로 나눠 각각 맞는 쿼리 (지원 안 되는 쿼리로 샤드 실패 방지)
    kw_idx = sorted({i for t in kw_types for i in (types[t] or [])})
    return {"bool": {"should": [
        {"bool": {"filter": [{"terms": {"_index": kw_idx}}], "must": [kw()]}},
        {"bool": {"must_not": [{"terms": {"_index": kw_idx}}], "must": [other()]}}], "minimum_should_match": 1}}


def _qs_escape(f: str) -> str:
    return re.sub(r"([@\-])", r"\\\1", f)


def leaf_query(lf: Leaf, caps: dict) -> dict:
    """lf 그대로의 조건 (!= 면 부정)."""
    pos = _positive(lf, caps)
    return {"bool": {"must_not": [pos]}} if lf.op == "!=" else pos


def compile_query(node, caps: dict) -> dict:
    if isinstance(node, Leaf):
        return {"bool": {"must": [leaf_query(node, caps)], "_name": f"t{node.idx}"}}
    if node.kind == "and":
        must, must_not = [], []
        for neg, n in node.items:
            (must_not if neg else must).append(compile_query(n, caps))
        b = {"must": must or [{"match_all": {}}]}
        if must_not:
            b["must_not"] = must_not
        return {"bool": b}
    should = [{"bool": {"must_not": [compile_query(n, caps)]}} if neg else compile_query(n, caps)
              for neg, n in node.items]
    return {"bool": {"should": should, "minimum_should_match": 1}}


def highlights(leaves: list[Leaf]) -> list[str]:
    return [lf.value for lf in leaves if lf.op == "=" and lf.value != "*" and lf.field != "_index"]
