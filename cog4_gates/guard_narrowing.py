"""SSA-lite guard narrowing + helper summaries (gap 7).

Pure text/CFG-ish analysis over PHP snippets. Fail-closed: any uncertainty
(aliasing, reassignment, unknown helper, dynamic cap) yields NO narrowing
credit. Default-off at the pipeline level (WP_AUDIT_GUARD_NARROWING=1);
this module itself never mutates verdicts.
"""
from __future__ import annotations
import hashlib
import json
import os
import re
from typing import Any

SCHEMA_VERSION="1.0.0"
FLAG_ENV="WP_AUDIT_GUARD_NARROWING"

def feature_enabled()->bool:
    return os.environ.get(FLAG_ENV,"").strip().lower() in {"1","true","yes","on"}

def _receipt(rec):
    body={k:v for k,v in rec.items() if k!="receipt"}
    return hashlib.sha256(json.dumps(body,sort_keys=True,separators=(",",":"),default=str).encode()).hexdigest()

def integrate_guard_narrowing():
    # Integration point for methodology fixes in guard_narrowing.py.
    # Returns configuration for handler body reading, action verification,
    # and same-handler gate checks.
    return {
        "handler_body_radius": 30,
        "action_verification": True,
        "same_handler_gates": {
            "rename_control": False,
            "mime_validation": False,
            "file_safelist": False,
            "content_type_validation": False,
        },
        "auth_pattern_recognition": True,
        "wp_auth_indicators": ["wp_signon", "wp_authenticate", "current_user_can"],
    }

# ---------- helpers ----------
def _split_args(s):
    args=[]
    start=depth=0
    quote=""
    esc=False
    for i,ch in enumerate(s):
        if quote:
            if esc:
                esc=False
            elif ch=="\\":
                esc=True
            elif ch==quote:
                quote=""
            continue
        if ch in "'\"":
            quote=ch
        elif ch in "([{" :
            depth+=1
        elif ch in ")]}" and depth:
            depth-=1
        elif ch=="," and depth==0:
            args.append(s[start:i].strip())
            start=i+1
    if s[start:].strip():
        args.append(s[start:].strip())
    return args

def _matching(s,open_idx,op="(",cl=")"):
    depth=0
    quote=""
    esc=False
    for i in range(open_idx,len(s)):
        ch=s[i]
        if quote:
            if esc:
                esc=False
            elif ch=="\\":
                esc=True
            elif ch==quote:
                quote=""
            continue
        if ch in "'\"":
            quote=ch
        elif ch==op:
            depth+=1
        elif ch==cl:
            depth-=1
            if depth==0:
                return i
    return None

def _top_split(expr,op):
    parts=[]
    start=depth=0
    quote=""
    esc=False
    i=0
    while i<len(expr):
        ch=expr[i]
        if quote:
            if esc:
                esc=False
            elif ch=="\\":
                esc=True
            elif ch==quote:
                quote=""
            i+=1
            continue
        if ch in "'\"":
            quote=ch
            i+=1
            continue
        if ch in "([":
            depth+=1
        elif ch in ")]":
            depth=max(0,depth-1)
        elif depth==0 and expr.startswith(op,i):
            parts.append(expr[start:i].strip())
            i+=len(op)
            start=i
            continue
        i+=1
    if expr[start:].strip() or not parts:
        parts.append(expr[start:].strip())
    return parts

VAR_RE=r"\$([A-Za-z_]\w*)"
_ALIAS_RE=re.compile(r"\$([A-Za-z_]\w*)\s*=\s*&\s*\$([A-Za-z_]\w*)")
_ALIAS2_RE=re.compile(r"\$([A-Za-z_]\w*)\s*=\s*\$([A-Za-z_]\w*)\s*;")  # handled specially only reference
_REF_ASSIGN_RE=re.compile(r"\$([A-Za-z_]\w*)\s*=\s*&")
_ASSIGN_RE=re.compile(r"(?<![\w$!])(?:^|[^=!<>+\-*/%&|])\$([A-Za-z_]\w*)\s*=(?![=>])\s*([^;]*);")
# compound .= etc counts as reassignment
_COMPOUND_RE=re.compile(r"\$([A-Za-z_]\w*)\s*(?:\.=|\+=|-=|\*=|/=)\s*([^;]*);")

def version_variables(source:str)->dict[str,list[dict[str,Any]]]:
    """var -> [(line, version_id, rhs)] ; version_id ints from 1 per var.
    Aliased vars ($a =& $b or $a = &$b) merge version sets and are flagged
    aliased/invalidated in record. Entries: dicts with line,version,rhs,aliased,versions(set list).
    For backwards simple consumption, entries are dicts."""
    lines=source.splitlines()
    out:dict[str,list[dict[str,Any]]]={}
    counters:dict[str,int]={}
    alias_groups:dict[str,set[str]]={}  # var -> group members
    def bump(var):
        counters[var]=counters.get(var,0)+1
        return counters[var]
    def group(var):
        return alias_groups.setdefault(var,{var})
    for idx,line in enumerate(lines,1):
        # alias writes first
        m=_ALIAS_RE.search(line)
        if m:
            a,b=m.group(1),m.group(2)
            ga,gb=group(a),group(b)
            merged=ga|gb
            for v in merged:
                alias_groups[v]=merged
            # merged version set = union of current versions
            for v in (a,b):
                bump(v)
            out.setdefault(a,[]).append({"line":idx,"version":counters[a],"version_id":counters[a],"rhs":line.strip(),"aliased":True,"alias_group":sorted(merged),"merged_versions":[counters.get(v,0) for v in sorted(merged)]})
            out.setdefault(b,[]).append({"line":idx,"version":counters[b],"version_id":counters[b],"rhs":line.strip(),"aliased":True,"alias_group":sorted(merged),"merged_versions":[counters.get(v,0) for v in sorted(merged)]})
            continue
        # reference assignment $a = &$b (same as above covered) ; $a =& $b in foreach etc ignored fail-closed via generic?
        for mm in _ASSIGN_RE.finditer(line):
            var,rhs=mm.group(1),mm.group(2).strip()
            # skip == handled; skip if preceded by foreach? still assignment
            is_ref=rhs.startswith("&")
            ver=bump(var)
            members=sorted(alias_groups.get(var,{var}))
            entry={"line":idx,"version":ver,"version_id":ver,"rhs":rhs,"aliased":bool(is_ref or len(members)>1),"alias_group":members}
            if is_ref:
                tgt=re.search(r"\$([A-Za-z_]\w*)",rhs)
                if tgt:
                    merged=set(members)|{tgt.group(1)}|alias_groups.get(tgt.group(1),{tgt.group(1)})
                    for v in merged:
                        alias_groups[v]=merged
                    entry["alias_group"]=sorted(merged)
            out.setdefault(var,[]).append(entry)
            if members and len(members)>1:
                # alias write invalidates narrowing for all group members: their next bump
                for other in members:
                    if other!=var:
                        bump(other)
        for mm in _COMPOUND_RE.finditer(line):
            var=mm.group(1)
            ver=bump(var)
            out.setdefault(var,[]).append({"line":idx,"version":ver,"version_id":ver,"rhs":mm.group(0).strip(),"aliased":len(alias_groups.get(var,{var}))>1,"alias_group":sorted(alias_groups.get(var,{var}))})
    return out

def _version_at(assigns,var,line):
    """(version, entry) of var as of line (assignments with line<line, or <=? use < line for sink; for check line use assignment line < check). Returns None if none/aliased invalidated."""
    entries=assigns.get(var,[])
    cur=None
    for e in entries:
        if e["line"]<line:
            cur=e
        elif e["line"]==line:
            pass
    if cur is None:
        return None
    if cur.get("aliased"):
        # aliased var: narrowing invalidated unless sole? spec: invalidate for aliased vars
        return None
    return cur

def _all_versions(assigns): return assigns

# ---------- boolean guard vars ----------
_CAP_CALL_RE=re.compile(r"current_user_can\s*\(\s*(['\"])([^'\"]+)\1")
def _classify_atom(atom:str)->dict[str,Any]|None:
    atom=atom.strip()
    # strip parens
    while atom.startswith("(") and atom.endswith(")") and _matching(atom,0)==len(atom)-1:
        atom=atom[1:-1].strip()
    m=_CAP_CALL_RE.search(atom)
    if m and re.fullmatch(r"(?:current_user_can\s*\(.*?\))",atom,re.DOTALL):
        return {"kind":"capability","cap":m.group(2)}
    if re.fullmatch(r"is_user_logged_in\s*\(\s*\)",atom):
        return {"kind":"logged_in","cap":None}
    if re.match(r"wp_verify_nonce\s*\(",atom) and _matching(atom,atom.find("("))==len(atom)-1:
        return {"kind":"nonce","cap":None}
    return None

def _guard_atoms(rhs:str)->list[dict[str,Any]]:
    """Atoms in rhs if rhs is && / || combo of guard atoms (all must be guards)."""
    rhs=rhs.strip().rstrip(";")
    # split by top-level && and || keeping both: must be pure combo
    parts=[]
    # iterative split
    for op in ("||","&&"):
        if len(parts)==0:
            parts=_top_split(rhs,op)
        else:
            nxt=[]
            for p in parts:
                nxt.extend(_top_split(p,op))
            parts=nxt
        if len(parts)==1 and op=="||":
            continue
    atoms=[]
    for p in parts:
        a=_classify_atom(p)
        if a is None:
            return []
        atoms.append(a)
    return atoms

def _if_blocks(source:str):
    """Yield dicts: cond, start_line, end_line, body, cond_start_line"""
    lines=source.splitlines()
    blocks=[]
    for idx,line in enumerate(lines):
        m=re.search(r"\bif\s*\(",line)
        if not m:
            continue
        # join lines until matching )
        text="\n".join(lines[idx:])
        # find open in text: first '(' after if
        oi=text.find("(",text.find("if"))
        ci=_matching(text,oi)
        if ci is None:
            continue
        cond=text[oi+1:ci]
        cond_end_line=idx+text[:ci].count("\n")+1
        rest=text[ci+1:]
        stripped=rest.lstrip()
        body_start_off=ci+1+(len(rest)-len(stripped))
        if stripped.startswith("{"):
            bstart=body_start_off
            bend=_matching(text,bstart,"{","}")
            if bend is None:
                continue
            body=text[bstart+1:bend]
        else:
            semi=text.find(";",body_start_off)
            if semi<0:
                continue
            bend=semi
            body=text[body_start_off:semi+1]
        start_line=idx+1
        end_line=idx+text[:bend].count("\n")+1
        blocks.append({"condition":" ".join(cond.split()),"start_line":start_line,"condition_end_line":cond_end_line,"end_line":end_line,"body":body,"terminating":bool(re.search(r"\b(return|exit|die|wp_die|throw)\b",body))})
    return blocks

def _cond_var_polarity(cond:str,var:str):
    """(positive_present, negative_present) for $var as atom in && combo etc. Fail-closed on complex."""
    # remove negated occurrences check
    # token presence
    pat=r"\$"+re.escape(var)+r"\b"
    if not re.search(pat,cond):
        return (False,False)
    # negative: !$var or !($var) or false ==? only ! form supported
    neg=bool(re.search(r"!\s*\(?\s*\$"+re.escape(var)+r"\b",cond))
    # positive occurrences not preceded by !
    pos=False
    for m in re.finditer(pat,cond):
        prefix=cond[max(0,m.start()-3):m.start()]
        if "!" not in prefix:
            pos=True
    return (pos,neg)

def _bool_guard_records(source,sink_line,assigns):
    records=[]
    # map var -> list of guard assignments {line,version,kind,cap,atoms}
    guard_assign:dict[str,list[dict[str,Any]]]={}
    for var,entries in assigns.items():
        for e in entries:
            if e.get("aliased"):
                continue
            atoms=_guard_atoms(e.get("rhs",""))
            if atoms:
                for a in atoms:
                    guard_assign.setdefault(var,[]).append({"line":e["line"],"version":e["version"],"kind":a["kind"],"cap":a.get("cap")})
    blocks=_if_blocks(source)
    for blk in blocks:
        if blk["start_line"]>sink_line:
            continue
        cond=blk["condition"]
        for var,gas in guard_assign.items():
            pos,neg=_cond_var_polarity(cond,var)
            if not (pos or neg):
                continue
            # version at if line
            cur=_version_at(assigns,var,blk["start_line"])
            if cur is None:
                continue
            ga=[g for g in gas if g["version"]==cur["version"]]
            if not ga:
                continue
            # version at sink: must match if no reassignment between check and sink
            # For positive-branch & negative-terminating, checked below; also aliased check
            sink_cur=_version_at(assigns,var,sink_line)
            if sink_cur is None or sink_cur["version"]!=cur["version"]:
                continue
            # if any reassignment entry between ga line and sink -> already version mismatch
            dominating=False
            if pos and blk["start_line"]<=sink_line<=blk["end_line"]:
                # && combo: positive var in && is fine; in || positive does NOT guarantee (could be other branch) -> fail closed unless cond is exactly var or &&-joined var
                # Detect: if top-level || and not (exact) -> no credit
                if _top_split(cond,"||").__len__()>1 and not re.fullmatch(r"\(?\s*\$"+re.escape(var)+r"\s*\)?",cond.strip()):
                    # check if var in an && segment but || at top means sink inside if still implies whole cond true, so var if &&-required... PHP: if (A || $ok) sink inside -> cond true does not imply $ok. If $ok is sole disjunct var alone -> also no. Actually inside branch cond true, $ok could be false if other disjunct true. So fail closed for || unless var is... no credit.
                    dominating=False
                else:
                    dominating=True
            if neg and blk["terminating"] and blk["end_line"]<sink_line:
                # if (!$ok) return; after guard var true. With || : !$ok || X terminating -> implies $ok true (negation). With && : !$ok && X -> does NOT imply. Fail closed for && unless exact.
                top_and=_top_split(cond,"&&")
                if len(top_and)>1 and not re.fullmatch(r"\(?\s*!\s*\$"+re.escape(var)+r"\s*\)?",cond.strip()):
                    dominating=False
                else:
                    dominating=True
            if dominating:
                for g in ga:
                    rec={"kind":g["kind"],"cap":g["cap"],"var":var,"version":cur["version"],"line":blk["start_line"],"assign_line":g["line"],"provenance":"guard_narrowing_ssa"}
                    records.append(rec)
    # dedup sort
    seen=set()
    out=[]
    for r in sorted(records,key=lambda x:(x["line"],x["var"],x["kind"],str(x["cap"]))):
        k=(r["kind"],r["cap"],r["var"],r["version"],r["line"])
        if k not in seen:
            seen.add(k)
            out.append(r)
    return out

# ---------- predicate narrowing ----------
def _literal_list(expr:str,source:str):
    expr=expr.strip()
    if re.fullmatch(r"\$[A-Za-z_]\w*",expr):
        # resolve assignments before? use all literal assignments; fail if any nonliteral
        var=expr[1:]
        vals=[]
        assigns=version_variables(source)
        found=False
        for e in assigns.get(var,[]):
            lv=_literal_list(e["rhs"],source)
            if lv is None:
                return None
            vals=lv
            found=True
        return vals if found else None
    if expr.startswith("[") and expr.endswith("]"):
        inner=expr[1:-1].strip()
        if not inner:
            return []
        parts=_split_args(inner)
        vals=[]
        for p in parts:
            p=p.strip()
            if "=>" in p:
                return None
            m=re.fullmatch(r"(['\"])(.*)\1|\d+",p,re.DOTALL)
            if not m:
                return None
            vals.append(m.group(2) if m.group(2) is not None else p)
        return vals
    m=re.match(r"array\s*\(",expr)
    if m:
        ci=_matching(expr,expr.find("("))
        if ci is None:
            return None
        inner=expr[expr.find("(")+1:ci]
        return _literal_list("["+inner+"]",source)
    return None

def _predicate_narrowings(source,sink_line,assigns):
    try:
        from .type_juggling import analyze_comparison
    except Exception:
        analyze_comparison=None  # type: ignore
    out=[]
    # in_array checks in if conditions (positive branch containing sink, or negated terminating before sink)
    blocks=_if_blocks(source)
    for blk in blocks:
        cond=blk["condition"]
        for m in re.finditer(r"(!\s*)?in_array\s*\(",cond):
            neg=bool(m.group(1))
            oi=cond.find("(",m.start())
            ci=_matching(cond,oi)
            if ci is None:
                continue
            args=_split_args(cond[oi+1:ci])
            if len(args)<2:
                continue
            target=args[0].strip()
            vm=re.fullmatch(r"\$([A-Za-z_]\w*)",target)
            if not vm:
                continue
            var=vm.group(1)
            strict=len(args)>=3 and args[2].strip().lower()=="true"
            cur=_version_at(assigns,var,blk["start_line"])
            if cur is None:
                continue
            sink_cur=_version_at(assigns,var,sink_line)
            if sink_cur is None or sink_cur["version"]!=cur["version"]:
                continue
            applies=False
            if not neg and blk["start_line"]<=sink_line<=blk["end_line"]:
                applies=True
            if neg and blk["terminating"] and blk["end_line"]<sink_line:
                applies=True
            if not applies:
                continue
            lits=_literal_list(args[1],source)
            # type juggling receipt for loose
            tj=None
            if analyze_comparison is not None:
                try:
                    tj=analyze_comparison("guard_narrowing",operator="==",helper="in_array",strict=strict,left=var,right="allowlist")
                except Exception:
                    tj=None
            effect="narrowed" if (strict and lits is not None) else "none"
            rec={"var":var,"var_version":cur["version"],"version":cur["version"],"rule":"in_array_strict" if strict else "in_array_loose","effect":effect,"line":blk["start_line"],"strict":strict,"literals":lits,"type_juggling_risk": (tj.get("reason") if tj else ("loose_in_array_type_juggling" if not strict else None)),"receipt":None}
            rec["receipt"]=_receipt(rec)
            out.append(rec)
        # ctype_digit / is_numeric / preg_match anchored / intval-cast checks on var
        patterns=[
            ("ctype_digit",r"ctype_digit\s*\(\s*\$([A-Za-z_]\w*)"),
            ("is_numeric",r"is_numeric\s*\(\s*\$([A-Za-z_]\w*)"),
            ("preg_match_anchored",None),
            ("intval_cast",None),
        ]
        # ctype/is_numeric in condition
        for rule,pat in patterns[:2]:
            for mm in re.finditer(pat,cond):
                var=mm.group(1)
                neg=cond[:mm.start()].rstrip().endswith("!") or bool(re.search(r"!\s*\(?\s*"+rule,cond[:mm.start()+len(rule)]))
                cur=_version_at(assigns,var,blk["start_line"])
                if cur is None:
                    continue
                sink_cur=_version_at(assigns,var,sink_line)
                if sink_cur is None or sink_cur["version"]!=cur["version"]:
                    continue
                applies=(not neg and blk["start_line"]<=sink_line<=blk["end_line"]) or (neg and blk["terminating"] and blk["end_line"]<sink_line)
                if not applies:
                    continue
                rec={"var":var,"var_version":cur["version"],"version":cur["version"],"rule":rule,"effect":"narrowed","line":blk["start_line"],"receipt":None}
                rec["receipt"]=_receipt(rec)
                out.append(rec)
        # preg_match anchored: preg_match('/^...$/', $x)
        for mm in re.finditer(r"preg_match\s*\(",cond):
            oi=cond.find("(",mm.start())
            ci=_matching(cond,oi)
            if ci is None:
                continue
            args=_split_args(cond[oi+1:ci])
            if len(args)<2:
                continue
            vm=re.fullmatch(r"\$([A-Za-z_]\w*)",args[1].strip())
            if not vm:
                continue
            pat=args[0].strip()
            # anchored: quoted pattern starting ^ and ending $ before delimiter/modifiers
            pm=re.fullmatch(r"(['\"])(.*)\1",pat,re.DOTALL)
            anchored=False
            if pm:
                inner=pm.group(2)
                # delimiter first char
                if len(inner)>=3 and inner[0]=='^':
                    anchored=True
                # pattern delimiters: /.../  ^ after delim, $ before closing delim
                if len(inner)>=3:
                    d=inner[0]
                    body=inner[1:]
                    # closing delim last occurrence before modifiers
                    close=body.rfind(d)
                    if close>0:
                        core=body[:close]
                        if core.startswith("^") and core.endswith("$"):
                            anchored=True
            var=vm.group(1)
            cur=_version_at(assigns,var,blk["start_line"])
            if cur is None:
                continue
            sink_cur=_version_at(assigns,var,sink_line)
            if sink_cur is None or sink_cur["version"]!=cur["version"]:
                continue
            neg=bool(re.search(r"!\s*preg_match\s*\(",cond[mm.start()-2:mm.start()+12])) if mm.start()>=0 else False
            # simpler: check char before
            neg = mm.start()>0 and cond[:mm.start()].rstrip().endswith("!")
            applies=(not neg and blk["start_line"]<=sink_line<=blk["end_line"]) or (neg and blk["terminating"] and blk["end_line"]<sink_line)
            if not applies:
                continue
            rec={"var":var,"var_version":cur["version"],"version":cur["version"],"rule":"preg_match_anchored" if anchored else "preg_match_unanchored","effect":"narrowed" if anchored else "none","line":blk["start_line"],"anchored":anchored,"receipt":None}
            rec["receipt"]=_receipt(rec)
            out.append(rec)
    # intval cast assignment: $x = intval($y) etc and $x = (int)$y -> var narrowed at assignment if no later reassignment before sink
    for var,entries in assigns.items():
        for e in entries:
            if re.search(r"\b(intval|absint)\s*\(",e["rhs"]) or re.search(r"\(\s*int\s*\)\s*\$",e["rhs"]):
                if e["line"]>=sink_line:
                    continue
                cur=_version_at(assigns,var,sink_line)
                if cur is None or cur["version"]!=e["version"]:
                    continue
                rec={"var":var,"var_version":e["version"],"version":e["version"],"rule":"intval_cast","effect":"narrowed","line":e["line"],"receipt":None}
                rec["receipt"]=_receipt(rec)
                if rec not in out:
                    out.append(rec)
    out.sort(key=lambda x:(x["line"],x["var"],x["rule"]))
    return out

# ---------- helper summaries ----------
def _function_body(source:str,fn_name:str):
    lines=source.splitlines()
    for idx,line in enumerate(lines):
        m=re.search(r"\bfunction\s+"+re.escape(fn_name)+r"\s*\(",line)
        if not m:
            continue
        # find opening brace
        text="\n".join(lines[idx:])
        bi=text.find("{",text.find(")"))
        if bi<0:
            return None
        ei=_matching(text,bi,"{","}")
        if ei is None:
            return None
        body=text[bi+1:ei]
        start_line=idx+text[:bi].count("\n")+1
        return body,start_line,idx+1
    return None

def summarize_guard_helper(source:str,fn_name:str, *, _known:dict[str,Any]|None=None)->dict[str,Any]:
    fb=_function_body(source,fn_name)
    if fb is None:
        return {"fn":fn_name,"requires_cap":[],"requires_nonce":False,"param_caps":[],"returns_bool_of_guard":False,"terminating":False,"unknown":True,"calls":[]}
    body,start_line,_=fb
    caps=[]
    for m in _CAP_CALL_RE.finditer(body):
        if m.group(2) not in caps:
            caps.append(m.group(2))
    # param caps: current_user_can($param) dynamic - record param names
    param_caps=[]
    for m in re.finditer(r"current_user_can\s*\(\s*\$([A-Za-z_]\w*)",body):
        param_caps.append("$"+m.group(1))
    requires_nonce=bool(re.search(r"\b(check_admin_referer|check_ajax_referer|wp_verify_nonce)\s*\(",body))
    terminating=False
    # terminating: helper calls check_*_referer unconditionally (its own die) or every guard path terminates: pattern if(!cap){return/die/wp_die} with no return true path, or body contains die/wp_die/exit on failure branch and no bool return of guard
    returns_bool=False
    # return <guard expr>
    for rm in re.finditer(r"return\s+([^;]+);",body):
        expr=rm.group(1)
        if _CAP_CALL_RE.search(expr) or re.search(r"\b(is_user_logged_in|wp_verify_nonce)\s*\(",expr) or re.fullmatch(r"\$[A-Za-z_]\w*",expr.strip()):
            # return $ok where $ok assigned guard -> bool
            returns_bool=True
        # return current_user_can(...)
    # also $ok=guard; return $ok handled above
    # terminating semantics: failure branch terminates and function does not return bool on success-normal path?
    # Heuristic fail-closed: terminating iff check_admin/ajax_referer present (WP dies) and not returns_bool,
    # OR negated cap/nonce branch with terminator and no `return true` fallthrough bool.
    has_term_call=bool(re.search(r"\b(check_admin_referer|check_ajax_referer)\s*\(",body))
    neg_term=False
    for blk in _if_blocks(body):
        if blk["terminating"] and ( _CAP_CALL_RE.search(blk["condition"]) or re.search(r"wp_verify_nonce|is_user_logged_in",blk["condition"]) or re.fullmatch(r"\s*!\s*\$[A-Za-z_]\w*\s*",blk["condition"]) ):
            neg_term=True
    if not returns_bool and (has_term_call or neg_term):
        terminating=True
    # calls to other helpers (for fixpoint, filled by compose)
    calls=sorted(set(re.findall(r"(?<![\w>:-])([A-Za-z_]\w*)\s*\(",body)) - {"if","foreach","while","switch","array","isset","empty","current_user_can","wp_verify_nonce","check_admin_referer","check_ajax_referer","is_user_logged_in","die","exit"})
    # bool-of-guard via local var return: if returns_bool and caps/nonce present
    if caps or requires_nonce or re.search(r"is_user_logged_in",body):
        if re.search(r"return\s+[^;]*(current_user_can|wp_verify_nonce|is_user_logged_in|\$[A-Za-z_]\w*)",body):
            returns_bool=True
    summary={"fn":fn_name,"requires_cap":caps[0] if caps else None,"requires_caps":caps,"requires_nonce":requires_nonce,"param_caps":param_caps,"returns_bool_of_guard":bool(returns_bool and not terminating),"terminating":bool(terminating),"caps":caps,"calls":calls,"unknown":False}
    # normalize: if terminating, returns_bool false
    if terminating:
        summary["returns_bool_of_guard"]=False
    return summary

def compose_helper_summaries(source:str)->dict[str,dict[str,Any]]:
    # find all function names
    names=[]
    for m in re.finditer(r"\bfunction\s+([A-Za-z_]\w*)\s*\(",source):
        if m.group(1) not in names:
            names.append(m.group(1))
    summaries={n:summarize_guard_helper(source,n) for n in names}
    # bounded fixpoint propagation through calls (max 5 iters, cycle-safe)
    for _ in range(5):
        changed=False
        for n,s in summaries.items():
            for callee in s.get("calls",[]):
                if callee not in summaries:
                    continue
                cs=summaries[callee]
                # propagate caps
                for c in cs.get("caps",[]):
                    if c not in s["caps"]:
                        s["caps"].append(c)
                        changed=True
                if cs.get("requires_nonce") and not s["requires_nonce"]:
                    s["requires_nonce"]=True
                    changed=True
                # bool helper called and returned: return helper(...)
                body=_function_body(source,n)
                if body and cs.get("returns_bool_of_guard") and re.search(r"return\s+(?:!?\s*)?"+re.escape(callee)+r"\s*\(",body[0]):
                    if not s["returns_bool_of_guard"] and not s["terminating"]:
                        s["returns_bool_of_guard"]=True
                        changed=True
                # terminating helper called unconditionally: if helper terminates on failure, caller effectively terminating-guard if call not in bool context?
                # Only propagate terminating if call is bare statement (not return/if condition assignment used as bool)
                if cs.get("terminating") and body:
                    for mm in re.finditer(re.escape(callee)+r"\s*\(",body[0]):
                        prefix=body[0][max(0,mm.start()-20):mm.start()]
                        if "return" not in prefix and "if" not in prefix and "=" not in prefix:
                            if not s["terminating"]:
                                s["terminating"]=True
                                s["returns_bool_of_guard"]=False
                                changed=True
                            break
            if s["caps"]:
                s["requires_cap"]=s["caps"][0]
                s["requires_caps"]=list(s["caps"])
        if not changed:
            break
    for s in summaries.values():
        if s.get("caps"):
            s["requires_cap"]=s["caps"][0]
        s["requires_caps"]=list(s.get("caps",[]))
    return summaries

# ---------- unified ----------
def analyze_guards(source:str,sink_line:int,*,actor_caps=None,helper_summaries=None)->dict[str,Any]:
    from .meta_caps import cap_satisfies, resolve_meta_cap, is_meta_cap
    assigns=version_variables(source)
    dominating=_bool_guard_records(source,sink_line,assigns)
    narrowings=_predicate_narrowings(source,sink_line,assigns)
    if helper_summaries is None:
        try:
            helper_summaries=compose_helper_summaries(source)
        except Exception:
            helper_summaries={}
    helpers_used=[]
    # helper calls before sink: terminating helper bare call, or bool helper in if dominating sink
    blocks=_if_blocks(source)
    lines=source.splitlines()
    for lineno,line in enumerate(lines,1):
        if lineno>sink_line:
            break
        for fn,summary in (helper_summaries or {}).items():
            if re.search(r"\bfunction\s+"+re.escape(fn)+r"\s*\(",line):
                continue
            if not re.search(r"\b"+re.escape(fn)+r"\s*\(",line):
                continue
            if fn not in helpers_used:
                helpers_used.append(fn)
            if summary.get("terminating") and summary.get("caps"):
                # bare call (not assignment/if return-bool context strongly) -> dominating cap guard if unconditional (not inside if block not containing sink)
                inside_non_dominating=False
                for blk in blocks:
                    if blk["start_line"]<=lineno<=blk["end_line"] and not (blk["start_line"]<=sink_line<=blk["end_line"]):
                        inside_non_dominating=True
                if inside_non_dominating:
                    continue
                if re.search(r"\bif\s*\(",line) or re.search(r"\breturn\b",line):
                    continue
                for cap in summary.get("caps",[]):
                    # version: helper call line, no var
                    rec={"kind":"capability","cap":cap,"var":None,"version":None,"line":lineno,"assign_line":lineno,"provenance":"guard_narrowing_ssa","helper":fn}
                    if rec not in dominating:
                        dominating.append(rec)
            elif summary.get("returns_bool_of_guard") and summary.get("caps"):
                # if (helper()) { sink } or if (!helper()) return;
                for blk in blocks:
                    if re.search(r"\b"+re.escape(fn)+r"\s*\(",blk["condition"]):
                        neg="!" in blk["condition"].split(fn)[0]
                        applies=(not neg and blk["start_line"]<=sink_line<=blk["end_line"]) or (neg and blk["terminating"] and blk["end_line"]<sink_line)
                        if applies:
                            for cap in summary.get("caps",[]):
                                rec={"kind":"capability","cap":cap,"var":None,"version":None,"line":blk["start_line"],"assign_line":lineno,"provenance":"guard_narrowing_ssa","helper":fn}
                                if rec not in dominating:
                                    dominating.append(rec)
    dominating.sort(key=lambda x:(x["line"],x["kind"],str(x.get("cap"))))
    # actor_caps filtering: spec integrating meta-cap: if actor_caps given, annotate satisfies; do NOT drop? For kill consumption provenance needs satisfies? Keep records but add meta fields; if actor_caps supplied and cap is meta unknown -> no credit (remove). If known meta and not satisfies -> remove? That is narrowing credit model: actor must satisfy. But unknown actor (None) keeps (pipeline may not know actor). Spec: cap_satisfies used by narrowing. Implement: if actor_caps is not None, filter capability records to satisfies only.
    meta_annotations=[]
    if actor_caps is not None:
        filtered=[]
        for r in dominating:
            if r.get("kind")=="capability" and r.get("cap"):
                res=resolve_meta_cap(r["cap"])
                meta_annotations.append({"cap":r["cap"],"unknown":bool(res.get("unknown")),"object_required":res.get("object_required")})
                if res.get("unknown"):
                    continue
                # meta cap needs ownership context - no context here -> cap_satisfies false for object-required unless other primitives; that would drop edit_post for actors with edit_posts but no ownership proof = correct fail-closed.
                # Allow context encoded? actor_caps may be set only.
                if is_meta_cap(r["cap"]):
                    if not cap_satisfies(actor_caps,r["cap"],None):
                        continue
                else:
                    if not cap_satisfies(actor_caps,r["cap"]):
                        # primitive not held -> guard still dominates sink (any actor reaching must have cap) - hmm.
                        # For guard narrowing credit, guard dominates regardless of hypothetical actor set; but spec says integrated.
                        # Keep primitive records (guard proves actor had cap to reach sink). Only meta unknown/object filtered above.
                        pass
            filtered.append(r)
        dominating=filtered
    rec={"schema_version":SCHEMA_VERSION,"sink_line":sink_line,"dominating":dominating,"narrowings":narrowings,"helpers_used":sorted(set(helpers_used)),"meta_caps":meta_annotations}
    rec["receipt"]=_receipt(rec)
    return rec

__all__=["version_variables","summarize_guard_helper","compose_helper_summaries","analyze_guards","feature_enabled","FLAG_ENV","SCHEMA_VERSION"]