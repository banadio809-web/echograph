"""Gap 6: dynamic callable / include / OOP resolution (pure Python).
Fail-closed resolver over records already extracted by bridge/fallback.
"""
from __future__ import annotations
import json, posixpath, re
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, Dict, List, Optional

def _s(v): return str(v) if v is not None else ""
def _fq(v): return _s(v).lstrip("\\")

def _norm_symbols(symbols):
    out=[]
    if isinstance(symbols, dict):
        for k,v in symbols.items():
            d=dict(v) if isinstance(v,dict) else {"type":_s(v)}
            d.setdefault("fqname",_fq(k)); out.append(d)
        return [d for d in out if d.get("fqname")]
    for s in symbols or []:
        if isinstance(s,dict):
            d={"fqname":_fq(s.get("fqname") or s.get("name") or s.get("fq") or ""),"type":_s(s.get("type"))}
            if s.get("file"): d["file"]=s["file"]
            if s.get("path"): d["path"]=s["path"]
            out.append(d)
        elif isinstance(s,str): out.append({"fqname":_fq(s),"type":""})
    return [s for s in out if s["fqname"]]

def class_hierarchy(symbols, inheritance):
    syms=_norm_symbols(symbols)
    classes={}
    def ensure(c):
        c=_fq(c)
        if c and c not in classes: classes[c]={"ancestors":[],"traits":[],"methods":{},"trait_origins":{},"interfaces":[],"extends":None}
        return classes.get(c)
    own={}
    for s in syms:
        fq=s["fqname"]
        if s.get("type") in ("class","trait","interface"): ensure(fq)
        if "::" in fq and s.get("type")=="method":
            cls,m=fq.rsplit("::",1); ensure(cls); own.setdefault(cls,{})[m]=cls
    extends=[]; uses=[]; impls=[]
    for e in list(inheritance or []):
        if not isinstance(e,dict): continue
        ch,pa,k=_fq(e.get("child")),_fq(e.get("parent")),_s(e.get("kind") or "extends").lower()
        if not ch or not pa: continue
        ensure(ch); ensure(pa)
        if k=="use": uses.append((ch,pa))
        elif k=="implements": impls.append((ch,pa))
        else: extends.append((ch,pa))
    parent_of={}
    for ch,pa in sorted(extends): parent_of.setdefault(ch,pa)
    trait_of={}; iface_of={}
    for ch,pa in sorted(uses): trait_of.setdefault(ch,[]).append(pa)
    for ch,pa in sorted(impls): iface_of.setdefault(ch,[]).append(pa)
    def ancestors_of(cls):
        out=[]; cur=cls; vis=set()
        while cur in parent_of and cur not in vis:
            vis.add(cur); cur=parent_of[cur]
            if cur not in out: out.append(cur)
        return out
    def trait_closure(cls):
        out=[]; queue=[]
        for c in [cls]+ancestors_of(cls):
            queue.extend(trait_of.get(c,[]))
        vis=set()
        while queue:
            t=queue.pop(0)
            if t in vis: continue
            vis.add(t); out.append(t); queue.extend(trait_of.get(t,[]))
        return out
    for cls in list(classes):
        anc=ancestors_of(cls); traits=trait_closure(cls)
        methods={}; origins={}
        for c in reversed(anc):
            for t in trait_of.get(c,[]):
                for m in own.get(t,{}): methods[m]=c; origins[m]=t
            for m in own.get(c,{}): methods[m]=c; origins.pop(m,None)
        for t in trait_of.get(cls,[]):
            for m in own.get(t,{}): methods[m]=cls; origins[m]=t
        for m in own.get(cls,{}): methods[m]=cls; origins.pop(m,None)
        classes[cls].update({"ancestors":anc,"traits":traits,"methods":dict(sorted(methods.items())),"trait_origins":origins,"interfaces":sorted(set(iface_of.get(cls,[]))),"extends":parent_of.get(cls)})
    return dict(sorted(classes.items()))

@dataclass
class DispatchSet:
    status: str
    callees: List[str] = field(default_factory=list)
    reason: str = ""
    method: str = ""
    receiver: str = ""
    def to_dict(self): return {"status":self.status,"callees":list(self.callees),"reason":self.reason,"method":self.method,"receiver":self.receiver}

def _all_methods(hier, symbols):
    idx={}
    for s in _norm_symbols(symbols):
        fq=s["fqname"]
        if "::" in fq and s.get("type")=="method": idx.setdefault(fq.rsplit("::",1)[1],[]).append(fq)
    for cls,info in hier.items():
        for m in info.get("methods",{}):
            origin=info.get("trait_origins",{}).get(m)
            cand=f"{origin}::{m}" if origin else f"{info['methods'][m]}::{m}"
            if cand not in idx.get(m,[]): idx.setdefault(m,[]).append(cand)
    return {k:sorted(set(v)) for k,v in idx.items()}

def _dispatch_on_class(m, cls, hier, method_index, recv, via="class"):
    cls=_fq(cls); info=hier.get(cls)
    if info:
        if m in info.get("methods",{}):
            trait_orig=info.get("trait_origins",{}).get(m)
            dc=info["methods"][m]
            callee=f"{trait_orig}::{m}" if trait_orig else f"{dc}::{m}"
            return DispatchSet("resolved",[callee],f"{via}_hierarchy",m,recv)
        for anc in info.get("ancestors",[]):
            ai=hier.get(anc)
            if ai and m in ai.get("methods",{}):
                to=ai.get("trait_origins",{}).get(m)
                cal=current=f"{to}::{m}" if to else f"{ai['methods'][m]}::{m}"
                return DispatchSet("resolved",[cal],f"{via}_hierarchy",m,recv)
    if f"{cls}::{m}" in method_index.get(m,[]): return DispatchSet("resolved",[f"{cls}::{m}"],"exact_symbol",m,recv)
    return DispatchSet("unresolved",reason="method_not_on_class",method=m,receiver=recv)

def dispatch_method(method, receiver, hier, method_index, late_static_class=None):
    m=_s(method).strip()
    if not m or m.startswith("$") or m.startswith("{"): return DispatchSet("unresolved",reason="dynamic_method_name",method=m,receiver=_s(receiver))
    recv=_s(receiver).strip(); low=recv.lower()
    if low in ("parent::","parent"):
        cls=_fq(late_static_class or "")
        if not cls: return DispatchSet("unresolved",reason="parent_without_context",method=m,receiver=recv)
        info=hier.get(cls)
        if not info or not info.get("ancestors"): return DispatchSet("unresolved",reason="parent_not_found",method=m,receiver=recv)
        return _dispatch_on_class(m,info["ancestors"][0],hier,method_index,recv,via="parent")
    if low in ("self::","self","static::","static"):
        cls=_fq(late_static_class or "")
        if not cls: return DispatchSet("unresolved",reason="self_without_context",method=m,receiver=recv)
        return _dispatch_on_class(m,cls,hier,method_index,recv,via="late_static")
    if recv=="$this":
        cls=_fq(late_static_class or "")
        if not cls: return DispatchSet("unresolved",reason="this_without_context",method=m,receiver=recv)
        return _dispatch_on_class(m,cls,hier,method_index,recv,via="this")
    if recv.startswith("$"):
        cands=method_index.get(m,[])
        if len(cands)==1: return DispatchSet("resolved",[cands[0]],"unique_method_name",m,recv)
        if cands: return DispatchSet("ambiguous",cands[:10],"ambiguous_method_name",m,recv)
        return DispatchSet("unresolved",reason="method_not_found",method=m,receiver=recv)
    return _dispatch_on_class(m,_fq(recv),hier,method_index,recv,via="class")

_STR_RE = r"'(?:\\.|[^'\\])*'"
_STR_RE2 = r'"(?:\\.|[^"\\])*"'
def _unq(tok):
    tok=tok.strip()
    if len(tok)>=2 and tok[0]==tok[-1] and tok[0] in "'\"":
        body=tok[1:-1]
        if tok[0]=="'": return body.replace("\\'","'").replace("\\\\","\\")
        return body.replace('\\"','"').replace("\\\\","\\")
    return tok

def _split_top(text):
    parts=[]; depth=0; q=""; cur=""; i=0
    while i<len(text):
        ch=text[i]
        if q:
            cur+=ch
            if ch=="\\" and i+1<len(text): cur+=text[i+1]; i+=2; continue
            if ch==q: q=""
        elif ch in "'\"": q=ch; cur+=ch
        elif ch in "([{": depth+=1; cur+=ch
        elif ch in ")]}": depth-=1; cur+=ch
        elif ch=="," and depth==0: parts.append(cur.strip()); cur=""
        else: cur+=ch
        i+=1
    if cur.strip(): parts.append(cur.strip())
    return parts

def parse_callable_expr(expr, current_class=None, namespace=""):
    e=_s(expr).strip().rstrip(";")
    if not e: return None
    if re.fullmatch(f"(?:{_STR_RE}|{_STR_RE2})", e, re.S):
        return _unq(e).lstrip("\\")
    inner=None
    m=re.fullmatch(r"\[(.*)\]", e, re.S)
    if m: inner=m.group(1)
    else:
        m=re.fullmatch(r"array\s*\((.*)\)", e, re.S|re.I)
        if m: inner=m.group(1)
    if inner is not None:
        parts=_split_top(inner)
        if len(parts)>=2:
            first,second=parts[0].strip(),parts[1].strip()
            if not re.fullmatch(f"(?:{_STR_RE}|{_STR_RE2})", second, re.S): return None
            meth=_unq(second)
            if first=="$this": return f"{_fq(current_class)}::{meth}" if current_class else None
            if re.fullmatch(f"(?:{_STR_RE}|{_STR_RE2})", first, re.S):
                return f"{_unq(first).lstrip(chr(92))}::{meth}"
            mm=re.match(r"^([\\A-Za-z_][\\w]*)(?:::class)?\s*$", first)
            if mm:
                cls=mm.group(1).lstrip("\\")
                if cls.lower() in ("self","static") and current_class: cls=_fq(current_class)
                elif cls.lower()=="parent": return None
                return f"{cls}::{meth}"
            return None
    return None

def resolve_callable_value(expr, current_class=None): return parse_callable_expr(expr, current_class=current_class)

_ASSIGN_RE=re.compile(r"\$([A-Za-z_]\w*)\s*=(?![=>])\s*([^;]+);")
def parse_callable_assignments(text, current_class=None):
    out={}; ordered=[]
    txt=text or ""
    for mm in _ASSIGN_RE.finditer(txt):
        var,rhs=mm.group(1),mm.group(2).strip()
        line=txt[:mm.start()].count("\n")+1
        fq=parse_callable_expr(rhs, current_class=current_class)
        if fq is None:
            m1=re.match(r"^([\\A-Za-z_][\w\\]*)\s*\(\s*\.\.\.\s*\)\s*$", rhs)
            m2=re.match(r"^\$this->([A-Za-z_]\w*)\s*\(\s*\.\.\.\s*\)\s*$", rhs)
            m3=re.match(r"^([\\A-Za-z_][\w\\]*)::([A-Za-z_]\w*)\s*\(\s*\.\.\.\s*\)\s*$", rhs)
            if m1: fq=m1.group(1).lstrip("\\")
            elif m2 and current_class: fq=f"{_fq(current_class)}::{m2.group(1)}"
            elif m3: fq=f"{m3.group(1).lstrip(chr(92))}::{m3.group(2)}"
        ordered.append({"var":var,"rhs":rhs,"line":line,"fqname":fq})
        if fq: out[var]=fq
        elif var in out: del out[var]
    return {"by_var":out,"ordered":ordered}

def callable_at(assignments, var, line):
    var=_s(var).lstrip("$"); result=None
    items=assignments.get("ordered",[]) if isinstance(assignments,dict) else []
    for rec in items:
        if rec.get("var")==var and int(rec.get("line") or 0)<=int(line or 0): result=rec.get("fqname")
    return result

def _is_abs(p): return bool(re.match(r"^(?:[A-Za-z]:/|/)", _s(p).replace("\\","/")))
def _norm_posix(p): return posixpath.normpath(_s(p).replace("\\","/"))

def _split_concat(expr):
    parts=[]; depth=0; q=""; cur=""
    for ch in _s(expr).strip().rstrip(";"):
        if q:
            cur+=ch
            if ch==q and (len(cur)<2 or cur[-2]!="\\"): q=""
        elif ch in "'\"": q=ch; cur+=ch
        elif ch in "([{": depth+=1; cur+=ch
        elif ch in ")]}": depth-=1; cur+=ch
        elif ch=="." and depth==0: parts.append(cur.strip()); cur=""
        else: cur+=ch
    if cur.strip(): parts.append(cur.strip())
    return parts

def evaluate_include(expr, env=None):
    env=env or {}
    constants={_s(k):_s(v) for k,v in (env.get("constants") or {}).items()}
    plugin_root=_s(env.get("plugin_root") or "").replace("\\","/").rstrip("/")
    cur_dir=_s(env.get("__DIR__") or env.get("dir") or env.get("current_dir") or "").replace("\\","/")
    raw=_s(expr).strip()
    value=""; used_const=False; dynamic=False
    for part in _split_concat(raw):
        p=part.strip()
        if re.fullmatch(f"(?:{_STR_RE}|{_STR_RE2})", p, re.S): value+=_unq(p)
        elif p=="__DIR__":
            if not cur_dir: dynamic=True; break
            value+=cur_dir
        elif p=="__FILE__": dynamic=True; break
        elif re.fullmatch(r"[A-Za-z_]\w*", p):
            if p not in constants: dynamic=True; break
            used_const=True; cv=constants[p]
            if not value and plugin_root and not _is_abs(cv):
                value=plugin_root.rstrip("/")+"/"+cv.replace("\\","/").lstrip("/")
            else: value+=cv
        elif p.startswith("plugin_dir_path(") or p.startswith("plugin_dir_url("):
            if not plugin_root: dynamic=True; break
            value+=plugin_root
        elif "::" in p and not p.startswith("$"):
            cls,const=p.split("::",1); key=f"{cls.strip().lstrip(chr(92))}::{const.strip()}"
            k2=next((k for k in constants if k.lower()==key.lower()),None)
            if not k2: dynamic=True; break
            used_const=True; value+=constants[k2]
        else: dynamic=True; break
    if dynamic: return {"status":"dynamic_unresolved","target_path":None,"reason":"dynamic_include_expr","raw":raw,"is_dynamic_unresolved":True}
    norm=_norm_posix(value)
    if _is_abs(norm):
        if plugin_root:
            pr=_norm_posix(plugin_root)
            if norm==pr or norm.startswith(pr.rstrip("/")+"/"):
                rel=posixpath.relpath(norm,pr)
                if rel.startswith(".."): return {"status":"unsafe_or_out_of_root","target_path":None,"reason":"include_escapes_root","raw":raw,"is_dynamic_unresolved":True}
                return {"status":"resolved_constant" if used_const else "resolved_plugin_relative","target_path":rel,"reason":"constant_relative" if used_const else "plugin_relative","raw":raw,"is_dynamic_unresolved":False}
            # absolute outside root: check .. escape already; outside is unsafe
            if ".." in PurePosixPath(norm).parts or not (norm==pr or norm.startswith(pr+"/")):
                return {"status":"unsafe_or_out_of_root","target_path":None,"reason":"include_outside_plugin_root","raw":raw,"is_dynamic_unresolved":True}
        if ".." in PurePosixPath(norm).parts: return {"status":"unsafe_or_out_of_root","target_path":None,"reason":"include_escapes_root","raw":raw,"is_dynamic_unresolved":True}
        return {"status":"resolved_constant" if used_const else "resolved_plugin_relative","target_path":norm,"reason":"ok","raw":raw,"is_dynamic_unresolved":False}
    rel=_norm_posix(norm.lstrip("/"))
    if rel==".." or rel.startswith("../") or "/../" in ("/"+rel+"/"):
        return {"status":"unsafe_or_out_of_root","target_path":None,"reason":"include_escapes_root","raw":raw,"is_dynamic_unresolved":True}
    if used_const: return {"status":"resolved_constant","target_path":rel,"reason":"constant_relative","raw":raw,"is_dynamic_unresolved":False}
    return {"status":"resolved_plugin_relative","target_path":rel,"reason":"plugin_relative","raw":raw,"is_dynamic_unresolved":False}

def build_autoload_map(composer_json_texts):
    psr4={}; classmap={}
    if isinstance(composer_json_texts,(str,bytes,dict)): texts=[composer_json_texts]
    elif composer_json_texts: texts=list(composer_json_texts)
    else: texts=[]
    for t in texts:
        try: data=json.loads(t) if isinstance(t,(str,bytes)) else t
        except Exception: continue
        if not isinstance(data,dict): continue
        for section in ("autoload","autoload-dev"):
            a=data.get(section) or {}
            if not isinstance(a,dict): continue
            m=a.get("psr-4") or {}
            if isinstance(m,dict):
                for prefix,dirs in m.items():
                    d=dirs[0] if isinstance(dirs,list) and dirs else dirs
                    psr4[_s(prefix).rstrip("\\")+"\\"]=_s(d).replace("\\","/")
            cm=a.get("classmap") or {}
            if isinstance(cm,dict):
                for k,v in cm.items(): classmap[_fq(k)]=_s(v).replace("\\","/")
            elif isinstance(cm,list):
                for v in cm: classmap.setdefault(_s(v),_s(v))
    return {"psr4":dict(sorted(psr4.items())),"classmap":dict(sorted(classmap.items())),"prefix":dict(sorted(psr4.items()))}

def resolve_class_to_file(classname, autoload_map=None, symbols=None):
    cls=_fq(classname); am=autoload_map or {}
    cm=am.get("classmap") or {}
    if cls in cm: return cm[cls]
    psr4=am.get("psr4") or am.get("prefix") or {}
    best=None
    for prefix,dir_ in psr4.items():
        p=prefix if prefix.endswith("\\") else prefix+"\\"
        if cls.startswith(p) and (best is None or len(p)>len(best[0])): best=(p,dir_)
    if best:
        rel=cls[len(best[0]):].replace("\\","/")+".php"; base=_s(best[1]).rstrip("/")
        return f"{base}/{rel}" if base else rel
    for s in _norm_symbols(symbols):
        if _fq(s["fqname"])==cls and s.get("file"): return s["file"]
        if _fq(s["fqname"])==cls and s.get("path"): return s["path"]
    return None

def _caller_class(caller, hier):
    c=_fq(caller)
    if "::" in c: return c.split("::",1)[0]
    return c if c in hier else ""

def _result(rec,res):
    return {"call_id":rec.get("call_id") or rec.get("id") or f"{rec.get('file','')}:{rec.get('line',0)}:{rec.get('raw_callee') or rec.get('raw','')}","file":rec.get("file") or rec.get("path") or "","line":int(rec.get("line") or 0),"raw":rec.get("raw_callee") or rec.get("raw") or rec.get("raw_expression") or "","status":res.status,"callees":list(res.callees),"reason":res.reason}

def _typed_var_class(var, text):
    if not text: return None
    var=var if var.startswith("$") else "$"+var; found=None
    for mm in re.finditer(re.escape(var)+r"\s*=\s*new\s+([\\A-Za-z_][\w\\]*)", text): found=mm.group(1)
    return found.lstrip("\\") if found else None

def _invokable_for_var(var, text, hier):
    cls=_typed_var_class(var, text)
    if not cls: return None
    info=hier.get(cls)
    if info and "__invoke" in info.get("methods",{}): return f"{info['methods']['__invoke']}::__invoke"
    return None

def resolve_calls(records, symbols, inheritance, autoload=None):
    hier=class_hierarchy(symbols, inheritance); midx=_all_methods(hier, symbols)
    sym_fqs={s["fqname"] for s in _norm_symbols(symbols)}
    texts={}; recs=[]
    if isinstance(records,dict):
        for f,extra in records.items():
            if isinstance(extra,dict):
                texts[f]=extra.get("source") or extra.get("code") or extra.get("text") or ""
                for c in extra.get("calls",[]) or []:
                    cc=dict(c); cc.setdefault("file",f); recs.append(cc)
            elif isinstance(extra,list): recs.extend(extra)
    else: recs=list(records or [])
    for r in recs:
        if isinstance(r,dict):
            src=r.get("source") or r.get("code") or r.get("text") or ""
            if src and r.get("file"): texts.setdefault(r["file"],src)
    assign_cache={}
    def assigns_for(rec):
        lst=rec.get("assignments") or []
        cls=_caller_class(rec.get("caller",""),hier)
        if lst:
            ordered=[]
            for a in lst:
                if isinstance(a,dict):
                    var=_s(a.get("target") or a.get("var") or "").lstrip("$"); rhs=_s(a.get("rhs") or a.get("value") or "")
                    ordered.append({"var":var,"rhs":rhs,"line":int(a.get("line") or 0),"fqname":parse_callable_expr(rhs,current_class=cls)})
            return {"by_var":{},"ordered":ordered}
        key=(rec.get("file") or "", rec.get("caller") or "", cls)
        if key not in assign_cache:
            txt=texts.get(rec.get("file") or "", "")
            assign_cache[key]=parse_callable_assignments(txt, current_class=cls) if txt else {"by_var":{},"ordered":[]}
        return assign_cache[key]
    out=[]
    def sortkey(r): return (_s(r.get("file")), int(r.get("line") or 0), _s(r.get("raw_callee") or r.get("raw") or r.get("caller")))
    for rec in sorted([r for r in recs if isinstance(r,dict)], key=sortkey):
        raw=_s(rec.get("raw_callee") or rec.get("raw") or "")
        args=rec.get("arguments") or rec.get("args") or []
        args=[_s(a) for a in args] if isinstance(args,(list,tuple)) else [_s(args)]
        caller=_fq(rec.get("caller") or rec.get("caller_fq") or "")
        cls=_caller_class(caller,hier) or _fq(rec.get("current_class") or rec.get("class") or "")
        callee=_fq(rec.get("callee") or "")
        fname=raw.split("->")[-1].split("::")[-1].strip()
        is_cuf=fname in ("call_user_func","call_user_func_array","forward_static_call","forward_static_call_array")
        if is_cuf:
            cb_expr=args[0] if args else ""
            fq=parse_callable_expr(cb_expr, current_class=cls)
            if fq is None and cb_expr.strip().startswith("$"):
                fq=callable_at(assigns_for(rec), cb_expr.strip(), int(rec.get("line") or 0))
            if fq: out.append(_result(rec,DispatchSet("resolved",[fq],"literal_callable",raw,raw)))
            else: out.append(_result(rec,DispatchSet("unresolved",reason="dynamic_callable_unresolved",method=raw,receiver=raw)))
            continue
        if re.fullmatch(r"\$[A-Za-z_]\w*", raw):
            fq=callable_at(assigns_for(rec), raw, int(rec.get("line") or 0))
            if fq: out.append(_result(rec,DispatchSet("resolved",[fq],"variable_function_assignment",raw,raw))); continue
            inv=_invokable_for_var(raw, texts.get(rec.get("file") or "", ""), hier)
            if inv: out.append(_result(rec,DispatchSet("resolved",[inv],"invokable_object",raw,raw))); continue
            out.append(_result(rec,DispatchSet("unresolved",reason="variable_function_unresolved",method=raw,receiver=raw))); continue
        mm=re.match(r"^(.*?)(?:->|::)([A-Za-z_]\w*)$", raw)
        if "->" in raw or "::" in raw:
            if mm:
                recv,method=mm.group(1),mm.group(2)
                if recv.lower()=="parent": res=dispatch_method(method,"parent::",hier,midx,late_static_class=cls)
                elif recv in ("self","static"): res=dispatch_method(method,recv+"::",hier,midx,late_static_class=cls)
                elif recv=="$this": res=dispatch_method(method,"$this",hier,midx,late_static_class=cls)
                elif recv.startswith("$"):
                    tcls=_typed_var_class(recv, texts.get(rec.get("file") or "", ""))
                    res=dispatch_method(method,tcls,hier,midx,late_static_class=cls) if tcls else dispatch_method(method,recv,hier,midx,late_static_class=cls)
                else: res=dispatch_method(method,recv,hier,midx,late_static_class=cls)
                out.append(_result(rec,res)); continue
            out.append(_result(rec,DispatchSet("unresolved",reason="dynamic_method_name",method=raw,receiver=raw))); continue
        if callee:
            if "::" in callee:
                cc,mm2=callee.rsplit("::",1)
                res=dispatch_method(mm2,cc,hier,midx,late_static_class=cls)
                if res.status=="resolved": out.append(_result(rec,res)); continue
                if callee in sym_fqs: out.append(_result(rec,DispatchSet("resolved",[callee],"exact_symbol",raw,raw))); continue
                if cls:
                    res2=dispatch_method(mm2,"$this",hier,midx,late_static_class=cls)
                    if res2.status=="resolved": out.append(_result(rec,res2)); continue
                out.append(_result(rec,DispatchSet("resolved",[callee],"declared_callee",raw,raw))); continue
            out.append(_result(rec,DispatchSet("resolved",[callee],"declared_callee",raw,raw))); continue
        if raw and re.fullmatch(r"[\\A-Za-z_][\w\\]*", raw):
            out.append(_result(rec,DispatchSet("resolved",[_fq(raw)],"plain_function",raw,raw))); continue
        out.append(_result(rec,DispatchSet("unresolved",reason="unrecognized_call_shape",method=raw,receiver=raw)))
    return out

__all__=["class_hierarchy","DispatchSet","dispatch_method","parse_callable_expr","parse_callable_assignments","callable_at","resolve_callable_value","evaluate_include","build_autoload_map","resolve_class_to_file","resolve_calls"]