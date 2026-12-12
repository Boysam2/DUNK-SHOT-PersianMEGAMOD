#!/usr/bin/env python3
"""Apply authorized Persian PNG replacements to an APK; output is unsigned."""
from __future__ import annotations
import argparse, hashlib, sys, zipfile
from pathlib import Path

SIG_SUFFIXES = (".SF", ".RSA", ".DSA", ".EC")
def is_signature(name: str) -> bool:
    u=name.upper()
    if u=="META-INF/MANIFEST.MF": return True
    if not u.startswith("META-INF/"): return False
    leaf=u.rsplit("/",1)[-1]
    return leaf.endswith(SIG_SUFFIXES) or leaf.startswith("SIG-")

def sha256(path: Path) -> str:
    h=hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""): h.update(chunk)
    return h.hexdigest()

def main() -> int:
    p=argparse.ArgumentParser()
    p.add_argument("--input",required=True)
    p.add_argument("--output",required=True)
    p.add_argument("--assets",required=True)
    a=p.parse_args()
    src=Path(a.input).resolve(); dst=Path(a.output).resolve(); root=Path(a.assets).resolve()
    if not src.is_file() or src==dst or not root.is_dir():
        print("ERROR: invalid input/output/assets path",file=sys.stderr); return 2
    repl={"assets/"+x.relative_to(root).as_posix():x for x in root.rglob("*.png")}
    if not repl: print("ERROR: no PNG assets found",file=sys.stderr); return 2
    tmp=dst.with_suffix(dst.suffix+".tmp"); used=set()
    try:
        with zipfile.ZipFile(src) as zin:
            bad=zin.testzip()
            if bad: raise ValueError("input CRC error: "+bad)
            missing=set(repl)-set(zin.namelist())
            if missing: raise ValueError("APK is missing replacement paths: "+", ".join(sorted(missing)[:10]))
            with zipfile.ZipFile(tmp,"w",allowZip64=True) as zout:
                for info in zin.infolist():
                    if is_signature(info.filename): continue
                    data=repl[info.filename].read_bytes() if info.filename in repl else zin.read(info.filename)
                    if info.filename in repl: used.add(info.filename)
                    zout.writestr(info,data)
        if used!=set(repl): raise ValueError("not all replacement files were applied")
        with zipfile.ZipFile(tmp) as z:
            bad=z.testzip()
            if bad: raise ValueError("output CRC error: "+bad)
            for name,path in repl.items():
                if z.read(name)!=path.read_bytes(): raise ValueError("verification mismatch: "+name)
        tmp.replace(dst)
        print(f"PASS: {len(used)} PNG replacements; output unsigned")
        print("SHA256:",sha256(dst))
        return 0
    except Exception as e:
        tmp.unlink(missing_ok=True); print("ERROR:",e,file=sys.stderr); return 1
if __name__=="__main__": raise SystemExit(main())
