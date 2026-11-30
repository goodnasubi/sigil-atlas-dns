"""ファジングの変異入力のダイジェストを、Sigil と独立に Python で再現する（scripts/check.sh が照合する）。

sigil/dnstest/fuzz.sigil と同じ線形合同法・変異・SHA-256 の枠組みを再実装し、
sigil/dnstest/vectors.sigil の 16 進文字列から変異の元を読む。標準ライブラリだけで動く。
出力: 1 行目に 128 件のダイジェスト、2 行目に 10,000 件のダイジェスト。
"""
import hashlib
import os
import re
import struct

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = open(os.path.join(ROOT, 'sigil/dnstest/vectors.sigil')).read()
def vec(name):
    m = re.search(r'pub fn %s\(\) -> Bytes.*?hex\(&"([0-9a-f]*)"\)' % name, src, re.S)
    return bytes.fromhex(m.group(1))
corpus = [vec(n) for n in ["u_a","u_caa","u_multi","u_opaque","c_multi","c_soa","c_srv","c_txt","c_edns_only"]]
M = 2**31
def nxt(s): return (s*1103515245+12345) % M
def pick(s,n): return (s//65536) % n
def sl(b,a,e):
    if a<0 or e<a or e>len(b): return b""
    return b[a:e]
def setb(b,i,v):
    b=bytearray(b)
    if 0<=i<len(b): b[i]=v
    return bytes(b)
def mutate_once(b, seed):
    n=len(b)
    if n==0: return b, nxt(seed)
    s1=nxt(seed); op=pick(s1,8); s2=nxt(s1); pos=pick(s2,n); s3=nxt(s2); val=pick(s3,256); s4=nxt(s3)
    out=b
    if op==0: out=setb(out,pos,val)
    if op==1: out=sl(out,0,pos)
    if op==2: out=sl(out,0,pos)+bytes([val])+sl(out,pos,n)
    if op==3: out=sl(out,0,pos)+sl(out,pos+1,n)
    if op==4:
        out=setb(out,pos,192+val%64); out=setb(out,pos+1,pick(s4,256))
    if op==5: out=setb(out,pos,(val%2)*255)
    if op==6:
        out=setb(out,pos,255); out=setb(out,pos+1,255)
    if op==7:
        end=pos+1+pick(s4,24); part=sl(out,pos,end); head=sl(out,0,end); tail=sl(out,end,n)
        out=head+part+tail
    return out, s4
def make_input(seed):
    s1=nxt(seed); base=corpus[pick(s1,9)]; s2=nxt(s1); times=1+pick(s2,3); cur=base; st=nxt(s2)
    for _ in range(times):
        cur, st = mutate_once(cur, st)
    return cur, st
def digest(count):
    h=hashlib.sha256(); sd=7291
    for _ in range(count):
        inp, sd = make_input(sd)
        h.update(struct.pack(">I",len(inp))+inp)
    return int.from_bytes(h.digest()[:7],"big")
print(digest(128)); print(digest(10000))
