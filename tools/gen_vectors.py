#!/usr/bin/env python3
"""DNS メッセージの試験ベクトルを、独立した実装（dnspython）で作り、Sigil の試験モジュールに書き出す。

使い方（dnspython が要る。CI では実行しない。生成物 sigil/dnstest/vectors.sigil をコミットしている）:
    python3 -m venv /tmp/v && /tmp/v/bin/pip install dnspython==2.9.2
    /tmp/v/bin/python tools/gen_vectors.py > sigil/dnstest/vectors.sigil
    sigil fmt sigil/dnstest/vectors.sigil

各ケースについて、次の 3 つを作る。
  model_<名前>()   Sigil で組み立てるメッセージ（符号化の試験の入力）。
  u_<名前>()       名前を圧縮しない参照のワイヤー形式の 16 進文字列（ヘッダー・質問・各レコードを個別に dnspython で符号化して並べたもの）。
  c_<名前>()       dnspython が圧縮して符号化したワイヤー形式の 16 進文字列。
"""
import struct
import sys

import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

IN = dns.rdataclass.IN
ID = 0x1234
FLAGS = 0x8180  # QR RD RA


def n(text):
    return dns.name.from_text(text)


def rd(rtype, text):
    return dns.rdata.from_text(IN, rtype, text)


def generic(rtype_num, data):
    return dns.rdata.from_wire(IN, rtype_num, data, 0, len(data))


# 1 件 = (名前, 質問の種別, 回答 [(所有者, TTL, rdata)], 権限, 追加, EDNS または None)
# EDNS = (udp サイズ, 拡張 rcode, 版, フラグ, [(コード, 値)])
CASES = {
    "a": ("www.example.com.", 1, [("www.example.com.", 300, rd("A", "192.0.2.1"))], [], [], None),
    "aaaa": ("www.example.com.", 28, [("www.example.com.", 300, rd("AAAA", "2001:db8::1"))], [], [], None),
    "ns": ("example.com.", 2, [("example.com.", 86400, rd("NS", "ns1.example.com."))], [], [], None),
    "cname": ("www.example.com.", 5, [("www.example.com.", 60, rd("CNAME", "web.example.net."))], [], [], None),
    "soa": (
        "example.com.", 6,
        [("example.com.", 3600, rd("SOA", "ns1.example.com. hostmaster.example.com. 2026120101 7200 900 1209600 300"))],
        [], [], None,
    ),
    "mx": ("example.com.", 15, [("example.com.", 300, rd("MX", "10 mail.example.com."))], [], [], None),
    "txt": (
        "example.com.", 16,
        [("example.com.", 300, rd("TXT", '"v=spf1 -all" "" "' + "x" * 255 + '"'))],
        [], [], None,
    ),
    "srv": (
        "_sip._tcp.example.com.", 33,
        [("_sip._tcp.example.com.", 300, rd("SRV", "10 60 5060 sip.example.com."))], [], [], None,
    ),
    "caa": ("example.com.", 257, [("example.com.", 300, rd("CAA", '0 issue "ca.example"'))], [], [], None),
    "opaque": (
        "example.com.", 65280,
        [("example.com.", 7, generic(65280, bytes([1, 2, 3, 0, 255])))], [], [], None,
    ),
    "opaque_empty": ("example.com.", 65281, [("example.com.", 0, generic(65281, b""))], [], [], None),
    "multi": (
        "www.example.com.", 1,
        [
            ("www.example.com.", 300, rd("CNAME", "web.example.com.")),
            ("web.example.com.", 300, rd("A", "192.0.2.10")),
            ("web.example.com.", 300, rd("A", "192.0.2.11")),
        ],
        [("example.com.", 86400, rd("NS", "ns1.example.com."))],
        [("ns1.example.com.", 86400, rd("A", "192.0.2.53")), ("ns1.example.com.", 86400, rd("AAAA", "2001:db8::53"))],
        (1232, 0, 0, 0x8000, [(10, bytes(range(8)))]),
    ),
    "edns_only": ("example.com.", 1, [], [], [], (4096, 1, 0, 0, [])),
}


def sigil_name(text):
    s = text[:-1] if text.endswith(".") and text != "." else text
    return s


def rdata_expr(rdata):
    t = rdata.rdtype
    if t == dns.rdatatype.A:
        v = struct.unpack(">I", rdata.to_wire())[0]
        return f"RData.A({v})", None
    if t == dns.rdatatype.AAAA:
        return f'RData.Aaaa(hex(&"{rdata.to_wire().hex()}"))', None
    if t == dns.rdatatype.NS:
        return f'RData.Ns(name(&"{sigil_name(rdata.target.to_text())}"))', None
    if t == dns.rdatatype.CNAME:
        return f'RData.Cname(name(&"{sigil_name(rdata.target.to_text())}"))', None
    if t == dns.rdatatype.SOA:
        return (
            f'RData.Soa(name(&"{sigil_name(rdata.mname.to_text())}"), name(&"{sigil_name(rdata.rname.to_text())}"), '
            f"{rdata.serial}, {rdata.refresh}, {rdata.retry}, {rdata.expire}, {rdata.minimum})",
            None,
        )
    if t == dns.rdatatype.MX:
        return f'RData.Mx({rdata.preference}, name(&"{sigil_name(rdata.exchange.to_text())}"))', None
    if t == dns.rdatatype.TXT:
        pre = ["  let mut strings = List.new();"]
        for s in rdata.strings:
            pre.append(f'  strings.push(hex(&"{s.hex()}"));')
        return "RData.Txt(strings)", pre
    if t == dns.rdatatype.SRV:
        return (
            f"RData.Srv({rdata.priority}, {rdata.weight}, {rdata.port}, "
            f'name(&"{sigil_name(rdata.target.to_text())}"))',
            None,
        )
    if t == 257:
        return f'RData.Caa({rdata.flags}, hex(&"{rdata.tag.hex()}"), hex(&"{rdata.value.hex()}"))', None
    return f'RData.Opaque({int(t)}, hex(&"{rdata.to_wire().hex()}"))', None


def emit_record(fname, owner, ttl, rdata):
    expr, pre = rdata_expr(rdata)
    out = [
        f"fn {fname}() -> Record",
        f'  intent "試験ベクトルのレコード"',
        "  requires none",
        "  ensures none",
        "  effects none",
        "{",
    ]
    if pre:
        out += pre
    out.append(f'  return new_record(name(&"{sigil_name(owner)}"), 1, {ttl}, {expr});')
    out.append("}")
    out.append("")
    return out


def wire_uncompressed(qname, qtype, an, ns, ar, edns):
    body = b""
    body += n(qname).to_wire() + struct.pack(">HH", qtype, 1)
    for sec in (an, ns, ar):
        for owner, ttl, r in sec:
            data = r.to_wire()
            body += n(owner).to_wire() + struct.pack(">HHIH", int(r.rdtype), 1, ttl, len(data)) + data
    arcount = len(ar)
    if edns is not None:
        udp, ext, ver, fl, opts = edns
        data = b"".join(struct.pack(">HH", c, len(v)) + v for c, v in opts)
        body += b"\x00" + struct.pack(">HHIH", 41, udp, (ext << 24) | (ver << 16) | fl, len(data)) + data
        arcount += 1
    head = struct.pack(">HHHHHH", ID, FLAGS, 1, len(an), len(ns), arcount)
    return head + body


def wire_compressed(qname, qtype, an, ns, ar, edns):
    m = dns.message.Message(id=ID)
    m.flags = FLAGS
    m.question = [dns.rrset.RRset(n(qname), IN, qtype)]
    for sec, dest in ((an, m.answer), (ns, m.authority), (ar, m.additional)):
        for owner, ttl, r in sec:
            rr = dns.rrset.RRset(n(owner), IN, r.rdtype)
            rr.ttl = ttl
            rr.add(r)
            dest.append(rr)
    if edns is not None:
        udp, ext, ver, fl, opts = edns
        m.use_edns(edns=ver, ednsflags=(ext << 24) | fl, payload=udp,
                   options=[dns.edns.GenericOption(c, v) for c, v in opts])
    return m.to_wire()


def main():
    out = []
    out.append("// 試験ベクトル。tools/gen_vectors.py が dnspython で生成した（手で編集しない）。")
    out.append("")
    out.append("module dnstest.vectors")
    out.append("  targets server")
    out.append("  trust none")
    out.append("")
    out.append("use dns.types.Message;")
    out.append("use dns.types.RData;")
    out.append("use dns.types.Record;")
    out.append("use dns.types.new_edns;")
    out.append("use dns.types.new_header;")
    out.append("use dns.types.new_message;")
    out.append("use dns.types.new_question;")
    out.append("use dns.types.new_record;")
    out.append("use dnstest.support.hex;")
    out.append("use dnstest.support.name;")
    out.append("")
    names = []
    for key, (qname, qtype, an, ns, ar, edns) in CASES.items():
        names.append(key)
        recs = {"an": [], "ns": [], "ar": []}
        for sec_key, sec in (("an", an), ("ns", ns), ("ar", ar)):
            for i, (owner, ttl, r) in enumerate(sec):
                fname = f"rec_{key}_{sec_key}{i}"
                out += emit_record(fname, owner, ttl, r)
                recs[sec_key].append(fname)
        out += [
            f"pub fn model_{key}() -> Message",
            '  intent "試験ベクトルのメッセージ"',
            "  requires none",
            "  ensures none",
            "  effects none",
            "{",
            "  let mut qs = List.new();",
            f'  qs.push(new_question(name(&"{sigil_name(qname)}"), {qtype}, 1));',
        ]
        for sec_key, var in (("an", "an"), ("ns", "ns"), ("ar", "ar")):
            out.append(f"  let mut {var} = List.new();")
            for f in recs[sec_key]:
                out.append(f"  {var}.push({f}());")
        if edns is None:
            e = "None"
        else:
            udp, ext, ver, fl, opts = edns
            data = b"".join(struct.pack(">HH", c, len(v)) + v for c, v in opts)
            e = f'Some(new_edns({udp}, {ext}, {ver}, {fl}, hex(&"{data.hex()}")))'
        out.append(f"  return new_message(new_header({ID}, {FLAGS}), qs, an, ns, ar, {e});")
        out += ["}", ""]
        u = wire_uncompressed(qname, qtype, an, ns, ar, edns)
        c = wire_compressed(qname, qtype, an, ns, ar, edns)
        for tag, data in (("u", u), ("c", c)):
            out += [
                f"pub fn {tag}_{key}() -> Bytes",
                '  intent "試験ベクトルのワイヤー形式"',
                "  requires none",
                "  ensures none",
                "  effects none",
                "{",
                f'  return hex(&"{data.hex()}");',
                "}",
                "",
            ]
    out += [
        "pub fn case_count() -> Int",
        '  intent "ベクトルの件数"',
        "  requires none",
        "  ensures none",
        "  effects none",
        "{",
        f"  return {len(names)};",
        "}",
        "",
    ]
    sys.stdout.write("\n".join(out))


if __name__ == "__main__":
    main()
