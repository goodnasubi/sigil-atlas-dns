#!/usr/bin/env python3
"""sigil-atlas-dns の実プロセスでの通し試験（第 4 段）。

ネイティブにビルドした atlas-dns を起動し、管理 API（別ポート）でゾーン・レコードを作り、DNS（UDP・TCP）が答えること、
認証の否定（未認証 401・権限不足 403・audience 違い 401）、プロセスを強制終了（SIGKILL）して再起動しても同じ応答が返ること（復元）を確かめる。
使い方: e2e_smoke.py <atlas-dns の実行ファイル>
密なゾーンの計測用データの生成: e2e_smoke.py --dense-zone <出力先>
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from zipfile import ZipFile

import base64, hashlib, hmac, http.client, json, os, signal, socket, struct, subprocess, sys, tempfile, time, urllib.error, urllib.request

KEY = b"01234567890123456789012345678901"
OP_ID = b"0123456789012345"
VIEWER_ID = b"abcdefghijklmnop"
IMPORT_LIMIT = 4 * 1024 * 1024
SMOKE_ZONE = "$ORIGIN example.org.\n$TTL 300\n@ 3600 SOA ns1 hostmaster 1 7200 900 1209600 300\n@ NS ns1\nns1 A 192.0.2.53\nwww A 192.0.2.10\n"


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def token(user_id, audience=b"sigil-atlas-dns", issued=None, life=600):
    issued = int(time.time()) if issued is None else issued
    subject = b"u" + user_id.hex().encode()
    payload = struct.pack(">QQ", issued, issued + life) + struct.pack(">H", len(audience)) + audience + struct.pack(">H", len(subject)) + subject
    head = b"sigil1." + b64(payload)
    return (head + b"." + b64(hmac.new(KEY, head, hashlib.sha256).digest())).decode()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def call(port, method, path, tok=None, body=None):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), method=method, data=body.encode() if body is not None else None)
    if tok:
        req.add_header("Authorization", "Bearer " + tok)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def dns_request(name, qtype, edns_size=None):
    labels = b"".join(bytes([len(l)]) + l.encode() for l in name.rstrip(".").split(".")) + b"\0"
    msg = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, int(edns_size is not None))
    msg += labels + struct.pack(">HH", qtype, 1)
    if edns_size is not None:
        msg += struct.pack(">BHHIH", 0, 41, edns_size, 0, 0)
    return msg


def read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            raise EOFError(f"DNS/TCP: {len(data)} of {size} bytes")
        data.extend(chunk)
    return bytes(data)


def tcp_exchange(stream, msg):
    stream.sendall(struct.pack(">H", len(msg)) + msg)
    size, = struct.unpack(">H", read_exact(stream, 2))
    return read_exact(stream, size)


def udp_exchange(port, msg, timeout=5):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
        stream.settimeout(timeout)
        stream.connect(("127.0.0.1", port))
        stream.send(msg)
        return stream.recv(65535)


def dns_query(port, name, qtype=1, tcp=False):
    msg = dns_request(name, qtype)
    if tcp:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as stream:
            data = tcp_exchange(stream, msg)
    else:
        data = udp_exchange(port, msg)
    _, flags, _, answers, _, _ = struct.unpack_from(">6H", data)
    return flags & 15, answers


def import_boundary(atlas, operator, zone):
    path = "/api/v1/zones/size.example.org"
    zone = with_origin(zone, "size.example.org")
    exact = (zone + ";").encode().ljust(IMPORT_LIMIT, b"x")
    expect(len(exact) == IMPORT_LIMIT, "取り込み試験は 4 MiB ちょうど")
    status = chunked_put(atlas, path, operator, chunk(exact))
    expect(status == 201, f"分割転送で復号後 4 MiB を受理（HTTP {status}）")
    zonefile = path + "/zonefile"
    before = call(atlas.admin_port, "GET", zonefile, operator)
    expect(before[0] == 200, "分割転送で保存したゾーンを取得できる")

    # The HTTP parser rejects an oversized Content-Length before reading the body.
    conn = http.client.HTTPConnection("127.0.0.1", atlas.admin_port, timeout=10)
    try:
        conn.request("PUT", path, headers={"Authorization": f"Bearer {operator}", "Content-Length": str(IMPORT_LIMIT + 1)})
        with conn.getresponse() as response:
            expect(response.status == 413 and response.will_close, "Content-Length の 4 MiB ＋ 1 は拒否して接続を閉じる")
    finally:
        conn.close()

    # 拒否を誤って保存に通したとき、保存済みゾーンとの比較で検出できるようにする。
    changed = zone.replace("www A", "alt A", 1)
    expect(changed != zone, "拒否試験のゾーンは保存済みの内容と異なる")
    decoded_prefix = (changed + ";").encode()
    status = chunked_put(atlas, path, operator, chunk(decoded_prefix.ljust(IMPORT_LIMIT, b"x")) + chunk(b"x"))
    expect(status == 413, f"分割転送で復号後 4 MiB ＋ 1 バイトは拒否（HTTP {status}）")
    prefix = chunk(decoded_prefix)
    small_chunk = chunk(b"x")
    end = b"0\r\n\r\n"
    count = (2 * IMPORT_LIMIT - len(prefix) - len(end)) // len(small_chunk) + 1
    encoded = prefix + small_chunk * count
    expect(len(encoded) + len(end) > 2 * IMPORT_LIMIT and len(decoded_prefix) + count <= IMPORT_LIMIT,
           "1 バイトずつの分割は復号後の上限以内で符号化後の上限を超える")
    status = chunked_put(atlas, path, operator, encoded)
    expect(status == 413, f"分割転送で符号化後 8 MiB 超は拒否（HTTP {status}）")
    expect(call(atlas.admin_port, "GET", zonefile, operator) == before, "拒否後も保存済みゾーンは同じ")
    expect(dns_query(atlas.dns_port, "www.size.example.org") == (0, 1), "拒否後も保存済みゾーンに答える")
    expect(call(atlas.admin_port, "PUT", path, operator, exact.decode())[0] == 200, "Content-Length で 4 MiB のゾーンを置き換えられる")


def with_origin(zone, origin):
    replacement = f"$ORIGIN {origin}.\n"
    zone = zone.replace("$ORIGIN example.org.\n", replacement)
    expect(zone.startswith(replacement), f"$ORIGIN を {origin}. に置換")
    return zone


def chunk(data):
    return f"{len(data):X}\r\n".encode() + data + b"\r\n"


def chunked_put(atlas, path, operator, encoded):
    conn = http.client.HTTPConnection("127.0.0.1", atlas.admin_port, timeout=30)
    try:
        conn.request("PUT", path, body=encoded + b"0\r\n\r\n", headers={
            "Authorization": f"Bearer {operator}",
            "Transfer-Encoding": "chunked",
        })
        with conn.getresponse() as response:
            response.read()
            return response.status
    finally:
        conn.close()


def dense_zone():
    base = with_origin(SMOKE_ZONE, "dense.example.org")
    # SOA、NS、A 2 件に、名前の異なる TXT 9,996 件を足す。
    txt_count = 9996
    empty_record_bytes = len('r0000 TXT "" ""\n')
    payload_bytes = IMPORT_LIMIT - len(base.encode()) - txt_count * empty_record_bytes
    width, remainder = divmod(payload_bytes, txt_count)
    records = []
    for i in range(txt_count):
        size = width + (i < remainder)
        records.append(f'r{i:04d} TXT "{"x" * 255}" "{"y" * (size - 255)}"\n')
    dense = (base + "".join(records)).encode()
    expect(len(dense) == IMPORT_LIMIT, "密なゾーンの取り込み試験は 4 MiB ちょうど")
    return dense


def dense_import(atlas, operator):
    # HTTP の CI 上限は既存ゾーンの置き換え PUT（200）に適用し、本文送信を含む。
    # DNS の上限は 1 問い合わせごとに適用する。
    import_seconds = 100
    dns_seconds = 5
    path = "/api/v1/zones/dense.example.org"
    body = dense_zone()
    old_address = socket.inet_aton("192.0.2.20")
    new_address = socket.inet_aton("192.0.2.10")
    previous = with_origin(SMOKE_ZONE, "dense.example.org").replace("192.0.2.10", "192.0.2.20")
    expect(call(atlas.admin_port, "PUT", path, operator, previous)[0] == 201,
           "置き換え対象の既存ゾーンを作成できる")
    sent = Event()
    done = Event()

    def put():
        conn = http.client.HTTPConnection("127.0.0.1", atlas.admin_port, timeout=import_seconds)
        start = time.monotonic()
        try:
            conn.request("PUT", path, body, {
                "Authorization": f"Bearer {operator}",
            })
            sent.set()
            with conn.getresponse() as response:
                payload = response.read()
                return response.status, payload, time.monotonic() - start
        finally:
            conn.close()
            done.set()
            sent.set()

    def probe(protocol, msg):
        if protocol == "UDP":
            return udp_exchange(atlas.dns_port, msg, timeout=dns_seconds)
        with socket.create_connection(("127.0.0.1", atlas.dns_port), timeout=dns_seconds) as stream:
            return tcp_exchange(stream, msg)

    def check_address(name, protocol, reply, addresses):
        # 問い合わせの後に圧縮名の A レコードが 1 件だけあることを確認する。
        question = dns_request(name, 1)
        if (len(reply) != len(question) + 16
                or struct.unpack_from(">6H", reply) != (0x1234, 0x8500, 1, 1, 0, 0)
                or reply[12:len(question)] != question[12:]
                or struct.unpack_from(">HHHIH", reply, len(question)) != (0xc00c, 1, 1, 300, 4)
                or reply[-4:] not in addresses):
            raise SystemExit(f"FAIL: {name} DNS/{protocol} が誤った A 応答を返した")

    probes = (
        ("www.a.example.org", (new_address,)),
        ("www.dense.example.org", (old_address, new_address)),
    )
    # 0.25 秒ごとに 4 件（2 名前 × UDP・TCP）で最大毎秒 16 件。
    # 送信元ごとの RRL（毎秒 20 件）までの余裕は 4 件なので、問い合わせを増やす際は注意する。
    longest = {name: {"UDP": 0.0, "TCP": 0.0} for name, _ in probes}
    old_seen = set()
    rounds = 0
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(put)
        expect(sent.wait(import_seconds), "密なゾーンの PUT 本文を送信できる")
        while not done.is_set():
            for name, addresses in probes:
                msg = dns_request(name, 1)
                for protocol in longest[name]:
                    start = time.monotonic()
                    reply = probe(protocol, msg)
                    elapsed = time.monotonic() - start
                    check_address(name, protocol, reply, addresses)
                    if elapsed > dns_seconds:
                        raise SystemExit(f"FAIL: {name} DNS/{protocol} {elapsed:.3f} 秒 > {dns_seconds} 秒")
                    longest[name][protocol] = max(longest[name][protocol], elapsed)
                    if reply[-4:] == old_address and not done.is_set():
                        old_seen.add(protocol)
            if not done.is_set():
                rounds += 1
            done.wait(0.25)
        status, payload, elapsed = pending.result()
    print(f"密なゾーンの置き換え HTTP PUT（本文送信を含む） {elapsed:.3f} 秒、HTTP {status}、CI 上限 {import_seconds} 秒")
    expect(status == 200, f"密なゾーンの置き換え PUT が 200 を返す（実際は {status}, {elapsed:.3f} 秒）")
    expect(json.loads(payload)["records"] == 10000, "密なゾーンのレコード数は 10,000")
    expect(elapsed <= import_seconds, f"密なゾーンの PUT {elapsed:.3f} 秒 <= {import_seconds} 秒")
    # 最初の問い合わせより前に PUT が完了しないことを前提とする。取り込みの高速化で
    # 並行問い合わせの機会を確保できなくなったら、次の 2 条件を緩める。
    expect(rounds > 0, "PUT 完了前に両ゾーンが UDP・TCP に応答できる")
    expect(old_seen == {"UDP", "TCP"}, "置き換え中は旧ゾーンの A レコードに UDP・TCP で答える")
    for name, times in longest.items():
        print(f"密なゾーンの取り込み中の DNS（{rounds} 周） {name} 最大 UDP {times['UDP']:.3f} 秒、TCP {times['TCP']:.3f} 秒")
    name = "www.dense.example.org"
    msg = dns_request(name, 1)
    for protocol in ("UDP", "TCP"):
        check_address(name, protocol, probe(protocol, msg), (new_address,))
    print("ok: PUT 完了後は新ゾーンの A レコードに UDP・TCP で答える")
    expect(dns_query(atlas.dns_port, "r9995.dense.example.org", qtype=16, tcp=True) == (0, 1),
           "取り込んだゾーンの末尾の TXT に答える")


def response_boundaries(atlas, operator, zone):
    # 12 bytes for the compressed answer's owner pointer and fixed RR fields.
    # The request has the same question and OPT lengths as the full response.
    fixtures = [(512, None), (512, 511), (900, 900), (1232, 4096), (65535, None)]
    for i, (limit, edns) in enumerate(fixtures):
        for extra in (0, 1):
            owner = f"edge{i}{extra}"
            msg = dns_request(f"{owner}.example.org", 16, edns)
            size = limit + extra - len(msg) - 12
            full, tail = divmod(size, 256)
            strings = ['"' + 'x' * 255 + '"'] * full
            if tail:
                strings.append('"' + 'x' * (tail - 1) + '"')
            zone += f"{owner} TXT " + " ".join(strings) + "\n"
    status, _ = call(atlas.admin_port, "PUT", "/api/v1/zones/example.org", operator, zone)
    expect(status == 201, "応答サイズ試験用のゾーンを作成できる")

    for i, (limit, edns) in enumerate(fixtures[:-1]):
        for extra in (0, 1):
            msg = dns_request(f"edge{i}{extra}.example.org", 16, edns)
            data = udp_exchange(atlas.dns_port, msg)
            ident, flags, qd, an, ns, ar = struct.unpack_from(">6H", data)
            expect(
                (ident, flags, qd, an, ns, ar)
                == (0x1234, 0x8500 | (0x0200 if extra else 0), 1, 1 - extra, 0, int(edns is not None))
                and len(data) == (len(msg) if extra else limit),
                f"UDP 応答 {limit + extra} バイト（EDNS0 {edns}）",
            )
            # TCP で切り詰め前のサイズを確かめ、上限 + 1 の入力を検証する。
            if extra:
                with socket.create_connection(("127.0.0.1", atlas.dns_port), timeout=5) as stream:
                    full = tcp_exchange(stream, msg)
                expect(len(full) == limit + 1, "TCP で完全な UDP 上限超過の応答を取得")

    oversized = dns_request("edge41.example.org", 16)
    cut = udp_exchange(atlas.dns_port, oversized)
    expect(
        len(cut) == len(oversized) and struct.unpack_from(">6H", cut) == (0x1234, 0x8700, 1, 0, 0, 0),
        "65,536 バイトになる応答も UDP では TC",
    )

    with socket.create_connection(("127.0.0.1", atlas.dns_port), timeout=5) as stream:
        exact = tcp_exchange(stream, dns_request("edge40.example.org", 16))
        expect(
            len(exact) == 65535 and struct.unpack_from(">6H", exact) == (0x1234, 0x8500, 1, 1, 0, 0),
            "TCP 65,535 バイトは完全に返る",
        )
        over = tcp_exchange(stream, dns_request("edge41.example.org", 16))
        expect(
            len(over) == 12 and struct.unpack(">6H", over) == (0x1234, 0x8102, 0, 0, 0, 0),
            "TCP 65,536 バイトになる応答は SERVFAIL",
        )
        alive = tcp_exchange(stream, dns_request("www.example.org", 1))
        expect(
            struct.unpack_from(">6H", alive) == (0x1234, 0x8500, 1, 1, 0, 0),
            "TCP の上限超過後も同じ接続で正常に答える",
        )


class Atlas:
    def __init__(self, exe, db, dns_port, admin_port):
        self.exe, self.db, self.dns_port, self.admin_port = exe, db, dns_port, admin_port
        self.proc = None

    def start(self):
        env = dict(os.environ, ATLAS_BEARER_KEY_HEX=KEY.hex(), ATLAS_DNS_PORT=str(self.dns_port), ATLAS_ADMIN_PORT=str(self.admin_port), ATLAS_ARGUS_PORT=str(free_port()))
        self.proc = subprocess.Popen([self.exe, "[%s,--role,u%s,operator,--role,u%s,viewer]" % (self.db, OP_ID.hex(), VIEWER_ID.hex())], env=env)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.admin_port), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.1)
        raise SystemExit("管理 API が起動しなかった")

    def kill(self):
        self.proc.send_signal(signal.SIGKILL)
        self.proc.wait()


def expect(cond, what):
    if not cond:
        raise SystemExit("FAIL: " + what)
    print("ok:", what)


def legacy_db_restore(exe):
    # PR #14 のベース 03acfb5c の atlas-dns が生成した DB を、そのまま新版で開く。
    fixture = Path(__file__).resolve().parent / "fixtures" / "legacy-db.zip"
    with tempfile.TemporaryDirectory() as db:
        with ZipFile(fixture) as archive:
            archive.extractall(db)
        atlas = Atlas(exe, db, free_port(), free_port())
        path = "/api/v1/zones/example.org"
        op = token(OP_ID)
        try:
            atlas.start()
            status, body = call(atlas.admin_port, "GET", path, op)
            zone = json.loads(body)
            expect(status == 200 and zone["default_ttl"] == 600 and zone["records"] == 5,
                   "旧版 DB のゾーン・既定 TTL・レコード数を復元")
            status, body = call(atlas.admin_port, "GET", path + "/records", op)
            records = json.loads(body)["records"]
            expect(status == 200 and [record["id"] for record in records] == [1, 2, 3, 4, 5],
                   "旧版 DB のレコード ID と順序を維持")
            expect(records[3] == {"id": 4, "name": "www.example.org.", "type": "A",
                                  "ttl": 300, "value": "192.0.2.10"},
                   "旧版 DB の個別行の名前・TTL・A の値を復元")
            strings = [ch * 255 for ch in "abcdefghijkl"]
            expect(records[4] == {"id": 5, "name": "large.example.org.", "type": "TXT", "ttl": 900,
                                  "value": " ".join(f'"{part}"' for part in strings)},
                   "旧版 DB の複数の RDATA 断片を結合して TXT を復元")
            msg = dns_request("www.example.org", 1)
            reply = udp_exchange(atlas.dns_port, msg)
            expect(struct.unpack_from(">6H", reply) == (0x1234, 0x8500, 1, 1, 0, 0)
                   and reply[-4:] == socket.inet_aton("192.0.2.10"), "旧版 DB の A を DNS/UDP で応答")
            msg = dns_request("large.example.org", 16)
            with socket.create_connection(("127.0.0.1", atlas.dns_port), timeout=5) as stream:
                reply = tcp_exchange(stream, msg)
            wire = b"".join(b"\xff" + part.encode() for part in strings)
            expect(struct.unpack_from(">6H", reply) == (0x1234, 0x8500, 1, 1, 0, 0)
                   and reply.endswith(wire), "旧版 DB の TXT 全体を DNS/TCP で応答")

            # 復元後に旧版の個別行（ID 1〜3）を残したまま、レコードの更新と削除を行い、再起動後も読めることを確かめる。
            replacement = json.dumps({"name": "www", "type": "A", "ttl": 300, "value": "192.0.2.99"})
            status, _ = call(atlas.admin_port, "PUT", path + "/records/4", op, replacement)
            expect(status == 200, "旧版 DB の復元後にレコードを同じ ID で更新できる")
            status, _ = call(atlas.admin_port, "DELETE", path + "/records/5", op)
            expect(status == 200, "旧版 DB の復元後に複数断片のレコードを削除できる")

            atlas.kill()
            atlas.start()

            status, body = call(atlas.admin_port, "GET", path, op)
            zone = json.loads(body)
            expect(status == 200 and zone["default_ttl"] == 600 and zone["records"] == 4,
                   "旧版 DB への更新・削除と再起動後もゾーン・既定 TTL・レコード数を復元")
            status, body = call(atlas.admin_port, "GET", path + "/records", op)
            records = json.loads(body)["records"]
            expect(status == 200 and [record["id"] for record in records] == [1, 2, 3, 4],
                   "旧版 DB への更新・削除と再起動後も残存レコードの ID と順序を維持")
            expect(records[2] == {"id": 3, "name": "ns1.example.org.", "type": "A",
                                  "ttl": 300, "value": "192.0.2.53"},
                   "再起動後も旧版の未編集行（ns1）を読める")
            expect(records[3] == {"id": 4, "name": "www.example.org.", "type": "A",
                                  "ttl": 300, "value": "192.0.2.99"},
                   "再起動後も新版で更新した行（www）を読める")
            expect(call(atlas.admin_port, "GET", path + "/records/5", op)[0] == 404,
                   "再起動後も削除したレコード（ID 5）は 404")

            reply = udp_exchange(atlas.dns_port, dns_request("ns1.example.org", 1))
            expect(struct.unpack_from(">6H", reply) == (0x1234, 0x8500, 1, 1, 0, 0)
                   and reply[-4:] == socket.inet_aton("192.0.2.53"),
                   "再起動後も旧版の未編集行（ns1）を DNS/UDP で応答")
            reply = udp_exchange(atlas.dns_port, dns_request("www.example.org", 1))
            expect(struct.unpack_from(">6H", reply) == (0x1234, 0x8500, 1, 1, 0, 0)
                   and reply[-4:] == socket.inet_aton("192.0.2.99"),
                   "再起動後も新版で更新した行（www）を DNS/UDP で応答")
            expect(dns_query(atlas.dns_port, "large.example.org", qtype=16) == (3, 0),
                   "再起動後も削除したレコード（large）は NXDOMAIN")
        finally:
            atlas.kill()


def main():
    exe = os.path.abspath(sys.argv[1])
    legacy_db_restore(exe)
    with tempfile.TemporaryDirectory() as db:
        a = Atlas(exe, os.path.join(db, "data"), free_port(), free_port())
        a.start()
        op, viewer = token(OP_ID), token(VIEWER_ID)
        expect(a.dns_port != a.admin_port, "DNS と管理 API のポートが別")
        expect(call(a.admin_port, "GET", "/api/v1/status")[0] == 401, "未認証は 401")
        expect(call(a.admin_port, "GET", "/api/v1/status", token(OP_ID, b"sigil-orchestra"))[0] == 401, "audience 違いは 401")
        expect(call(a.admin_port, "GET", "/api/v1/status", viewer)[0] == 200, "Viewer の照会は 200")
        zone = SMOKE_ZONE
        expect(call(a.admin_port, "PUT", "/api/v1/zones/example.org", viewer, zone)[0] == 403, "Viewer の変更は 403")
        expect(dns_query(a.dns_port, "www.example.org")[0] == 5, "ゾーン作成前は REFUSED")
        expect(call(a.admin_port, "PUT", "/api/v1/zones/example.org", op, zone)[0] == 201, "Operator がゾーンを作れる")
        expect(dns_query(a.dns_port, "www.example.org") == (0, 1), "UDP で答える")
        expect(dns_query(a.dns_port, "www.example.org", tcp=True) == (0, 1), "TCP で答える")
        imported = "/api/v1/zones/example.org/records/4"
        code, body = call(a.admin_port, "GET", imported, op)
        expect(code == 200 and json.loads(body)["value"] == "192.0.2.10", "取り込んだレコードを ID で読める")
        replacement = json.dumps({"name": "www", "type": "A", "value": "192.0.2.11"})
        expect(call(a.admin_port, "PUT", imported, op, replacement)[0] == 200, "取り込んだレコードを同じ ID で更新できる")
        code, body = call(a.admin_port, "GET", imported, op)
        expect(code == 200 and json.loads(body)["value"] == "192.0.2.11", "更新したレコードを同じ ID で読める")
        expect(dns_query(a.dns_port, "ns1.example.org") == (0, 1), "更新後も同じ行にあった隣のレコードに答える")
        st, _ = call(a.admin_port, "POST", "/api/v1/zones/example.org/records", op, json.dumps({"name": "api", "type": "A", "ttl": 120, "value": "192.0.2.77"}))
        expect(st == 201, "レコードを足せる")
        expect(dns_query(a.dns_port, "api.example.org") == (0, 1), "足したレコードに答える")
        _, before = call(a.admin_port, "GET", "/api/v1/zones/example.org/zonefile", viewer)
        a.kill()
        a.start()
        expect(dns_query(a.dns_port, "api.example.org") == (0, 1), "強制終了のあと、再起動で復元して答える")
        _, after = call(a.admin_port, "GET", "/api/v1/zones/example.org/zonefile", viewer)
        expect(before == after, "再起動の前後でゾーンファイルが同じ")
        # DNS のポートが使用中なら、起動に失敗して、管理 API だけが生きた状態で居座らずに終わる。
        # Sigil の main の戻り値は標準出力に出るだけで、プロセスの終了状態にはならないため、終わったことと、出力が非ゼロの値であることを確かめる。
        dup = Atlas(exe, os.path.join(db, "data2"), a.dns_port, free_port())
        env = dict(os.environ, ATLAS_BEARER_KEY_HEX=KEY.hex(), ATLAS_DNS_PORT=str(dup.dns_port), ATLAS_ADMIN_PORT=str(dup.admin_port), ATLAS_ARGUS_PORT=str(free_port()))
        p2 = subprocess.Popen([exe, "[%s,--role,u%s,operator]" % (dup.db, OP_ID.hex())], env=env, stdout=subprocess.PIPE)
        try:
            out, _ = p2.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            p2.kill()
            a.kill()
            raise SystemExit("FAIL: DNS のポートが使用中でも終了しなかった")
        code = out.decode().strip().splitlines()[-1] if out.strip() else ""
        expect(code.isdigit() and int(code) != 0, "DNS のポートが使用中なら、起動に失敗して終わる（出力 %s）" % code)
        try:
            socket.create_connection(("127.0.0.1", dup.admin_port), timeout=0.5).close()
            alive = True
        except OSError:
            alive = False
        expect(not alive, "起動に失敗したプロセスの管理 API は待ち受けていない")
        a.kill()
        boundary = Atlas(exe, os.path.join(db, "boundary"), free_port(), free_port())
        try:
            boundary.start()
            import_boundary(boundary, op, zone)
            response_boundaries(boundary, op, zone)
        finally:
            boundary.kill()
        dense = Atlas(exe, os.path.join(db, "dense"), free_port(), free_port())
        try:
            dense.start()
            existing = with_origin(zone, "a.example.org")
            expect(call(dense.admin_port, "PUT", "/api/v1/zones/a.example.org", op, existing)[0] == 201,
                   "並行 DNS 確認用の既存ゾーンを作成できる")
            dense_import(dense, op)
        finally:
            dense.kill()
    print("ALL OK")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--dense-zone":
        Path(sys.argv[2]).write_bytes(dense_zone())
    else:
        main()
