#!/usr/bin/env python3
"""sigil-atlas-dns の実プロセスでの通し試験（第 4 段）。

ネイティブにビルドした atlas-dns を起動し、管理 API（別ポート）でゾーン・レコードを作り、DNS（UDP・TCP）が答えること、
認証の否定（未認証 401・権限不足 403・audience 違い 401）、プロセスを強制終了（SIGKILL）して再起動しても同じ応答が返ること（復元）を確かめる。
使い方: e2e_smoke.py <atlas-dns の実行ファイル>
"""
import base64, hashlib, hmac, http.client, json, os, signal, socket, struct, subprocess, sys, tempfile, time, urllib.error, urllib.request

KEY = b"01234567890123456789012345678901"
OP_ID = b"0123456789012345"
VIEWER_ID = b"abcdefghijklmnop"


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


def udp_exchange(port, msg):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream:
        stream.settimeout(5)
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
    zone = zone.replace("$ORIGIN example.org.", "$ORIGIN size.example.org.") + ";"
    limit = 4 * 1024 * 1024
    exact = zone.ljust(limit, "x")
    expect(len(exact.encode()) == limit, "取り込み試験は 4 MiB ちょうど")
    expect(call(atlas.admin_port, "PUT", path, operator, exact)[0] == 201, "4 MiB のゾーンを受理")
    # The HTTP parser rejects an oversized Content-Length before reading the body.
    conn = http.client.HTTPConnection("127.0.0.1", atlas.admin_port, timeout=10)
    try:
        conn.request("PUT", path, headers={"Authorization": f"Bearer {operator}", "Content-Length": str(limit + 1)})
        expect(conn.getresponse().status == 413, "4 MiB ＋ 1 バイトは拒否")
    finally:
        conn.close()
    expect(dns_query(atlas.dns_port, "www.size.example.org") == (0, 1), "拒否後も保存済みゾーンに答える")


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


def main():
    exe = os.path.abspath(sys.argv[1])
    with tempfile.TemporaryDirectory() as db:
        a = Atlas(exe, os.path.join(db, "data"), free_port(), free_port())
        a.start()
        op, viewer = token(OP_ID), token(VIEWER_ID)
        expect(a.dns_port != a.admin_port, "DNS と管理 API のポートが別")
        expect(call(a.admin_port, "GET", "/api/v1/status")[0] == 401, "未認証は 401")
        expect(call(a.admin_port, "GET", "/api/v1/status", token(OP_ID, b"sigil-orchestra"))[0] == 401, "audience 違いは 401")
        expect(call(a.admin_port, "GET", "/api/v1/status", viewer)[0] == 200, "Viewer の照会は 200")
        zone = "$ORIGIN example.org.\n$TTL 300\n@ 3600 SOA ns1 hostmaster 1 7200 900 1209600 300\n@ NS ns1\nns1 A 192.0.2.53\nwww A 192.0.2.10\n"
        expect(call(a.admin_port, "PUT", "/api/v1/zones/example.org", viewer, zone)[0] == 403, "Viewer の変更は 403")
        expect(dns_query(a.dns_port, "www.example.org")[0] == 5, "ゾーン作成前は REFUSED")
        expect(call(a.admin_port, "PUT", "/api/v1/zones/example.org", op, zone)[0] == 201, "Operator がゾーンを作れる")
        expect(dns_query(a.dns_port, "www.example.org") == (0, 1), "UDP で答える")
        expect(dns_query(a.dns_port, "www.example.org", tcp=True) == (0, 1), "TCP で答える")
        st, body = call(a.admin_port, "POST", "/api/v1/zones/example.org/records", op, json.dumps({"name": "api", "type": "A", "ttl": 120, "value": "192.0.2.77"}))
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
    print("ALL OK")


main()
