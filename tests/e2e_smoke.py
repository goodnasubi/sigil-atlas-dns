#!/usr/bin/env python3
"""sigil-atlas-dns の実プロセスでの通し試験（第 4 段）。

ネイティブにビルドした atlas-dns を起動し、管理 API（別ポート）でゾーン・レコードを作り、DNS（UDP・TCP）が答えること、
認証の否定（未認証 401・権限不足 403・audience 違い 401）、プロセスを強制終了（SIGKILL）して再起動しても同じ応答が返ること（復元）を確かめる。
使い方: e2e_smoke.py <atlas-dns の実行ファイル>
"""
import base64, hashlib, hmac, json, os, signal, socket, struct, subprocess, sys, tempfile, time, urllib.error, urllib.request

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


def dns_query(port, name, qtype=1, tcp=False):
    labels = b"".join(bytes([len(l)]) + l.encode() for l in name.rstrip(".").split(".")) + b"\0"
    msg = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + labels + struct.pack(">HH", qtype, 1)
    if tcp:
        s = socket.create_connection(("127.0.0.1", port), timeout=5)
        s.sendall(struct.pack(">H", len(msg)) + msg)
        n = struct.unpack(">H", s.recv(2))[0]
        data = b""
        while len(data) < n:
            data += s.recv(n - len(data))
        s.close()
    else:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(5)
        s.sendto(msg, ("127.0.0.1", port))
        data, _ = s.recvfrom(4096)
        s.close()
    flags = struct.unpack(">H", data[2:4])[0]
    return flags & 15, struct.unpack(">H", data[6:8])[0]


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
    print("ALL OK")


main()
