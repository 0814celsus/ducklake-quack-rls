#!/usr/bin/env python3
"""Runs nginx/ducklake-quack.conf (ports, names and paths replaced) as an unprivileged nginx in front of a quack
server with an ENCRYPTED DuckLake, and checks it. Records the raw bytes on the wire, with and without TLS.

usage: test_tls.py WORKDIR (made by build.sh)
"""
import http.client, os, re, socket, sqlite3, ssl, subprocess, sys, threading, time
import testidp
from testidp import IdP, Key, b64, openssl, token

W, HERE = os.path.abspath(sys.argv[1]), os.path.dirname(os.path.abspath(__file__))
NAME, QUACK, TLS, WIRE, WIRE_PLAIN = "db-02.strigo.lab", 19911, 19444, 19445, 19446  # NAME: 127.0.1.1 in /etc/hosts
N = f"{W}/nginx"
os.makedirs(f"{N}/logs", exist_ok=True)
failures = count = 0


def check(name, got, want=True):
    global failures, count
    count += 1
    failures += got != want
    print(f"{'ok  ' if got == want else 'FAIL'} {name}" + ("" if got == want else f": got {got!r}, want {want!r}"), flush=True)


def client(tok, sql, ca=f"{W}/ca.pem", **env):
    r = subprocess.run([f"{W}/client.sh", tok], input=sql, capture_output=True, text=True, env={**os.environ, "CA_FILE": ca, **env})
    return r.stdout


def remote(tok, query, host=f"{NAME}:{TLS}", **kw):
    return client(tok, f"ATTACH 'quack:{host}' AS q;\nSELECT * FROM quack_query_by_name('q', $${query}$$);\n", **kw).strip().split("\n")


class Wire:
    """Forwards TCP and keeps every byte, like someone on the network would see it."""

    def __init__(self, port, target):
        self.data, self.target = bytearray(), target
        self.s = socket.create_server(("127.0.1.1" if target[0] == "127.0.1.1" else "127.0.0.1", port))
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            a, _ = self.s.accept()
            b = socket.create_connection(self.target)
            for x, y in ((a, b), (b, a)):
                threading.Thread(target=self.pump, args=(x, y), daemon=True).start()

    def pump(self, x, y):
        try:
            while chunk := x.recv(65536):
                self.data += chunk
                y.sendall(chunk)
            y.shutdown(socket.SHUT_WR)
        except OSError:
            pass


# ------------------------------------------------------------------------------------------------- setup
idp, good = IdP(W), Key(f"{W}/good.pem")
idp.publish(good.jwk())
idp.start()
openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{N}/server.key", "-out", f"{N}/server.csr", "-subj", f"/CN={NAME}")
with open(f"{N}/san", "w") as f:
    f.write(f"subjectAltName=DNS:{NAME}")
openssl("x509", "-req", "-in", f"{N}/server.csr", "-CA", f"{W}/ca.pem", "-CAkey", f"{W}/ca.key", "-CAcreateserial", "-out", f"{N}/server.crt", "-days", "30", "-extfile", f"{N}/san")

site = open(f"{HERE}/nginx/ducklake-quack.conf").read()
for old, new in [("[::1]:9495", f"[::1]:{QUACK}"), ("    listen [::]:443 ssl;\n", ""), ("listen 443 ssl", f"listen 127.0.1.1:{TLS} ssl"), ("server_name ducklake.strigo.lab", f"server_name {NAME}"),
                 ("/etc/nginx/ssl/ducklake/", f"{N}/")]:
    assert site.count(old) == 1 or old.endswith("/"), old
    site = site.replace(old, new)
open(f"{N}/site.conf", "w").write(site)
temp = "\n".join(f"  {p}_temp_path {N}/{p};" for p in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
open(f"{N}/nginx.conf", "w").write(f"daemon off; pid {N}/pid; error_log {N}/logs/error.log info;\nevents {{}}\nhttp {{\n{temp}\n  access_log {N}/logs/access.log;\n  include {N}/site.conf;\n}}\n")
subprocess.run(["/usr/sbin/nginx", "-e", f"{N}/logs/error.log", "-p", N, "-c", f"{N}/nginx.conf", "-t", "-q"], check=True)
nginx = subprocess.Popen(["/usr/sbin/nginx", "-e", f"{N}/logs/error.log", "-p", N, "-c", f"{N}/nginx.conf"], stderr=subprocess.DEVNULL)
subprocess.run([f"{W}/setup.sh", f"{W}/lake_tls"], env={**os.environ, "LAKE_OPTIONS": ", ENCRYPTED"}, stdout=subprocess.DEVNULL)
keys = [line for line in subprocess.run([f"{W}/duck", "-readonly", "-csv", "-noheader", f"{W}/lake_tls/cat.db", "-c", "SELECT encryption_key FROM ducklake_data_file WHERE encryption_key IS NOT NULL"], capture_output=True, text=True).stdout.split("\n") if len(line) == 44]
server = subprocess.Popen([f"{W}/serve.sh", f"{W}/lake_tls", "300"], start_new_session=True)
wire_tls, wire_plain = Wire(WIRE, ("127.0.1.1", TLS)), Wire(WIRE_PLAIN, ("::1", QUACK))
time.sleep(5)
alice = token(good)
admin = token(good, preferred_username="etl", realm_access={"roles": ["ducklake-admin"]})

try:
    print("--- DuckLake through TLS")
    lake = "ATTACH 'ducklake:quack:{}' AS lake (READ_ONLY);\nSELECT table_name, count(*) FROM duckdb_columns() WHERE database_name='lake' GROUP BY 1 ORDER BY 1;\nFROM lake.gold.sales.orders;\nSELECT count(*) n FROM lake.main.big WHERE i<10;\n"  # orders has a hidden column: only big comes with a file key
    expect = "table_name,count_star()\nbig,1\norders,3\nregions,1\nid,customer,amount\n1,x,10.5\nn\n9\n"
    check("alice, certificate and host name verified", client(alice, lake.format(f"{NAME}:{TLS}")), expect)
    matrix = lambda **env: subprocess.run([f"{W}/matrix.sh"], capture_output=True, text=True, cwd=W, env={**os.environ, "CA_FILE": f"{W}/ca.pem", **env}).stdout
    direct, proxied = matrix(), matrix(QUACK=f"quack:{NAME}:{TLS}")
    check("alice, bob, carol, nobody see the same as without the proxy", proxied == direct and "ssn1" in direct)

    print("--- what someone on the network sees")
    check("same result over the recorded lines", [client(alice, lake.format(f"{NAME}:{WIRE}")), client(alice, lake.format(f"localhost:{WIRE_PLAIN}"))], [expect, expect])
    for label, wire, seen in [("without TLS", wire_plain, True), ("with TLS", wire_tls, False)]:
        raw = bytes(wire.data)
        check(f"{label}: {len(raw)} bytes recorded", len(raw) > 10000)
        check(f"{label}: access token readable = {seen}", alice.encode() in raw, seen)
        check(f"{label}: file encryption keys readable = {seen}", any(k.encode() in raw for k in keys), seen)
        check(f"{label}: table names readable = {seen}", b"ducklake_table" in raw, seen)

    print("--- clients refuse the wrong server")
    for label, host, ca in [("unknown CA", f"{NAME}:{TLS}", "/etc/ssl/certs/ca-certificates.crt"), ("name not in the certificate", f"db-02:{TLS}", f"{W}/ca.pem")]:
        out = remote(alice, "SELECT 1", host, ca=ca)
        check(label, "SSL" in out[0] and "Error" in out[0])
    out = client(alice, f"ATTACH 'quack:{NAME}:{TLS}' AS q (DISABLE_SSL true);\n")
    check("plain HTTP to the TLS port", "Error" in out)

    print("--- nginx lets nothing else through")
    tls = ssl.create_default_context(cafile=f"{W}/ca.pem")

    def call(method, path, body=None, headers={}):
        c = http.client.HTTPSConnection(NAME, TLS, context=tls, timeout=30)
        try:
            c.request(method, path, body, headers)
            r = c.getresponse()
            r.read()
            return r.status, r.headers
        except ConnectionError:  # nginx may hang up while we are still sending
            return "closed", {}
        finally:
            c.close()

    for method, path, status in [("GET", "/", 404), ("GET", "/quack", 403), ("OPTIONS", "/quack", 403), ("PUT", "/quack", 403), ("POST", "/", 404), ("POST", "/quack/x", 404), ("POST", "/quack", 200)]:
        check(f"{method} {path}", call(method, path, b"junk" if method == "POST" else None)[0], status)
    status, headers = call("POST", "/quack", b"junk")
    check("no CORS header", (status, headers.get("Access-Control-Allow-Origin")), (200, None))
    check("body of 15 MB is accepted", call("POST", "/quack", b"x" * (15 << 20))[0], 200)
    check("body of 17 MB is refused", call("POST", "/quack", b"x" * (17 << 20))[0] in (413, "closed"))
    check("TLS 1.1 is refused", b"Cipher is (NONE)" in subprocess.run(["openssl", "s_client", "-connect", f"127.0.1.1:{TLS}", "-tls1_1", "-cipher", "ALL:@SECLEVEL=0"], input=b"", capture_output=True).stdout)
    check("quack listens on loopback only", {line.split()[3] for line in subprocess.run(["ss", "-ltn"], capture_output=True, text=True).stdout.split("\n") if f":{QUACK} " in line}, {f"[::1]:{QUACK}"})

    print("--- load")
    big = "SELECT count(*) n, sum(length(s)) l FROM (SELECT * FROM quack_query_by_name('q', 'SELECT i, md5(i::VARCHAR) s FROM range(3000000) t(i)'));\n"
    for label, host in [("direct", f"localhost:{QUACK}"), ("through nginx", f"{NAME}:{TLS}")]:
        t0 = time.time()
        check(f"3 million rows {label}", client(admin, f"ATTACH 'quack:{host}' AS q;\n{big}").strip().split("\n")[-1], "3000000,96000000")
        print(f"       {time.time() - t0:.1f} s including client start")
    check("10 MB statement", remote(admin, "SELECT length('" + "x" * 10_000_000 + "') n")[-1], "10000000")
    t0 = time.time()
    check("statement that takes over 60 s (nginx default limit)", remote(admin, "SELECT sleep_ms(65000) IS NULL AS n, 7 AS x")[-1].endswith(",7") and time.time() - t0 > 64)
    results = []
    threads = [threading.Thread(target=lambda: results.append(remote(alice, 'SELECT count(*) n FROM "main".ducklake_table')[-1])) for _ in range(40)]
    [t.start() for t in threads], [t.join() for t in threads]
    check("40 clients at once", results, ["3"] * 40)
    codes = []

    def flood():
        c = http.client.HTTPSConnection(NAME, TLS, context=tls, timeout=30)
        for _ in range(150):
            c.request("POST", "/quack", b"junk")
            r = c.getresponse()
            r.read()
            codes.append(r.status)

    threads = [threading.Thread(target=flood) for _ in range(8)]
    [t.start() for t in threads], [t.join() for t in threads]
    print(f"       flood of {len(codes)} requests: {codes.count(200)} passed, {codes.count(429)} refused")
    check("a flood is slowed down", codes.count(429) > 0)
    time.sleep(3)
    check("normal again afterwards", remote(alice, 'SELECT count(*) n FROM "main".ducklake_table')[-1], "3")

    print("--- traces")
    logs = b"".join(open(f"{N}/logs/{f}", "rb").read() for f in ("access.log", "error.log"))
    check("no token and no key in nginx's logs", alice.encode() not in logs and not any(k.encode() in logs for k in keys))
    check("no request or response was written to disk", b"temporary file" in logs, False)
finally:
    nginx.terminate()
    os.killpg(server.pid, 15)
    idp.stop()
print(f"\n{count - failures} of {count} passed")
sys.exit(failures > 0)
