#!/usr/bin/env python3
"""Tests of the quack_oidc extension against a fake Keycloak. usage: test_oidc.py WORKDIR (made by build.sh)"""
import base64, json, os, random, re, subprocess, sys, time
from testidp import ISSUER, IdP, Key, b64, token

W = os.path.abspath(sys.argv[1])
D = f"{W}/oidc_test"
os.makedirs(D, exist_ok=True)
failures = count = 0


def check(name, got, want):
    global failures, count
    count += 1
    failures += got != want
    print(f"{'ok  ' if got == want else 'FAIL'} {name}" + ("" if got == want else f": got {got!r}, want {want!r}"), flush=True)


class Duck:
    """One DuckDB process with the extension loaded."""

    def __init__(self, **settings):
        settings = {"oidc_issuer": ISSUER, "oidc_audience": "quack-catalog", "oidc_ca_file": f"{D}/ca.pem", "oidc_jwks_cooldown_s": 0, **settings}
        self.p = subprocess.Popen([f"{W}/duck"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        self.sid = 0
        self.sql(".mode list", ".headers off", f"LOAD '{W}/kcx/quack_oidc.duckdb_extension';", "CALL enable_logging(level='info', storage='memory');",
                 *[f"SET GLOBAL {k}='{v}';" for k, v in settings.items()])

    def sql(self, *lines):
        for line in lines:
            self.p.stdin.write(line + "\n")
        self.p.stdin.write("SELECT 'E'||'ND';\n")
        self.p.stdin.flush()
        out = []
        for line in self.p.stdout:
            line = re.sub(r'\x1b\[\d*m', '', line)
            if line.strip() == "END":
                return "\n".join(out)
            out.append(line.rstrip("\n"))
        raise RuntimeError("DuckDB died: " + "\n".join(out[-5:]))

    def login(self, tok, sid=None):
        self.sid += 1
        self.last = sid or f"s{self.sid}"
        return self.sql(f"SELECT oidc_authenticate('{self.last}', '{tok}', '');")

    def claims(self):
        return self.sql(f"SELECT coalesce(oidc_claims('{self.last}'), 'none');")

    def reason(self):
        return self.sql("SELECT message FROM duckdb_logs WHERE message LIKE 'quack_oidc%' ORDER BY timestamp DESC LIMIT 1;")

    def close(self):
        self.p.stdin.close()
        self.p.wait()


idp = IdP(D)
good, evil, big, small = Key(f"{D}/good.pem"), Key(f"{D}/evil.pem"), Key(f"{D}/big.pem", bits=4096), Key(f"{D}/small.pem", bits=1024)
ec, ec384, enc = Key(f"{D}/ec.pem", "P-256"), Key(f"{D}/ec384.pem", "P-384"), Key(f"{D}/enc.pem")
free = Key(f"{D}/free.pem")  # published without an alg
jwks = [enc.jwk(use="enc", alg="RSA-OAEP"), good.jwk(), big.jwk(), small.jwk(), ec.jwk(alg="ES256"), ec384.jwk(), {k: v for k, v in free.jwk().items() if k != "alg"},
        {"kid": "broken", "kty": "RSA", "n": "!!", "e": "?"}, {"kid": "oct", "kty": "oct", "k": "c2VjcmV0"}, 42]
idp.publish(*jwks)
idp.start()
now = int(time.time())
YES, NO = "true", "false"

print("--- tokens")
d = Duck()
check("valid token", d.login(token(good)), YES)
check("claims, reduced to what the policy needs", json.loads(d.claims()), {"preferred_username": "alice", "groups": ["/ducklake-sales"], "realm_access": {"roles": ["r1"]}})
check("same sid again, other user", d.login(token(good, preferred_username="bob"), sid=d.last), NO)
check("  first user's claims stay", json.loads(d.claims())["preferred_username"], "alice")
for name, want, tok in [
    ("RSA-4096", YES, token(big)), ("ES256", YES, token(ec, "ES256")), ("ES384", YES, token(ec384, "ES384")),
    ("PS256, key without alg", YES, token(free, "PS256")), ("RS512, key without alg", YES, token(free, "RS512")),
    ("aud as string", YES, token(good, aud="quack-catalog")), ("nbf within clock skew", YES, token(good, nbf=now + 10)),
    ("RS512 with a key bound to RS256", NO, token(good, "RS512")),
    ("RSA-1024 key", NO, token(small)), ("signed with the encryption key", NO, token(enc)),
    ("alg none", NO, token(good, "none")), ("HS256 with the public key", NO, token(good, "HS256")),
    ("ES256 token naming the RSA key", NO, token(ec, "ES256", header={"kid": "good"})),
    ("foreign key claiming our kid", NO, token(evil, header={"kid": "good"})),
    ("unknown kid", NO, token(evil)), ("no kid", NO, token(good, header={"kid": None})),
    ("kid as number", NO, token(good, header={"kid": 1})), ("crit header", NO, token(good, header={"crit": ["x"], "x": 1})),
    ("key embedded in the token (jwk)", NO, token(evil, header={"jwk": evil.jwk(), "kid": "evil"})),
    ("expired 1 s ago (no skew)", NO, token(good, exp=now - 1)), ("no exp", NO, token(good, drop=["exp"])),
    ("exp as string", NO, token(good, exp=str(now + 600))), ("exp as float", NO, token(good, exp=now + 600.5)),
    ("nbf in 1 h", NO, token(good, nbf=now + 3600)), ("iat in 1 h", NO, token(good, iat=now + 3600)),
    ("other issuer", NO, token(good, iss="https://evil/realms/strigo")), ("issuer with suffix", NO, token(good, iss=ISSUER + "/")), ("no iss", NO, token(good, drop=["iss"])),
    ("other audience", NO, token(good, aud=["account"])), ("no aud", NO, token(good, drop=["aud"])),
    ("ID token", NO, token(good, typ="ID")), ("no user name", NO, token(good, drop=["preferred_username"])),
]:
    check(name, d.login(tok), want)
    if want == NO:
        check("  no claims", d.claims(), "none")
d.login(token(good, groups="/ducklake-sales", realm_access=["ducklake-admin"]))
check("groups/roles of the wrong type grant nothing", json.loads(d.claims()), {"preferred_username": "alice", "groups": [], "realm_access": {"roles": []}})
d.login(token(good, groups=["/a'b\"c", 7, None]))
check("odd group names survive, non-strings go", json.loads(d.claims())["groups"], ["/a'b\"c"])
head, body, sig = token(good).split(".")
forged = json.loads(base64.urlsafe_b64decode(body + "=="))
forged["realm_access"]["roles"] = ["ducklake-admin"]
check("payload changed after signing", d.login(f"{head}.{b64(json.dumps(forged).encode())}.{sig}"), NO)
d.login(token(good, exp=int(time.time()) + 3))
check("claims before expiry", d.claims() != "none", True)
time.sleep(3.2)
check("claims after expiry", d.claims(), "none")
d.login("a.b.c")
check("reason is logged, without the token", d.reason().startswith("quack_oidc: login denied") and "a.b.c" not in d.reason(), True)

print("--- broken input (must never hurt the database)")
deep = b64(b'{"a":' + b"[" * 11000)
for name, tok in [("empty", ""), ("dots", ".."), ("many dots", "." * 5000), ("no base64", "!.!.!"), ("padding bomb", "=" * 16000), ("padding in parts", f"{head}{'=' * 5000}.{body}.{sig}"),
                  ("deep JSON header", f"{deep}.{body}.{sig}"), ("deep JSON payload", f"{head}.{deep}.{sig}"), ("1 MB", "A" * 1000000), ("header is an array", f"{b64(b'[]')}.{body}.{sig}"),
                  ("NUL in kid", token(good, header={"kid": "good\0x"})), ("empty signature", f"{head}.{body}."), ("not UTF-8", f"{b64(bytes([255, 254]))}.{body}.{sig}")]:
    check(name, d.login(tok), NO)
check("NULL arguments", d.sql("SELECT coalesce(oidc_authenticate('x', NULL, ''), false);"), NO)
rng, valid, rows = random.Random(1), token(good), []
alphabet = "ABCabc019-_.=+/ \t{}\"é"
for _ in range(20000):
    t = list(valid)
    for _ in range(rng.randint(1, 6)):
        if not t: break
        at, op = rng.randrange(len(t)), rng.randrange(4)
        if op == 0: t[at] = rng.choice(alphabet)
        elif op == 1: del t[at]
        elif op == 2: t.insert(at, rng.choice(alphabet))
        else: t = t[:max(at, 1)]
    t = "".join(t)
    if t != valid:
        rows.append(t)
with open(f"{D}/fuzz.json", "w") as f:
    json.dump([{"t": t} for t in rows], f)
d.close()
d = Duck(oidc_jwks_cooldown_s=10)
got = d.sql(f"LOAD '{os.path.expanduser('~/src/duckdb-v2.0.1/build/release/repository/v2.0.1/linux_amd64/json.duckdb_extension')}';",
            f"SELECT t FROM (SELECT t, oidc_authenticate('f'||row_number() OVER (), t, '') ok FROM read_json('{D}/fuzz.json')) WHERE ok;").split()


def same(t):  # unused trailing bits or padding: another spelling of exactly the same signed content
    unpad = lambda p: base64.urlsafe_b64decode(p.rstrip("=") + "==")
    a, b = t.split("."), valid.split(".")
    return a[:2] == b[:2] and unpad(a[2]) == unpad(b[2])


check(f"{len(rows)} randomly damaged tokens: the {len(got)} accepted ones are unchanged in content", all(same(t) for t in got), True)
check("database still works", d.login(token(good)), YES)
d.close()

print("--- keys")
d, n = Duck(oidc_jwks_cooldown_s=3), len(idp.requests)
check("login", d.login(token(good)), YES)
for _ in range(5):
    d.login(token(good))
    d.login(token(evil))  # unknown kid
check("5 logins + 5 unknown kids: one fetch (2 requests)", len(idp.requests) - n, 2)
rotated = Key(f"{D}/rotated.pem")
idp.publish(rotated.jwk())
time.sleep(3.2)
check("rotated key is picked up", d.login(token(rotated)), YES)
check("withdrawn key is refused", d.login(token(good)), NO)
d.close()
d = Duck(oidc_jwks_refresh_s=1, oidc_jwks_max_stale_s=5)
check("login", d.login(token(rotated)), YES)
idp.stop()
time.sleep(2.2)
check("issuer down, key still current enough", d.login(token(rotated)), YES)
time.sleep(4)
check("issuer down for too long", d.login(token(rotated)), NO)
idp.start()
check("issuer is back", d.login(token(rotated)), YES)
d.close()
d = Duck(oidc_jwks_refresh_s=1)
d.login(token(rotated))
idp.delay = 60
time.sleep(2.2)
t0 = time.time()
check("issuer hangs: login with a known key", d.login(token(rotated)), YES)
check("  within the time limit", time.time() - t0 < 12, True)
idp.delay = 0
d.close()

print("--- key source")
idp.publish(good.jwk())
for name, want, settings in [
    ("CA not trusted", NO, {"oidc_ca_file": "/etc/ssl/certs/ca-certificates.crt"}),
    ("CA file missing", NO, {"oidc_ca_file": "/nonexistent"}),
    ("certificate for another host name", NO, {"oidc_jwks_uri": f"https://127.0.0.1:{idp.port}/realms/strigo/certs"}),
    ("plain http", NO, {"oidc_jwks_uri": "http://sso.example/certs"}),
    ("http://localhost.evil.example", NO, {"oidc_jwks_uri": "http://localhost.evil.example/certs"}),
    ("no issuer configured", NO, {"oidc_issuer": ""}), ("no audience configured", NO, {"oidc_audience": ""}),
    ("explicit jwks_uri", YES, {"oidc_jwks_uri": f"{ISSUER}/certs"})]:
    d = Duck(**settings)
    check(name, d.login(token(good)), want)
    d.close()
for name, path, answer in [
    ("discovery names another issuer", ".well-known/openid-configuration", json.dumps({"issuer": "https://evil", "jwks_uri": f"{ISSUER}/certs"}).encode()),
    ("redirect", "certs", (302, b"", {"Location": f"{ISSUER}/real"})), ("HTTP 500", "certs", (500, b"{}", {})),
    ("no JSON", "certs", b"<html>"), ("no keys", "certs", b'{"keys":[]}'), ("2 MB", "certs", b'{"keys":[' + b" " * 2000000 + json.dumps(good.jwk()).encode() + b"]}")]:
    idp.publish(good.jwk())
    idp.documents["/realms/strigo/real"] = idp.documents["/realms/strigo/certs"]
    idp.documents[f"/realms/strigo/{path}"] = answer
    d = Duck()
    check(name, d.login(token(good)), NO)
    d.close()
idp.stop()
print(f"\n{count - failures} of {count} passed")
sys.exit(failures > 0)
