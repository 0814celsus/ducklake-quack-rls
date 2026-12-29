#!/usr/bin/env python3
"""A fake Keycloak for the tests: keys, tokens, and an HTTPS server with discovery document and JWKS.
Only needs the openssl command. CLI:  testidp.py init DIR | serve DIR SECONDS
"""
import base64, hashlib, hmac, http.server, json, os, re, ssl, subprocess, sys, threading, time

PORT = 19943
ISSUER = f"https://localhost:{PORT}/realms/strigo"


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def openssl(*args, data=None):
    return subprocess.run(["openssl", *args], input=data, capture_output=True, check=True).stdout


class Key:
    def __init__(self, path, kind="RSA", bits=2048, kid=None):
        self.path, self.kind, self.kid = path, kind, kid or os.path.basename(path).split(".")[0]
        if not os.path.exists(path):
            if kind == "RSA":
                openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}", "-out", path)
            else:
                openssl("genpkey", "-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{kind}", "-out", path)

    def public_pem(self):
        return openssl("pkey", "-in", self.path, "-pubout")

    def jwk(self, **extra):
        der = openssl("pkey", "-in", self.path, "-pubout", "-outform", "DER")
        if self.kind == "RSA":
            n = bytes.fromhex(openssl("rsa", "-in", self.path, "-noout", "-modulus").decode().strip().split("=")[1])
            return {"kid": self.kid, "kty": "RSA", "use": "sig", "alg": "RS256", "n": b64(n), "e": "AQAB", **extra}
        size = {"P-256": 32, "P-384": 48}[self.kind]
        return {"kid": self.kid, "kty": "EC", "use": "sig", "crv": self.kind, "x": b64(der[-2 * size:-size]), "y": b64(der[-size:]), **extra}

    def sign(self, data, alg):
        if alg == "none":
            return b""
        if alg.startswith("HS"):  # the classic attack: the public key as HMAC secret
            return hmac.new(self.public_pem(), data, hashlib.sha256).digest()
        args = ["dgst", "-sha" + alg[2:], "-sign", self.path]
        if alg.startswith("PS"):
            args += ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:-1"]
        sig = openssl(*args, data=data)
        if alg.startswith("ES"):  # DER -> r || s
            size = {"ES256": 32, "ES384": 48}[alg]
            parts, at = [], 2
            for _ in range(2):
                length = sig[at + 1]
                parts.append(int.from_bytes(sig[at + 2:at + 2 + length], "big").to_bytes(size, "big"))
                at += 2 + length
            sig = b"".join(parts)
        return sig


def token(key, alg="RS256", header=None, drop=(), **claims):
    now = int(time.time())
    head = {"alg": alg, "typ": "JWT", "kid": key.kid, **(header or {})}
    body = {"iss": ISSUER, "aud": ["account", "quack-catalog"], "exp": now + 600, "iat": now, "typ": "Bearer",
            "preferred_username": "alice", "groups": ["/ducklake-sales"], "realm_access": {"roles": ["r1"]}, **claims}
    head = {k: v for k, v in head.items() if v is not None}
    body = {k: v for k, v in body.items() if k not in drop}
    data = b64(json.dumps(head).encode()) + "." + b64(json.dumps(body).encode())
    return data + "." + b64(key.sign(data.encode(), alg))


class IdP:
    """documents: path -> bytes | (status, bytes, headers). delay: seconds before each answer."""

    def __init__(self, directory, port=PORT):
        self.directory, self.port, self.documents, self.requests, self.delay, self.server = directory, port, {}, [], 0, None
        ca, crt = f"{directory}/ca.pem", f"{directory}/tls.pem"
        if not os.path.exists(crt):
            openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{directory}/ca.key", "-out", ca, "-days", "30", "-subj", "/CN=test ca",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign")
            openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{directory}/tls.key", "-out", f"{directory}/tls.csr", "-subj", "/CN=localhost")
            with open(f"{directory}/san", "w") as f:
                f.write("subjectAltName=DNS:localhost")  # deliberately not 127.0.0.1
            openssl("x509", "-req", "-in", f"{directory}/tls.csr", "-CA", ca, "-CAkey", f"{directory}/ca.key", "-CAcreateserial", "-out", crt, "-days", "30", "-extfile", f"{directory}/san")
        self.ca = ca

    def publish(self, *jwks, issuer=ISSUER):
        self.documents["/realms/strigo/.well-known/openid-configuration"] = json.dumps({"issuer": issuer, "jwks_uri": f"{ISSUER}/certs"}).encode()
        self.documents["/realms/strigo/certs"] = json.dumps({"keys": list(jwks)}).encode()

    def start(self):
        idp = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                idp.requests.append(self.path)
                time.sleep(idp.delay)
                answer = idp.documents.get(self.path, (404, b"", {}))
                status, body, headers = answer if isinstance(answer, tuple) else (200, answer, {})
                try:
                    self.send_response(status)
                    for k, v in {"Content-Length": str(len(body)), **headers}.items():
                        self.send_header(k, v)
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

            def log_message(self, *args):
                pass

        class Server(http.server.ThreadingHTTPServer):
            def handle_error(self, request, client_address):
                pass

        self.server = Server(("127.0.0.1", self.port), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(f"{self.directory}/tls.pem", f"{self.directory}/tls.key")
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


if __name__ == "__main__":
    command, directory = sys.argv[1], sys.argv[2]
    idp, key = IdP(directory), Key(f"{directory}/good.pem")
    if command == "serve":
        idp.publish(key.jwk())
        idp.start()
        time.sleep(float(sys.argv[3]))
