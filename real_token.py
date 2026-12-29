#!/usr/bin/env python3
"""A real Keycloak access token through the device flow, logging in as a browser would.

usage: real_token.py USER FILE [CLIENT_ID]
Writes the token to FILE (mode 600) and prints its claims, never the token. The password comes from the file in
PASSWORD_FILE, lines USER=PASSWORD; the CA of the issuer from KC_CA_FILE. Client: public, device grant enabled.
"""
import base64, html, http.cookiejar, json, os, re, ssl, sys, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

ISSUER = os.environ.get("KC_ISSUER", "https://sso-01.strigo.lab:8443/realms/strigo")
PASSWORDS = Path(os.environ.get("PASSWORD_FILE", Path.home() / "DuckLake_RLS_on_catalog/.env"))
CA_FILE = os.environ.get("KC_CA_FILE", str(Path.home() / "DuckLake_RLS_on_catalog/app/strigo-lab-ca.crt"))
user, target = sys.argv[1:3]
client = sys.argv[3] if len(sys.argv) > 3 else "pgoauthducklake"
password = dict(line.split("=", 1) for line in PASSWORDS.read_text().splitlines() if "=" in line)[user].strip()

browser = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=CA_FILE)))


def request(url, data=None):
    if not url.startswith(urllib.parse.urljoin(ISSUER, "/")):
        sys.exit(f"refusing to leave Keycloak: {url}")
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    try:
        with browser.open(urllib.request.Request(url, body), timeout=30) as r:
            return r.read().decode(), r.url
    except urllib.error.HTTPError as e:
        return e.read().decode(errors="replace"), url


def form(page, url, marker):
    m = re.search(rf'<form[^>]*{marker}[^>]*>', page, re.IGNORECASE)
    action = m and re.search(r'action="([^"]+)"', m.group(0), re.IGNORECASE)
    return urllib.parse.urljoin(url, html.unescape(action.group(1))) if action else None


device = json.loads(request(f"{ISSUER}/protocol/openid-connect/auth/device", {"client_id": client, "scope": "openid"})[0])
if "error" in device:
    sys.exit(f"device flow refused: {device['error']} {device.get('error_description', '')}")
page, url = request(device["verification_uri_complete"])
if "kc-form-login" not in page and (kerberos := form(page, url, 'method="POST"')):
    page, url = request(kerberos, {})
login = form(page, url, 'id="kc-form-login"') or sys.exit(f"no login form at {url.split('?')[0]}")
page, url = request(login, {"username": user, "password": password, "credentialId": ""})
if "kc-form-login" in page:
    sys.exit("Keycloak refused the login")
if consent := form(page, url, 'class="form-actions"') or form(page, url, 'action="[^"]*consent[^"]*"'):
    code = re.search(r'name="code" value="([^"]*)"', page)
    page, url = request(consent, {"code": html.unescape(code.group(1)) if code else "", "accept": "Yes"})
for _ in range(6):
    time.sleep(device.get("interval", 5))
    answer = json.loads(request(f"{ISSUER}/protocol/openid-connect/token", {
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code", "device_code": device["device_code"], "client_id": client})[0])
    if "access_token" in answer:
        break
else:
    title = re.search(r"<title>\s*([^<]*)", page)
    sys.exit(f"no token: {answer.get('error')}; last page: {title and title.group(1).strip()!r}")

token = answer["access_token"]
with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
    f.write(token)
part = lambda i: json.loads(base64.urlsafe_b64decode(token.split(".")[i] + "=="))
claims = part(1)
print("header:", {k: part(0).get(k) for k in ("alg", "typ", "kid")})
for k in ("iss", "aud", "azp", "typ", "preferred_username", "groups", "realm_access"):
    print(f"{k}: {claims.get(k)}")
print("valid for:", claims["exp"] - int(time.time()), "s; nbf:", claims.get("nbf"), "; size:", len(token))
