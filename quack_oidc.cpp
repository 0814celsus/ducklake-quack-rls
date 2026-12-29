// OIDC login for the quack server: the bridge between quack's two SQL callbacks.
//
//   oidc_authenticate(sid, client_token, server_token) -> BOOLEAN   quack_authentication_function
//       verifies a Keycloak access token (jwt-cpp + OpenSSL, keys from the issuer's JWKS) and remembers
//       sid -> claims until the token expires.
//   oidc_claims(sid) -> VARCHAR (JSON) or NULL                      what the policy gets to see of a token
//       {"preferred_username": ..., "groups": [...], "realm_access": {"roles": [...]}}
//   rls_authorize(sid, query) -> VARCHAR or NULL                    quack_authorization_function, authorize.cpp
//
// Who may see what is NOT decided here, see policy.sql.
//
// Both functions run on unauthenticated input and must never throw: an exception from a scalar function that is
// not marked fallible invalidates the whole database. Every failure means "denied"; the reason goes to the
// DuckDB log only, never to the client, and never contains the token.
#include "duckdb.hpp"
#include "duckdb/logging/logger.hpp"
#include "duckdb/main/config.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include "httplib.hpp" // CPPHTTPLIB_OPENSSL_SUPPORT: namespace duckdb_httplib_openssl

#include <jwt-cpp/jwt.h>
#include <jwt-cpp/traits/kazuho-picojson/defaults.h>

#include "sessions.hpp"

#include <chrono>

namespace duckdb {

namespace http = duckdb_httplib_openssl;
using Steady = std::chrono::steady_clock;
using std::chrono::seconds;

static constexpr size_t MAX_TOKEN_BYTES = 16 * 1024;
static constexpr size_t MAX_DOCUMENT_BYTES = 1024 * 1024;
static constexpr int HTTP_TIMEOUT_S = 5;
static constexpr int CLOCK_SKEW_S = 30; // nbf and iat only, exp is exact

//! Why a login was denied. For the server log; must not contain token contents.
struct Denied : std::runtime_error {
	using std::runtime_error::runtime_error;
};

int64_t Sessions::Now() {
	return std::chrono::duration_cast<seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

// ---------------------------------------------------------------------------------------------- settings
struct Config {
	string issuer, audience, jwks_uri, ca_file;
	int64_t refresh_s, max_stale_s, cooldown_s;

	static string Text(ClientContext &c, const char *name) {
		Value v;
		return c.TryGetCurrentSetting(name, v) && !v.IsNull() ? v.ToString() : string();
	}
	static int64_t Seconds(ClientContext &c, const char *name) {
		Value v;
		if (!c.TryGetCurrentSetting(name, v) || v.IsNull()) {
			throw Denied(string("setting missing: ") + name);
		}
		return v.GetValue<int64_t>();
	}
	explicit Config(ClientContext &c)
	    : issuer(Text(c, "oidc_issuer")), audience(Text(c, "oidc_audience")), jwks_uri(Text(c, "oidc_jwks_uri")),
	      ca_file(Text(c, "oidc_ca_file")), refresh_s(Seconds(c, "oidc_jwks_refresh_s")),
	      max_stale_s(Seconds(c, "oidc_jwks_max_stale_s")), cooldown_s(Seconds(c, "oidc_jwks_cooldown_s")) {
		if (issuer.empty() || audience.empty()) {
			throw Denied("oidc_issuer and oidc_audience must be set");
		}
	}
	string KeySource() const {
		return issuer + "\n" + jwks_uri + "\n" + ca_file;
	}
};

// -------------------------------------------------------------------------------------------------- HTTP
//! GET a JSON object. https only (http just for loopback), certificate and host name verified, no redirects,
//! bounded size. The URL comes from the configuration or the issuer's discovery document, never from a token.
static picojson::object GetJson(const string &url, const string &ca_file) {
	auto scheme_end = url.find("://");
	auto path_at = scheme_end == string::npos ? string::npos : url.find('/', scheme_end + 3);
	if (path_at == string::npos) {
		throw Denied("not an absolute URL: " + url);
	}
	auto origin = url.substr(0, path_at);
	auto is_loopback = [&](const string &host) {
		return origin == host || StringUtil::StartsWith(origin, host + ":");
	};
	if (!StringUtil::StartsWith(origin, "https://") && !is_loopback("http://127.0.0.1") &&
	    !is_loopback("http://localhost")) {
		throw Denied("refusing a key source without https: " + origin);
	}
	http::Client client(origin);
	if (!client.is_valid()) {
		throw Denied("cannot use key source " + origin);
	}
	client.set_ca_cert_path(ca_file);
	client.enable_server_certificate_verification(true);
	client.set_follow_location(false);
	client.set_connection_timeout(HTTP_TIMEOUT_S);
	client.set_read_timeout(HTTP_TIMEOUT_S);
	client.set_max_timeout(seconds(HTTP_TIMEOUT_S)); // whole request, also against a trickling server

	string body;
	auto response = client.Get(url.substr(path_at), [&](const char *data, size_t size) {
		body.append(data, size);
		return body.size() <= MAX_DOCUMENT_BYTES;
	});
	if (!response) {
		throw Denied("fetching " + url + " failed: " + http::to_string(response.error()));
	}
	if (response->status != 200) {
		throw Denied("fetching " + url + " returned HTTP " + std::to_string(response->status));
	}
	picojson::value json;
	if (!picojson::parse(json, body).empty() || !json.is<picojson::object>()) {
		throw Denied("no JSON object at " + url);
	}
	return json.get<picojson::object>();
}

static string Member(const picojson::object &object, const string &key) {
	auto it = object.find(key);
	return it != object.end() && it->second.is<string>() ? it->second.get<string>() : string();
}

// -------------------------------------------------------------------------------------------------- JWKS
struct SigningKey {
	string pem;
	vector<string> algorithms; // the only `alg` values a token signed with this key may name
};
using KeyMap = std::unordered_map<string, SigningKey>;

//! The issuer's signature keys by kid. Keys we cannot use are skipped: encryption keys (Keycloak publishes one),
//! symmetric keys, RSA below 2048 bit, unknown curves.
static KeyMap FetchKeys(const Config &config) {
	auto uri = config.jwks_uri;
	if (uri.empty()) {
		auto discovery = GetJson(config.issuer + "/.well-known/openid-configuration", config.ca_file);
		if (Member(discovery, "issuer") != config.issuer) {
			throw Denied("the discovery document names another issuer");
		}
		uri = Member(discovery, "jwks_uri");
	}
	auto document = GetJson(uri, config.ca_file);
	auto list = document.find("keys");
	if (list == document.end() || !list->second.is<picojson::array>()) {
		throw Denied("no keys at " + uri);
	}
	KeyMap keys;
	for (auto &entry : list->second.get<picojson::array>()) {
		if (!entry.is<picojson::object>()) {
			continue;
		}
		auto &jwk = entry.get<picojson::object>();
		auto kid = Member(jwk, "kid"), kty = Member(jwk, "kty"), use = Member(jwk, "use"), alg = Member(jwk, "alg");
		if (kid.empty() || (!use.empty() && use != "sig")) {
			continue;
		}
		try {
			SigningKey key;
			if (kty == "RSA") {
				auto n = Member(jwk, "n");
				if (jwt::base::decode<jwt::alphabet::base64url>(jwt::base::pad<jwt::alphabet::base64url>(n)).size() <
				    2048 / 8) {
					continue;
				}
				key.pem = jwt::helper::create_public_key_from_rsa_components(n, Member(jwk, "e"));
				key.algorithms = {"RS256", "RS384", "RS512", "PS256"};
			} else if (kty == "EC" && (Member(jwk, "crv") == "P-256" || Member(jwk, "crv") == "P-384")) {
				auto crv = Member(jwk, "crv");
				key.pem = jwt::helper::create_public_key_from_ec_components(crv, Member(jwk, "x"), Member(jwk, "y"));
				key.algorithms = {crv == "P-256" ? "ES256" : "ES384"};
			} else {
				continue;
			}
			if (!alg.empty()) { // the key is bound to one algorithm
				if (std::find(key.algorithms.begin(), key.algorithms.end(), alg) == key.algorithms.end()) {
					continue;
				}
				key.algorithms = {alg};
			}
			keys[kid] = std::move(key);
		} catch (std::exception &) { // malformed key: skip it, keep the others
		}
	}
	if (keys.empty()) {
		throw Denied("no usable signature key at " + uri);
	}
	return keys;
}

//! Keys are refreshed every refresh_s and when a token names an unknown kid (rotation). Between two attempts there
//! are at least cooldown_s, so nobody can make us flood the issuer with invented kids. If the issuer is down, known
//! keys stay valid for max_stale_s.
class KeyCache {
public:
	SigningKey Get(ClientContext &context, const Config &config, const string &kid) {
		SigningKey key;
		auto state = Find(config, kid, key);
		if (state == State::FRESH) {
			return key;
		}
		// A login that can go ahead with an aging key does not wait for another one's fetch.
		std::unique_lock<std::timed_mutex> fetching(fetch_lock, std::defer_lock);
		if (state == State::AGING ? fetching.try_lock() : fetching.try_lock_for(seconds(HTTP_TIMEOUT_S))) {
			state = Find(config, kid, key);
			if (state != State::FRESH && MayFetch(config)) {
				try {
					auto fetched = FetchKeys(config);
					std::lock_guard<std::mutex> guard(lock);
					keys = std::move(fetched);
					source = config.KeySource();
					fetched_at = Steady::now();
				} catch (std::exception &ex) {
					DUCKDB_LOG_WARNING(context, "quack_oidc: key refresh failed: %s", string(ex.what()));
				}
				{
					std::lock_guard<std::mutex> guard(lock);
					attempt_source = config.KeySource();
					attempted_at = Steady::now();
				}
				state = Find(config, kid, key);
			}
		}
		if (state == State::UNKNOWN) {
			throw Denied("no current signature key for the token's kid");
		}
		return key;
	}

private:
	enum class State { FRESH, AGING, UNKNOWN };

	State Find(const Config &config, const string &kid, SigningKey &key) {
		std::lock_guard<std::mutex> guard(lock);
		auto age = std::chrono::duration_cast<seconds>(Steady::now() - fetched_at).count();
		auto it = keys.find(kid);
		if (it == keys.end() || source != config.KeySource() || age > config.max_stale_s) {
			return State::UNKNOWN;
		}
		key = it->second;
		return age > config.refresh_s ? State::AGING : State::FRESH;
	}
	bool MayFetch(const Config &config) {
		std::lock_guard<std::mutex> guard(lock);
		return attempt_source != config.KeySource() || Steady::now() - attempted_at >= seconds(config.cooldown_s);
	}

	std::timed_mutex fetch_lock; // one fetch at a time
	std::mutex lock;             // everything below
	KeyMap keys;
	string source, attempt_source;
	Steady::time_point fetched_at, attempted_at;
};

// ---------------------------------------------------------------------------------------------- sessions
bool Sessions::Add(const string &sid, string claims, vector<string> roles, int64_t exp) {
	std::lock_guard<std::mutex> guard(lock);
	for (auto it = sessions.begin(); it != sessions.end();) {
		if (it->second.exp <= Now()) {
			numbers.erase(it->second.number);
			it = sessions.erase(it);
		} else {
			++it;
		}
	}
	Session session;
	session.claims = std::move(claims);
	session.roles = std::move(roles);
	session.exp = exp;
	session.number = ++last_number;
	numbers[last_number] = sid;
	if (!sessions.emplace(sid, std::move(session)).second) {
		numbers.erase(last_number);
		return false;
	}
	return true;
}

Sessions &Sessions::Get() {
	static Sessions sessions;
	return sessions;
}

static KeyCache g_keys;

// ------------------------------------------------------------------------------------------------- login
static picojson::value StringsOnly(const picojson::object &object, const string &key) {
	picojson::array result;
	auto it = object.find(key);
	if (it != object.end() && it->second.is<picojson::array>()) {
		for (auto &item : it->second.get<picojson::array>()) {
			if (item.is<string>()) {
				result.push_back(item);
			}
		}
	}
	return picojson::value(result);
}

//! Returns the user name; throws when the token is not acceptable.
static string Authenticate(ClientContext &context, const string &sid, const string &token) {
	if (token.size() > MAX_TOKEN_BYTES) {
		throw Denied("token too long");
	}
	Config config(context);
	auto decoded = jwt::decode(token); // not verified yet: only kid and alg are used, to pick the key
	if (decoded.has_header_claim("crit")) {
		throw Denied("critical header extensions are not supported"); // RFC 7515 4.1.11
	}
	if (!decoded.has_key_id() || !decoded.has_algorithm()) {
		throw Denied("token without kid or alg");
	}
	auto key = g_keys.Get(context, config, decoded.get_key_id());
	auto alg = decoded.get_algorithm();
	if (std::find(key.algorithms.begin(), key.algorithms.end(), alg) == key.algorithms.end()) {
		throw Denied("the token's alg does not belong to its key"); // also: none, HS256 with the public key
	}

	auto verifier = jwt::verify().with_issuer(config.issuer).with_audience(config.audience).leeway(CLOCK_SKEW_S);
	if (alg == "RS256") {
		verifier.allow_algorithm(jwt::algorithm::rs256(key.pem));
	} else if (alg == "RS384") {
		verifier.allow_algorithm(jwt::algorithm::rs384(key.pem));
	} else if (alg == "RS512") {
		verifier.allow_algorithm(jwt::algorithm::rs512(key.pem));
	} else if (alg == "PS256") {
		verifier.allow_algorithm(jwt::algorithm::ps256(key.pem));
	} else if (alg == "ES256") {
		verifier.allow_algorithm(jwt::algorithm::es256(key.pem));
	} else if (alg == "ES384") {
		verifier.allow_algorithm(jwt::algorithm::es384(key.pem));
	}
	std::error_code error;
	verifier.verify(decoded, error); // signature, then iss, aud, exp, nbf, iat
	if (error) {
		throw Denied("token rejected: " + error.message());
	}

	// From here on the content is authentic. jwt-cpp accepts tokens without exp; we don't, and allow no skew on it.
	auto payload = decoded.get_payload_json();
	auto exp = payload.find("exp");
	if (exp == payload.end() || !exp->second.is<int64_t>() || exp->second.get<int64_t>() <= Sessions::Now()) {
		throw Denied("token expired or without exp");
	}
	if (Member(payload, "typ") != "Bearer") { // Keycloak: access token, not an ID or refresh token
		throw Denied("not an access token");
	}
	auto user = Member(payload, "preferred_username");
	if (user.empty()) {
		throw Denied("token without preferred_username");
	}

	// Hand on only what the policy reads, with checked types.
	picojson::object realm_access;
	auto access = payload.find("realm_access");
	realm_access["roles"] = StringsOnly(access != payload.end() && access->second.is<picojson::object>()
	                                        ? access->second.get<picojson::object>()
	                                        : picojson::object(),
	                                    "roles");
	picojson::object claims;
	claims["preferred_username"] = picojson::value(user);
	claims["groups"] = StringsOnly(payload, "groups");
	claims["realm_access"] = picojson::value(realm_access);
	vector<string> roles;
	for (auto &role : realm_access["roles"].get<picojson::array>()) {
		roles.push_back(role.get<string>());
	}
	if (!Sessions::Get().Add(sid, picojson::value(claims).serialize(), std::move(roles), exp->second.get<int64_t>())) {
		throw Denied("session id already in use");
	}
	return user;
}

static void AuthenticateFunction(const DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	for (idx_t i = 0; i < args.size(); i++) {
		bool ok = false;
		try {
			auto sid = args.GetValue(0, i), token = args.GetValue(1, i);
			if (!sid.IsNull() && !token.IsNull()) {
				auto user = Authenticate(context, sid.GetValue<string>(), token.GetValue<string>());
				ok = true;
				DUCKDB_LOG_INFO(context, "quack_oidc: login of %s", user);
			}
		} catch (std::exception &ex) {
			try {
				DUCKDB_LOG_WARNING(context, "quack_oidc: login denied: %s", string(ex.what()));
			} catch (...) { // NOLINT: logging must not change the answer
			}
		} catch (...) { // NOLINT: denied
		}
		result.SetValue(i, Value::BOOLEAN(ok));
	}
}

static void ClaimsFunction(const DataChunk &args, ExpressionState &, Vector &result) {
	for (idx_t i = 0; i < args.size(); i++) {
		auto sid = args.GetValue(0, i);
		Value claims(LogicalType::VARCHAR);
		if (!sid.IsNull()) {
			Sessions::Get().With(sid.GetValue<string>(), [&](Session &session) { claims = Value(session.claims); });
		}
		result.SetValue(i, claims);
	}
}

void RegisterS3Presign(ExtensionLoader &loader); // s3_presign.cpp
void RegisterAuthorize(ExtensionLoader &loader); // authorize.cpp

static void LoadInternal(ExtensionLoader &loader) {
	RegisterS3Presign(loader);
	RegisterAuthorize(loader);
	auto &config = DBConfig::GetConfig(loader.GetDatabaseInstance());
	auto text = [&](const char *name, const char *description, const char *value) {
		config.AddExtensionOption(name, description, LogicalType::VARCHAR, Value(value), nullptr, SetScope::GLOBAL);
	};
	auto number = [&](const char *name, const char *description, int64_t value) {
		config.AddExtensionOption(name, description, LogicalType::BIGINT, Value::BIGINT(value), nullptr,
		                          SetScope::GLOBAL);
	};
	text("oidc_issuer", "Issuer URL, must equal the token's iss exactly", "");
	text("oidc_audience", "Audience the token must contain", "");
	text("oidc_jwks_uri", "URL of the signature keys; empty: from the issuer's discovery document", "");
	text("oidc_ca_file", "PEM file with the CAs trusted for the issuer", "/etc/ssl/certs/ca-certificates.crt");
	number("oidc_jwks_refresh_s", "Fetch the signature keys again after this many seconds", 600);
	number("oidc_jwks_max_stale_s", "Use known keys at most this long while the issuer is unreachable", 3600);
	number("oidc_jwks_cooldown_s", "Minimum seconds between two fetches", 10);

	auto varchar = LogicalType::VARCHAR;
	ScalarFunction authenticate("oidc_authenticate", {varchar, varchar, varchar}, LogicalType::BOOLEAN,
	                            AuthenticateFunction);
	authenticate.SetVolatile();
	loader.RegisterFunction(authenticate);
	ScalarFunction claims("oidc_claims", {varchar}, varchar, ClaimsFunction);
	claims.SetVolatile();
	loader.RegisterFunction(claims);
}

} // namespace duckdb

extern "C" {
DUCKDB_CPP_EXTENSION_ENTRY(quack_oidc, loader) {
	duckdb::LoadInternal(loader);
}
}
