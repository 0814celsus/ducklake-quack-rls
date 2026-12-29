// s3_presign(url, valid_s) -> https link that reads exactly this object, for anyone who has it, until it expires.
//
//   SELECT s3_presign('s3://bucket/path/file.parquet', 900);
//
// AWS Signature V4 in the query string, GET only. The key comes from the server's S3 secret for that path
// (CREATE SECRET (TYPE s3, ...)) and never leaves the server; signing needs no request to the object store.
// Links are stable: within a window of valid_s seconds the same file gets the same link, so that clients can cache
// the file. A link is therefore good for at least valid_s and at most 2 * valid_s seconds.
#include "duckdb.hpp"
#include "duckdb/catalog/catalog_transaction.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/main/secret/secret.hpp"
#include "duckdb/main/secret/secret_manager.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <chrono>
#include <ctime>

namespace duckdb {

static constexpr int64_t MAX_EXPIRES_S = 7 * 24 * 3600; // limit of Signature V4

static string Hex(const string &bytes) {
	static const char *digits = "0123456789abcdef";
	string result;
	for (unsigned char c : bytes) {
		result += digits[c >> 4];
		result += digits[c & 15];
	}
	return result;
}

static string Sha256(const string &text) {
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int size = 0;
	if (!EVP_Digest(text.data(), text.size(), digest, &size, EVP_sha256(), nullptr)) {
		throw InvalidInputException("s3_presign: SHA-256 failed");
	}
	return string(reinterpret_cast<char *>(digest), size);
}

static string Hmac(const string &key, const string &text) {
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int size = 0;
	if (!HMAC(EVP_sha256(), key.data(), int(key.size()), reinterpret_cast<const unsigned char *>(text.data()),
	          text.size(), digest, &size)) {
		throw InvalidInputException("s3_presign: HMAC failed");
	}
	return string(reinterpret_cast<char *>(digest), size);
}

//! RFC 3986, as Signature V4 wants it: everything but unreserved characters, upper case hex
static string UriEncode(const string &text, bool keep_slash) {
	string result;
	for (unsigned char c : text) {
		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
		    c == '.' || c == '~' || (keep_slash && c == '/')) {
			result += char(c);
		} else {
			result += "%" + StringUtil::Upper(Hex(string(1, char(c))));
		}
	}
	return result;
}

static string Presign(ClientContext &context, const string &url, int64_t valid_s) {
	if (valid_s < 1 || valid_s > MAX_EXPIRES_S / 2) {
		throw InvalidInputException("s3_presign: valid_s must be between 1 and %lld", MAX_EXPIRES_S / 2);
	}
	auto slash = url.find('/', 5);
	if (!StringUtil::StartsWith(url, "s3://") || slash == string::npos || slash == 5 || slash + 1 == url.size()) {
		throw InvalidInputException("s3_presign: expected s3://bucket/key, got \"%s\"", url);
	}
	auto bucket = url.substr(5, slash - 5), key = url.substr(slash + 1);

	auto match = SecretManager::Get(context).LookupSecret(CatalogTransaction::GetSystemCatalogTransaction(context), url,
	                                                      "s3");
	if (!match.HasMatch()) {
		throw InvalidInputException("s3_presign: no S3 secret for \"%s\"", url);
	}
	auto &secret = dynamic_cast<const KeyValueSecret &>(match.GetSecret());
	auto setting = [&](const char *name, const char *otherwise) {
		auto value = secret.TryGetValue(name);
		return value.IsNull() || value.ToString().empty() ? string(otherwise) : value.ToString();
	};
	auto key_id = setting("key_id", ""), secret_key = setting("secret", ""), token = setting("session_token", "");
	if (key_id.empty() || secret_key.empty()) {
		throw InvalidInputException("s3_presign: the S3 secret for \"%s\" has no key", url);
	}
	auto region = setting("region", "us-east-1"), host = setting("endpoint", "s3.amazonaws.com");
	auto scheme = setting("use_ssl", "true") == "false" ? "http://" : "https://";
	auto path = "/" + UriEncode(key, true);
	if (setting("url_style", "path") == "vhost") {
		host = bucket + "." + host;
	} else {
		path = "/" + UriEncode(bucket, false) + path;
	}

	auto now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch());
	time_t signed_at = time_t(now.count() - now.count() % valid_s);
	struct tm utc;
	gmtime_r(&signed_at, &utc);
	char stamp[17], date[9];
	strftime(stamp, sizeof(stamp), "%Y%m%dT%H%M%SZ", &utc);
	strftime(date, sizeof(date), "%Y%m%d", &utc);

	auto scope = string(date) + "/" + region + "/s3/aws4_request";
	// alphabetical order is part of the standard
	auto query = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" + UriEncode(key_id + "/" + scope, false) +
	             "&X-Amz-Date=" + stamp + "&X-Amz-Expires=" + std::to_string(2 * valid_s) +
	             (token.empty() ? "" : "&X-Amz-Security-Token=" + UriEncode(token, false)) +
	             "&X-Amz-SignedHeaders=host";
	auto canonical = "GET\n" + path + "\n" + query + "\nhost:" + host + "\n\nhost\nUNSIGNED-PAYLOAD";
	auto to_sign = string("AWS4-HMAC-SHA256\n") + stamp + "\n" + scope + "\n" + Hex(Sha256(canonical));
	auto signing_key = Hmac(Hmac(Hmac(Hmac("AWS4" + secret_key, date), region), "s3"), "aws4_request");
	return scheme + host + path + "?" + query + "&X-Amz-Signature=" + Hex(Hmac(signing_key, to_sign));
}

static void PresignFunction(const DataChunk &args, ExpressionState &state, Vector &result) {
	for (idx_t i = 0; i < args.size(); i++) {
		auto url = args.GetValue(0, i), valid_s = args.GetValue(1, i);
		result.SetValue(i, url.IsNull() || valid_s.IsNull()
		                       ? Value(LogicalType::VARCHAR)
		                       : Value(Presign(state.GetContext(), url.GetValue<string>(), valid_s.GetValue<int64_t>())));
	}
}

void RegisterS3Presign(ExtensionLoader &loader) {
	ScalarFunction presign("s3_presign", {LogicalType::VARCHAR, LogicalType::BIGINT}, LogicalType::VARCHAR,
	                       PresignFunction);
	presign.SetVolatile();
	presign.SetFallible(); // may throw: without this an exception would invalidate the whole database
	loader.RegisterFunction(presign);
}

} // namespace duckdb
