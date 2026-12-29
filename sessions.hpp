// What the server remembers about a login, shared by quack_oidc.cpp (who is it) and authorize.cpp (what may run).
#pragma once
#include "duckdb.hpp"

#include <map>
#include <mutex>
#include <unordered_map>

namespace duckdb {

struct Session {
	string claims; // JSON for the policy
	vector<string> roles;
	int64_t exp;
	idx_t number; // names the session in SQL text; the sid is a secret
	// What the session's connection has in its variables, see authorize.cpp
	idx_t seen = 0;                    // the decision was made when this many commits had happened; 0: no decision
	std::map<string, string> sources;  // variable with the SQL of inlined or withheld rows -> snapshot
};

class Sessions {
public:
	static Sessions &Get();

	//! quack generates every sid, so a known one is never signed in again: no session can be taken over or changed.
	bool Add(const string &sid, string claims, vector<string> roles, int64_t exp);
	//! Calls f(session) if there is one that has not expired. One caller at a time: f must be quick.
	template <class F>
	bool With(const string &sid, F &&f) {
		std::lock_guard<std::mutex> guard(lock);
		auto it = sessions.find(sid);
		if (it == sessions.end() || it->second.exp <= Now()) {
			return false;
		}
		f(it->second);
		return true;
	}
	template <class F>
	void WithNumber(idx_t number, F &&f) {
		std::lock_guard<std::mutex> guard(lock);
		auto it = numbers.find(number);
		if (it != numbers.end()) {
			f(sessions.at(it->second));
		}
	}
	static int64_t Now();

private:
	std::mutex lock;
	idx_t last_number = 0;
	std::unordered_map<string, Session> sessions;
	std::unordered_map<idx_t, string> numbers;
};

} // namespace duckdb
