// rls_authorize(sid, query) -> the statements to run instead, or NULL: quack_authorization_function
//
// Quack calls this for every query of a client, before it runs. DuckLake sends 10 to 25 small catalog queries per user
// query, so this has to be cheap: no SQL is run here.
//   1. Rewrite: functions that show more than the filtered views, and tables of inlined rows, become calls into gate.sec.
//   2. Check the rewritten query against a list of what a reader's DuckLake needs. What is not on the list is refused.
//   3. Put in front of it what sets up the session's variables (policy.sql), but only if a commit has happened since.
// Who may see what is decided in policy.sql, not here.
#include "duckdb.hpp"
#include "duckdb/common/serializer/serializer.hpp"
#include "duckdb/logging/logger.hpp"
#include "duckdb/main/client_context_state.hpp"
#include "duckdb/main/connection_manager.hpp"
#include "duckdb/main/extension/extension_loader.hpp"
#include "duckdb/parser/parser.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/planner/extension_callback.hpp"
#include "duckdb/transaction/meta_transaction.hpp"

#include "re2/re2.h"
#include "sessions.hpp"

#include <atomic>
#include <set>

namespace duckdb {

// -------------------------------------------------------------------------------- has anything been committed?
// Every connection of the server reports its writes, in this order: "writing" goes up before the commit, "commits" goes
// up after it, then "writing" goes down. So writing = 0 and the same number of commits means: nothing has changed.
static std::atomic<idx_t> g_writing {0}, g_commits {1};

class WriteWatcher : public ClientContextState {
public:
	~WriteWatcher() override {
		Done(false);
	}
	void StatementEnd(ClientContext &context) override { // before an autocommit, and before any COMMIT
		if (!writing && context.transaction.HasActiveTransaction() &&
		    context.transaction.ActiveTransaction().ModifiedDatabase()) {
			writing = true;
			g_writing++;
		}
	}
	void TransactionCommit(MetaTransaction &transaction, ClientContext &) override {
		Done(transaction.ModifiedDatabase() != nullptr);
	}
	void TransactionRollback(MetaTransaction &, ClientContext &) override {
		Done(false);
	}

private:
	void Done(bool modified) {
		if (writing || modified) {
			g_commits++;
		}
		if (writing) {
			writing = false;
			g_writing--;
		}
	}
	bool writing = false;
};

class WatchConnections : public ExtensionCallback {
public:
	void OnConnectionOpened(ClientContext &context) override {
		context.registered_state->GetOrCreate<WriteWatcher>("rls_write_watcher");
	}
};

// ------------------------------------------------------------------------------------------- the query as a tree
// DuckDB's own serializer walks the parsed query. It visits everything there is, so nothing can be overlooked here.
struct Node {
	enum class Kind { OBJECT, LIST, SCALAR };
	Kind kind;
	string tag, value;
	vector<unique_ptr<Node>> children;

	const Node *Find(const char *name) const {
		for (auto &child : children) {
			if (child->tag == name) {
				return child.get();
			}
		}
		return nullptr;
	}
	string Get(const char *name) const {
		auto child = Find(name);
		return child && child->kind == Kind::SCALAR ? child->value : string();
	}
};

class TreeBuilder : public Serializer {
public:
	explicit TreeBuilder(ClientContext &context) {
		options.serialize_enum_as_string = true;
		options.serialize_default_values = true;
		options.storage_compatibility = context.db->config.options.storage_compatibility;
		root.kind = Node::Kind::OBJECT;
		stack.push_back(&root);
	}
	Node root;

	void OnPropertyBegin(const field_id_t, const char *name) final {
		tag = name;
	}
	void OnPropertyEnd() final {
	}
	void OnOptionalPropertyBegin(const field_id_t, const char *name, bool) final {
		tag = name;
	}
	void OnOptionalPropertyEnd(bool) final {
	}
	void OnObjectBegin() final {
		Push(Node::Kind::OBJECT);
	}
	void OnObjectEnd() final {
		stack.pop_back();
	}
	void OnListBegin(idx_t) final {
		Push(Node::Kind::LIST);
	}
	void OnListEnd() final {
		stack.pop_back();
	}
	void OnNullableBegin(bool present) final {
		if (!present) {
			WriteNull();
		}
	}
	void OnNullableEnd() final {
	}
	void WriteNull() final {
		Add(Node::Kind::SCALAR);
	}
	void WriteValue(bool v) final {
		Scalar(v ? "true" : "false");
	}
	void WriteValue(uint8_t v) final {
		Scalar(std::to_string(v));
	}
	void WriteValue(int8_t v) final {
		Scalar(std::to_string(v));
	}
	void WriteValue(uint16_t v) final {
		Scalar(std::to_string(v));
	}
	void WriteValue(int16_t v) final {
		Scalar(std::to_string(v));
	}
	void WriteValue(uint32_t v) final {
		Scalar(std::to_string(v));
	}
	void WriteValue(int32_t v) final {
		Scalar(std::to_string(v));
	}
	void WriteValue(uint64_t v) final {
		Scalar(std::to_string(v));
	}
	void WriteValue(int64_t v) final {
		Scalar(std::to_string(v));
	}
	void WriteValue(hugeint_t v) final {
		Scalar(v.ToString());
	}
	void WriteValue(uhugeint_t v) final {
		Scalar(v.ToString());
	}
	void WriteValue(float v) final {
		Scalar(std::to_string(v));
	}
	void WriteValue(double v) final {
		Scalar(std::to_string(v));
	}
	void WriteValue(const string_t v) final {
		Scalar(v.GetString());
	}
	void WriteValue(const string &v) final {
		Scalar(v);
	}
	void WriteValue(const char *v) final {
		Scalar(v);
	}
	void WriteDataPtr(const_data_ptr_t, idx_t) final {
		Scalar("(binary)");
	}

private:
	Node &Add(Node::Kind kind) {
		auto node = make_uniq<Node>();
		node->kind = kind;
		node->tag = tag;
		stack.back()->children.push_back(std::move(node));
		return *stack.back()->children.back();
	}
	void Push(Node::Kind kind) {
		stack.push_back(&Add(kind));
		tag.clear();
	}
	void Scalar(string value) {
		Add(Node::Kind::SCALAR).value = std::move(value);
	}
	string tag;
	vector<Node *> stack;
};

// --------------------------------------------------------------------------------------------- what a reader may run
struct Refused : std::runtime_error {
	using std::runtime_error::runtime_error;
};

using Names = std::set<string>;
using Sources = std::map<string, std::pair<string, string>>;

static void Require(bool ok, const char *what, const string &name) {
	if (!ok) {
		throw Refused(string(what) + " " + name);
	}
}

class Checker {
public:
	//! Tables of inlined and withheld rows the query reads: "inlined_7_13" -> "inlined", "7, 13"
	Sources sources;

	void Check(const Node &node) {
		if (node.kind == Node::Kind::OBJECT) {
			auto expression = node.Get("class"), type = node.Get("type");
			if (expression == "CONSTANT") {
				return;
			}
			if (!expression.empty()) {
				CheckExpression(node, expression);
			} else if (!type.empty()) {
				CheckClause(node, type);
			}
			if (node.tag == "cte_map") {
				CheckNames(node);
			}
		}
		for (auto &child : node.children) {
			if (!(child->tag == "function" && node.Get("type") == "TABLE_FUNCTION")) { // done by TableFunction
				Check(*child);
			}
		}
	}

private:
	void CheckExpression(const Node &node, const string &expression) {
		static const Names allowed {"BETWEEN",  "CASE", "CAST",     "COLUMN_REF", "COMPARISON", "CONJUNCTION",
		                            "FUNCTION", "STAR", "OPERATOR", "SUBQUERY",   "TYPE"};
		Require(allowed.count(expression), "expression", expression);
		if (expression == "FUNCTION") {
			static const Names functions {"sum",         "-",          "max",         "min",         "count",
			                              "count_star",  "list",       "length",      "list_append", "list_value",
			                              "struct_pack", "starts_with", "current_database"};
			auto name = node.Get("function_name");
			Require(node.Get("schema").empty() && node.Get("catalog").empty() && functions.count(name), "function", name);
		} else if (expression == "CAST" && node.Get("try_cast") != "true") {
			// an error message quotes the value that could not be converted; these conversions cannot fail
			static const Names types {"VARCHAR", "STRUCT", "LIST", "MAP"};
			auto type = node.Find("type_expr");
			auto name = type ? StringUtil::Upper(type->Get("type_name")) : string();
			Require(types.count(name), "cast to", name);
		}
	}

	void CheckClause(const Node &node, const string &type) {
		static const Names allowed {"SELECT_NODE", "SET_OPERATION_NODE", "RECURSIVE_CTE_NODE", "SUBQUERY",
		                            "JOIN",        "EMPTY",              "BASE_TABLE",         "TABLE_FUNCTION",
		                            "ASCENDING",   "DESCENDING",         "ORDER_DEFAULT",      "ORDER_MODIFIER",
		                            "LIMIT_MODIFIER", "DISTINCT_MODIFIER"};
		Require(allowed.count(type), "clause", type);
		if (type == "BASE_TABLE") {
			static const duckdb_re2::RE2 catalog_table("ducklake_[a-z0-9_]+");
			auto name = node.Get("table_name"), schema = node.Get("schema_name");
			auto path = node.Find("qualified_name") ? node.Find("qualified_name")->Find("path") : nullptr;
			auto unqualified = path && path->children.size() == 1 && schema.empty();
			Require(node.Get("catalog_name").empty() &&
			            (unqualified ? IsLocalName(name)
			                         : schema == "main" && duckdb_re2::RE2::FullMatch(name, catalog_table)),
			        "table", schema + "." + name);
		} else if (type == "TABLE_FUNCTION") {
			TableFunction(*node.Find("function"));
		}
	}

	//! DuckLake's own names for common table expressions. No others: a name that also exists in the database could
	//! mean the one or the other.
	static bool IsLocalName(const string &name) {
		static const duckdb_re2::RE2 names("schema_tree|inlined|inlined_dels|main_results|col_\\d+_stats");
		return duckdb_re2::RE2::FullMatch(name, names);
	}
	static void CheckNames(const Node &cte_map) {
		auto map = cte_map.Find("map");
		for (auto &entry : map ? map->children : cte_map.children) {
			Require(IsLocalName(entry->Get("key")), "common table expression", entry->Get("key"));
		}
	}

	void TableFunction(const Node &function) {
		static const std::map<string, idx_t> functions {{"inlined", 2},        {"withheld", 2},     {"inlined_delete", 1},
		                                                {"server_tables", 0},  {"server_schemas", 0}, {"server_views", 0},
		                                                {"server_functions", 0}, {"server_info", 0}};
		auto name = function.Get("function_name");
		auto it = functions.find(name);
		auto arguments = function.Find("arguments");
		Require(it != functions.end() && function.Get("schema") == "sec" && function.Get("catalog").empty() &&
		            arguments && arguments->children.size() == it->second,
		        "table function", name);
		vector<string> numbers;
		for (auto &argument : arguments->children) {
			auto expression = argument->Find("expression");
			auto literal = expression && expression->Get("class") == "CONSTANT" ? expression->Find("literal") : nullptr;
			auto number = literal && literal->Get("kind") == "INTEGER" ? literal->Get("text") : string();
			Require(!number.empty() && number.size() < 19 && number.find_first_not_of("0123456789") == string::npos,
			        "argument of", name);
			numbers.push_back(number);
		}
		if (numbers.size() == 2) {
			sources[name + "_" + numbers[0] + "_" + numbers[1]] = {name, numbers[0] + ", " + numbers[1]};
		}
	}
};

//! Replacements insert names and numbers only, never quotes: they cannot end a string literal of the query.
static string Rewrite(string query) {
	for (auto &pair : vector<std::pair<string, string>> {{"duckdb_tables()", "sec.server_tables()"},
	                                                     {"duckdb_schemas()", "sec.server_schemas()"},
	                                                     {"duckdb_views()", "sec.server_views()"},
	                                                     {"duckdb_functions()", "sec.server_functions()"},
	                                                     {"information_schema.tables", "sec.server_info()"}}) {
		query = StringUtil::Replace(query, pair.first, pair.second);
	}
	static const duckdb_re2::RE2 inlined("\"main\"\\.\"ducklake_inlined_data_(\\d+)_(\\d+)\""),
	    withheld("\"main\"\\.\"ducklake_withheld_(\\d+)_(\\d+)\""),
	    deletes("\"main\"\\.\"ducklake_inlined_delete_(\\d+)\"");
	duckdb_re2::RE2::GlobalReplace(&query, inlined, "sec.inlined(\\1,\\2)");
	duckdb_re2::RE2::GlobalReplace(&query, withheld, "sec.withheld(\\1,\\2)");
	duckdb_re2::RE2::GlobalReplace(&query, deletes, "sec.inlined_delete(\\1)");
	return query;
}

// -------------------------------------------------------------------------------------------------- the callback
static constexpr const char *ADMIN_ROLE = "ducklake-admin"; // sees and changes everything

//! What has to run before the query, given what the session's connection already knows
static string SetUp(Session &session, const Sources &sources, const string &snapshot) {
	// "gate" is where main.ducklake_* means the filtered views. Cheap enough to never rely on an earlier query for it.
	string result = "USE gate; ";
	auto quiet = g_writing == 0; // in this order, see WriteWatcher
	idx_t commits = g_commits;
	bool fresh = quiet && session.seen == commits;
	if (!fresh) {
		session.seen = 0;
		session.sources.clear();
		// "state" is what the decision depends on. Most commits only add data: then the decision stays, but not the files.
		result += "SET VARIABLE claims=" + Value(session.claims).ToSQLString() + "; SET VARIABLE state=(FROM sec.state); " +
		          "SET VARIABLE decision=(FROM query(CASE WHEN getvariable('state')=getvariable('decided') THEN "
		          "'SELECT getvariable(''decision'')' ELSE 'SELECT d FROM sec.decision d' END)); "
		          "SET VARIABLE decided=getvariable('state'); SET VARIABLE files=(SELECT f FROM sec.files f); ";
	}
	string set;
	for (auto &source : sources) {
		auto withheld = source.second.first == "withheld";
		auto version = withheld ? snapshot : string("any");
		auto known = session.sources.find(source.first);
		if (known != session.sources.end() && known->second == version && !version.empty()) {
			continue;
		}
		session.sources.erase(source.first);
		auto &name = source.first, &numbers = source.second.second;
		if (withheld) {
			result += "SET VARIABLE " + name + "=(SELECT sec.withheld_sql(" + numbers + ", " +
			          (snapshot.empty() ? "(SELECT max(snapshot_id) FROM cat.main.ducklake_snapshot)" : snapshot) + ")); ";
		} else { // depends on the decision only, so it stays as long as the decision does
			result += "SET VARIABLE " + name + "=(FROM query(CASE WHEN getvariable('" + name + "_for')=getvariable('state') THEN " +
			          "'SELECT getvariable(''" + name + "'')' ELSE 'SELECT sec.inlined_sql(" + numbers + ")' END)); " +
			          "SET VARIABLE " + name + "_for=getvariable('state'); ";
		}
		set += source.first + "=" + version + " ";
	}
	if (quiet && (!fresh || !set.empty())) { // the statements before this one have worked: no need to repeat them
		result += "SET VARIABLE ready=(SELECT rls_ready(" + std::to_string(session.number) + ", " +
		          std::to_string(commits) + ", '" + set + "')); ";
	}
	return result;
}

static string Authorize(ClientContext &context, const string &sid, const string &query) {
	vector<string> roles;
	Require(Sessions::Get().With(sid, [&](Session &session) { roles = session.roles; }), "session", "unknown or expired");
	if (std::find(roles.begin(), roles.end(), ADMIN_ROLE) != roles.end()) {
		static const duckdb_re2::RE2 expire("(?i)delete\\s+from\\s+\\S*ducklake_snapshot\\b");
		return duckdb_re2::RE2::PartialMatch(query, expire)
		           ? "INSERT INTO cat.main.ducklake_tag (object_id, begin_snapshot, key, value) FROM gate.sec.keep_object_tags; "
		             "INSERT INTO cat.main.ducklake_column_tag (table_id, column_id, begin_snapshot, key, value) FROM gate.sec.keep_column_tags; "
		             "INSERT INTO cat.main.ducklake_view_column_tag (view_id, column_name, begin_snapshot, key, value) FROM gate.sec.keep_view_column_tags; " +
		                 query
		           : query;
	}
	static const duckdb_re2::RE2 transaction("(?i)\\s*(BEGIN( TRANSACTION)?( READ ONLY)?|COMMIT|ROLLBACK)\\s*;?\\s*");
	if (duckdb_re2::RE2::FullMatch(query, transaction)) {
		return query;
	}
	auto rewritten = Rewrite(query);
	Parser parser(context); // the same parser, with the same settings, as for running it
	parser.ParseQuery(rewritten);
	Require(parser.statements.size() == 1 && parser.statements[0]->type == StatementType::SELECT_STATEMENT, "statement",
	        "that is not one SELECT");
	TreeBuilder tree(context);
	parser.statements[0]->Cast<SelectStatement>().Serialize(tree);
	Checker checker;
	checker.Check(tree.root);

	string snapshot;
	static const duckdb_re2::RE2 snapshot_filter("\\b(\\d{1,18}) >= "); // how DuckLake asks for the rows of a snapshot
	duckdb_re2::RE2::PartialMatch(query, snapshot_filter, &snapshot);
	string result;
	Require(Sessions::Get().With(sid, [&](Session &session) { result = SetUp(session, checker.sources, snapshot); }),
	        "session", "unknown or expired");
	return result + rewritten;
}

//! Runs on unauthenticated input and must never throw, see quack_oidc.cpp. NULL means refused.
static void AuthorizeFunction(const DataChunk &args, ExpressionState &state, Vector &result) {
	auto &context = state.GetContext();
	for (idx_t i = 0; i < args.size(); i++) {
		Value answer(LogicalType::VARCHAR);
		try {
			auto sid = args.GetValue(0, i), query = args.GetValue(1, i);
			if (!sid.IsNull() && !query.IsNull()) {
				answer = Value(Authorize(context, sid.GetValue<string>(), query.GetValue<string>()));
			}
		} catch (std::exception &ex) {
			answer = Value(LogicalType::VARCHAR);
			try {
				DUCKDB_LOG_WARNING(context, "quack_oidc: query refused: %s", string(ex.what()));
			} catch (...) { // NOLINT: logging must not change the answer
			}
		} catch (...) { // NOLINT: refused
			answer = Value(LogicalType::VARCHAR);
		}
		result.SetValue(i, answer);
	}
}

//! rls_ready(session number, commits, "variable=snapshot ..."), run by the session's own connection. Not inside BEGIN:
//! such a transaction sees an old state, and what it sees is worth nothing after it.
static void ReadyFunction(const DataChunk &args, ExpressionState &state, Vector &result) {
	auto autocommit = state.GetContext().transaction.IsAutoCommit();
	for (idx_t i = 0; i < args.size(); i++) {
		if (autocommit) {
			auto commits = args.GetValue(1, i).GetValue<idx_t>();
			auto names = StringUtil::Split(args.GetValue(2, i).GetValue<string>(), ' ');
			Sessions::Get().WithNumber(args.GetValue(0, i).GetValue<idx_t>(), [&](Session &session) {
				if (session.seen != commits) {
					session.sources.clear();
					session.seen = commits;
				}
				for (auto &name : names) {
					auto at = name.find('=');
					if (at != string::npos) {
						session.sources[name.substr(0, at)] = name.substr(at + 1);
					}
				}
			});
		}
		result.SetValue(i, Value::BOOLEAN(autocommit));
	}
}

void RegisterAuthorize(ExtensionLoader &loader) {
	auto &db = loader.GetDatabaseInstance();
	ExtensionCallback::Register(DBConfig::GetConfig(db), make_shared_ptr<WatchConnections>());
	for (auto &context : ConnectionManager::Get(db).GetConnectionList()) { // those that were there before
		context->registered_state->GetOrCreate<WriteWatcher>("rls_write_watcher");
	}
	auto varchar = LogicalType::VARCHAR, number = LogicalType::UBIGINT;
	ScalarFunction authorize("rls_authorize", {varchar, varchar}, varchar, AuthorizeFunction);
	authorize.SetVolatile();
	loader.RegisterFunction(authorize);
	ScalarFunction ready("rls_ready", {number, number, varchar}, LogicalType::BOOLEAN, ReadyFunction);
	ready.SetVolatile();
	loader.RegisterFunction(ready);
}

} // namespace duckdb
