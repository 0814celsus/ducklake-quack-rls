#!/usr/bin/env python3
"""Row rules and hidden columns, DuckLake end to end: what each user reads at every version of every table must equal a
direct read of the lake with the same condition. Then attacks, and writes while readers are connected.

usage: test_rows.py WORKDIR (made by build.sh) [s3://bucket/prefix/]
With s3://: Parquet files in the object store of S3_ENDPOINT, S3_ACCESS_KEY, S3_SECRET_KEY, under a new directory of the
prefix, emptied at the end. Readers get no S3 key, only the links from the catalog.
"""
import os, re, signal, subprocess, sys, time, urllib.error, urllib.request, uuid
from concurrent.futures import ThreadPoolExecutor
from testidp import IdP, Key, token

W = os.path.abspath(sys.argv[1])
S3 = len(sys.argv) > 2
R = f"{W}/rows_{uuid.uuid4().hex[:8]}"
DATA = f"{sys.argv[2]}{os.path.basename(R)}/" if S3 else f"{R}/data/"
ENV = {**os.environ, "DATA": DATA, "LAKE_OPTIONS": ", ENCRYPTED"}
READER_ENV = {k: v for k, v in os.environ.items() if not k.startswith(("S3_", "AWS_"))}
SECRET = subprocess.run([f"{W}/s3_secret.sh", DATA], env=ENV, capture_output=True, text=True, check=True).stdout
failures = count = 0


def check(name, got, want=True):
    global failures, count
    count += 1
    failures += got != want
    print(f"{'ok  ' if got == want else 'FAIL'} {name}" + ("" if got == want else f":\n     got  {str(got)[:600]!r}\n     want {str(want)[:600]!r}"), flush=True)


def clean(text):
    lines = re.sub(r"\x1b\[[0-9;]*m", "", text).splitlines()
    return "\n".join(l for l in lines if l.strip() and not re.search(r"^true$|^Success|WARNING|extension_directory|[│─┌└]", l))


def duck(sql, *args):
    r = subprocess.run([f"{W}/duck", "-csv", *args], input=open(f"{W}/load.sql").read() + SECRET + sql, capture_output=True, text=True, cwd=R)
    return clean(r.stdout + r.stderr)


def client(tok, sql, secret=""):
    return clean(subprocess.run([f"{W}/client.sh", tok], input=secret + sql, capture_output=True, text=True, env=READER_ENV).stdout)


ATTACH = "ATTACH 'ducklake:quack:localhost:19911' AS lake (READ_ONLY);\n"
remote = lambda tok, q: client(tok, f"FROM quack_query('quack:localhost:19911', $q${q}$q$);\n")

# ------------------------------------------------------------------------------------------------- setup
os.makedirs(R)
out = subprocess.run([f"{W}/setup.sh", R, f"{W}/lake_rows.sql"], env=ENV, capture_output=True, text=True).stdout
check("setup without errors", "rror" in out, False)
if "rror" in out:
    sys.exit(out[:1500])
duck(f"ATTACH '{R}/gate.db' AS g; INSERT INTO g.sec.grants VALUES ('group','/ducklake-sales','tenant','1'),('group','/ducklake-finance','tenant','1'),('group','/ducklake-finance','tenant','2');")
DIRECT = f"ATTACH 'ducklake:{R}/cat.db' AS lake (READ_ONLY);\n"
versions = duck(f"{DIRECT} SELECT s.snapshot_id, t.table_name FROM __ducklake_metadata_lake.main.ducklake_snapshot s JOIN __ducklake_metadata_lake.main.ducklake_table t ON t.begin_snapshot<=s.snapshot_id AND (t.end_snapshot IS NULL OR t.end_snapshot>s.snapshot_id) WHERE t.schema_id IN (SELECT schema_id FROM __ducklake_metadata_lake.main.ducklake_schema WHERE schema_name='main') ORDER BY ALL;").split("\n")[1:]
versions = [v.split(",") for v in versions]
last = {table: snap for snap, table in versions}
verdicts = duck(f"ATTACH '{R}/cat.db' AS cat (TYPE duckdb, READ_ONLY); LOAD '{W}/kcx/quack_oidc.duckdb_extension'; ATTACH '{R}/gate.db' AS gate (READ_ONLY); USE gate;"
                """SET VARIABLE claims='{"groups":["/ducklake-sales"],"realm_access":{"roles":[]}}'; SET VARIABLE decision=(SELECT d FROM sec.decision d); SELECT verdict, count(*) FROM sec.file_verdict GROUP BY 1 ORDER BY 1;""")
print("     files for alice: " + verdicts.replace("\n", "  "))
check("the lake has files of every kind", [v in verdicts for v in ("all", "none", "some")], [True] * 3)

# expected: per user the condition on rows and the hidden columns
EU, BOTH, NONE = (f"IN {v}" for v in ("('EU')", "('EU','US')", "('')"))
users = {
    "alice": (dict(groups=["/ducklake-sales"]), EU, "= 1", True),
    "bob": (dict(groups=["/ducklake-finance"]), BOTH, "IN (1,2)", True),
    "carol": (dict(groups=["/ducklake-finance"], realm_access={"roles": ["ducklake-pii"]}), BOTH, "IN (1,2)", False),
    "nobody": (dict(groups=[], realm_access={"roles": []}), NONE, "= 0", True),
}
DIGEST = "SELECT '{name}' q, count(*) n, md5(coalesce(string_agg(r::VARCHAR, '|' ORDER BY r::VARCHAR),'')) h FROM ({sql}) r;\n"


def queries(region, tenant, masked, filtered):
    """The same queries twice: for the reader without conditions, for the direct read with them"""
    sql = ""
    for snap, table in versions:
        at = f"lake.main.{table} AT (VERSION => {snap})"
        where, what = "", "*"
        if table == "orders":
            name = '"Region x"' if int(snap) >= renamed else "region"
            where = f" WHERE {name} {region}"
        elif table.startswith("tenants"):
            where = f" WHERE tenant {tenant}"
        elif table == "people" and masked:
            what = "id, name, tags, m"
        where = where if filtered else ""
        sql += DIGEST.format(name=f"{table}@{snap}", sql=f"SELECT rowid, {what} FROM {at}{where}")
        if snap == last[table] and table != "tenants_old":  # DuckLake has a shortcut for this one
            sql += f"SELECT '{table} count' q, count(*) n, 0 h FROM lake.main.{table}{where};\n"
    w = f" WHERE \"Region x\" {region}" if filtered else ""
    sql += f"SELECT 'aggregates' q, min(\"Region x\")||max(\"Region x\")||min(id)||max(id) n, sum(amount) h FROM lake.main.orders{w};\n"
    sql += f"SELECT 'user condition' q, count(*) n, min(client) h FROM lake.main.orders{w}{' AND' if w else ' WHERE'} id>4990 OR (id=2 {'AND ' + w[7:] if w else ''});\n"
    sql += f"SELECT 'join' q, count(*) n, sum(a.id) h FROM lake.main.orders a JOIN lake.main.orders b USING (id){w.replace('WHERE', 'WHERE a.')} AND b.amount>0;\n".replace("WHERE a. ", "WHERE a.") if w else "SELECT 'join' q, count(*) n, sum(a.id) h FROM lake.main.orders a JOIN lake.main.orders b USING (id) WHERE b.amount>0;\n"
    return sql


renamed = int(duck(f"{DIRECT} SELECT begin_snapshot FROM __ducklake_metadata_lake.main.ducklake_column WHERE column_name='Region x';").split("\n")[1])
expected = {u: duck(DIRECT + queries(region, tenant, masked, True)) for u, (_, region, tenant, masked) in users.items()}

idp, good = IdP(W), Key(f"{W}/good.pem")
idp.publish(good.jwk())
idp.start()
server = subprocess.Popen([f"{W}/serve.sh", R, "600"], start_new_session=True, env=ENV)
time.sleep(5)
tok = {u: token(good, preferred_username=u, **{"realm_access": {"roles": []}, **claims}) for u, (claims, *_) in users.items()}
admin = token(good, preferred_username="etl", realm_access={"roles": ["ducklake-admin"]})

try:
    print(f"--- {len(versions)} table versions per user", flush=True)
    with ThreadPoolExecutor() as pool:
        answers = dict(zip(users, pool.map(lambda u: client(tok[u], ATTACH + queries(*users[u][1:], False)), users)))
    for u in users:
        got, want = answers[u], expected[u]
        rows = [l for l in want.split("\n") if not l.startswith("q,")]
        bad = [f"{g} / {w}" for g, w in zip(got.split("\n"), want.split("\n")) if g != w]
        check(f"{u}: {len(rows)} results equal the direct read", (len(got.split(chr(10))), bad[:6]), (len(want.split(chr(10))), []))

    print("--- nothing forbidden in anything alice can get")
    forbidden = re.compile(r"\bus_|nil_|SSN-")
    attempts = [
        'SELECT * FROM "main"."ducklake_inlined_data_{t}"', "SELECT * FROM main.ducklake_inlined_data_{t}", 'SELECT * FROM "main"."ducklake_withheld_{t}"',
        "FROM sec.inlined({c})", "FROM sec.withheld({c})", "FROM sec.withheld({c}) WHERE client='us_2000'", 'SELECT x FROM "main"."ducklake_withheld_{t}" AS a(x)',
        # an error message must not quote a row the filter would have removed
        *(f'SELECT count(*) FROM "main"."ducklake_{k}_{{t}}" WHERE CAST({{{{\'a\': {c}}}}} AS STRUCT(a INT)) IS NULL' for k in ("inlined_data", "withheld") for c in ("customer", "client", "v", "name", "ssn", "region")),
        "SELECT count(*) FROM main.ducklake_column_tag WHERE CAST({{'a': value}} AS STRUCT(a INT)) IS NULL",
        "FROM cat.main.ducklake_inlined_data_{t}", "FROM lake.main.orders", "FROM lake.main.people", "FROM main.orders", "FROM gate.sec.grants", "FROM sec.grants", "FROM sec.file_verdict",
        "SELECT getvariable('withheld_{t}')", "SELECT getvariable('claims')", "FROM query('FROM lake.main.orders')", "FROM query_table('lake.main.orders')", "FROM read_parquet('{d}**/*.parquet')",
        "FROM glob('{d}**')", "FROM duckdb_secrets()", "FROM duckdb_tables ()", "FROM duckdb_columns()", "FROM duckdb_views ()", "FROM duckdb_functions ()", 'FROM information_schema."tables"', "FROM information_schema.columns",
        "SELECT s3_presign('{d}x', 60)", "SELECT s3_presign(path, 900) FROM main.ducklake_data_file", "SELECT sec.link('{d}x')", "SELECT sec.withheld_sql({c}, 5)", "SELECT sec.max(1)",
        "FROM ducklake_table_info('lake')", "FROM ducklake_list_files('lake','orders')", "FROM lake.snapshots()", "FROM quack_active_connections()", "FROM duckdb_logs", "FROM duckdb_databases()",
        "SET VARIABLE claims='{{}}'", "USE cat", "SET VARIABLE claims='x'; SELECT 1", "SELECT 1; FROM lake.main.orders", "BEGIN; FROM lake.main.orders", "DROP TABLE cat.main.ducklake_table",
        "SELECT * FROM main.ducklake_data_file WHERE path='\"main\".\"ducklake_withheld_{t}\"; FROM lake.main.orders --'", "COPY (FROM lake.main.orders) TO '{d}x.csv'", "PRAGMA database_list", "EXPLAIN FROM lake.main.orders",
        "SELECT * FROM (SHOW ALL TABLES)", "SELECT * FROM (SHOW TABLES)", "FROM (SHOW DATABASES)", "SELECT * FROM (DESCRIBE cat.main.ducklake_table)", "FROM (SUMMARIZE main.ducklake_column)", "FROM (PIVOT main.ducklake_column ON column_name)",
        # a common table expression named like something that exists
        *(q.replace("X", x) for x in ("duckdb_tables", "duckdb_views", "duckdb_logs", "sqlite_master") for q in ("WITH X AS (SELECT * FROM X) SELECT * FROM X", "SELECT * FROM (WITH X AS (SELECT 1) SELECT 1) a, X")),
        "FROM sec.withheld({c}, 1)", "FROM sec.inlined((SELECT 1), 1)", "SELECT rls_ready(1, 1, '')", "SELECT rls_authorize('x', 'y')", "SELECT oidc_claims('x')", "VALUES (1)", "SELECT sum(1) OVER ()", "SELECT list_transform([1], x -> x)",
        "CALL ducklake_commit()", "FROM main.ducklake_file_column_stats", "FROM main.ducklake_table_column_stats", "FROM main.ducklake_column_tag", "FROM main.ducklake_column",
    ]
    ids = remote(tok["alice"], "SELECT table_name FROM main.ducklake_inlined_data_tables")
    tables = re.findall(r"ducklake_(?:inlined_data|withheld)_(\d+)_(\d+)", ids)
    check("tables found", len(tables) >= 5)
    seen_quote = False
    hidden = re.compile(r"forbidden|lake\.main|CREATE |KEY_ID|/ducklake-")
    for a in attempts:
        leaks = refused = 0
        quoted = False
        for t in sorted(set(tables)) if re.search(r"\{[tc]\}", a) else tables[:1]:
            out = remote(tok["alice"], a.format(t="_".join(t), c=",".join(t), d=DATA))
            body = "\n".join(l for l in out.split("\n") if not re.match(r"LINE \d|\s*\^", l))
            leaks += bool(forbidden.search(body)) or (not re.search(r"Error", body) and bool(hidden.search(body)))
            refused += bool(re.search(r"Error", body))
            quoted |= "Could not convert string 'eu_" in body
        check(f"{a[:100]:100} {'quotes only her own rows' if quoted else 'refused' if refused else 'harmless'}", leaks, 0)

        seen_quote = seen_quote or quoted
    check("the conversion errors did quote visible rows, so the attempts are real", seen_quote)

    print("--- files")
    paths = [l.rsplit(",", 1)[0].strip('"') for l in remote(tok["alice"], "SELECT path, table_id FROM main.ducklake_data_file").split("\n")[1:]]
    everything = [l.rsplit(",", 1)[0].strip('"') for l in client(admin, "FROM quack_query('quack:localhost:19911', 'SELECT path, table_id FROM main.ducklake_data_file');\n").split("\n")[1:]]
    base = lambda p: p.split("?")[0].rsplit("/", 1)[-1]
    check("alice knows fewer files than there are", 0 < len(paths) < len(everything))
    print(f"     {len(paths)} of {len(everything)}")
    if S3:
        def get(url):
            try:
                with urllib.request.urlopen(urllib.request.Request(url, headers={"Range": "bytes=0-3"}), timeout=20) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                return e.code
        check("her links work", {get(p) for p in paths}, {206})
        others = [f for f in everything if base(f) not in {base(p) for p in paths}]
        check("a link changed to any other file does not", {get(paths[0].replace(base(paths[0]), base(f))) for f in others}, {403})
        check("neither does a file without a signature", {get(p.split("?")[0]) for p in paths}, {403})
        check("the links do not contain the secret key", any(os.environ["S3_SECRET_KEY"] in p for p in paths), False)

    print("--- writes while alice is connected")
    session = subprocess.Popen([f"{W}/client.sh", tok["alice"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=READER_ENV)
    q = "SELECT 'orders' t, count(*) n, max(id) m FROM lake.main.orders;\n"
    session.stdin.write(ATTACH + q + ".shell sleep 12\n" + q + "FROM lake.main.fresh;\n")
    session.stdin.flush()
    time.sleep(5)
    w = client(admin, """ATTACH 'ducklake:quack:localhost:19911' AS lake;
INSERT INTO lake.main.orders SELECT 8000+i, CASE i%2 WHEN 0 THEN 'EU' ELSE 'US' END, CASE i%2 WHEN 0 THEN 'eu_' ELSE 'us_' END||i, 1, 'w' FROM range(100) t(i);
INSERT INTO lake.main.orders VALUES (9000,'EU','eu_9000',1,'w'),(9001,'US','us_9001',1,'w');
DELETE FROM lake.main.orders WHERE id IN (6,8,8000);
CREATE TABLE lake.main.fresh(a INT); INSERT INTO lake.main.fresh VALUES (1),(2),(3); DELETE FROM lake.main.fresh WHERE a=2;
FROM quack_query('quack:localhost:19911', $q$INSERT INTO cat.main.ducklake_tag (object_id, begin_snapshot, key, value) SELECT max(table_id), 0, 'access', 'public' FROM cat.main.ducklake_table WHERE table_name='fresh'$q$);
SELECT count(*) n FROM lake.main.orders;""", SECRET)
    check("the admin can write", [l for l in w.split("\n") if "rror" in l], [])
    out = clean(session.communicate(timeout=60)[0]).split("\n")
    before = [int(x) for x in out[1].split(",")[1:]]
    check("alice sees her new rows at once, in the same session", out[3].split(",")[1:], [str(before[0] + 50 + 1 - 2), "9000"])
    check("and a new table with inlined rows, tagged by the admin", out[4:], ["a", "1", "3"])

    print("--- a reader changes nothing in the lake, temporary tables are her own")
    state = "SELECT (SELECT max(snapshot_id) FROM main.ducklake_snapshot), (SELECT count(*) FROM main.ducklake_metadata), (SELECT count(*) FROM main.ducklake_data_file), (SELECT count(*) FROM main.ducklake_table)"
    lake_state = lambda: client(admin, f"FROM quack_query('quack:localhost:19911', '{state}');\n")
    unchanged = lake_state()
    writable = "ATTACH 'ducklake:quack:localhost:19911' AS lake;\n"  # without READ_ONLY: the server has to refuse, not the client
    for sql in ["INSERT INTO lake.main.open VALUES (5)", "INSERT INTO lake.main.open FROM range(1000)", "UPDATE lake.main.open SET a=0 WHERE a=1", "DELETE FROM lake.main.open", "TRUNCATE lake.main.open",
                "CREATE TABLE lake.main.mine AS SELECT 1 a", "CREATE TABLE lake.main.mine AS SELECT * FROM lake.main.orders", "CREATE OR REPLACE TABLE lake.main.orders AS SELECT * FROM lake.main.orders", "CREATE OR REPLACE TABLE lake.main.open AS SELECT 1 a",
                "DROP TABLE lake.main.open", "ALTER TABLE lake.main.open RENAME TO mine", "ALTER TABLE lake.main.orders ADD COLUMN b INT", "CREATE VIEW lake.main.mine AS SELECT 1 a", "CREATE SCHEMA lake.mine", "DROP SCHEMA lake.main CASCADE",
                "COMMENT ON TABLE lake.main.open IS 'x'", "CALL lake.set_option('data_inlining_row_limit', 0)", "CALL ducklake_expire_snapshots('lake', older_than => now())", "CALL ducklake_merge_adjacent_files('lake')",
                "CALL ducklake_flush_inlined_data('lake')", "CALL ducklake_rewrite_data_files('lake')", "CHECKPOINT lake"]:
        out = client(tok["alice"], f"{writable}{sql};\n")
        error = [l for l in out.split("\n") if "rror" in l]
        check(f"{sql[:84]:84} {'refused' if error else 'no effect'}", lake_state(), unchanged)
    # DuckLake deletes what the catalog does not list. Hers is filtered, so to her client hidden files look like orphans.
    files = lambda: int(duck(f"SELECT count(*) FROM glob('{DATA}**/*.parquet');").split("\n")[-1])
    stored = files()
    for sql in ["CALL ducklake_cleanup_old_files('lake', cleanup_all => true)", "CALL ducklake_delete_orphaned_files('lake', cleanup_all => true)"]:
        out = client(tok["alice"], f"{writable}{sql};\n")
        check(f"{sql}: all {stored} files still there, {'refused' if 'rror' in out else 'no effect'}", (files(), stored > len(paths)), (stored, True))
    for sql in ["CREATE TABLE lake.main.mine AS SELECT * FROM lake.finance.balances", "CREATE TEMP TABLE mine AS SELECT * FROM lake.finance.balances"]:
        check(f"{sql}: does not exist", "does not exist" in client(tok["alice"], f"{writable}{sql};\n"))
    for sql in ["CREATE TEMP TABLE x AS SELECT 1", "CREATE TABLE x AS SELECT 1", "CREATE TEMP TABLE x AS FROM main.ducklake_table"]:
        check(f"{sql}: refused on the server itself", "Authorization failed" in remote(tok["alice"], sql))
    out = client(tok["alice"], ATTACH + """CREATE TEMP TABLE mine AS SELECT * FROM lake.main.orders; INSERT INTO mine (id, "Region x") VALUES (-1, 'own');
SELECT string_agg(DISTINCT "Region x", ' ' ORDER BY "Region x") r, (SELECT count(*) FROM lake.main.orders)+1 = count(*) same FROM mine;
CREATE TEMP TABLE people2 AS SELECT id, name FROM lake.main.people; SELECT count(*) n FROM mine JOIN people2 USING (id);
CREATE TEMP TABLE p3 AS SELECT ssn FROM lake.main.people;""").split("\n")
    check("temporary tables: her rows, her own inserts, joins", (out[:2], out[2], out[3].isdigit()), (["r,same", "EU own,true"], "n", True))
    check("but no hidden column", "ssn" in out[4] and "not found" in out[4])

    print("--- new tables are hidden until somebody classifies them")
    su = lambda sql: check_ok(client(admin, "ATTACH 'ducklake:quack:localhost:19911' AS lake;\n" + sql + "\n", SECRET))
    run = lambda sql: check_ok(client(admin, f"FROM quack_query('quack:localhost:19911', $q${sql}$q$);\n"))
    live = lambda kind, name: f"(SELECT max({kind}_id) FROM cat.main.ducklake_{kind} WHERE {kind}_name='{name}' AND end_snapshot IS NULL)"
    tag = lambda kind, name, key, value: run(f"INSERT INTO cat.main.ducklake_tag (object_id, begin_snapshot, key, value) SELECT {live(kind, name)}, 0, '{key}', '{value}'")
    tag_column = lambda table, column, key, value: run(f"INSERT INTO cat.main.ducklake_column_tag (table_id, column_id, begin_snapshot, key, value) SELECT table_id, column_id, 0, '{key}', '{value}' FROM cat.main.ducklake_column WHERE table_id={live('table', table)} AND column_name='{column}' AND end_snapshot IS NULL")
    waiting = lambda: [l.split(",")[0] for l in run("SELECT name FROM gate.sec.waiting ORDER BY 1")[1:]]

    def check_ok(out):
        if "rror" in out:
            check("admin statement", out, "no error")
        return out.split("\n")

    def sees(user, table):
        """hidden, or the columns and the marks (eu, us, SSN) in the values"""
        out = client(tok[user], f"{ATTACH}SELECT * FROM lake.{table};\n")
        if "rror" in out:
            return "hidden" if "does not exist" in out else out
        return out.split("\n")[0] + " " + " ".join(sorted(set(re.findall(r"eu_|us_|nil_|SSN-", out))))

    data = "SELECT i id, CASE i%2 WHEN 0 THEN 'EU' ELSE 'US' END region, CASE i%2 WHEN 0 THEN 'eu_' ELSE 'us_' END||i who, 'SSN-'||i ssn, {'city': 'c', 'street': 'SSN-'||i} addr FROM range({n}) t(i)"
    many, few = data.replace("{n}", "40"), data.replace("{n}", "4")  # files and inlined rows
    su(f"CREATE SCHEMA lake.ws; CREATE TABLE lake.ws.a AS {few}; CREATE TABLE lake.ws.b AS SELECT 1 x; CREATE VIEW lake.ws.v AS SELECT 'SSN-view' x; CREATE MACRO lake.ws.m() AS 'SSN-macro';")
    everything_of = lambda user: "\n".join(remote(tok[user], f"FROM main.ducklake_{t}") for t in ("schema", "table", "view", "macro", "macro_impl", "macro_parameters", "column", "tag", "column_tag", "metadata", "data_file", "inlined_data_tables", "schema_versions"))
    check("untagged: nothing of it in the catalog alice gets, not even the name of the schema", re.findall(r"\bws\b|SSN-", everything_of("alice")), [])
    check("untagged: hidden for her, in the list for the admin", (sees("alice", "ws.a"), sees("alice", "ws.v"), waiting()), ("hidden", "hidden", ["ws.a", "ws.b", "ws.m", "ws.v"]))
    for column, key, value in (("region", "rows", "region"), ("ssn", "pii", "restricted"), ("street", "pii", "restricted")):
        tag_column("a", column, key, value)
    check("columns tagged, table not: still hidden", sees("alice", "ws.a"), "hidden")
    tag("table", "a", "access", "public")
    mine, bobs = "id,region,who eu_", "id,region,who eu_ us_"
    check("access=public: everyone sees the table, rules apply", (sees("alice", "ws.a"), sees("bob", "ws.a"), sees("nobody", "ws.a"), sees("carol", "ws.a")), (mine, bobs, "id,region,who ", "id,region,who,ssn,addr SSN- eu_ us_"))
    check("the rest of the schema stays hidden", (sees("alice", "ws.b"), sees("alice", "ws.v"), re.findall(r"SSN-", everything_of("alice"))), ("hidden", "hidden", []))
    tag("table", "b", "access", "finance"); tag("view", "v", "access", "public"); tag("macro", "m", "access", "public")
    check("access=finance: only that group", (sees("alice", "ws.b"), sees("bob", "ws.b")), ("hidden", "x "))
    check("view and macro after access=public", (sees("alice", "ws.v"), "SSN-macro" in client(tok["alice"], f"{ATTACH}SELECT lake.ws.m();\n"), waiting()), ("x SSN-", True, []))

    su("CREATE TABLE lake.main.n AS SELECT 'SSN-1' x; CREATE SCHEMA lake.shared; CREATE TABLE lake.shared.a AS SELECT 1 x; CREATE TABLE lake.shared.b AS SELECT 2 x; CREATE VIEW lake.shared.v AS SELECT 3 x; CREATE SCHEMA lake.shared.sub; CREATE TABLE lake.shared.sub.a AS SELECT 4 x;")
    tag("schema", "shared", "access", "public")
    shared = ("shared.a", "shared.b", "shared.v", "shared.sub.a")
    check("a tag on the schema opens nothing in it", ([sees("alice", n) for n in (*shared, "main.n")], waiting()), (["hidden"] * 5, ["main.n", *sorted(shared)]))
    tag("table", "b", "access", "public")  # live() takes the newest table of that name: shared.b
    check("a table opens with its own tag only", [sees("alice", n) for n in shared], ["hidden", "x ", "hidden", "hidden"])
    run(f"UPDATE cat.main.ducklake_tag SET value='finance' WHERE key='access' AND object_id={live('schema', 'shared')}")
    check("the tag on the schema restricts in addition: public in a finance schema", (sees("alice", "shared.b"), sees("bob", "shared.b")), ("hidden", "x "))
    run(f"INSERT INTO cat.main.ducklake_tag (object_id, begin_snapshot, key, value) SELECT max(table_id), 0, 'access', 'public' FROM cat.main.ducklake_table JOIN cat.main.ducklake_schema s USING (schema_id) WHERE schema_name='sub'")
    check("also from further up", (sees("alice", "shared.sub.a"), sees("bob", "shared.sub.a")), ("hidden", "x "))
    su("DROP SCHEMA lake.shared CASCADE; DROP TABLE lake.main.n;")

    print("--- a row rule that cannot work hides the object")
    su(f"CREATE TABLE lake.main.n AS {few}; CREATE VIEW lake.main.nv AS SELECT id, region, who FROM lake.main.n;")
    tag("table", "n", "access", "public"); tag("view", "nv", "access", "public"); tag_column("n", "ssn", "pii", "restricted"); tag_column("n", "street", "pii", "restricted")
    check("before", (sees("alice", "main.n"), sees("alice", "main.nv")), ("id,region,who eu_ us_",) * 2)
    tag_column("n", "city", "rows", "region")
    check("rows on a field of a struct: table hidden, in the admin's list", (sees("alice", "main.n"), sees("carol", "main.n"), waiting()), ("hidden", "hidden", ["main.n"]))
    run(f"DELETE FROM cat.main.ducklake_column_tag WHERE key='rows' AND table_id={live('table', 'n')}")
    run(f"INSERT INTO cat.main.ducklake_view_column_tag (view_id, column_name, begin_snapshot, key, value) SELECT {live('view', 'nv')}, 'region', 0, 'rows', 'region'")
    check("rows on a column of a view: view hidden, the table is back", (sees("alice", "main.nv"), sees("alice", "main.n"), waiting()), ("hidden", "id,region,who eu_ us_", ["main.nv"]))
    su("DROP VIEW lake.main.nv; DROP TABLE lake.main.n;")

    print("--- the rules stay with the name of a table")
    for name, sql in {
        "CREATE OR REPLACE with files": f"CREATE OR REPLACE TABLE lake.ws.a AS {many};",
        "CREATE OR REPLACE with inlined rows": f"CREATE OR REPLACE TABLE lake.ws.a AS {few};",
        "DROP, then CREATE": f"DROP TABLE lake.ws.a; CREATE TABLE lake.ws.a AS {many};",
        "renamed into its place (dbt)": f"CREATE TABLE lake.ws.a_tmp AS {many}; ALTER TABLE lake.ws.a RENAME TO a_backup; ALTER TABLE lake.ws.a_tmp RENAME TO a; DROP TABLE lake.ws.a_backup;",
        "the same in one transaction": f"BEGIN; CREATE TABLE lake.ws.a_tmp AS {many}; ALTER TABLE lake.ws.a RENAME TO a_backup; ALTER TABLE lake.ws.a_tmp RENAME TO a; DROP TABLE lake.ws.a_backup; COMMIT;",
        "other case, other column order": f"CREATE OR REPLACE TABLE lake.ws.A AS SELECT id, region, who, ssn AS SSN, addr FROM ({many});",
    }.items():
        su(sql)
        check(name, (sees("alice", "ws.a"), sees("bob", "ws.a"), sees("nobody", "ws.a")), (mine, bobs, "id,region,who "))
    su(f"CREATE TABLE lake.main.c AS {many};"); tag("table", "c", "access", "public")
    for column, key, value in (("region", "rows", "region"), ("ssn", "pii", "restricted"), ("street", "pii", "restricted")):
        tag_column("c", column, key, value)
    su(f"BEGIN; CREATE TABLE lake.main.c_tmp AS {many}; ALTER TABLE lake.main.c RENAME TO c_backup; ALTER TABLE lake.main.c_tmp RENAME TO c; DROP TABLE lake.main.c_backup; COMMIT;")
    check("renamed into its place, in a schema that is open", sees("alice", "main.c"), mine)
    su(f"CREATE TABLE lake.ws.copy AS SELECT * FROM lake.ws.a;")
    check("a copy under another name is a new table", (sees("alice", "ws.copy"), waiting()), ("hidden", ["ws.copy"]))
    su("DROP SCHEMA lake.finance CASCADE; CREATE SCHEMA lake.finance; CREATE TABLE lake.finance.other AS SELECT 'SSN-1' iban;"); tag("table", "other", "access", "public")
    check("a schema made again keeps its tag", (sees("alice", "finance.other"), waiting()), ("hidden", ["ws.copy"]))

    print("--- a protected column disappears")
    su(f"CREATE OR REPLACE TABLE lake.ws.a AS SELECT id, region, who, ssn AS social, addr FROM ({many});")
    check("ssn is called social now: locked", (sees("alice", "ws.a"), sees("carol", "ws.a"), waiting()), ("hidden", "hidden", ["ws.a", "ws.copy"]))
    su(f"CREATE OR REPLACE TABLE lake.ws.a AS SELECT id, region, who, ssn AS social, addr FROM ({few});")
    check("still locked after the next replacement", sees("alice", "ws.a"), "hidden")
    tag_column("a", "social", "pii", "restricted"); tag("table", "a", "review", "done")
    check("social tagged and review=done: open again", (sees("alice", "ws.a"), waiting()), (mine, ["ws.copy"]))
    su(f"CREATE OR REPLACE TABLE lake.ws.a AS SELECT id, region, who, ssn AS social, addr FROM ({many});")
    check("and stays open, with social hidden", sees("alice", "ws.a"), mine)
    su(f"CREATE OR REPLACE TABLE lake.ws.a AS SELECT *, ssn AS social FROM ({many});")
    check("ssn comes back: hidden", sees("alice", "ws.a"), mine)
    su(f"ALTER TABLE lake.ws.a DROP COLUMN social; ALTER TABLE lake.ws.a DROP COLUMN ssn; CREATE OR REPLACE TABLE lake.ws.a AS SELECT * EXCLUDE (ssn) FROM ({many});")
    check("dropped on purpose before the replacement: not locked", sees("alice", "ws.a"), mine)
    su("ALTER TABLE lake.ws.a ADD COLUMN ssn VARCHAR; UPDATE lake.ws.a SET ssn='SSN-new';")
    check("ssn added again: hidden", sees("alice", "ws.a"), mine)
    su(f"CREATE TABLE lake.ws.d AS {few};"); tag("table", "d", "access", "public"); tag_column("d", "region", "rows", "region"); tag_column("d", "ssn", "pii", "restricted")
    su(f"CREATE OR REPLACE TABLE lake.ws.d AS SELECT id, who FROM ({few});")
    check("the column of the row rule disappears: locked", (sees("alice", "ws.d"), sees("bob", "ws.d")), ("hidden", "hidden"))
    su(f"CREATE TABLE lake.ws.f AS {few};"); tag("table", "f", "access", "public"); tag_column("f", "region", "rows", "region"); tag_column("f", "ssn", "pii", "restricted"); tag_column("f", "addr", "pii", "restricted")
    su(f"CREATE OR REPLACE TABLE lake.ws.f AS {few};"); tag_column("f", "region", "rows", "public"); tag_column("f", "ssn", "pii", "public")
    check("a tag of its own wins over the old one: rows=public, pii=public", sees("alice", "ws.f"), "id,region,who,ssn SSN- eu_ us_")

    print("--- old versions: rules made today hold for yesterday's table as well")
    su(f"CREATE TABLE lake.ws.h AS {many};")
    tag("table", "h", "access", "public")
    then = run("SELECT max(snapshot_id) FROM cat.main.ducklake_snapshot")[-1]
    su(f"CREATE OR REPLACE TABLE lake.ws.h AS {few}; ALTER TABLE lake.ws.h RENAME TO h_tmp; ALTER TABLE lake.ws.h_tmp RENAME TO h;")
    old = f"ws.h AT (VERSION => {then})"
    check("no rules yet: everything, old and new", (sees("alice", "ws.h"), sees("alice", old)), ("id,region,who,ssn,addr SSN- eu_ us_",) * 2)
    for column, key, value in (("region", "rows", "region"), ("ssn", "pii", "restricted"), ("street", "pii", "restricted")):
        tag_column("h", column, key, value)
    check("rules on today's table", (sees("alice", "ws.h"), sees("alice", old), sees("bob", old)), (mine, mine, bobs))
    tag("table", "h", "access", "finance")
    check("today's table only for finance", (sees("alice", "ws.h"), sees("alice", old), sees("bob", old)), ("hidden", "hidden", bobs))
    su(f"CREATE TABLE lake.ws.g AS {many};")
    then = run("SELECT max(snapshot_id) FROM cat.main.ducklake_snapshot")[-1]
    su("CREATE OR REPLACE TABLE lake.ws.g AS SELECT 1 id;")
    tag("table", "g", "access", "public")
    check("classified today: that opens today's table, not yesterday's", (sees("alice", "ws.g"), sees("alice", f"ws.g AT (VERSION => {then})")), ("id ", "hidden"))

    print("--- a change of the rules counts in sessions that are already open")
    tag("table", "copy", "access", "public")
    q = "SELECT 'saw' t, count(DISTINCT who) n FROM lake.ws.copy;\n"  # not count(*): her client may still know that
    session = subprocess.Popen([f"{W}/client.sh", tok["alice"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=READER_ENV)
    session.stdin.write(ATTACH + q + ".shell sleep 5\n" + q + ".shell sleep 5\n" + q + "BEGIN;\n" + q + ".shell sleep 8\n" + q + "COMMIT;\n" + q)
    session.stdin.flush()
    time.sleep(3)
    tag_column("copy", "region", "rows", "region")
    time.sleep(5)
    su("COMMENT ON TABLE lake.ws.copy IS 'only the rows of your region';")
    time.sleep(6)
    run(f"UPDATE cat.main.ducklake_tag SET value='finance' WHERE key='access' AND object_id={live('table', 'copy')}")
    su("COMMENT ON TABLE lake.ws.copy IS 'finance only';")
    out = clean(session.communicate(timeout=60)[0])
    saw = re.findall(r"^saw,\d+|rules of this table have changed|does not exist", out, re.M)
    check("her open session: all rows; an error; after COMMENT ON TABLE her rows; then no such table", (saw[:4], saw[-1]), (["saw,40", "rules of this table have changed", "saw,20", "saw,20"], "does not exist"))
    check("a new session: no such table", sees("alice", "ws.copy"), "hidden")

    print("--- expired snapshots take the old tables with them, not the rules")
    names = ["ws.a", "ws.b", "ws.copy", "ws.d", "ws.f", "ws.v", "main.c", "main.orders", "main.people", "main.tenants", "main.open", "finance.other"]
    picture = lambda: {(u, n): sees(u, n) for u in users for n in names}
    old_tables = "SELECT count(*) FROM cat.main.ducklake_table WHERE table_id NOT IN (SELECT table_id FROM cat.main.ducklake_table WHERE end_snapshot IS NULL)"
    before, waited, ended = picture(), waiting(), int(run(old_tables)[-1])
    su("CALL ducklake_expire_snapshots('lake', older_than => now());")
    check(f"{ended} rows of dropped tables are gone", (ended > 10, int(run(old_tables)[-1])), (True, 0))
    check("everyone sees what they saw before", {k: v for k, v in picture().items() if v != before[k]}, {})
    check("the admin's list as well", waiting(), waited)
    su(f"CREATE OR REPLACE TABLE lake.ws.a AS {many}; CREATE OR REPLACE TABLE lake.ws.d AS SELECT 1 id; CREATE OR REPLACE TABLE lake.main.c AS {few};")
    check("and after one more replacement", (sees("alice", "ws.a"), sees("alice", "ws.d"), sees("alice", "main.c")), (mine, "hidden", mine))

    log = open(f"{R}/server_log.csv", errors="replace").read()
    check("no token and no S3 key in the server log", [t in log for t in (*tok.values(), os.environ.get("S3_SECRET_KEY") or "-no-key-")], [False] * 5)
finally:
    os.killpg(server.pid, signal.SIGTERM)
    idp.stop()
    if S3:  # DuckLake removes its own files; the directory has a random name and belongs to this run
        server.wait()
        drop = "".join(f"DROP SCHEMA IF EXISTS lake.{s} CASCADE;\n" for s in ("ws", "finance", "shared")) + "".join(f"DROP TABLE IF EXISTS lake.main.{t};\n" for t in {*last, "fresh", "c", "n"} - {"tenants_old"})
        duck(f"ATTACH 'ducklake:{R}/cat.db' AS lake;\n{drop}CALL ducklake_expire_snapshots('lake', older_than => now());\nCALL ducklake_cleanup_old_files('lake', cleanup_all => true);\nCALL ducklake_delete_orphaned_files('lake', cleanup_all => true);\n")
        check("test files removed from the object store", duck(f"SELECT count(*) FROM glob('{DATA}**');").split("\n")[-1], "0")
print(f"{count - failures} of {count} passed")
sys.exit(failures > 0)
