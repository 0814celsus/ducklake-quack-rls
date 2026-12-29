# ducklake-quack-rls

Table, column and row rules for a [DuckLake](https://ducklake.select) whose catalog is served over
[Quack](https://duckdb.org/docs/preview/quack/overview), DuckDB's client/server protocol.

Users log in with an OpenID Connect access token (Keycloak). Each of them sees only the tables, columns and rows their
groups and roles allow. To their DuckDB, everything else doesn't exist. Clients keep reading Parquet files themselves,
except files that mix allowed and forbidden rows: those are read by the server, which sends only the allowed part.
Data inlining, time travel and encryption keep working, and clients need no extra extension.

**Status: prototype.** It is tested on one machine with a test identity provider, with files in an S3-compatible
object store, and with one real Keycloak token. It isn't used in production, and nobody else has reviewed its security.

How it works, how to run it, known gaps and alternatives: [docs/quack_rls_explained.qmd](docs/quack_rls_explained.qmd).
The PostgreSQL version of the same idea: [DuckLake_RLS_on_catalog](https://github.com/0814celsus/DuckLake_RLS_on_catalog).

## How it works, in short

- **`quack_oidc`**, a DuckDB extension in C++, plugs into Quack's two callbacks: it verifies the token at login, and it
  checks every query a client sends against an allowlist and rewrites it.
- **`policy.sql`** decides who may see what, from tags on tables and columns (`access=sales`, `pii=restricted`,
  `rows=region`) and grants to Keycloak groups and roles. Tables without an `access` tag of their own are hidden.
- **`gen_views.sql`** creates one filtered view per DuckLake catalog table. Readers' queries run against these views.

## Requirements

- DuckDB **2.0.1** built from source in `~/src/duckdb-v2.0.1`, with its vcpkg OpenSSL. An extension only loads into
  exactly the DuckDB version it was built for.
- `g++` with C++17, `cmake`, `git`, Python 3, `openssl`, and `nginx` for the TLS test.
- `build.sh` clones [jwt-cpp](https://github.com/Thalhammer/jwt-cpp) 0.7.3 to `~/src/jwt-cpp-0.7.3` and checks the
  pinned commit.

## Build and test

```bash
./run.sh    # builds into a temporary directory, runs all tests, about 8 minutes
```

The tests start servers. On a shared machine, limit their memory:

```bash
systemd-run --user --scope -p MemoryMax=8G -p MemorySwapMax=0 ./run.sh
```

To put the test lake's files in an object store, run `test_rows.py WORKDIR s3://bucket/prefix/` with `S3_ENDPOINT`,
`S3_ACCESS_KEY` and `S3_SECRET_KEY` set. It writes only below a new directory of the prefix and removes it at the end.

## Files

| File | Content |
|---|---|
| `quack_oidc.cpp`, `sessions.hpp` | Token check, settings, sessions |
| `authorize.cpp` | Checks and rewrites queries |
| `s3_presign.cpp` | Signed links to data files |
| `policy.sql`, `gen_views.sql` | The rules and the filtered views |
| `build.sh`, `setup.sh`, `serve.sh` | Build, create a test lake, start the server |
| `nginx/ducklake-quack.conf` | TLS in front of the server |
| `test_*.py`, `testidp.py`, `matrix.sh`, `run.sh` | Tests and a test identity provider |
| `real_token.py` | Gets a real Keycloak token through the device flow, for manual tests |

## License

[MIT](LICENSE)
