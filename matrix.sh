#!/bin/bash
# The same queries as four users. QUACK: server address, default without TLS
cd $(dirname $(readlink -f $0))
Q="ATTACH 'ducklake:${QUACK:-quack:localhost:19911}' AS lake (READ_ONLY);
SELECT schema_name,table_name,string_agg(column_name,' ' order by column_index) cols FROM duckdb_columns() WHERE database_name='lake' GROUP BY ALL ORDER BY ALL;
SELECT 'schema',schema_name FROM duckdb_schemas() WHERE database_name='lake' ORDER BY 2;
FROM lake.gold.sales.orders;
FROM lake.gold.finance.v_bal;
FROM lake.main.regions;
SELECT count(*), sum(i) FROM lake.main.big WHERE i<10;
SELECT count(*) FROM lake.main.big; SELECT min(i), max(i) FROM lake.main.big; -- DuckLake answers these from the catalog alone
SELECT table_name, file_count FROM ducklake_table_info('lake') ORDER BY 1;"
for u in 'alice|["/ducklake-users","/ducklake-sales"]|[]' 'bob|["/ducklake-finance"]|[]' 'carol|["/ducklake-finance","/ducklake-sales"]|["ducklake-pii"]' 'nobody|[]|[]'; do IFS='|' read n g r <<<"$u"; echo "=== $n"; echo "$Q" | ./client.sh "$(python3 make_token.py $n "$g" "$r" good.pem)"; done
