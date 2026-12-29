#!/bin/bash
# usage: setup.sh RUNDIR [LAKE_SQL]   fresh lake, then gate.db with the policy. LAKE_SQL fills "lake" and leaves "cat" attached.
# DATA: where the Parquet files go, default RUNDIR/data/. For s3:// see s3_secret.sh.   LAKE_OPTIONS: e.g. ", ENCRYPTED"
B=$(dirname $(readlink -f $0)); L=$(readlink -f ${2:-$B/lake_basic.sql}); mkdir -p $1/data; cd $1; S=$PWD; : ${DATA:=$S/data/}; echo "$DATA" > data_path
(cat $B/load.sql; $B/s3_secret.sh "$DATA"; cat <<EOF2
ATTACH 'ducklake:$S/cat.db' AS lake (DATA_PATH '$DATA'$LAKE_OPTIONS);
.read $L
ATTACH '$S/gate.db' AS gate; USE gate;
LOAD '$B/kcx/quack_oidc.duckdb_extension';
.read $B/policy.sql
.read $B/gen_views.sql
.read views.gen.sql
SELECT count(*) AS views FROM duckdb_views() WHERE database_name='gate' AND schema_name='main' AND NOT internal;
EOF2
) | $B/duck 2>&1 | grep -iE 'error|line|views' -A3
