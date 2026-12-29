#!/bin/bash
# usage: serve.sh RUNDIR SECONDS    The issuer defaults to the fake Keycloak of testidp.py.
B=$(dirname $(readlink -f $0)); cd $1; S=$PWD; DATA=$(cat data_path)
: ${OIDC_ISSUER:=https://localhost:19943/realms/strigo} ${OIDC_AUDIENCE:=quack-catalog} ${OIDC_CA_FILE:=$B/ca.pem}
(cat $B/load.sql; $B/s3_secret.sh "$DATA"; cat <<EOF2
LOAD '$B/kcx/quack_oidc.duckdb_extension';
ATTACH 'ducklake:$S/cat.db' AS lake (METADATA_CATALOG 'cat'); -- one file, two views of it: "cat" is the catalog, "lake" reads withheld files
USE cat; DETACH memory; -- "cat" becomes the default database of every connection: DuckLake's commit on the server looks for the catalog there
ATTACH '$S/gate.db' AS gate (READ_ONLY);
CALL enable_logging(level='info', storage='file', storage_config={'path': '$S/server_log.csv'});
SET GLOBAL oidc_issuer='$OIDC_ISSUER'; SET GLOBAL oidc_audience='$OIDC_AUDIENCE'; SET GLOBAL oidc_ca_file='$OIDC_CA_FILE';
SET GLOBAL quack_authentication_function='oidc_authenticate'; SET GLOBAL quack_authorization_function='rls_authorize';
CALL quack_serve('quack:localhost:19911', token='unused-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
SET GLOBAL allowed_directories=['$DATA']; SET GLOBAL allowed_paths=['/etc/ssl/certs/ca-certificates.crt']; -- the CAs: needed for https to the object store
-- a reader can write a query that never ends. DuckDB's defaults are 80% of the memory, most of the disk and no time limit
SET GLOBAL memory_limit='${MEMORY_LIMIT:-4GB}'; SET GLOBAL max_temp_directory_size='${TEMP_LIMIT:-4GB}'; SET GLOBAL max_execution_time=${MAX_MS:-60000};
SET GLOBAL enable_external_access=false; SET GLOBAL lock_configuration=true;
EOF2
sleep $2) | $B/duck > srv.log 2>&1
