#!/bin/bash
# Prepares a work directory: builds the OIDC extension. usage: build.sh WORKDIR
# Needs the self-built DuckDB 2.0.1 tree (~/src/duckdb-v2.0.1, its vcpkg OpenSSL) and jwt-cpp.
set -e
P=$(dirname $(readlink -f $0)); W=$(readlink -m $1); R=~/src/duckdb-v2.0.1; BR=$R/build/release; V=$BR/vcpkg_installed/x64-linux
# 0.7.3 or later: 0.7.2 recurses once per padding character of a token
JWT=~/src/jwt-cpp-0.7.3; JWT_COMMIT=f573f993c9a85cd919a430a5a7a2b7bbb9036a93
[ -d $JWT ] || git clone -q --depth 1 -b v0.7.3 https://github.com/Thalhammer/jwt-cpp $JWT
[ "$(git -C $JWT rev-parse HEAD)" = $JWT_COMMIT ] && [ -z "$(git -C $JWT status --porcelain)" ] || { echo "jwt-cpp is not the pinned commit"; exit 1; }

mkdir -p $W/kcx; cp $P/{*.sql,duck,*.sh,*.py} $W/
g++ -std=c++17 -O2 -DNDEBUG -fPIC -fvisibility=hidden -ffunction-sections -DCPPHTTPLIB_OPENSSL_SUPPORT $EXTRA_CXXFLAGS \
  -I$R/src/include -I$R/third_party/httplib -I$R/third_party/re2 -I$JWT/include -I$V/include \
  -shared -Wl,-soname,quack_oidc.duckdb_extension -o $W/kcx/quack_oidc.duckdb_extension $P/quack_oidc.cpp $P/s3_presign.cpp $P/authorize.cpp \
  $BR/src/libduckdb_static.a -Wl,--gc-sections -Wl,--exclude-libs,ALL $V/lib/libssl.a $V/lib/libcrypto.a -ldl -lpthread
cmake -DABI_TYPE=CPP -DEXTENSION=$W/kcx/quack_oidc.duckdb_extension -DPLATFORM_FILE=$BR/duckdb_platform_out -DVERSION_FIELD=v2.0.1 -DEXTENSION_VERSION=0.1.0 -DNULL_FILE=$R/scripts/null.txt -P $R/scripts/append_metadata.cmake
E=$BR/repository
{ echo "SET extension_directory='$W/ext';"; for x in ducklake quack httpfs json parquet icu; do echo "INSTALL $x FROM '$E';"; done
  for x in json parquet httpfs icu quack ducklake; do echo "LOAD $x;"; done; } > $W/load.sql
