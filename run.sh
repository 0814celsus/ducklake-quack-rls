#!/bin/bash
# Everything on localhost, in a fresh temp directory: extension tests, then DuckLake end to end.
P=$(dirname $(readlink -f $0)); W=$(mktemp -d); echo "work dir: $W"
bash $P/build.sh $W || exit 1
cd $W; python3 testidp.py init $W
python3 test_oidc.py $W | grep -E 'FAIL|passed'
python3 $P/test_tls.py $W | grep -E 'FAIL|passed'
python3 test_rows.py $W | grep -E 'FAIL|passed' # with the files in an object store: test_rows.py $W s3://bucket/prefix/
./setup.sh $W/lake
python3 testidp.py serve $W 60 & ./serve.sh $W/lake 50 & sleep 5
./matrix.sh; wait
