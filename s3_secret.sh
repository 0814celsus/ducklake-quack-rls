#!/bin/bash
# usage: s3_secret.sh DATA_PATH   prints CREATE SECRET for an s3:// path, from S3_ENDPOINT, S3_ACCESS_KEY, S3_SECRET_KEY
case "$1" in s3://*) H=${S3_ENDPOINT#*://}; H=${H%/}
 echo "CREATE SECRET lake_s3 (TYPE s3, KEY_ID '${S3_ACCESS_KEY:?}', SECRET '${S3_SECRET_KEY:?}', ENDPOINT '${H:?}', URL_STYLE 'path', REGION '${S3_REGION:-us-east-1}', USE_SSL $([[ $S3_ENDPOINT == http://* ]] && echo false || echo true), SCOPE '$1');";; esac
