#!/bin/bash
B=$(dirname $(readlink -f $0))
# CA_FILE: trust this CA for a TLS server. GLOBAL: DuckLake reads the catalog on a connection of its own
(cat $B/load.sql; [ -n "$CA_FILE" ] && echo "SET GLOBAL ca_cert_file='$CA_FILE';"; echo "CREATE SECRET (TYPE quack, TOKEN '$1');"; echo ".mode csv"; cat) | $B/duck 2>&1 | grep -vE "WARNING|extension_directory|^$|Success|boolean|│|──"
