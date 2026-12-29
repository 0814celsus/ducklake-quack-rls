#!/usr/bin/env python3
"""make_token.py USER GROUPS_JSON ROLES_JSON KEYFILE [EXPIRES_IN_S] [AUDIENCE]: prints a test token"""
import json, sys, time
from testidp import Key, token

user, groups, roles, key = sys.argv[1:5]
claims = {"preferred_username": user, "groups": json.loads(groups), "realm_access": {"roles": json.loads(roles)}}
if len(sys.argv) > 5:
    claims["exp"] = int(time.time()) + int(sys.argv[5])
if len(sys.argv) > 6:
    claims["aud"] = sys.argv[6]
print(token(Key(key), **claims))
