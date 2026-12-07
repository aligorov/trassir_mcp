#!/bin/sh
set -eu
# PostgreSQL resolves the client's numeric Unix-socket UID in its own /etc/passwd.
addgroup -g 10001 trassir_mcp
adduser -D -H -u 10001 -G trassir_mcp trassir_mcp
addgroup -g 10002 trassir_admin
adduser -D -H -u 10002 -G trassir_admin trassir_admin
