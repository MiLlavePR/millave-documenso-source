#!/bin/bash
set -euo pipefail
umask 077
test -f "$1/guard.sql" && test -f "$1/receipt.sql" || exit 1
here="$(cd "$(dirname "$0")" && pwd)"
cd "$1"
export PGHOST PGUSER=engine_admin PGDATABASE=postgres PGPORT=56375
PGHOST="$(mktemp -d /private/tmp/ml-provider.XXXXXXXX)"
initdb -D "$PGHOST/pg" -U "$PGUSER" -A trust --no-locale --encoding=UTF8 > "$PGHOST/init.log"
pg_ctl -D "$PGHOST/pg" -o "-k $PGHOST -p $PGPORT -h '' -c unix_socket_permissions=0700" -l "$PGHOST/pg.log" -w start
trap 'pg_ctl -D "$PGHOST/pg" -w stop' EXIT
test "$(psql -X -Atc "select inet_server_addr() is null")" = t
createdb sign17
export PGDATABASE=sign17
psql -X -v ON_ERROR_STOP=1 -q -f "$here/fixture-test.sql"
python3 - "$here/preview.ts" "$PGHOST/roles.sql" <<'PYTHON'
import pathlib, sys
source = pathlib.Path(sys.argv[1]).read_text()
sql = source.split('const [result] = await db.$queryRaw<{ok:boolean}[]>`',1)[1].split('`;',1)[0]
for key, value in [('scope.database', "'sign17'"),('scope.environment', "'fixture'"),('scope.guardProof', "repeat('0',64)"),('scope.userId','4'),('scope.teamId','8'),('scope.build',"repeat('0',40)")]:
    sql = sql.replace('${'+key+'}',value)
assert sql.count('${') == 1
checks=[]
for role in ['sign17_runtime','sign17_issue','sign17_register','sign17_receipt']:
    query=sql.replace('${role}',"'"+role+"'")
    checks.append(f"SET SESSION AUTHORIZATION {role}; DO $$ BEGIN IF ({query}) IS NOT TRUE THEN RAISE EXCEPTION 'guard not ready'; END IF; END $$; RESET SESSION AUTHORIZATION;")
pathlib.Path(sys.argv[2]).write_text('\n'.join(checks))
PYTHON
psql -X -v ON_ERROR_STOP=1 -q -f "$PGHOST/roles.sql"
printf '%s\n' 'PASS live readiness query against all four isolated fixture roles'
