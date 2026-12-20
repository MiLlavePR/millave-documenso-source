-- Proposed addition for a new, otherwise empty, isolated service only. Not a fixture migration.
-- Requires the reviewed native SIGN17 guard and linked cancellation grants.
-- Inputs come from the same approved Preview configuration. Never supply secrets here.
-- config_digest is the SHA-256 of the exact UTF-8 configuration string.
\set ON_ERROR_STOP on
BEGIN;
DO $$ BEGIN
 IF current_database() !~ '^ml_preview_[a-z0-9_]{8,48}$' OR inet_server_addr() IS NULL OR
    EXISTS (SELECT FROM public."Envelope") OR EXISTS (SELECT FROM sign17.issue)
    OR EXISTS (SELECT FROM sign17.linked) OR EXISTS (SELECT FROM sign17.certificate)
    OR EXISTS (SELECT FROM sign17.decision) OR NOT EXISTS (
       SELECT FROM pg_stat_ssl WHERE pid=pg_backend_pid() AND ssl)
    OR (SELECT count(*) FROM pg_trigger t JOIN pg_proc f ON f.oid=t.tgfoid
      WHERE t.tgenabled IN ('O','A') AND f.prosecdef AND f.pronamespace='sign17'::regnamespace AND
       (t.tgrelid,t.tgname,f.proname) IN (
         ('public."Envelope"'::regclass,'sign17_cancel','envelope_guard'),
         ('public."Recipient"'::regclass,'sign17_sign','recipient_guard'),
         ('public."Field"'::regclass,'sign17_field','field_guard'),
         ('public."Signature"'::regclass,'sign17_signature','field_guard')))<>4
 THEN RAISE EXCEPTION 'isolated and approved Preview required'; END IF;
END $$;
CREATE TEMP TABLE approved_service(
 environment text NOT NULL CHECK(environment ~ '^[a-f0-9-]{36}$'),
 proof text NOT NULL CHECK(proof ~ '^[a-f0-9]{64}$'),
 owner_id integer NOT NULL CHECK(owner_id>0),
 team_id integer NOT NULL CHECK(team_id>0),
 build text NOT NULL CHECK(build ~ '^[a-f0-9]{40}$')
) ON COMMIT DROP;
INSERT INTO approved_service
 SELECT :'environment_id', :'config_digest', :'service_owner'::integer, :'service_team'::integer, :'reviewed_build'
 WHERE current_database()=:'database_name' AND EXISTS (
   SELECT FROM public."ApiToken" WHERE id=:'service_token_id'::integer AND "teamId"=:'service_team'::integer
    AND ("userId"=:'service_owner'::integer OR "userId" IS NULL) AND (expires IS NULL OR expires>now()));
DO $$ BEGIN
 IF (SELECT count(*) FROM pg_temp.approved_service)<>1 THEN RAISE EXCEPTION 'service identity unavailable'; END IF;
END $$;
\ir registry.inc
COMMIT;
