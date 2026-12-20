-- Additive rehearsal only. Requires SIGN17-private/provider and its receipt role.
BEGIN;
DO $$ BEGIN
 IF current_database() <> 'sign17' OR inet_server_addr() IS NOT NULL
   OR EXISTS (SELECT FROM public."Envelope" WHERE title NOT LIKE 'Fictional SIGN17 %')
   OR (SELECT count(*) FROM pg_trigger WHERE tgname IN
      ('sign17_cancel','sign17_field','sign17_signature','sign17_sign') AND tgenabled IN ('O','A')) <> 4
 THEN RAISE EXCEPTION 'isolated SIGN17 fixture required'; END IF;
END $$;
CREATE TEMP TABLE approved_service(environment text,proof text,owner_id integer,team_id integer,build text) ON COMMIT DROP;
INSERT INTO approved_service VALUES ('fixture',repeat('0',64),4,8,repeat('0',40));
\ir registry.inc
COMMIT;
