\set ON_ERROR_STOP on
\i setup-test.sql
ALTER ROLE sign17_register NOINHERIT;
CREATE ROLE sign17_issue NOINHERIT;
CREATE ROLE sign17_runtime NOINHERIT;
CREATE ROLE sign17_receipt NOINHERIT;
CREATE TABLE public."Field"(id integer PRIMARY KEY, "envelopeId" text NOT NULL, "recipientId" integer NOT NULL, inserted boolean DEFAULT false);
CREATE TABLE public."Signature"(id integer PRIMARY KEY, "fieldId" integer NOT NULL, "recipientId" integer NOT NULL);
UPDATE "Envelope" SET status='DRAFT',"completedAt"=null WHERE id='b';
UPDATE "Recipient" SET "signingStatus"='NOT_SIGNED',"signedAt"=null WHERE id=3;
INSERT INTO "Field" VALUES(1,'a',1,false),(2,'b',3,false);
\i guard.sql
\i register.sql
\i grants.sql
\i field-guard.sql
\i receipt.sql
\ir fixture.sql
SET ROLE sign17_runtime;
INSERT INTO private_preview.upload(envelope,request,owner_id,team_id,data_id,original,normalized) VALUES
 ('a','rid-a',4,8,'file-a',repeat('a',64),repeat('b',64)),
 ('b','rid-b',4,8,'file-b',repeat('b',64),repeat('c',64));
RESET ROLE;
CREATE FUNCTION pg_temp.refuse(stmt text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
 BEGIN EXECUTE stmt;
 EXCEPTION WHEN SQLSTATE '23514' OR SQLSTATE 'P0001' OR insufficient_privilege THEN RETURN; END;
 RAISE EXCEPTION 'unsafe transition';
END $$;
SELECT pg_temp.refuse($$UPDATE "Envelope" SET status='PENDING' WHERE id='a'$$);
SET ROLE sign17_issue;
UPDATE private_preview.upload SET inventory=jsonb_build_object('envelope','b','requestId','rid-b','kind','certificate',
  'emails',jsonb_build_array('alex@example.invalid'),'digest',repeat('b',64)) WHERE envelope='b';
RESET ROLE;
BEGIN;
SET LOCAL ROLE sign17_runtime;
UPDATE private_preview.upload SET distribution=pg_current_xact_id() WHERE envelope='b';
RESET ROLE;
UPDATE "Envelope" SET status='PENDING' WHERE id='b';
COMMIT;
UPDATE "Recipient" SET "signingStatus"='SIGNED',"signedAt"=now() WHERE id=3;
UPDATE "Envelope" SET status='COMPLETED',"completedAt"=now() WHERE id='b';
SET ROLE sign17_issue;
SELECT sign17.record_issue('a','rid-a',4,8,ARRAY['alex@example.invalid','mario@example.invalid'],'{"b":{"request":"rid-b","email":"alex@example.invalid"}}');
UPDATE private_preview.upload SET inventory=jsonb_build_object('envelope','a','requestId','rid-a','kind','agreement',
  'emails',jsonb_build_array('alex@example.invalid','mario@example.invalid'),'digest',repeat('a',64),
  'certificates','[{"envelope":"b","requestId":"rid-b","email":"alex@example.invalid"}]'::jsonb) WHERE envelope='a';
RESET ROLE;
SELECT pg_temp.refuse($$UPDATE private_preview.upload SET distribution=pg_current_xact_id() WHERE envelope='a'$$);
SET ROLE sign17_register;
SELECT sign17.register_issue('a','rid-a',4,8,ARRAY['alex@example.invalid','mario@example.invalid'],'{"b":{"request":"rid-b","email":"alex@example.invalid"}}');
UPDATE private_preview.upload SET binding=repeat('d',64) WHERE envelope='a';
RESET ROLE;
SELECT pg_temp.refuse($$UPDATE "Envelope" SET status='PENDING' WHERE id='a'$$);
BEGIN;
UPDATE private_preview.upload SET distribution=pg_current_xact_id() WHERE envelope='a';
UPDATE "Envelope" SET status='PENDING' WHERE id='a';
ROLLBACK;
BEGIN;
SET LOCAL ROLE sign17_runtime;
UPDATE private_preview.upload SET distribution=pg_current_xact_id() WHERE envelope='a';
RESET ROLE;
UPDATE "Envelope" SET status='PENDING' WHERE id='a';
COMMIT;
SELECT pg_temp.refuse($$UPDATE private_preview.upload SET distribution=pg_current_xact_id() WHERE envelope='a'$$);
SELECT pg_temp.refuse($$UPDATE "Envelope" SET status='CANCELLED',"completedAt"=now() WHERE id='a'$$);
BEGIN;
UPDATE "Field" SET inserted=true WHERE id=1;
UPDATE private_preview.upload SET operation='first',closure=pg_current_xact_id() WHERE envelope='a';
SELECT pg_temp.refuse($$UPDATE "Envelope" SET status='CANCELLED',"completedAt"=now() WHERE id='a'$$);
ROLLBACK;
BEGIN;
INSERT INTO "Signature" VALUES (1,1,1);
UPDATE private_preview.upload SET operation='first',closure=pg_current_xact_id() WHERE envelope='a';
SELECT pg_temp.refuse($$UPDATE "Envelope" SET status='CANCELLED',"completedAt"=now() WHERE id='a'$$);
ROLLBACK;
CREATE TEMP TABLE previous AS SELECT id,token FROM "Recipient";
BEGIN;
SET LOCAL ROLE sign17_runtime;
UPDATE private_preview.upload SET operation='second',closure=pg_current_xact_id() WHERE envelope='a';
RESET ROLE;
UPDATE "Envelope" SET status='CANCELLED',"completedAt"=now() WHERE id='a';
COMMIT;
SET ROLE sign17_receipt;
DO $$ BEGIN ASSERT sign17.receipt('a','rid-a',4,8) IS NOT DISTINCT FROM '["b"]'::jsonb; END $$;
RESET ROLE;
DO $$ BEGIN
 ASSERT (SELECT count(*) FROM previous p JOIN "Recipient" r USING(id) WHERE p.token<>r.token)=3;
 ASSERT (SELECT status='COMPLETED' FROM "Envelope" WHERE id='b');
END $$;
\echo PASS private issuance, role separation, registration, distribution rollback and replay, partial signatures, link retirement and readback
