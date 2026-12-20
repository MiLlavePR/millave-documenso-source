-- Proposed native guard for a dedicated, empty protected Preview database.
-- No login, fixed key or active provider setting is provisioned by this file.
-- It carries the preserved SIGN17 role functions and triggers unchanged.
-- This installer boundary is separate from the archived local fixture check.
\set ON_ERROR_STOP on
BEGIN;
CREATE TEMP TABLE expected_preview_database (name text PRIMARY KEY) ON COMMIT DROP;
INSERT INTO expected_preview_database VALUES (:'database_name');
DO $guard$
BEGIN
  IF current_database() <> (SELECT name FROM pg_temp.expected_preview_database)
    OR current_database() !~ '^ml_preview_[a-z0-9_]{8,48}$'
    OR inet_server_addr() IS NULL
    OR NOT EXISTS (SELECT FROM pg_catalog.pg_stat_ssl WHERE pid=pg_backend_pid() AND ssl)
    OR EXISTS (SELECT FROM public."Envelope")
    OR to_regnamespace('sign17') IS NOT NULL
  THEN RAISE EXCEPTION 'An empty, exact Preview database on a verified connection is required';
  END IF;
END
$guard$;
CREATE SCHEMA sign17;
REVOKE ALL ON SCHEMA sign17 FROM PUBLIC;

-- One trusted source of expected issue identity. A register caller cannot
-- substitute another revision from the same broker, even for the same signer.
CREATE TABLE sign17.issue (
  agreement text PRIMARY KEY REFERENCES public."Envelope"(id),
  request_id text UNIQUE NOT NULL,
  owner_id integer NOT NULL,
  team_id integer NOT NULL,
  roster text[] NOT NULL,
  certificates jsonb NOT NULL
);
CREATE TABLE sign17.linked (
  agreement text PRIMARY KEY REFERENCES sign17.issue(agreement),
  retired boolean NOT NULL DEFAULT false
);
CREATE TABLE sign17.certificate (
  id text PRIMARY KEY REFERENCES public."Envelope"(id),
  agreement text NOT NULL REFERENCES sign17.issue(agreement),
  request_id text NOT NULL UNIQUE,
  signer text NOT NULL,
  UNIQUE(agreement, signer),
  CHECK (id <> agreement)
);
CREATE VIEW sign17.members AS
  -- NULL retired means provisioned by the issuer but not registered.
  SELECT i.agreement AS id, i.agreement, l.retired FROM sign17.issue i LEFT JOIN sign17.linked l USING(agreement)
  UNION ALL
  SELECT c.id, c.agreement, l.retired FROM sign17.certificate c LEFT JOIN sign17.linked l USING(agreement);

-- Registration and cancellation both already hold the agreement row.
-- All participating certificate rows come next in id order, then the
-- entire recipient set ordered by id. Never wait on a busy signer.
CREATE FUNCTION sign17.matches_issue(i sign17.issue, expected_status text)
RETURNS boolean LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $proof$
DECLARE
  certificate_ids text[] := ARRAY(SELECT jsonb_object_keys(i.certificates));
  expected_count integer := cardinality(certificate_ids);
  seen integer;
BEGIN
  PERFORM 1 FROM public."Envelope" e WHERE e.id = ANY(certificate_ids) ORDER BY e.id FOR UPDATE NOWAIT;
  GET DIAGNOSTICS seen = ROW_COUNT;
  IF seen <> expected_count THEN RETURN false; END IF;
  PERFORM 1 FROM public."Recipient" r WHERE r."envelopeId" = i.agreement OR r."envelopeId" = ANY(certificate_ids)
    ORDER BY r.id FOR UPDATE NOWAIT;
  GET DIAGNOSTICS seen = ROW_COUNT;
  IF seen <> cardinality(i.roster) + expected_count THEN RETURN false; END IF;
  RETURN EXISTS (
    SELECT FROM public."Envelope" e WHERE e.id = i.agreement AND e."externalId" = i.request_id
    AND e.status::text = expected_status AND e."completedAt" IS NULL AND e."deletedAt" IS NULL
    AND e.type = 'DOCUMENT' AND e."teamId" = i.team_id AND e."userId" = i.owner_id
  ) AND i.roster IS NOT DISTINCT FROM (
    SELECT array_agg(lower(email) ORDER BY lower(email)) FROM public."Recipient"
    WHERE "envelopeId" = i.agreement AND role = 'SIGNER' AND "signingStatus" = 'NOT_SIGNED'
      AND "signedAt" IS NULL AND "documentDeletedAt" IS NULL
  ) AND NOT EXISTS (
    SELECT FROM jsonb_each(i.certificates) c
    WHERE NOT EXISTS (
      SELECT 1 FROM public."Envelope" e JOIN public."Recipient" r ON r."envelopeId" = e.id
      WHERE e.id = c.key AND e."externalId" = c.value->>'request' AND e.type = 'DOCUMENT'
        AND e."userId" = i.owner_id AND e."teamId" = i.team_id AND e."deletedAt" IS NULL
        AND e.status = 'COMPLETED' AND e."completedAt" IS NOT NULL
        AND lower(r.email) = c.value->>'email' AND r.role = 'SIGNER' AND r."documentDeletedAt" IS NULL
        AND r."signingStatus" = 'SIGNED' AND r."signedAt" IS NOT NULL
    )
  );
END
$proof$;
REVOKE ALL ON FUNCTION sign17.matches_issue(sign17.issue,text) FROM PUBLIC;

CREATE FUNCTION sign17.snapshot(agreement_id text) RETURNS jsonb
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $sql$
  SELECT COALESCE(jsonb_object_agg(c.id,jsonb_build_object('request',c.request_id,'email',c.signer)), '{}'::jsonb)
    FROM sign17.certificate c WHERE c.agreement = agreement_id
$sql$;
REVOKE ALL ON FUNCTION sign17.snapshot(text) FROM PUBLIC;
-- One durable winner per linked agreement. The unique key compares
-- concurrent transactions even when they cannot yet see each other's rows.
CREATE TABLE sign17.decision (
  envelope_id text PRIMARY KEY REFERENCES sign17.linked(agreement),
  outcome text NOT NULL CHECK (outcome IN ('signed', 'closed'))
);
CREATE FUNCTION sign17.reserve(target text, action text) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $body$
BEGIN
  INSERT INTO sign17.decision AS prior(envelope_id, outcome)
  VALUES (target, action) ON CONFLICT (envelope_id)
  DO UPDATE SET outcome = excluded.outcome WHERE prior.outcome = excluded.outcome;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE = '23514';
  END IF;
END
$body$;
REVOKE ALL ON FUNCTION sign17.reserve(text,text) FROM PUBLIC;

CREATE FUNCTION sign17.recipient_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
DECLARE
  target text;
  pair sign17.members%ROWTYPE;
BEGIN
  -- Acquire the normal destination FK lock before looking up membership.
  -- An INSERT or reassignment blocked by enrollment must see the new
  -- registration after waiting, not an old pre-lock visibility check.
  IF TG_OP = 'INSERT' OR (TG_OP = 'UPDATE' AND NEW."envelopeId" IS DISTINCT FROM OLD."envelopeId") THEN
    PERFORM 1 FROM public."Envelope" WHERE id = NEW."envelopeId" FOR KEY SHARE;
  END IF;
  target := CASE WHEN TG_OP = 'INSERT' THEN NEW."envelopeId" ELSE OLD."envelopeId" END;
  SELECT * INTO pair FROM sign17.members WHERE id = target;
  IF NOT FOUND THEN
    IF TG_OP = 'UPDATE' AND NEW."envelopeId" IS DISTINCT FROM target
      AND EXISTS (SELECT 1 FROM sign17.members WHERE id = NEW."envelopeId") THEN
      RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE = '23514';
    END IF;
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
  END IF;
  -- Registration follows the creation of the complete signer roster.
  IF pair.retired IS NULL OR TG_OP <> 'UPDATE' THEN
    RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE = '23514';
  END IF;
  IF (NEW.id, NEW."envelopeId", NEW.role, lower(NEW.email), NEW."documentDeletedAt")
        IS DISTINCT FROM (OLD.id, OLD."envelopeId", OLD.role, lower(OLD.email), OLD."documentDeletedAt")
    OR (pair.retired AND NEW.token IS DISTINCT FROM OLD.token)
    OR ((target <> pair.agreement OR OLD."signingStatus" = 'SIGNED' OR OLD."signedAt" IS NOT NULL)
       AND (NEW."signingStatus", NEW."signedAt") IS DISTINCT FROM (OLD."signingStatus", OLD."signedAt"))
  THEN
    RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE = '23514';
  END IF;
  IF target = pair.agreement AND (NEW."signingStatus" <> 'NOT_SIGNED' OR NEW."signedAt" IS NOT NULL) THEN
    PERFORM sign17.reserve(target, 'signed');
  END IF;
  RETURN NEW;
END
$body$;
REVOKE ALL ON FUNCTION sign17.recipient_guard() FROM PUBLIC;
CREATE TRIGGER sign17_sign BEFORE INSERT OR DELETE OR UPDATE OF
  id, "envelopeId", role, email, "documentDeletedAt", token, "signingStatus", "signedAt" ON public."Recipient"
FOR EACH ROW EXECUTE FUNCTION sign17.recipient_guard();

CREATE FUNCTION sign17.envelope_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
DECLARE
  pair sign17.members%ROWTYPE;
  affected integer;
  wanted sign17.issue%ROWTYPE;
BEGIN
  SELECT * INTO pair FROM sign17.members WHERE id = OLD.id;
  IF NOT FOUND THEN RETURN NEW; END IF;
  IF pair.retired IS NULL THEN
    RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE = '23514';
  END IF;
  IF (NEW.id, NEW."externalId", NEW."teamId", NEW."userId", NEW.type, NEW."deletedAt")
    IS DISTINCT FROM (OLD.id, OLD."externalId", OLD."teamId", OLD."userId", OLD.type, OLD."deletedAt")
    OR ((pair.retired OR OLD.id <> pair.agreement OR OLD.status IN ('CANCELLED','COMPLETED'))
       AND (NEW.status, NEW."completedAt") IS DISTINCT FROM (OLD.status, OLD."completedAt"))
  THEN
    RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE = '23514';
  END IF;
  IF OLD.id <> pair.agreement OR NEW.status = OLD.status THEN RETURN NEW; END IF;
  SELECT * INTO STRICT wanted FROM sign17.issue WHERE agreement = OLD.id;
  IF wanted.certificates IS DISTINCT FROM sign17.snapshot(OLD.id) THEN
    RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE = '23514';
  END IF;
  IF NEW.status = 'PENDING' AND (OLD.status <> 'DRAFT' OR NOT sign17.matches_issue(wanted, 'DRAFT')) THEN
    RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE = '23514';
  END IF;
  IF NEW.status IN ('COMPLETED','REJECTED') THEN
    PERFORM sign17.reserve(OLD.id, 'signed');
  ELSIF NEW.status = 'CANCELLED' THEN
    IF OLD.status <> 'PENDING' OR OLD."completedAt" IS NOT NULL OR NEW."completedAt" IS NULL OR pair.retired THEN
      RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE = '23514';
    END IF;

    IF NOT sign17.matches_issue(wanted, 'PENDING') THEN
      RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE = '23514';
    END IF;
    PERFORM sign17.reserve(OLD.id, 'closed');
    UPDATE public."Recipient" SET token = replace(gen_random_uuid()::text, '-', '')
      WHERE "envelopeId" = OLD.id OR "envelopeId" = ANY(ARRAY(SELECT jsonb_object_keys(wanted.certificates)));
    GET DIAGNOSTICS affected = ROW_COUNT;
    IF affected <> cardinality(wanted.roster) + (SELECT count(*) FROM jsonb_object_keys(wanted.certificates)) THEN
      RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE = '23514';
    END IF;
    UPDATE sign17.linked SET retired = true WHERE agreement = OLD.id AND NOT retired;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
EXCEPTION WHEN lock_not_available THEN
  RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE = '23514';
END
$body$;
REVOKE ALL ON FUNCTION sign17.envelope_guard() FROM PUBLIC;
CREATE TRIGGER sign17_cancel BEFORE UPDATE OF
  id, "externalId", "teamId", "userId", type, status, "completedAt", "deletedAt" ON public."Envelope"
FOR EACH ROW EXECUTE FUNCTION sign17.envelope_guard();

DO $guard$
DECLARE role_name text;
BEGIN
  FOREACH role_name IN ARRAY ARRAY['sign17_issue','sign17_register'] LOOP
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = role_name
      AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb AND NOT rolbypassrls AND NOT rolreplication)
      OR pg_catalog.has_schema_privilege(role_name,'sign17','CREATE')
      OR EXISTS (SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE c.relkind='r' AND (n.nspname='sign17' OR (n.nspname='public' AND c.relname IN ('Envelope','Recipient')))
        AND pg_catalog.has_table_privilege(role_name,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE'))
    THEN
      RAISE EXCEPTION 'MISSING_OR_PRIVILEGED_REGISTRATION_ROLE';
    END IF;
  END LOOP;
  IF pg_has_role('sign17_issue','sign17_register','MEMBER') OR pg_has_role('sign17_register','sign17_issue','MEMBER') THEN
    RAISE EXCEPTION 'SEPARATE_REGISTRATION_ROLES_REQUIRED';
  END IF;
END
$guard$;

CREATE FUNCTION sign17.check_issue(a text, req text, own integer, team integer, signers text[], certs jsonb)
RETURNS sign17.issue LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $check$
DECLARE i sign17.issue; cert_count integer;
BEGIN
  IF NULLIF(btrim(a),'') IS NULL OR NULLIF(btrim(req),'') IS NULL OR own IS NULL OR team IS NULL
    OR signers IS NULL OR cardinality(signers) NOT BETWEEN 1 AND 10 OR array_ndims(signers) <> 1
    OR jsonb_typeof(certs) IS DISTINCT FROM 'object' OR pg_column_size(certs)>32768
    OR EXISTS (SELECT FROM unnest(signers) AS u(email) WHERE email IS NULL OR email !~ '^[^@[:space:]]+@[^@[:space:]]+$')
  THEN RAISE EXCEPTION 'ML_INVALID_PAIR'; END IF;
  i.agreement := a;
  i.request_id := req;
  i.owner_id := own;
  i.team_id := team;
  SELECT array_agg(DISTINCT lower(email) ORDER BY lower(email)) INTO i.roster FROM unnest(signers) u(email);
  SELECT count(*) INTO cert_count FROM jsonb_each(certs);
  IF cardinality(i.roster) <> cardinality(signers) OR cert_count > cardinality(i.roster)
    OR cert_count <> (SELECT count(DISTINCT lower(value->>'email')) FROM jsonb_each(certs))
    OR cert_count <> (SELECT count(DISTINCT value->>'request') FROM jsonb_each(certs))
    OR EXISTS (
      SELECT FROM jsonb_each(certs) c WHERE btrim(c.key)='' OR c.key=a
        OR c.value <> jsonb_build_object('request',c.value->>'request','email',c.value->>'email')
        OR btrim(c.value->>'request')='' OR c.value->>'request'=req OR NOT (lower(c.value->>'email')=ANY(i.roster))
    )
  THEN RAISE EXCEPTION 'ML_INVALID_PAIR'; END IF;
  SELECT COALESCE(jsonb_object_agg(key,jsonb_build_object('request',value->>'request','email',lower(value->>'email'))),'{}'::jsonb)
    INTO i.certificates FROM jsonb_each(certs);
  PERFORM 1 FROM public."Envelope" WHERE id=a FOR UPDATE NOWAIT;
  IF NOT FOUND OR NOT sign17.matches_issue(i,'DRAFT') THEN RAISE EXCEPTION 'ML_INVALID_PAIR'; END IF;
  RETURN i;
EXCEPTION WHEN lock_not_available THEN RAISE EXCEPTION 'ML_INVALID_PAIR';
END
$check$;
REVOKE ALL ON FUNCTION sign17.check_issue(text,text,integer,integer,text[],jsonb) FROM PUBLIC;

CREATE FUNCTION sign17.record_issue(a text, req text, own integer, team integer, signers text[], certs jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $record$
DECLARE i sign17.issue;
BEGIN
  i := sign17.check_issue(a,req,own,team,signers,certs);
  IF EXISTS (SELECT FROM sign17.issue stored WHERE stored = i)
    AND sign17.snapshot(a) = i.certificates THEN RETURN true; END IF;
  IF EXISTS (SELECT FROM sign17.members m WHERE m.id=a OR m.id = ANY(ARRAY(SELECT jsonb_object_keys(certs)))) THEN
    RAISE EXCEPTION 'ML_INVALID_PAIR';
  END IF;
  INSERT INTO sign17.issue SELECT i.*;
  INSERT INTO sign17.certificate(id,agreement,request_id,signer)
    SELECT key,a,value->>'request',value->>'email' FROM jsonb_each(i.certificates) ORDER BY key;
  -- Version all locked parent rows. An older snapshot cannot dispatch
  -- an enrolled draft without noticing the enrollment boundary.
  UPDATE public."Envelope" SET "updatedAt" = "updatedAt"
    WHERE id=a OR id = ANY(ARRAY(SELECT jsonb_object_keys(certs)));
  RETURN true;
EXCEPTION WHEN unique_violation THEN RAISE EXCEPTION 'ML_INVALID_PAIR';
END
$record$;
REVOKE ALL ON FUNCTION sign17.record_issue(text,text,integer,integer,text[],jsonb) FROM PUBLIC;
GRANT USAGE ON SCHEMA sign17 TO sign17_issue;
GRANT EXECUTE ON FUNCTION sign17.record_issue(text,text,integer,integer,text[],jsonb) TO sign17_issue;

CREATE FUNCTION sign17.register_issue(a text, req text, own integer, team integer, signers text[], certs jsonb)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $register$
DECLARE i sign17.issue;
BEGIN
  i := sign17.check_issue(a,req,own,team,signers,certs);
  IF NOT EXISTS (SELECT FROM sign17.issue stored WHERE stored = i) THEN RAISE EXCEPTION 'ML_INVALID_PAIR'; END IF;
  IF EXISTS (SELECT FROM sign17.linked WHERE agreement=a AND NOT retired)
    AND sign17.snapshot(a) = i.certificates THEN RETURN true; END IF;
  IF sign17.snapshot(a) IS DISTINCT FROM i.certificates THEN RAISE EXCEPTION 'ML_INVALID_PAIR'; END IF;
  INSERT INTO sign17.linked (agreement) VALUES(a);
  RETURN true;
EXCEPTION WHEN unique_violation THEN RAISE EXCEPTION 'ML_INVALID_PAIR';
END
$register$;
REVOKE ALL ON FUNCTION sign17.register_issue(text,text,integer,integer,text[],jsonb) FROM PUBLIC;
GRANT USAGE ON SCHEMA sign17 TO sign17_register;
GRANT EXECUTE ON FUNCTION sign17.register_issue(text,text,integer,integer,text[],jsonb) TO sign17_register;

CREATE FUNCTION sign17.register_pair(
  p_agreement text, p_certificate text, p_agreement_request text, p_certificate_request text,
  p_owner integer, p_team integer, p_signers text[], p_oriented_email text
) RETURNS boolean LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $single$
BEGIN
  IF p_certificate IS NULL THEN RAISE EXCEPTION 'ML_INVALID_PAIR'; END IF;
  RETURN sign17.register_issue(p_agreement,p_agreement_request,p_owner,p_team,p_signers,
    jsonb_build_object(p_certificate,jsonb_build_object('request',p_certificate_request,'email',p_oriented_email)));
END
$single$;
REVOKE ALL ON FUNCTION sign17.register_pair(text,text,text,text,integer,integer,text[],text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sign17.register_pair(text,text,text,text,integer,integer,text[],text) TO sign17_register;

DO $guard$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'sign17_runtime'
      AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole
      AND NOT rolbypassrls AND NOT rolreplication
  ) OR pg_catalog.has_schema_privilege('sign17_runtime', 'sign17', 'CREATE')
    OR pg_catalog.has_table_privilege('sign17_runtime', 'sign17.linked', 'INSERT,UPDATE,DELETE,TRUNCATE')
    OR pg_catalog.pg_has_role('sign17_runtime','sign17_issue','MEMBER')
    OR pg_catalog.has_table_privilege('sign17_runtime','sign17.certificate','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
    OR pg_catalog.has_table_privilege('sign17_runtime','sign17.issue','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
    OR pg_catalog.has_function_privilege('sign17_runtime','sign17.record_issue(text,text,integer,integer,text[],jsonb)','EXECUTE')
    OR pg_catalog.has_function_privilege('sign17_runtime','sign17.register_issue(text,text,integer,integer,text[],jsonb)','EXECUTE')
    OR pg_catalog.has_table_privilege('sign17_runtime', 'sign17.decision', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
    OR pg_catalog.pg_has_role('sign17_runtime','sign17_register','MEMBER')
    OR pg_catalog.has_function_privilege('sign17_runtime',
      'sign17.register_pair(text,text,text,text,integer,integer,text[],text)','EXECUTE')
  THEN
    RAISE EXCEPTION 'MISSING_OR_PRIVILEGED_RUNTIME_ROLE';
  END IF;
END
$guard$;
GRANT USAGE ON SCHEMA sign17 TO sign17_runtime;
GRANT SELECT (agreement, retired) ON sign17.linked TO sign17_runtime;

CREATE FUNCTION sign17.field_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $body$
DECLARE
  source_ids text[] := '{}';
  recipient_ids integer[] := '{}';
  field_ids integer[] := '{}';
  target text;
BEGIN
  IF TG_OP <> 'INSERT' THEN
    recipient_ids := array_append(recipient_ids, OLD."recipientId");
    IF TG_TABLE_NAME = 'Field' THEN
      source_ids := array_append(source_ids, OLD."envelopeId");
    ELSE
      field_ids := array_append(field_ids, OLD."fieldId");
    END IF;
  END IF;
  IF TG_OP <> 'DELETE' THEN
    recipient_ids := array_append(recipient_ids, NEW."recipientId");
    IF TG_TABLE_NAME = 'Field' THEN
      source_ids := array_append(source_ids, NEW."envelopeId");
    ELSE
      field_ids := array_append(field_ids, NEW."fieldId");
    END IF;
  END IF;

  -- Include both sides of a reassignment. Acquire a lock conflicting
  -- with cancellation, even if the statement began on an older snapshot.
  FOR target IN
    SELECT DISTINCT e FROM (
      SELECT unnest(source_ids) AS e
      UNION ALL SELECT "envelopeId" FROM public."Recipient" WHERE id = ANY(recipient_ids)
      UNION ALL SELECT "envelopeId" FROM public."Field" WHERE id = ANY(field_ids)
    ) AS docs WHERE EXISTS (SELECT 1 FROM sign17.members WHERE id = docs.e)
    ORDER BY e
  LOOP
    PERFORM 1 FROM public."Envelope" e
      WHERE e.id = target AND e.status IN ('DRAFT','PENDING')
        AND e."completedAt" IS NULL AND e."deletedAt" IS NULL
        AND EXISTS (SELECT 1 FROM sign17.linked WHERE agreement = e.id AND NOT retired)
      FOR SHARE NOWAIT;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE = '23514';
    END IF;
  END LOOP;
  RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
EXCEPTION WHEN lock_not_available THEN
  RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE = '23514';
END
$body$;
REVOKE ALL ON FUNCTION sign17.field_guard() FROM PUBLIC;
CREATE TRIGGER sign17_field BEFORE INSERT OR UPDATE OR DELETE ON public."Field"
FOR EACH ROW EXECUTE FUNCTION sign17.field_guard();
CREATE TRIGGER sign17_signature BEFORE INSERT OR UPDATE OR DELETE ON public."Signature"
FOR EACH ROW EXECUTE FUNCTION sign17.field_guard();

CREATE FUNCTION sign17.receipt(a text, req text, own integer, team integer)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER STABLE SET search_path = pg_catalog, pg_temp AS $$
 SELECT COALESCE((SELECT jsonb_agg(c.id ORDER BY c.id) FROM sign17.certificate AS c
   WHERE c.agreement = a),'[]'::jsonb)
 FROM sign17.issue AS i
 JOIN sign17.linked AS l ON l.agreement=i.agreement
 JOIN public."Envelope" AS e ON e.id=i.agreement
 JOIN sign17.decision AS result ON result.envelope_id=e.id
 WHERE i.agreement=a AND i.request_id=req AND i.owner_id=own AND i.team_id=team
   AND i.certificates=sign17.snapshot(a) AND l.retired AND result.outcome='closed'
   AND e."externalId"=req AND e."userId"=own AND e."teamId"=team
   AND e.status='CANCELLED' AND e."completedAt" IS NOT NULL AND e."deletedAt" IS NULL
   AND NOT EXISTS(SELECT FROM public."Recipient" AS r WHERE r."envelopeId"=a
                   AND (r."signedAt" IS NOT NULL OR r."signingStatus"<>'NOT_SIGNED'));
$$;
REVOKE ALL ON FUNCTION sign17.receipt(text,text,integer,integer) FROM PUBLIC;
GRANT USAGE ON SCHEMA sign17 TO sign17_receipt;
GRANT EXECUTE ON FUNCTION sign17.receipt(text,text,integer,integer) TO sign17_receipt;

COMMIT;
