CREATE SCHEMA private_preview;
REVOKE ALL ON SCHEMA private_preview FROM PUBLIC;
CREATE TABLE private_preview.service(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 environment text NOT NULL, proof text NOT NULL CHECK(proof ~ '^[0-9a-f]{64}$'),
 owner_id integer NOT NULL, team_id integer NOT NULL, build text NOT NULL CHECK(build ~ '^[0-9a-f]{40}$')
);
INSERT INTO private_preview.service(environment,proof,owner_id,team_id,build)
 SELECT environment,proof,owner_id,team_id,build FROM pg_temp.approved_service;
REVOKE ALL ON private_preview.service FROM PUBLIC;
GRANT SELECT ON private_preview.service TO sign17_runtime,sign17_issue,sign17_register,sign17_receipt;
CREATE TABLE private_preview.upload (
 envelope text PRIMARY KEY REFERENCES public."Envelope"(id), request text UNIQUE NOT NULL,
 owner_id integer NOT NULL, team_id integer NOT NULL, data_id text UNIQUE NOT NULL,
 original text NOT NULL CHECK(original ~ '^[0-9a-f]{64}$'),
 normalized text NOT NULL CHECK(normalized ~ '^[0-9a-f]{64}$'),
 inventory jsonb, binding text, distribution xid8, closure xid8, operation text UNIQUE
);
REVOKE ALL ON private_preview.upload FROM PUBLIC;
GRANT USAGE ON SCHEMA private_preview TO sign17_issue,sign17_register,sign17_runtime,sign17_receipt;
GRANT INSERT(envelope,request,owner_id,team_id,data_id,original,normalized) ON private_preview.upload TO sign17_runtime;
GRANT SELECT ON private_preview.upload TO sign17_runtime,sign17_issue,sign17_register,sign17_receipt;
GRANT UPDATE(inventory) ON private_preview.upload TO sign17_issue;
GRANT UPDATE(binding) ON private_preview.upload TO sign17_register;
GRANT UPDATE(distribution,closure,operation) ON private_preview.upload TO sign17_runtime;

CREATE FUNCTION private_preview.inventory_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog,pg_temp AS $$
DECLARE cert jsonb; expected jsonb; expected_roster text[];
BEGIN
 IF NEW.inventory IS DISTINCT FROM OLD.inventory THEN
   IF OLD.inventory IS NOT NULL OR NEW.inventory->>'envelope' IS DISTINCT FROM NEW.envelope
     OR NEW.inventory->>'requestId' IS DISTINCT FROM NEW.request
     OR NEW.inventory->>'digest' IS DISTINCT FROM NEW.original
     OR COALESCE(NEW.inventory->>'kind','') NOT IN ('certificate','agreement')
     OR NOT EXISTS (SELECT FROM public."Envelope" e WHERE e.id=NEW.envelope AND e.status='DRAFT'
     AND e."externalId"=NEW.request AND e."userId"=NEW.owner_id AND e."teamId"=NEW.team_id
     AND e."deletedAt" IS NULL AND e."completedAt" IS NULL AND e.type='DOCUMENT')
   THEN RAISE EXCEPTION 'invalid inventory'; END IF;
   SELECT array_agg(lower(value) ORDER BY lower(value)) INTO expected_roster FROM jsonb_array_elements_text(NEW.inventory->'emails');
   IF expected_roster IS NULL OR expected_roster IS DISTINCT FROM (SELECT array_agg(lower(email) ORDER BY lower(email))
     FROM public."Recipient" WHERE "envelopeId"=NEW.envelope)
     OR EXISTS (SELECT FROM public."Recipient" WHERE "envelopeId"=NEW.envelope AND
       (role<>'SIGNER' OR "signingStatus"<>'NOT_SIGNED' OR "signedAt" IS NOT NULL OR "documentDeletedAt" IS NOT NULL))
   THEN RAISE EXCEPTION 'invalid expected_roster'; END IF;
   IF NEW.inventory->>'kind'='certificate' THEN
     IF cardinality(expected_roster)<>1 OR NEW.inventory ? 'certificates' THEN RAISE EXCEPTION 'invalid certificate'; END IF;
   ELSE
     SELECT jsonb_object_agg(c->>'envelope',jsonb_build_object('request',c->>'requestId','email',lower(c->>'email')))
       INTO expected FROM jsonb_array_elements(NEW.inventory->'certificates') c;
     IF expected IS NULL OR NOT EXISTS (SELECT FROM sign17.issue i WHERE i.agreement=NEW.envelope AND i.request_id=NEW.request
       AND i.team_id=NEW.team_id AND i.owner_id=NEW.owner_id AND i.roster=expected_roster AND i.certificates=expected)
     THEN RAISE EXCEPTION 'missing independent inventory'; END IF;
     FOR cert IN SELECT value FROM jsonb_array_elements(NEW.inventory->'certificates') LOOP
       IF NOT EXISTS (SELECT FROM private_preview.upload u WHERE u.envelope=cert->>'envelope'
         AND u.request=cert->>'requestId' AND u.distribution IS NOT NULL AND u.inventory->>'kind'='certificate'
         AND u.inventory->'emails'=jsonb_build_array(cert->>'email') AND u.team_id=NEW.team_id AND u.owner_id=NEW.owner_id)
       THEN RAISE EXCEPTION 'certificate not issued'; END IF;
     END LOOP;
   END IF;
 END IF;
 IF OLD.binding IS DISTINCT FROM NEW.binding AND (OLD.binding IS NOT NULL OR NEW.binding IS NULL
    OR NEW.binding !~ '^[0-9a-f]{64}$' OR NOT EXISTS(SELECT FROM sign17.linked WHERE agreement=NEW.envelope AND NOT retired))
 THEN RAISE EXCEPTION 'invalid registration'; END IF;
 IF OLD.distribution IS DISTINCT FROM NEW.distribution AND
   (OLD.distribution IS NOT NULL OR NEW.distribution IS DISTINCT FROM pg_current_xact_id() OR NEW.inventory IS NULL
   OR (NEW.inventory->>'kind'='agreement' AND NEW.binding IS NULL))
 THEN RAISE EXCEPTION 'invalid distribution'; END IF;
 IF (OLD.closure,OLD.operation) IS DISTINCT FROM (NEW.closure,NEW.operation) AND
    (OLD.closure IS NOT NULL OR NEW.closure IS DISTINCT FROM pg_current_xact_id() OR NEW.operation IS NULL
     OR NEW.binding IS NULL OR NEW.distribution IS NULL) THEN RAISE EXCEPTION 'invalid closure'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION private_preview.inventory_guard() FROM PUBLIC;
CREATE TRIGGER private_inventory BEFORE UPDATE ON private_preview.upload FOR EACH ROW EXECUTE FUNCTION private_preview.inventory_guard();

CREATE FUNCTION private_preview.transition_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog,pg_temp AS $$
DECLARE u private_preview.upload;
BEGIN
 SELECT * INTO u FROM private_preview.upload WHERE envelope=OLD.id;
 IF NOT FOUND THEN
   IF NEW.status IS DISTINCT FROM OLD.status AND NEW.status='PENDING'
     AND EXISTS(SELECT FROM private_preview.service WHERE owner_id=OLD."userId" AND team_id=OLD."teamId")
   THEN RAISE EXCEPTION 'missing private issue'; END IF;
   RETURN NEW;
 END IF;
   IF NEW."externalId" IS DISTINCT FROM u.request OR NEW."teamId" IS DISTINCT FROM u.team_id
    OR NEW."userId" IS DISTINCT FROM u.owner_id OR NEW."deletedAt" IS NOT NULL OR NEW.type<>'DOCUMENT'
   THEN RAISE EXCEPTION 'immutable identity'; END IF;
 IF NEW.status='PENDING' AND OLD.status IS DISTINCT FROM NEW.status THEN
   IF OLD.status<>'DRAFT' OR u.distribution IS DISTINCT FROM pg_current_xact_id() OR u.inventory IS NULL
     OR (u.inventory->>'kind'='agreement' AND (u.binding IS NULL OR NOT EXISTS
       (SELECT FROM sign17.linked WHERE agreement=u.envelope AND NOT retired)))
     OR (SELECT array_agg(lower(email) ORDER BY lower(email)) FROM public."Recipient" WHERE "envelopeId"=OLD.id)
       IS DISTINCT FROM (SELECT array_agg(lower(value) ORDER BY lower(value)) FROM jsonb_array_elements_text(u.inventory->'emails'))
     OR EXISTS (SELECT FROM public."Recipient" WHERE "envelopeId"=OLD.id AND
       (role<>'SIGNER' OR "signingStatus"<>'NOT_SIGNED' OR "signedAt" IS NOT NULL OR "documentDeletedAt" IS NOT NULL))
   THEN RAISE EXCEPTION 'private distribution required'; END IF;
 ELSIF NEW.status='CANCELLED' AND OLD.status IS DISTINCT FROM NEW.status THEN
   IF u.closure IS DISTINCT FROM pg_current_xact_id() OR u.binding IS NULL OR OLD.status<>'PENDING'
      OR EXISTS(SELECT FROM public."Field" WHERE "envelopeId"=OLD.id AND inserted IS DISTINCT FROM false)
      OR EXISTS(SELECT FROM public."Signature" s WHERE s."fieldId" IN
       (SELECT id FROM public."Field" WHERE "envelopeId"=OLD.id) OR s."recipientId" IN
       (SELECT id FROM public."Recipient" WHERE "envelopeId"=OLD.id))
   THEN RAISE EXCEPTION 'ML_CONTRACT_CANCEL_CONFLICT' USING ERRCODE='23514'; END IF;
 ELSIF NEW.status IS DISTINCT FROM OLD.status AND (OLD.status<>'PENDING' OR NEW.status NOT IN ('COMPLETED','REJECTED')) THEN
   RAISE EXCEPTION 'invalid private transition';
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION private_preview.transition_guard() FROM PUBLIC;
CREATE TRIGGER private_transition BEFORE UPDATE OF status,"externalId","teamId","userId","deletedAt",type
 ON public."Envelope" FOR EACH ROW EXECUTE FUNCTION private_preview.transition_guard();
