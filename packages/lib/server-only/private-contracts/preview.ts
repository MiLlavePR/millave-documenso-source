import { createHash } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';

import { prisma } from '@documenso/prisma';
import type { Prisma } from '@prisma/client';
import { z } from 'zod';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { extractDerivedDocumentEmailSettings } from '../../types/document-email';
import { getFileServerSide } from '../../universal/upload/get-file.server';
import { lockEnvelope } from '../envelope/lock-envelope';

import type { ApprovedPreview } from './approval';

export { approvedPreview } from './approval';

export function requirePreview(value: unknown): asserts value {
  if (!value) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Private delivery unavailable',
    });
  }
}

export const sha = (bytes: string | Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const id = z.string().regex(/^[A-Za-z0-9_-]{1,160}$/);
const email = z.string().email().max(254);
const digest = z.string().regex(/^[0-9a-f]{64}$/);
export const target = z.object({
  requestId: id,
  envelope: id,
}).strict();
export const closing = z.object({
  envelopeId: id,
  externalId: id,
  operationId: id,
}).strict();
const certificates = z.array(z.object({
  envelope: id,
  requestId: id,
  email,
}).strict()).min(1).max(10);
export const registration = target.extend({
  agreementDigest: digest,
  emails: z.array(email).min(1).max(10),
  certificates,
});
export const issuance = z.discriminatedUnion('kind', [
  target.extend({
    digest,
    kind: z.literal('certificate'),
    emails: z.array(email).length(1),
  }),
  target.extend({
    digest,
    kind: z.literal('agreement'),
    emails: z.array(email).min(1).max(10),
    certificates,
  }),
]);

type Issue = z.infer<typeof issuance>;
type Tx = Prisma.TransactionClient;
type RecordRow = {
  envelope: string;
  request: string;
  original: string;
  normalized: string;
  data_id: string;
  inventory: unknown;
  binding: string | null;
  distributed: boolean;
  operation: string | null;
  retired: boolean | null;
  status: string;
  completed: Date | null;
};

export const readUpload = async (tx: Tx, scope: ApprovedPreview, envelope: string) => {
  const [row] = await tx.$queryRaw<RecordRow[]>`
    SELECT u.envelope,u.request,u.original,u.normalized,u.data_id,u.inventory,u.binding,
      u.distribution IS NOT NULL AS distributed,u.operation,l.retired,e.status::text AS status,e."completedAt" AS completed
    FROM private_preview.upload u JOIN public."Envelope" e ON e.id=u.envelope
    LEFT JOIN sign17.linked l ON l.agreement=u.envelope
    WHERE u.envelope=${envelope} AND u.owner_id=${scope.userId} AND u.team_id=${scope.teamId}
      AND e."externalId"=u.request AND e."userId"=u.owner_id AND e."teamId"=u.team_id
      AND e.type='DOCUMENT' AND e."deletedAt" IS NULL`;
  requirePreview(row);
  return row;
};

const verifyDraft = async (tx: Tx, scope: ApprovedPreview, row: RecordRow, issue: Pick<Issue, 'requestId' | 'envelope' | 'digest' | 'emails'>) => {
  const draft = await tx.envelope.findUniqueOrThrow({
    where: {
      id: row.envelope,
    },
    include: {
      documentMeta: true,
      envelopeItems: {
        include: {
          documentData: true,
        },
      },
      recipients: true,
      fields: true,
      contents: true,
      envelopeAttachments: true,
    },
  });
  const reminders = z.object({
    sendAfter: z.object({
      disabled: z.literal(true),
    }),
    repeatEvery: z.object({
      disabled: z.literal(true),
    }),
  });
  const file = draft.envelopeItems[0]?.documentData;
  requirePreview(draft.status === 'DRAFT' && !draft.completedAt && draft.internalVersion === 2 &&
    !draft.formValues && !draft.contents.length && !draft.envelopeAttachments.length &&
    draft.envelopeItems.length === 1 && file && file.id === row.data_id &&
    row.original === issue.digest && issue.requestId === row.request && issue.envelope === row.envelope &&
    !Object.values(extractDerivedDocumentEmailSettings(draft.documentMeta)).some(Boolean) &&
    reminders.safeParse(draft.documentMeta.reminderSettings).success &&
    draft.recipients.length === issue.emails.length &&
    new Set(issue.emails).size === issue.emails.length &&
    issue.emails.every((address) => scope.emails.has(address) &&
      draft.recipients.some((r) => r.email.toLowerCase() === address && r.role === 'SIGNER' &&
        r.signingStatus === 'NOT_SIGNED' && !r.signedAt && !r.documentDeletedAt &&
        draft.fields.some((field) => field.recipientId === r.id && field.type === 'SIGNATURE'))) &&
    draft.fields.every((f) => !f.inserted && draft.recipients.some((r) => r.id === f.recipientId)) &&
    sha(await getFileServerSide(file)) === row.normalized);
};

export const recordUpload = async (tx: Tx, envelope: string, requestId: string, dataId: string, original: string,
  normalized: string, scope: ApprovedPreview) => {
  const count = await tx.$executeRaw`
      INSERT INTO private_preview.upload(envelope,request,owner_id,team_id,data_id,original,normalized)
      SELECT e.id,e."externalId",e."userId",e."teamId",i."documentDataId",${original},${normalized}
      FROM public."Envelope" e JOIN public."EnvelopeItem" i ON i."envelopeId"=e.id
      WHERE e.id=${envelope} AND e."externalId"=${requestId} AND e."userId"=${scope.userId}
      AND e."teamId"=${scope.teamId} AND i."documentDataId"=${dataId}`;
  requirePreview(count === 1);
};

export const enroll = async (scope: ApprovedPreview, issue: Issue, binding?: string) => {
  const { envelope, requestId, emails } = issue;
  const before = await prisma.$transaction(async (tx) => {
    await lockEnvelope(tx, envelope);
    const row = await readUpload(tx, scope, envelope);
    requirePreview(row.request === requestId && row.original === issue.digest &&
      (row.inventory === null || isDeepStrictEqual(row.inventory, issue)));
    if (row.status === 'DRAFT') {
      await verifyDraft(tx, scope, row, issue);
    } else {
      requirePreview(row.distributed && row.inventory && row.status === 'PENDING');
    }
    return row;
  });
  if (binding) {
    requirePreview(before.inventory && issue.kind === 'agreement');
    if (before.binding) {
      requirePreview(before.binding === binding && before.retired === false);
      return;
    }
  } else if (before.inventory) {
    return;
  }
  const db = binding ? scope.register : scope.issue;
  await db.$transaction(async (tx) => {
    if (issue.kind === 'agreement') {
      const items = Object.fromEntries(issue.certificates.map((c) => [c.envelope, {
        request: c.requestId,
        email: c.email,
      }]));
      requirePreview(Object.keys(items).length === issue.certificates.length);
      const args = JSON.stringify(items);
      const [result] = binding
        ? await tx.$queryRaw<{ok:boolean}[]>`SELECT sign17.register_issue(${envelope},${requestId},
          ${scope.userId}::integer,${scope.teamId}::integer,${emails}::text[],${args}::jsonb) AS ok`
        : await tx.$queryRaw<{ok:boolean}[]>`SELECT sign17.record_issue(${envelope},${requestId},
          ${scope.userId}::integer,${scope.teamId}::integer,${emails}::text[],${args}::jsonb) AS ok`;
      requirePreview(result?.ok);
    }
    const count = binding
      ? await tx.$executeRaw`UPDATE private_preview.upload SET binding=${binding}
        WHERE envelope=${envelope} AND request=${requestId} AND inventory=${JSON.stringify(issue)}::jsonb`
      : await tx.$executeRaw`UPDATE private_preview.upload SET inventory=${JSON.stringify(issue)}::jsonb
        WHERE envelope=${envelope} AND request=${requestId} AND original=${issue.digest}`;
    requirePreview(count === 1);
  });
  const saved = await readUpload(prisma, scope, envelope);
  requirePreview(isDeepStrictEqual(saved.inventory, issue) &&
    (!binding || (saved.binding === binding && saved.retired === false)));
};

export const markDistribution = async (tx: Tx, scope: ApprovedPreview, envelope: string, request: string) => {
  const row = await readUpload(tx, scope, envelope);
  const issue = issuance.parse(row.inventory);
  requirePreview(row.request === request && !row.distributed && row.status === 'DRAFT' &&
    (issue.kind === 'certificate' || (row.binding && row.retired === false)));
  await verifyDraft(tx, scope, row, issue);
  requirePreview(await tx.$executeRaw`UPDATE private_preview.upload SET distribution=pg_current_xact_id()
    WHERE envelope=${envelope} AND request=${request} AND distribution IS NULL` === 1);
};

export const registrationReceipt = async (scope: ApprovedPreview, envelope: string) => {
  const row = await readUpload(prisma, scope, envelope);
  const issue = issuance.parse(row.inventory);
  requirePreview(issue.kind === 'agreement' && row.binding && row.retired !== null);
  const ids = issue.certificates.map((c) => c.envelope).sort();
  if (row.retired) {
    const [proof] = await scope.receipt.$queryRaw<{ids:unknown}[]>`
      SELECT sign17.receipt(${envelope},${row.request},${scope.userId}::integer,${scope.teamId}::integer) AS ids`;
    requirePreview(row.operation && row.completed && row.status === 'CANCELLED' && isDeepStrictEqual(proof?.ids, ids));
  } else {
    requirePreview(!row.operation && row.status !== 'CANCELLED');
  }
  return {
    registered: true,
    digest: row.binding,
    requestId: row.request,
    envelope,
    retired: row.retired,
    certificates: ids,
    operationId: row.operation,
    closedAt: row.retired ? row.completed?.toISOString() : null,
  };
};

export const creationReceipt = async (scope: ApprovedPreview, requestId: string) =>
  prisma.$transaction(async (tx) => {
    const [receipt] = await tx.$queryRaw<{envelope:string}[]>`
      SELECT envelope FROM private_preview.upload WHERE request=${requestId}
        AND owner_id=${scope.userId} AND team_id=${scope.teamId}`;
    requirePreview(receipt);
    const { envelope } = receipt;
    const row = await readUpload(tx, scope, envelope);
    requirePreview(row.request === requestId && row.status === 'DRAFT' && !row.distributed);
    const recipients = await tx.recipient.findMany({
      where: {
        envelopeId: envelope,
      },
      select: {
        email: true,
      },
      orderBy: {
        id: 'asc',
      },
    });
    const emails = recipients.map((r) => r.email.toLowerCase());
    requirePreview(emails.length >= 1 && emails.length <= 10);
    await verifyDraft(tx, scope, row, {
      requestId,
      envelope,
      digest: row.original,
      emails,
    });
    return {
      requestId,
      envelope,
      digest: row.original,
      emails,
    };
  }, {
    isolationLevel: 'RepeatableRead',
  });


export const requireReview = async (scope: ApprovedPreview) => {
  const roles = [
    [prisma, 'sign17_runtime'],
    [scope.issue, 'sign17_issue'],
    [scope.register, 'sign17_register'],
    [scope.receipt, 'sign17_receipt'],
  ] as const;
  await Promise.all(roles.map(async ([db, role]) => {
    const [result] = await db.$queryRaw<{ok:boolean}[]>`
      SELECT current_user = ${role} AND current_database() = ${scope.database}
        AND session_user = current_user AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls OR rolinherit)
        AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=r.oid)
        AND NOT has_schema_privilege(current_user,'sign17','CREATE')
        AND NOT has_schema_privilege(current_user,'private_preview','CREATE')
        AND NOT EXISTS (SELECT FROM pg_class c WHERE c.relnamespace='sign17'::regnamespace AND c.relkind IN ('r','v')
          AND (has_any_column_privilege(current_user,c.oid,'INSERT,UPDATE') OR has_table_privilege(current_user,c.oid,'DELETE,TRUNCATE')))
        AND has_function_privilege(current_user,'sign17.record_issue(text,text,integer,integer,text[],jsonb)','EXECUTE')=(current_user='sign17_issue')
        AND has_function_privilege(current_user,'sign17.register_issue(text,text,integer,integer,text[],jsonb)','EXECUTE')=(current_user='sign17_register')
        AND has_function_privilege(current_user,'sign17.receipt(text,text,integer,integer)','EXECUTE')=(current_user='sign17_receipt')
        AND has_column_privilege(current_user,'private_preview.upload','inventory','UPDATE')=(current_user='sign17_issue')
        AND has_column_privilege(current_user,'private_preview.upload','binding','UPDATE')=(current_user='sign17_register')
        AND has_column_privilege(current_user,'private_preview.upload','distribution','UPDATE')=(current_user='sign17_runtime')
        AND has_column_privilege(current_user,'private_preview.upload','closure','UPDATE')=(current_user='sign17_runtime')
        AND EXISTS (SELECT FROM private_preview.service WHERE environment=${scope.environment} AND proof=${scope.guardProof}
          AND owner_id=${scope.userId} AND team_id=${scope.teamId} AND build=${scope.build})
        AND (SELECT count(*)=6 FROM pg_trigger t JOIN pg_proc f ON f.oid=t.tgfoid
          WHERE t.tgenabled IN ('O','A') AND f.prosecdef AND (t.tgrelid,t.tgname,f.pronamespace,f.proname) IN (
            ('public."Envelope"'::regclass,'sign17_cancel','sign17'::regnamespace,'envelope_guard'),
            ('public."Recipient"'::regclass,'sign17_sign','sign17'::regnamespace,'recipient_guard'),
            ('public."Field"'::regclass,'sign17_field','sign17'::regnamespace,'field_guard'),
            ('public."Signature"'::regclass,'sign17_signature','sign17'::regnamespace,'field_guard'),
            ('public."Envelope"'::regclass,'private_transition','private_preview'::regnamespace,'transition_guard'),
            ('private_preview.upload'::regclass,'private_inventory','private_preview'::regnamespace,'inventory_guard')))
        AS ok FROM pg_roles r WHERE rolname=current_user`;
    requirePreview(result?.ok === true);
  }));
};
