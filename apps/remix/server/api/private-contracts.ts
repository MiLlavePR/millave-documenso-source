import { timingSafeEqual } from 'node:crypto';

import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { cancelDocument } from '@documenso/lib/server-only/document/cancel-document';
import { sendDocument } from '@documenso/lib/server-only/document/send-document';
import {
  approvedPreview,
  closing,
  creationReceipt,
  enroll,
  issuance,
  readUpload,
  registration,
  registrationReceipt,
  requirePreview,
  requireReview,
  sha,
  target,
} from '@documenso/lib/server-only/private-contracts/preview';
import { getApiTokenByToken } from '@documenso/lib/server-only/public-api/get-api-token-by-token';
import { assertUserNotDisabled } from '@documenso/lib/server-only/user/assert-user-not-disabled';
import { extractRequestMetadata } from '@documenso/lib/universal/extract-request-metadata';
import { prisma } from '@documenso/prisma';
import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';

export const privateContracts = new Hono();

privateContracts.use('*', bodyLimit({
  maxSize: 16384,
}));

privateContracts.all('*', async (c) => {
  c.header('Cache-Control', 'private, no-store');
  const scope = approvedPreview();
  if (!scope) {
    return c.notFound();
  }

  try {
    const req = c.req.raw;
    const url = new URL(req.url);
    const prefix = '/api/v2/private-contracts/';
    const token = req.headers.get('authorization');
    requirePreview(url.origin === scope.origin && url.pathname.startsWith(prefix) &&
      !url.search && !req.headers.has('cookie') && !req.headers.has('origin') &&
      token && !/\s/.test(token) && token.length <= 512 && !process.env.NEXT_PRIVATE_DATABASE_REPLICA_URLS);
    const key = await getApiTokenByToken({
      token,
    });
    assertUserNotDisabled(key.user);
    requirePreview(key.id === scope.apiTokenId && key.user.id === scope.userId && key.teamId === scope.teamId);
    await requireReview(scope);
    const action = url.pathname.slice(prefix.length);
    const requestMetadata = {
      source: 'apiV2' as const,
      auth: 'api' as const,
      requestMetadata: extractRequestMetadata(req),
      auditUser: {
        id: null,
        email: null,
        name: key.team.name,
      },
    };
    if (req.method === 'GET' && action === 'capabilities') {
      return c.json({
        protocol: scope.protocol,
        build: scope.build,
        issuance: true,
        registration: true,
        idempotentDistribution: true,
        receipts: true,
        unsignedOnly: true,
        providerMailDisabled: scope.providerMailDisabled,
        receiptMinPoints: scope.receiptMinPoints,
      });
    }
    if (req.method === 'GET' && /^creation\/[A-Za-z0-9_-]{1,160}$/.test(action)) {
      return c.json(await creationReceipt(scope, action.slice('creation/'.length)));
    }
    if (req.method === 'GET' && /^registration\/[A-Za-z0-9_-]{1,160}$/.test(action)) {
      return c.json(await registrationReceipt(scope, action.slice('registration/'.length)));
    }
    requirePreview(req.method === 'POST' && req.headers.get('content-type') === 'application/json');
    const raw = await c.req.text();
    const data: unknown = JSON.parse(raw);
    requirePreview(Buffer.byteLength(raw) <= 16384 && JSON.stringify(data) === raw);
    if (action === 'issue') {
      const key = req.headers.get('X-Mi-Llave-Issuance');
      requirePreview(key && key !== token && key.length >= 32 &&
        timingSafeEqual(Buffer.from(sha(key), 'hex'), Buffer.from(scope.issuanceKeyHash, 'hex')));
      const issue = issuance.parse(data);
      await enroll(scope, issue);
      return c.json({
        issued: true,
        requestId: issue.requestId,
        envelope: issue.envelope,
        digest: issue.digest,
      });
    }
    if (action === 'register') {
      const record = registration.parse(data);
      requirePreview(JSON.stringify(record) === raw);
      const { agreementDigest, ...rest } = record;
      await enroll(scope, {
        ...rest,
        digest: agreementDigest,
        kind: 'agreement',
      }, sha(raw));
      return c.json(await registrationReceipt(scope, record.envelope));
    }
    if (action === 'distribute') {
      const { requestId, envelope } = target.parse(data);
      const before = await readUpload(prisma, scope, envelope);
      requirePreview(before.request === requestId && before.inventory && !before.operation);
      if (!before.distributed) {
        await sendDocument({
          userId: scope.userId,
          teamId: scope.teamId,
          id: {
            type: 'envelopeId',
            id: envelope,
          },
          sendEmail: false,
          privateRequest: requestId,
          requestMetadata,
        });
      }
      const row = await readUpload(prisma, scope, envelope);
      requirePreview(row.distributed && row.status === 'PENDING' && row.request === requestId && !row.operation);
      return c.json({
        success: true,
        id: envelope,
      });
    }
    if (action === 'close-unsigned') {
      const { envelopeId, externalId, operationId } = closing.parse(data);
      const before = await registrationReceipt(scope, envelopeId);
      requirePreview(before.requestId === externalId);
      if (!before.retired) {
        await cancelDocument({
          id: {
            type: 'envelopeId',
            id: envelopeId,
          },
          userId: scope.userId,
          teamId: scope.teamId,
          requestMetadata,
          privateClosure: {
            requestId: externalId,
            operationId,
          },
        });
      }
      const proof = await registrationReceipt(scope, envelopeId);
      requirePreview(proof.retired && proof.operationId === operationId && proof.requestId === externalId);
      return c.json({
        ...proof,
        closed: true,
      });
    }
    return c.notFound();
  } catch (error) {
    if (error instanceof AppError && error.code === AppErrorCode.ML_CONTRACT_CANCEL_CONFLICT) {
      return c.json({
        closed: false,
      }, 409);
    }
    return c.json({
      available: false,
    }, 503);
  }
});
