import { approvedPreview, requirePreview } from '../private-contracts/preview';
import { lockEnvelope } from '../envelope/lock-envelope';
import { jobs } from '@documenso/lib/jobs/client';
import { prisma } from '@documenso/prisma';
import type { Envelope, Prisma } from '@prisma/client';
import { DocumentStatus, EnvelopeType, WebhookTriggerEvents } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { DOCUMENT_AUDIT_LOG_TYPE } from '../../types/document-audit-logs';
import { mapEnvelopeToWebhookDocumentPayload, ZWebhookDocumentSchema } from '../../types/webhook-payload';
import type { ApiRequestMetadata } from '../../universal/extract-request-metadata';
import { createDocumentAuditLogData } from '../../utils/document-audit-logs';
import type { EnvelopeIdOptions } from '../../utils/envelope';
import { mapSecondaryIdToDocumentId } from '../../utils/envelope';
import { isMemberManagerOrAbove } from '../../utils/teams';
import { getEnvelopeWhereInput } from '../envelope/get-envelope-by-id';
import { getMemberRoles } from '../team/get-member-roles';
import { triggerWebhook } from '../webhooks/trigger/trigger-webhook';
import { cancellationConflict, isCancellationConflict } from './mi-llave-cancellation';

export type CancelDocumentOptions = {
  id: EnvelopeIdOptions;
  userId: number;
  teamId: number;
  privateClosure?: { requestId: string; operationId: string };
  reason?: string;
  requestMetadata: ApiRequestMetadata;
};

export const cancelDocument = async ({ id, userId, teamId, reason, requestMetadata, privateClosure }: CancelDocumentOptions) => {
  // Resolve the envelope through the visibility-aware helper so the caller must
  // have read access (ownership OR team membership with sufficient visibility OR
  // team-email). This prevents cancelling a document the caller cannot see.
  const { envelopeWhereInput } = await getEnvelopeWhereInput({
    id,
    userId,
    teamId,
    type: EnvelopeType.DOCUMENT,
  });

  const envelope = await prisma.envelope.findFirst({
    where: envelopeWhereInput,
    include: {
      recipients: true,
      documentMeta: true,
    },
  });

  if (!envelope) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Document not found',
    });
  }

  const isUserOwner = envelope.userId === userId;

  const teamRole = await getMemberRoles({
    teamId: envelope.teamId,
    reference: {
      type: 'User',
      id: userId,
    },
  })
    .then((roles) => roles.teamRole)
    .catch(() => null);

  const isPrivilegedTeamMember = teamRole && isMemberManagerOrAbove(teamRole);

  // The document is visible to the caller, but cancelling requires elevated permissions.
  if (!isUserOwner && !isPrivilegedTeamMember) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Not allowed',
    });
  }

  const preview = approvedPreview();
  if (preview || privateClosure) {
    requirePreview(preview && privateClosure && preview.userId === userId && preview.teamId === teamId &&
      envelope.externalId === privateClosure.requestId);
  }
  const updatedEnvelope = await prisma.$transaction(async (tx) => {
    if (privateClosure) {
      const locked = await lockEnvelope(tx, envelope.id);
      requirePreview(locked.status === DocumentStatus.PENDING && !locked.deletedAt);
      requirePreview(await tx.$executeRaw`UPDATE private_preview.upload
        SET closure=pg_current_xact_id(),operation=${privateClosure.operationId}
        WHERE envelope=${envelope.id} AND request=${privateClosure.requestId} AND closure IS NULL
          AND owner_id=${userId} AND team_id=${teamId} AND distribution IS NOT NULL AND binding IS NOT NULL` === 1);
    }
    // A team, URL, external ID or title alone cannot opt a document into
    // private handling. Only the separate registration role can link it.
    const [registration] = await tx.$queryRaw<{ linked: boolean }[]>`
      SELECT EXISTS (
        SELECT 1 FROM sign17.linked WHERE agreement = ${envelope.id}
      ) AS linked
    `;

    if (!registration || typeof registration.linked !== 'boolean') {
      throw new AppError(AppErrorCode.UNKNOWN_ERROR);
    }

    if (privateClosure && !registration.linked) {
      throw cancellationConflict();
    }

    if (!registration.linked && envelope.status !== DocumentStatus.PENDING) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'Only pending documents can be cancelled',
      });
    }

    const updated = registration.linked
      ? await cancelLinkedAgreement(tx, envelope, userId, teamId)
      : await tx.envelope.update({
          where: {
            id: envelope.id,
          },
          data: {
            status: DocumentStatus.CANCELLED,
            completedAt: new Date(),
          },
        });

    await tx.documentAuditLog.create({
      data: createDocumentAuditLogData({
        envelopeId: envelope.id,
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_CANCELLED,
        metadata: requestMetadata,
        data: {
          reason,
        },
      }),
    });

    return updated;
  });

  const legacyDocumentId = mapSecondaryIdToDocumentId(envelope.secondaryId);

  // Send cancellation emails to recipients via the resilient background job.
  if (!privateClosure) {
    await jobs.triggerJob({
      name: 'send.document.cancelled.emails',
      payload: {
        documentId: legacyDocumentId,
        cancellationReason: reason,
        requestMetadata: requestMetadata.requestMetadata,
      },
    });
  }

  // Trigger the webhook with the updated (cancelled) envelope payload.
  await triggerWebhook({
    event: WebhookTriggerEvents.DOCUMENT_CANCELLED,
    data: ZWebhookDocumentSchema.parse(
      mapEnvelopeToWebhookDocumentPayload({
        ...envelope,
        status: updatedEnvelope.status,
        completedAt: updatedEnvelope.completedAt,
      }),
    ),
    userId,
    teamId,
  });

  return updatedEnvelope;
};

// The sign17 database guard serializes signing and cancellation. The
// predicates also reject stale reads, but cannot close that race alone.
const cancelLinkedAgreement = async (
  tx: Prisma.TransactionClient,
  envelope: Envelope,
  userId: number,
  teamId: number,
) => {
  if (envelope.userId !== userId || envelope.teamId !== teamId) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, { message: 'Not allowed' });
  }

  if (envelope.status !== DocumentStatus.PENDING || !envelope.externalId) {
    throw cancellationConflict();
  }

  const rows = await tx.$queryRaw<{ id: string }[]>`
    UPDATE public."Envelope" AS e
    SET status = 'CANCELLED', "completedAt" = CURRENT_TIMESTAMP, "updatedAt" = CURRENT_TIMESTAMP
    WHERE e.id = ${envelope.id} AND e."externalId" = ${envelope.externalId}
      AND e."userId" = ${userId} AND e."teamId" = ${teamId} AND e.type = 'DOCUMENT'
      AND e.status = 'PENDING' AND e."deletedAt" IS NULL AND e."completedAt" IS NULL
      AND EXISTS (SELECT 1 FROM sign17.linked WHERE agreement = e.id AND retired IS FALSE)
      AND EXISTS (SELECT 1 FROM public."Recipient" WHERE "envelopeId" = e.id)
      AND NOT EXISTS (
        SELECT 1 FROM public."Recipient" WHERE "envelopeId" = e.id
        AND ("signingStatus" <> 'NOT_SIGNED' OR "signedAt" IS NOT NULL OR role <> 'SIGNER')
      )
    RETURNING e.id
  `.catch((error: unknown) => {
    if (isCancellationConflict(error)) {
      throw cancellationConflict();
    }

    throw error;
  });

  if (rows.length !== 1 || rows[0]?.id !== envelope.id) {
    throw cancellationConflict();
  }

  return tx.envelope.findUniqueOrThrow({
    where: {
      id: envelope.id,
      status: DocumentStatus.CANCELLED,
    },
  });
};
