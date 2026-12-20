import { acceptsPreviewCreation } from '@documenso/lib/server-only/private-contracts/ingress';
import { getTeamSettings } from '@documenso/lib/server-only/team/get-team-settings';
import { ZDocumentEmailSettingsSchema } from '@documenso/lib/types/document-email';
import { approvedPreview, requirePreview, requireReview, sha } from '@documenso/lib/server-only/private-contracts/preview';
import { getServerLimits } from '@documenso/ee/server-only/limits/server';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { convertToPdf } from '@documenso/lib/server-only/document-conversion';
import { createEnvelope } from '@documenso/lib/server-only/envelope/create-envelope';
import { createEnvelopeContentImages } from '@documenso/lib/server-only/envelope-content/create-envelope-content-images';
import { extractPdfPlaceholders } from '@documenso/lib/server-only/pdf/auto-place-fields';
import { normalizePdf } from '@documenso/lib/server-only/pdf/normalize-pdf';
import type { ApiRequestMetadata } from '@documenso/lib/universal/extract-request-metadata';
import { putPdfFileServerSide } from '@documenso/lib/universal/upload/put-file.server';
import { assertEnvelopeContentSaveWithinLimits } from '@documenso/lib/utils/envelope-content';
import { EnvelopeType } from '@prisma/client';
import type { Logger } from 'pino';
import { match, P } from 'ts-pattern';

import { insertFormValuesInPdf } from '../../../lib/server-only/pdf/insert-form-values-in-pdf';
import type { TCreateEmbeddingEnvelopeRequest } from '../embedding-router/create-embedding-envelope.types';
import { authenticatedProcedure } from '../trpc';
import {
  createEnvelopeMeta,
  ZCreateEnvelopeRequestSchema,
  ZCreateEnvelopeResponseSchema,
} from './create-envelope.types';

export const createEnvelopeRoute = authenticatedProcedure
  .meta(createEnvelopeMeta)
  .input(ZCreateEnvelopeRequestSchema)
  .output(ZCreateEnvelopeResponseSchema)
  .mutation(async ({ input, ctx }) => {
    ctx.logger.info({
      input: {
        folderId: input.payload.folderId,
      },
    });

    return await createEnvelopeRouteCaller({
      userId: ctx.user.id,
      teamId: ctx.teamId,
      input,
      apiRequestMetadata: ctx.metadata,
      serviceRequest: {
        req: ctx.req,
        apiTokenId: ctx.authenticatedApiTokenId,
      },
      logger: ctx.logger,
    });
  });

type CreateEnvelopeRouteOptions = {
  /**
   * Verified user ID.
   */
  userId: number;

  /**
   * Unverified team ID.
   */
  teamId: number;

  /**
   * Shared by embeds and normal flows; only embeds send content images, so they
   * are optional here.
   */
  input: Omit<TCreateEmbeddingEnvelopeRequest, 'contentImages'> & {
    contentImages?: File[];
  };
  apiRequestMetadata: ApiRequestMetadata;
  serviceRequest?: {
    req: Request;
    apiTokenId: number | null;
  };

  /**
   * Optional pino logger threaded from the calling tRPC context. Passed to
   * downstream helpers (e.g. `convertToPdf`) for structured logging.
   */
  logger?: Logger;

  options?: {
    bypassDefaultRecipients?: boolean;
  };
};

export const createEnvelopeRouteCaller = async ({
  userId,
  teamId,
  input,
  apiRequestMetadata,
  serviceRequest,
  logger,
  options = {},
}: CreateEnvelopeRouteOptions) => {
  const { payload, files, contentImages = [] } = input;

  const {
    title,
    type,
    externalId,
    visibility,
    globalAccessAuth,
    globalActionAuth,
    formValues,
    recipients,
    contents = [],
    folderId,
    meta,
    attachments,
    delegatedDocumentOwner,
  } = payload;

  const { remaining, maximumEnvelopeItemCount, maximumEnvelopeContentCount, maximumEnvelopeContentImageCount } =
    await getServerLimits({
      userId,
      teamId,
    });

  if (remaining.documents <= 0) {
    throw new AppError(AppErrorCode.LIMIT_EXCEEDED, {
      message: 'You have reached your document limit for this month. Please upgrade your plan.',
      statusCode: 400,
    });
  }

  if (files.length > maximumEnvelopeItemCount) {
    throw new AppError('ENVELOPE_ITEM_LIMIT_EXCEEDED', {
      message: `You cannot upload more than ${maximumEnvelopeItemCount} envelope items per envelope`,
      statusCode: 400,
    });
  }

  if (contents.length > 0) {
    assertEnvelopeContentSaveWithinLimits({
      incomingTypes: contents.map((content) => content.contentMeta.type),
      existingTypes: [],
      claim: {
        envelopeContentCount: maximumEnvelopeContentCount,
        envelopeContentImageCount: maximumEnvelopeContentImageCount,
      },
    });
  }

  const scope = approvedPreview();
  if (scope) {
    const reminders = meta?.reminderSettings;
    requirePreview(
      serviceRequest &&
      acceptsPreviewCreation(scope, { ...serviceRequest, userId, teamId }, recipients) &&
      apiRequestMetadata.auth === 'api' && apiRequestMetadata.source === 'apiV2' &&
      externalId && /^[A-Za-z0-9_-]{1,160}$/.test(externalId) &&
      files.length === 1 && files[0].type === 'application/pdf' && type === 'DOCUMENT' &&
      !formValues && !contents.length && !contentImages.length && !attachments?.length && !delegatedDocumentOwner &&
      meta?.signingOrder === 'PARALLEL' && !meta.allowDictateNextSigner &&
      !Object.values(ZDocumentEmailSettingsSchema.parse(meta.emailSettings)).some(Boolean) &&
      reminders && 'disabled' in reminders.sendAfter && 'disabled' in reminders.repeatEvery,
    );
    await requireReview(scope);
    const settings = await getTeamSettings({ userId, teamId });
    requirePreview(!settings.defaultRecipients ||
      (Array.isArray(settings.defaultRecipients) && settings.defaultRecipients.length === 0));
  }

  // For each file: convert to PDF if needed, normalize, extract & clean placeholders, then upload.
  const envelopeItems = await Promise.all(
    files.map(async (file) => {
      let pdf = await convertToPdf(file, logger);

      if (formValues) {
        // eslint-disable-next-line require-atomic-updates
        pdf = await insertFormValuesInPdf({
          pdf,
          formValues,
        });
      }

      const { pdf: normalized } = await normalizePdf(pdf, {
        flattenForm: type !== EnvelopeType.TEMPLATE,
      });

      // Todo: Embeds - Might need to add this for client-side embeds in the future.
      const { cleanedPdf, placeholders } = await extractPdfPlaceholders(normalized);

      if (scope) {
        requirePreview(placeholders.length === 0);
      }
      const { documentData, filePageCount } = await putPdfFileServerSide({
        name: file.name,
        type: 'application/pdf',
        arrayBuffer: async () => Promise.resolve(cleanedPdf),
      });

      return {
        ...(scope && {
          uploadDigest: sha(new Uint8Array(await file.arrayBuffer())),
          storedDigest: sha(cleanedPdf),
        }),
        title: file.name,
        documentDataId: documentData.id,
        placeholders,
        pageCount: filePageCount,
      };
    }),
  );

  const getDocumentDataId = (identifier: string | number | undefined) => {
    const documentDataId = match(identifier)
      .with(P.string, (title) => envelopeItems.find((item) => item.title === title)?.documentDataId)
      .with(P.number, (index) => envelopeItems.at(index)?.documentDataId)
      .with(undefined, () => envelopeItems.at(0)?.documentDataId)
      .exhaustive();

    if (!documentDataId) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Document data not found',
      });
    }

    return documentDataId;
  };

  const recipientsToCreate = recipients?.map((recipient) => ({
    email: recipient.email,
    name: recipient.name,
    role: recipient.role,
    signingOrder: recipient.signingOrder,
    accessAuth: recipient.accessAuth,
    actionAuth: recipient.actionAuth,
    fields: recipient.fields?.map((field) => ({
      ...field,
      documentDataId: getDocumentDataId(field.identifier),
    })),
  }));

  const contentsWithDocumentData = contents.map((content) => {
    const documentDataId = getDocumentDataId(content.identifier);
    const envelopeItem = envelopeItems.find((item) => item.documentDataId === documentDataId);

    if (envelopeItem && content.contentMeta.page > envelopeItem.pageCount) {
      throw new AppError(AppErrorCode.INVALID_BODY, {
        message: `A content is on page ${content.contentMeta.page}, but "${envelopeItem.title}" only has ${envelopeItem.pageCount} page(s)`,
      });
    }

    return {
      ...content,
      documentDataId,
    };
  });

  const contentImageDataContents = await createEnvelopeContentImages({
    contents,
    images: contentImages,
  });

  const contentsToCreate = contentsWithDocumentData.map((content) => ({
    documentDataId: content.documentDataId,
    contentMeta: content.contentMeta,
    dataContentId:
      content.imageIndex !== undefined ? (contentImageDataContents.get(content.imageIndex)?.id ?? null) : null,
  }));

  const envelope = await createEnvelope({
    userId,
    teamId,
    internalVersion: 2,
    privateUpload: scope ? {
      original: envelopeItems[0].uploadDigest,
      normalized: envelopeItems[0].storedDigest,
    } : undefined,
    data: {
      type,
      title,
      externalId,
      formValues,
      visibility,
      globalAccessAuth,
      globalActionAuth,
      recipients: recipientsToCreate,
      contents: contentsToCreate,
      folderId,
      envelopeItems,
      delegatedDocumentOwner,
    },
    attachments,
    meta,
    requestMetadata: apiRequestMetadata,
    bypassDefaultRecipients: options.bypassDefaultRecipients,
  });

  return {
    id: envelope.id,
  };
};
