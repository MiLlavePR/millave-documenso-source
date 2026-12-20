import type { ApprovedPreview } from './approval';

type RequestScope = Pick<ApprovedPreview, 'origin' | 'httpsOnlyIngressVerified'>;

export const acceptsServiceRequest = (req: Request, scope: RequestScope) => {
  const url = new URL(req.url);
  const canonical = new URL(scope.origin);
  const token = req.headers.get('authorization');

  // Hono constructs the URL from the immediate socket. Only the pinned, isolated
  // HTTPS edge may terminate TLS before that socket. Forwarded headers are untrusted.
  return (
    canonical.protocol === 'https:' &&
    canonical.origin === scope.origin &&
    canonical.port === '' &&
    (url.protocol === 'https:' || (url.protocol === 'http:' && scope.httpsOnlyIngressVerified === true)) &&
    url.host === canonical.host &&
    req.headers.get('host') === canonical.host &&
    !url.username &&
    !url.password &&
    !url.search &&
    !url.hash &&
    !req.headers.has('cookie') &&
    !req.headers.has('origin') &&
    !!token &&
    !/\s/.test(token) &&
    token.length <= 512
  );
};

type CreationScope = RequestScope & Pick<ApprovedPreview, 'userId' | 'teamId' | 'apiTokenId' | 'emails'>;

type Actor = {
  req: Request;
  userId: number;
  teamId: number;
  apiTokenId: number | null;
};

type Signer = {
  email: string;
  role: string;
  fields?: { type: string }[];
};

export const acceptsPreviewCreation = (scope: CreationScope, actor: Actor, recipients?: Signer[]) => {
  if (
    !acceptsServiceRequest(actor.req, scope) ||
    actor.req.method !== 'POST' ||
    new URL(actor.req.url).pathname !== '/api/v2/envelope/create' ||
    actor.apiTokenId !== scope.apiTokenId ||
    actor.teamId !== scope.teamId ||
    actor.userId !== scope.userId ||
    !recipients?.length ||
    recipients.length > scope.emails.size
  ) {
    return false;
  }

  const approved = new Set(scope.emails);
  return recipients.every(
    (recipient) =>
      recipient.role === 'SIGNER' &&
      approved.delete(recipient.email.toLowerCase()) &&
      recipient.fields?.some((field) => field.type === 'SIGNATURE'),
  );
};
