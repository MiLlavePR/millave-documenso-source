import { isIP } from 'node:net';
import {
  getLocaleHandoffKeyring,
  verifyLocaleHandoff,
} from '@documenso/lib/server-only/locale-handoff/locale-handoff-token';
import { env } from '@documenso/lib/utils/env';
import type { ActionFunctionArgs, LoaderFunctionArgs } from 'react-router';

import { localeHandoffLangCookie } from '../../storage/lang-cookie.server';

const SOURCE_ORIGIN = 'https://millave.pr';
const MAX_REQUEST_BYTES = 8_192;
const MAX_HANDOFF_LENGTH = 4_096;
const MAX_CONCURRENT_REQUESTS = 20;
const GLOBAL_REQUEST_LIMIT = 300;
const SOURCE_IP_REQUEST_LIMIT = 30;
const RATE_LIMIT_WINDOW_MS = 60_000;
const SOURCE_IP_CACHE_TTL_MS = 120_000;
const MAX_SOURCE_IP_CACHE_ENTRIES = 10_000;
const PRIVACY_HEADERS = {
  'Cache-Control': 'no-store, no-cache, must-revalidate',
  'Content-Security-Policy':
    "default-src 'none'; base-uri 'none'; connect-src 'none'; form-action 'none'; frame-ancestors 'none'",
  Expires: '0',
  Pragma: 'no-cache',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Robots-Tag': 'noindex, nofollow, noarchive',
};

type SourceIpRateLimitEntry = {
  count: number;
  lastSeenAt: number;
  windowStartedAt: number;
};

const sourceIpRateLimits = new Map<string, SourceIpRateLimitEntry>();
let globalWindowStartedAt = 0;
let globalRequestCount = 0;
let activeRequestCount = 0;

export const loader = (_args: LoaderFunctionArgs) => notFoundResponse();

export const action = async ({ request }: ActionFunctionArgs) => {
  if (!isAcceptableRequest(request)) {
    return notFoundResponse();
  }

  if (!getLocaleHandoffKeyring().isValid) {
    return unavailableResponse();
  }

  if (!tryAcquireConcurrencySlot()) {
    return rateLimitedResponse();
  }

  try {
    const sourceIp = getTrustedRailwayClientIp(request);

    if (!isWithinRateLimit(sourceIp)) {
      return rateLimitedResponse();
    }

    const handoff = await readHandoff(request);

    if (!handoff) {
      return notFoundResponse();
    }

    const verification = verifyLocaleHandoff(handoff);

    if (!verification.isValid) {
      return verification.isConfigurationError ? unavailableResponse() : notFoundResponse();
    }

    const headers = new Headers(PRIVACY_HEADERS);
    headers.set('Location', verification.claims.targetPath);
    headers.append('Set-Cookie', parentLangCookieDeletion);
    headers.append('Set-Cookie', await localeHandoffLangCookie.serialize(verification.claims.locale));

    return new Response(null, { status: 303, headers });
  } finally {
    releaseConcurrencySlot();
  }
};

const isAcceptableRequest = (request: Request): boolean => {
  if (request.method !== 'POST') {
    return false;
  }

  if (request.headers.get('origin') !== SOURCE_ORIGIN) {
    return false;
  }

  if (request.headers.get('content-type') !== 'application/x-www-form-urlencoded') {
    return false;
  }

  const contentLength = request.headers.get('content-length');

  if (!contentLength || !/^(0|[1-9][0-9]*)$/.test(contentLength)) {
    return false;
  }

  const declaredLength = Number(contentLength);

  if (!Number.isSafeInteger(declaredLength) || declaredLength > MAX_REQUEST_BYTES) {
    return false;
  }

  return matchesFetchMetadata(request);
};

const matchesFetchMetadata = (request: Request): boolean => {
  const expectedHeaders = [
    ['sec-fetch-site', 'same-site'],
    ['sec-fetch-mode', 'navigate'],
    ['sec-fetch-dest', 'document'],
  ] as const;

  return expectedHeaders.every(([header, expectedValue]) => {
    const value = request.headers.get(header);

    return value === null || value === expectedValue;
  });
};

const readHandoff = async (request: Request): Promise<string | null> => {
  const contentLength = request.headers.get('content-length');
  const expectedLength = contentLength ? Number(contentLength) : Number.NaN;

  if (!Number.isSafeInteger(expectedLength) || !request.body) {
    return null;
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalLength = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();

      if (done) {
        break;
      }

      if (!value) {
        continue;
      }

      totalLength += value.byteLength;

      if (totalLength > MAX_REQUEST_BYTES) {
        await reader.cancel();

        return null;
      }

      chunks.push(value);
    }

    if (totalLength !== expectedLength) {
      return null;
    }

    const body = new Uint8Array(totalLength);
    let offset = 0;

    for (const chunk of chunks) {
      body.set(chunk, offset);
      offset += chunk.byteLength;
    }

    const params = new URLSearchParams(new TextDecoder('utf-8', { fatal: true }).decode(body));
    const entries = Array.from(params.entries());

    if (entries.length !== 1 || entries[0][0] !== 'handoff') {
      return null;
    }

    const handoff = entries[0][1];

    if (handoff.length === 0 || handoff.length > MAX_HANDOFF_LENGTH) {
      return null;
    }

    return handoff;
  } catch {
    return null;
  }
};

const getTrustedRailwayClientIp = (request: Request): string | null => {
  // This remains disabled unless the Railway operator has explicitly confirmed
  // that direct ingress is blocked and Railway strips client-supplied proxy
  // headers. Without that deployment invariant, forwarded headers are ignored.
  if (env('ESIGN_LOCALE_HANDOFF_TRUST_RAILWAY_PROXY') !== 'true') {
    return null;
  }

  if (!request.headers.get('x-railway-edge')) {
    return null;
  }

  const clientIp = request.headers.get('x-real-ip');

  if (!clientIp || isIP(clientIp) === 0) {
    return null;
  }

  return clientIp;
};

const isWithinRateLimit = (sourceIp: string | null): boolean => {
  const now = Date.now();
  const windowStartedAt = now - (now % RATE_LIMIT_WINDOW_MS);

  if (globalWindowStartedAt !== windowStartedAt) {
    globalWindowStartedAt = windowStartedAt;
    globalRequestCount = 0;
  }

  evictStaleSourceIpEntries(now);

  let sourceIpEntry: SourceIpRateLimitEntry | null = null;

  if (sourceIp) {
    sourceIpEntry = sourceIpRateLimits.get(sourceIp) ?? null;

    if (!sourceIpEntry || sourceIpEntry.windowStartedAt !== windowStartedAt) {
      sourceIpEntry = { count: 0, lastSeenAt: now, windowStartedAt };
    }

    if (sourceIpEntry.count >= SOURCE_IP_REQUEST_LIMIT) {
      return false;
    }
  }

  if (globalRequestCount >= GLOBAL_REQUEST_LIMIT) {
    return false;
  }

  globalRequestCount += 1;

  if (sourceIp && sourceIpEntry) {
    sourceIpEntry.count += 1;
    sourceIpEntry.lastSeenAt = now;
    sourceIpRateLimits.delete(sourceIp);
    sourceIpRateLimits.set(sourceIp, sourceIpEntry);
    trimSourceIpCache();
  }

  return true;
};

const evictStaleSourceIpEntries = (now: number): void => {
  for (const [sourceIp, entry] of sourceIpRateLimits) {
    if (now - entry.lastSeenAt > SOURCE_IP_CACHE_TTL_MS) {
      sourceIpRateLimits.delete(sourceIp);
    }
  }
};

const trimSourceIpCache = (): void => {
  while (sourceIpRateLimits.size > MAX_SOURCE_IP_CACHE_ENTRIES) {
    const oldestSourceIp = sourceIpRateLimits.keys().next().value;

    if (!oldestSourceIp) {
      return;
    }

    sourceIpRateLimits.delete(oldestSourceIp);
  }
};

const tryAcquireConcurrencySlot = (): boolean => {
  if (activeRequestCount >= MAX_CONCURRENT_REQUESTS) {
    return false;
  }

  activeRequestCount += 1;

  return true;
};

const releaseConcurrencySlot = (): void => {
  activeRequestCount = Math.max(0, activeRequestCount - 1);
};

// A handoff is a top-level form POST. Keep failures readable without echoing
// the request, disclosing the failure reason or forwarding an unverified path.
const privateFailure = (status: 404 | 429 | 503): Response =>
  new Response(
    `<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mi Llave · Firma / Signing</title>
</head>
<body><main>
<h1>Mi Llave</h1>
<p>No se pudo abrir la página de firma. Vuelva a abrir la invitación original de Mi Llave. Si el problema continúa, comuníquese con el corredor que la envió.</p>
<p lang="en">The signing page could not open. Reopen the original Mi Llave invitation. If the problem continues, contact the broker who sent it.</p>
</main></body>
</html>`,
    { status, headers: { ...PRIVACY_HEADERS, 'Content-Type': 'text/html; charset=utf-8' } },
  );

const notFoundResponse = (): Response => privateFailure(404);

const unavailableResponse = (): Response => privateFailure(503);

const rateLimitedResponse = (): Response => privateFailure(429);

const parentLangCookieDeletion = [
  'lang=',
  'Path=/',
  'Domain=.millave.pr',
  'Max-Age=0',
  'Expires=Thu, 01 Jan 1970 00:00:00 GMT',
  'HttpOnly',
  'Secure',
  'SameSite=Lax',
].join('; ');
