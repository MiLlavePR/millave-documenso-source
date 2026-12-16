import type { ActionFunctionArgs } from 'react-router';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeHandoffLangCookie } from '../app/storage/lang-cookie.server';
import goldenVector from '../../../packages/lib/server-only/locale-handoff/locale-handoff-lh1-golden-vector.json';
import { action } from '../app/routes/api+/locale-handoff';

const TEST_KEY = 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc';
const REQUEST_URL = 'https://sign.millave.pr/api/locale-handoff';

describe('locale handoff route', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    vi.stubEnv('ESIGN_LOCALE_HANDOFF_KEY', TEST_KEY);
    vi.stubEnv('ESIGN_LOCALE_HANDOFF_KEY_PREVIOUS', '');
    vi.stubEnv('ESIGN_LOCALE_HANDOFF_TRUST_RAILWAY_PROXY', '');
    vi.spyOn(Date, 'now').mockReturnValue(1_700_000_000_000);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
  });

  it('accepts the shared golden handoff and sets only the required language cookies', async () => {
    const response = await invokeAction(createRequest({}, goldenVector.handoff));

    expect(response.status).toBe(303);
    expect(response.headers.get('Location')).toBe(goldenVector.claims.targetPath);
    expectPrivacyHeaders(response);

    const setCookies = getSetCookies(response);

    expect(setCookies).toHaveLength(2);
    expect(setCookies).toContain(
      'lang=; Path=/; Domain=.millave.pr; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly; Secure; SameSite=Lax',
    );

    const expectedHostOnlyLocaleCookie = await localeHandoffLangCookie.serialize('es');
    const hostOnlyLocaleCookie = setCookies.find((cookie) => cookie === expectedHostOnlyLocaleCookie);

    expect(hostOnlyLocaleCookie).toBe(expectedHostOnlyLocaleCookie);
    expect(hostOnlyLocaleCookie).not.toContain('Domain=');
    expect(hostOnlyLocaleCookie).toContain('Path=/');
    expect(hostOnlyLocaleCookie).toContain('HttpOnly');
    expect(hostOnlyLocaleCookie).toContain('Secure');
    expect(hostOnlyLocaleCookie).toContain('SameSite=Lax');
  });

  it('returns a private 404 without cookies or a redirect for tampered or malformed handoffs', async () => {
    const lastCharacter = goldenVector.handoff.at(-1);
    const tamperedHandoff = `${goldenVector.handoff.slice(0, -1)}${lastCharacter === 's' ? 't' : 's'}`;

    for (const handoff of [tamperedHandoff, 'not-a-handoff']) {
      const response = await invokeAction(createRequest({}, handoff));

      expect(response.status).toBe(404);
      await expectPrivateFailureResponse(response);
    }
  });

  it('returns a private 503 without cookies or a redirect for a malformed host key', async () => {
    vi.stubEnv('ESIGN_LOCALE_HANDOFF_KEY', 'not-a-32-byte-base64url-key');

    const response = await invokeAction(createRequest({}, goldenVector.handoff));

    expect(response.status).toBe(503);
    await expectPrivateFailureResponse(response);
  });

  it('returns a generic private 429 for concurrency exhaustion', async () => {
    const blockingRequests = Array.from({ length: 20 }, () => createBlockingRequest());
    const pendingResponses = blockingRequests.map(({ request }) => invokeAction(request));

    const response = await invokeAction(createRequest());

    expect(response.status).toBe(429);
    await expectPrivateFailureResponse(response);

    for (const { release } of blockingRequests) {
      release();
    }

    await Promise.all(pendingResponses);
  });

  it('uses canonical IP parsing and returns the same generic 429 when a trusted IP reaches its limit', async () => {
    vi.stubEnv('ESIGN_LOCALE_HANDOFF_TRUST_RAILWAY_PROXY', 'true');

    for (let requestNumber = 0; requestNumber < 31; requestNumber += 1) {
      const response = await invokeAction(
        createRequest({
          'X-Railway-Edge': 'configured',
          'X-Real-IP': '123.456.789.999',
        }),
      );

      // The old character-class check accepted this malformed address. Node's
      // parser rejects it, leaving only the global limit in effect.
      expect(response.status).toBe(404);
    }

    let response: Response | null = null;

    for (let requestNumber = 0; requestNumber < 31; requestNumber += 1) {
      response = await invokeAction(
        createRequest({
          'X-Railway-Edge': 'configured',
          'X-Real-IP': '203.0.113.7',
        }),
      );
    }

    expect(response?.status).toBe(429);
    await expectPrivateFailureResponse(response as Response);
  });
});

const createRequest = (headers: Record<string, string> = {}, handoff = 'not-valid'): Request => {
  const body = new URLSearchParams({ handoff }).toString();

  return new Request(REQUEST_URL, {
    method: 'POST',
    headers: {
      'Content-Length': String(Buffer.byteLength(body)),
      'Content-Type': 'application/x-www-form-urlencoded',
      Origin: 'https://millave.pr',
      ...headers,
    },
    body,
  });
};

const createBlockingRequest = (): { request: Request; release: () => void } => {
  let controller: ReadableStreamDefaultController<Uint8Array> | null = null;
  const body = new ReadableStream<Uint8Array>({
    start(streamController) {
      controller = streamController;
    },
  });
  const request = new Request(REQUEST_URL, {
    method: 'POST',
    headers: {
      'Content-Length': String(Buffer.byteLength('handoff=not-valid')),
      'Content-Type': 'application/x-www-form-urlencoded',
      Origin: 'https://millave.pr',
    },
    body,
    duplex: 'half',
  } as RequestInit);

  return {
    request,
    release: () => controller?.close(),
  };
};

const invokeAction = (request: Request): Promise<Response> =>
  action({ request } as ActionFunctionArgs) as Promise<Response>;

const getSetCookies = (response: Response): string[] => {
  const headers = response.headers as Headers & { getSetCookie?: () => string[] };

  return headers.getSetCookie?.() ?? [];
};

const expectPrivacyHeaders = (response: Response): void => {
  expect(response.headers.get('Cache-Control')).toBe('no-store, no-cache, must-revalidate');
  expect(response.headers.get('Pragma')).toBe('no-cache');
  expect(response.headers.get('Expires')).toBe('0');
  expect(response.headers.get('Content-Security-Policy')).toBe(
    "default-src 'none'; base-uri 'none'; connect-src 'none'; form-action 'none'; frame-ancestors 'none'",
  );
  expect(response.headers.get('Referrer-Policy')).toBe('no-referrer');
  expect(response.headers.get('X-Content-Type-Options')).toBe('nosniff');
  expect(response.headers.get('X-Robots-Tag')).toBe('noindex, nofollow, noarchive');
};

const expectPrivateFailureResponse = async (response: Response): Promise<void> => {
  expect(response.headers.get('Content-Type')).toBe('text/html; charset=utf-8');
  const html = await response.text();
  expect(html).toContain('Vuelva a abrir la invitación original');
  expect(html).toContain('Reopen the original Mi Llave invitation');
  expect(html).not.toContain(goldenVector.handoff);
  expect(html).not.toContain('/sign/');
  expect(html).not.toContain('<script');
  expectPrivacyHeaders(response);
  expect(response.headers.get('Location')).toBeNull();
  expect(getSetCookies(response)).toEqual([]);
};
