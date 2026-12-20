import { describe, expect, it } from 'vitest';

import { acceptsPreviewCreation, acceptsServiceRequest } from './ingress';

const host = 'fictional-preview.example.invalid';
const scope = {
  origin: 'https://' + host,
  apiTokenId: 7,
  userId: 13,
  teamId: 21,
  emails: new Set(['alex@example.invalid', 'mario@example.invalid']),
};

const request = (scheme: string, headers: Record<string, string> = {}, authority = host) =>
  new Request(scheme + '://' + authority + '/api/v2/envelope/create', {
    method: 'POST',
    headers: {
      host,
      authorization: 'fixture-only',
      ...headers,
    },
  });

const alex = {
  role: 'SIGNER',
  email: 'alex@example.invalid',
  fields: [{ type: 'SIGNATURE' }],
};
const mario = { ...alex, email: 'mario@example.invalid' };
const actor = { apiTokenId: 7, userId: 13, teamId: 21, req: request('https') };
const edge = { ...scope, httpsOnlyIngressVerified: true as const };

describe('private service ingress', () => {
  it('requires independently verified HTTPS termination for a plain internal socket', () => {
    expect(acceptsServiceRequest(request('https'), scope)).toBe(true);
    expect(acceptsServiceRequest(request('http'), edge)).toBe(true);
    expect(acceptsServiceRequest(request('http'), scope)).toBe(false);
    expect(acceptsServiceRequest(request('http', {
      forwarded: 'proto=https',
      'x-forwarded-proto': 'https',
      'x-forwarded-host': host,
    }), scope)).toBe(false);
  });

  it('pins the actual URL and Host independently, including the port', () => {
    const alternate = 'other.example.invalid';
    expect(acceptsServiceRequest(request('http', {}, alternate), edge)).toBe(false);
    expect(acceptsServiceRequest(request('http', { host: alternate }), edge)).toBe(false);
    expect(acceptsServiceRequest(request('https', { host: host + ':443' }), edge)).toBe(false);
    expect(acceptsServiceRequest(request('http', {}, host + ':8080'), edge)).toBe(false);
  });

  it('refuses browser context and missing credentials', () => {
    expect(acceptsServiceRequest(request('https', { origin: scope.origin }), scope)).toBe(false);
    expect(acceptsServiceRequest(request('https', { cookie: 'fixture-only' }), scope)).toBe(false);
    expect(acceptsServiceRequest(request('https', { authorization: '' }), scope)).toBe(false);
  });

  it('requires the authenticated token, team and owner before upload', () => {
    expect(acceptsPreviewCreation(scope, actor, [alex])).toBe(true);
    expect(acceptsPreviewCreation(scope, { ...actor, apiTokenId: null }, [alex])).toBe(false);
    expect(acceptsPreviewCreation(scope, { ...actor, apiTokenId: 8 }, [alex])).toBe(false);
    expect(acceptsPreviewCreation(scope, { ...actor, teamId: 20 }, [alex])).toBe(false);
    expect(acceptsPreviewCreation(scope, { ...actor, userId: 14 }, [alex])).toBe(false);
  });

  it('allows only distinct approved signers with signature fields', () => {
    expect(acceptsPreviewCreation(scope, actor, [alex, mario])).toBe(true);
    expect(acceptsPreviewCreation(scope, actor, [alex, { ...alex, email: 'Alex@example.invalid' }])).toBe(false);
    expect(acceptsPreviewCreation(scope, actor, [{ ...alex, role: 'CC' }])).toBe(false);
    expect(acceptsPreviewCreation(scope, actor, [{ ...alex, email: 'other@example.invalid' }])).toBe(false);
    expect(acceptsPreviewCreation(scope, actor, [{ ...alex, fields: [] }])).toBe(false);
    expect(acceptsPreviewCreation(scope, actor, [])).toBe(false);
  });
});
