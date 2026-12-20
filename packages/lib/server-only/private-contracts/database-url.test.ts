import { describe, expect, it } from 'vitest';

import { acceptsPreviewDatabase } from './database-url';

const scope = {
  databaseHost: 'fictional-preview.railway.internal',
  database: 'ml_preview_fictional',
};
const roles = ['sign17_runtime', 'sign17_issue', 'sign17_register', 'sign17_receipt'] as const;
const ca = '/run/secrets/contratos-preview-postgres-ca.pem';
const options = `sslmode=require&sslaccept=strict&sslcert=${ca}`;
const connection = (role: string, query = options) =>
  `postgresql://${role}:fictional%40fixture@${scope.databaseHost}:5432/${scope.database}?${query}`;

describe('private Preview database configuration', () => {
  it.each(roles)('requires a verified server and the exact login for %s', (role) => {
    expect(acceptsPreviewDatabase(connection(role), scope, role)).toBe(true);
    const encoded = `sslcert=${encodeURIComponent(ca)}&sslaccept=strict&sslmode=require`;
    expect(acceptsPreviewDatabase(connection(role, encoded).replace(':5432/', '/'), scope, role)).toBe(true);
    expect(acceptsPreviewDatabase(connection(role, 'sslmode=require'), scope, role)).toBe(false);
    expect(acceptsPreviewDatabase(connection('different_role'), scope, role)).toBe(false);
  });

  it.each([
    'sslmode=require&sslaccept=strict',
    `sslmode=require&sslcert=${ca}`,
    options.replace('require', 'prefer'),
    options.replace('strict', 'accept_invalid_certs'),
    options.replace('sslcert=', 'sslrootcert='),
    options.replace(ca, '/other/ca.pem'),
    options.replace(ca, '/run/secrets/../ca.pem'),
    `${options}&sslaccept=strict`,
    `${options}&sslmode=disable`,
    `${options}&sslcert=${ca}`,
    `${options}&host=other.example.invalid`,
    `${options}&pgbouncer=true`,
    `${options}&options=fixture`,
    `${options}#fragment`,
    `${options}&`,
  ])('rejects incomplete or additional parameters %s', (query) => {
    expect(acceptsPreviewDatabase(connection('sign17_issue', query), scope, 'sign17_issue')).toBe(false);
  });

  it('rejects wrong destinations and malformed inputs without echoing the URL', () => {
    const valid = connection('sign17_receipt');
    for (const url of [
      undefined,
      'invalid',
      valid.replace(scope.databaseHost, 'other.railway.internal'),
      valid.replace(scope.database, 'ml_preview_different'),
      valid.replace(':5432/', ':5433/'),
      valid.replace('fictional%40fixture', ''),
      valid.replace('postgresql:', 'http:'),
    ]) {
      expect(acceptsPreviewDatabase(url, scope, 'sign17_receipt')).toBe(false);
    }
  });
});
