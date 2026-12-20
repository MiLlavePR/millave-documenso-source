const mountedCa = '/run/secrets/contratos-preview-postgres-ca.pem';

type DatabaseScope = {
  databaseHost: string;
  database: string;
};

type Role = 'sign17_runtime' | 'sign17_issue' | 'sign17_register' | 'sign17_receipt';

// The pinned Prisma 6 Rust connector consumes sslcert for the trusted CA.
// Check the actual URL passed to Prisma and never return a parser error containing credentials.
export const acceptsPreviewDatabase = (raw: string | undefined, scope: DatabaseScope, role: Role): raw is string => {
  if (!raw || /[\s#]/.test(raw)) {
    return false;
  }

  try {
    const url = new URL(raw);
    if (
      raw !== url.href ||
      url.protocol !== 'postgresql:' ||
      url.hostname !== scope.databaseHost ||
      url.pathname !== `/${scope.database}` ||
      url.username !== role ||
      !url.password ||
      (url.port !== '' && url.port !== '5432')
    ) {
      return false;
    }

    const options = url.search.slice(1).split('&');
    return (
      options.length === 3 &&
      options.includes('sslmode=require') &&
      options.includes('sslaccept=strict') &&
      (options.includes(`sslcert=${mountedCa}`) || options.includes(`sslcert=${encodeURIComponent(mountedCa)}`))
    );
  } catch {
    return false;
  }
};
