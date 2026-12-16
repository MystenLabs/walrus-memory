export const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  'localhost',
  '127.0.0.1',
  '::1',
  '[::1]',
]);

export function parseDatabaseUrl(databaseUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(databaseUrl);
  } catch {
    throw new Error('DATABASE_URL must be a valid postgres:// or postgresql:// URL');
  }
  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    throw new Error('DATABASE_URL must use postgres:// or postgresql:// scheme');
  }
  return parsed;
}

/**
 * Derive a canonical, non-secret database identity (`postgresql://<host>:<port>/<db>`)
 * from `DATABASE_URL` (matching `postgres` env fallback for `PGHOST`, `PGPORT`, and
 * `PGDATABASE`) without storing or printing credentials, usernames, or query parameters.
 */
export function formatDatabaseIdentity(
  databaseUrl: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const parsed = parseDatabaseUrl(databaseUrl.trim());

  let decodedUrlHost = parsed.hostname.trim();
  if (decodedUrlHost.includes('%')) {
    try {
      decodedUrlHost = decodeURIComponent(decodedUrlHost).trim();
    } catch {
      throw new Error('DATABASE_URL contains an invalid percent-encoded host');
    }
  }
  const effectiveHostRaw = decodedUrlHost || env.PGHOST?.trim() || 'localhost';
  if (/[@\x00-\x1f\x7f]/.test(effectiveHostRaw)) {
    throw new Error('DATABASE_URL host contains invalid characters');
  }
  const hostPart = effectiveHostRaw.includes('/')
    ? `socket(${effectiveHostRaw.replace(/\/+$/, '') || '/'})`
    : effectiveHostRaw.toLowerCase().replace(/\.+$/, '');

  const portRaw = parsed.port.trim() || env.PGPORT?.trim() || '5432';
  const portNum = Number(portRaw);
  if (!/^\d+$/.test(portRaw) || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    throw new Error('DATABASE_URL port (or PGPORT) must be a valid TCP port (1-65535)');
  }

  const strippedPath = parsed.pathname.startsWith('/') ? parsed.pathname.slice(1) : parsed.pathname;
  if (/[/@\x00-\x1f\x7f]/.test(strippedPath)) {
    throw new Error(
      'DATABASE_URL must specify a valid single-segment database name without "/" or "@" (percent-encode special characters in passwords)',
    );
  }
  let urlDbName = strippedPath;
  if (urlDbName.includes('%')) {
    try {
      urlDbName = decodeURIComponent(urlDbName);
    } catch {
      throw new Error('DATABASE_URL contains an invalid percent-encoded database name');
    }
  }
  const dbName = urlDbName.trim() || env.PGDATABASE?.trim() || '';
  if (!dbName) {
    throw new Error(
      'DATABASE_URL must specify an explicit database name (or set PGDATABASE) so resumed runs bind unambiguously to one database',
    );
  }
  if (/[/@\x00-\x1f\x7f]/.test(dbName)) {
    throw new Error(
      'DATABASE_URL must specify a valid single-segment database name without "/" or "@" (percent-encode special characters in passwords)',
    );
  }

  return `postgresql://${hostPart}:${portNum}/${dbName}`;
}

export function isLocalDatabaseHost(hostname: string): boolean {
  const host = hostname.trim().toLowerCase();
  return host === '' || LOOPBACK_HOSTS.has(host);
}

export function isPooledDatabaseHost(hostname: string): boolean {
  return /-pooler\b/i.test(hostname);
}

export function assertDatabaseHostAllowed(
  databaseUrl: string,
  allowProduction: boolean,
  requireDirectForAdvisoryLock: boolean,
  flagName = '--allow-production',
): { hostname: string; isLocal: boolean; isPooled: boolean } {
  const parsed = parseDatabaseUrl(databaseUrl);
  const hostname = parsed.hostname;
  const isLocal = isLocalDatabaseHost(hostname);
  const isPooled = isPooledDatabaseHost(hostname);
  if (!isLocal && !allowProduction) {
    throw new Error(
      `Refusing non-local database host ${JSON.stringify(hostname)} without ${flagName}`,
    );
  }
  if (requireDirectForAdvisoryLock && isPooled) {
    throw new Error(
      `Database host ${JSON.stringify(hostname)} looks like a connection pooler (-pooler); Postgres session advisory locks require a direct connection URL (or pass --no-advisory-lock explicitly)`,
    );
  }
  return { hostname, isLocal, isPooled };
}
