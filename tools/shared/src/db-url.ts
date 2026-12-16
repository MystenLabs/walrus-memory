export const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
  'localhost',
  '127.0.0.1',
  '::1',
  '[::1]',
]);

export interface ResolvedDatabaseHosts {
  readonly hosts: readonly string[];
  readonly rawHostString: string;
  readonly urlHostEmpty: boolean;
}

function stripHostPort(entry: string): string {
  const trimmed = entry.trim();
  if (!trimmed) return '';
  if (trimmed.startsWith('/')) return trimmed;
  if (trimmed.startsWith('[')) {
    const end = trimmed.indexOf(']');
    return end === -1 ? trimmed : trimmed.slice(0, end + 1);
  }
  const firstColon = trimmed.indexOf(':');
  const lastColon = trimmed.lastIndexOf(':');
  if (firstColon !== -1 && firstColon === lastColon) {
    return trimmed.slice(0, firstColon);
  }
  return trimmed;
}

function splitHostList(raw: string): string[] {
  const parts = raw.split(',').map((part) => stripHostPort(part));
  if (parts.length === 0 || parts.some((h) => !h)) {
    throw new Error('DATABASE_URL contains an empty host entry');
  }
  for (const h of parts) {
    if (/[@\x00-\x1f\x7f\s]/.test(h)) {
      throw new Error('DATABASE_URL host contains invalid characters');
    }
  }
  return parts;
}

function extractRawAuthorityHosts(databaseUrl: string): {
  rawHost: string;
  multihost: boolean;
  sanitizedForUrl: string;
} {
  const trimmed = databaseUrl.trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    throw new Error('DATABASE_URL must be a valid postgres:// or postgresql:// URL');
  }
  const schemeMatch = /^postgres(?:ql)?:\/\//i.exec(trimmed);
  if (!schemeMatch) {
    throw new Error('DATABASE_URL must use postgres:// or postgresql:// scheme');
  }
  const rest = trimmed.slice(schemeMatch[0].length);
  const pathIdx = rest.search(/[/?#]/);
  const authority = pathIdx === -1 ? rest : rest.slice(0, pathIdx);
  const atIdx = authority.lastIndexOf('@');
  const hostPortRaw = atIdx === -1 ? authority : authority.slice(atIdx + 1);
  let decodedHostPort = hostPortRaw;
  if (decodedHostPort.includes('%')) {
    try {
      decodedHostPort = decodeURIComponent(decodedHostPort);
    } catch {
      throw new Error('DATABASE_URL contains an invalid percent-encoded host');
    }
  }
  const multihost = decodedHostPort.includes(',');
  if (!multihost) {
    return { rawHost: decodedHostPort.trim(), multihost: false, sanitizedForUrl: trimmed };
  }
  const firstHostPort = decodedHostPort.split(',')[0].trim();
  const prefix = trimmed.slice(0, schemeMatch[0].length) + (atIdx === -1 ? '' : authority.slice(0, atIdx + 1));
  const suffix = pathIdx === -1 ? '' : rest.slice(pathIdx);
  return {
    rawHost: decodedHostPort.trim(),
    multihost: true,
    sanitizedForUrl: `${prefix}${firstHostPort}${suffix}`,
  };
}

export function parseDatabaseUrl(databaseUrl: string): URL {
  const { sanitizedForUrl } = extractRawAuthorityHosts(databaseUrl);
  let parsed: URL;
  try {
    parsed = new URL(sanitizedForUrl);
  } catch {
    throw new Error('DATABASE_URL must be a valid postgres:// or postgresql:// URL');
  }
  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    throw new Error('DATABASE_URL must use postgres:// or postgresql:// scheme');
  }
  return parsed;
}

/**
 * Resolve the effective host list that `postgres@3.4.8` will connect to,
 * matching its authority, multi-host, and `PGHOST` fallback semantics and
 * rejecting `?host=` query-parameter host smuggling.
 */
export function resolveEffectiveDatabaseHosts(
  databaseUrl: string,
  env: NodeJS.ProcessEnv = process.env,
): ResolvedDatabaseHosts {
  const { rawHost, sanitizedForUrl } = extractRawAuthorityHosts(databaseUrl);
  const parsed = parseDatabaseUrl(sanitizedForUrl);
  if (parsed.searchParams.has('host')) {
    throw new Error(
      'DATABASE_URL must not specify a ?host= query parameter; put the host explicitly in the URL authority',
    );
  }
  const urlHostEmpty = rawHost.length === 0;
  const effectiveRaw = urlHostEmpty ? (env.PGHOST?.trim() || 'localhost') : rawHost;
  const hosts = splitHostList(effectiveRaw);
  return { hosts, rawHostString: effectiveRaw, urlHostEmpty };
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
  const { hosts } = resolveEffectiveDatabaseHosts(databaseUrl, env);
  const hostPart = hosts
    .map((h) =>
      h.includes('/')
        ? `socket(${h.replace(/\/+$/, '') || '/'})`
        : h.toLowerCase().replace(/\.+$/, ''),
    )
    .join(',');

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
  const host = hostname.trim().toLowerCase().replace(/\.+$/, '');
  if (!host) return false;
  if (host.startsWith('/')) return true;
  return LOOPBACK_HOSTS.has(host);
}

export function isPooledDatabaseHost(hostname: string): boolean {
  return /-pooler\b/i.test(hostname);
}

export function assertDatabaseHostAllowed(
  databaseUrl: string,
  allowProduction: boolean,
  requireDirectForAdvisoryLock: boolean,
  flagName = '--allow-production',
  env: NodeJS.ProcessEnv = process.env,
): {
  hostname: string;
  hosts: readonly string[];
  rawHostString: string;
  urlHostEmpty: boolean;
  isLocal: boolean;
  isPooled: boolean;
} {
  const resolved = resolveEffectiveDatabaseHosts(databaseUrl, env);
  const { hosts, rawHostString, urlHostEmpty } = resolved;
  const isLocal = hosts.length > 0 && hosts.every((h) => isLocalDatabaseHost(h));
  const pooledHosts = hosts.filter((h) => isPooledDatabaseHost(h));
  const isPooled = pooledHosts.length > 0;
  const hostname = hosts.join(',');
  if (!isLocal && !allowProduction) {
    const remoteHosts = hosts.filter((h) => !isLocalDatabaseHost(h));
    throw new Error(
      `Refusing non-local database host ${JSON.stringify(remoteHosts.join(','))} without ${flagName}`,
    );
  }
  if (requireDirectForAdvisoryLock && isPooled) {
    throw new Error(
      `Database host ${JSON.stringify(pooledHosts.join(','))} looks like a connection pooler (-pooler); Postgres session advisory locks require a direct connection URL`,
    );
  }
  return { hostname, hosts, rawHostString, urlHostEmpty, isLocal, isPooled };
}
