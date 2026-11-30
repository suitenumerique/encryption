import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { z } from 'zod';

import { env } from '@encryption/src/server/env';
import { configureZodValidation } from '@encryption/src/server/zod-validation';

/**
 * Compute a single build version hash from all distributed bundles.
 * This is computed once at server startup. /api/version adds the vault files as
 * served, configuration included (see fingerprintServedVault).
 *
 * Set the `VERSION_SALT` env var to force a cache bust without rebuilding
 * the Docker image. This is useful when external state has changed (e.g. JWKS
 * key rotation) and you need the Service Worker to invalidate its cache
 * and refetch everything — just redeploy with a new salt value.
 *
 * Example: VERSION_SALT=jwks-rotated-2026-03-19
 */
let buildVersion: string | null = null;

/**
 * The build hash also labels error reports (`release`) when no explicit
 * SENTRY_RELEASE is configured: it changes with every image and is what the
 * service already tells the browser, so events group by what actually ran.
 */
export function getBuildVersion(): string {
  buildVersion ??= computeBuildVersion();

  return buildVersion;
}

function computeBuildVersion(): string {
  const hash = createHash('sha256');
  const distDir = resolve(process.cwd(), 'dist');

  const files = ['server/main.mjs', 'vault/vault.js', 'vault/bridge.html', 'ui/interface.html', 'client/client.js'];

  for (const file of files) {
    const filePath = resolve(distDir, file);

    if (existsSync(filePath)) {
      hash.update(readFileSync(filePath));
    }
  }

  if (process.env.VERSION_SALT) {
    hash.update(process.env.VERSION_SALT);
  }

  return hash.digest('hex').slice(0, 12);
}

/**
 * The files the vault's Service Worker keeps, with their headers (VAULT_FILES in
 * src/vault/sw.ts). It only fetches them again when /api/version changes.
 */
const SERVICE_WORKER_FILES = ['/bridge.html', '/vault.js'];

/** Headers that change from one response to the next while the file stays the same. */
const PER_RESPONSE_HEADERS = new Set(['date', 'connection', 'keep-alive', 'transfer-encoding']);

/**
 * A hash of the vault files exactly as this server serves them: their content, the
 * runtime configuration injected into the page included, and their headers, the CSP
 * with its frame-ancestors included. The configuration changes them without changing
 * the bundles (a product added to ALLOWED_FRAME_ANCESTORS, for one), and a browser
 * would otherwise keep the cached page, refusing to be embedded by that product, until
 * the next image. Taken from the responses rather than from a list of variables, so a
 * setting the vault comes to depend on is covered without being listed, and nothing
 * private enters it: anyone may fetch these files.
 */
export async function fingerprintServedVault(app: FastifyInstance): Promise<string> {
  const hash = createHash('sha256');

  for (const url of SERVICE_WORKER_FILES) {
    const response = await app.inject({ method: 'GET', url, headers: { host: env.VAULT_HOST } });

    hash.update(`${url} ${response.statusCode}\n`);

    for (const name of Object.keys(response.headers).sort()) {
      if (!PER_RESPONSE_HEADERS.has(name)) {
        hash.update(`${name}: ${String(response.headers[name])}\n`);
      }
    }

    hash.update(response.rawPayload);
  }

  return hash.digest('hex');
}

export async function versionRoute(app: FastifyInstance): Promise<void> {
  configureZodValidation(app);

  // In development Vite serves the vault, and no Service Worker caches it.
  const isDev = process.env.NODE_ENV === 'development';
  // Computed on the first request, once every plugin serving the files is registered;
  // what it depends on is fixed for the life of the process.
  let version: Promise<string> | undefined;

  const computeVersion = async (): Promise<string> => {
    const build = getBuildVersion();

    if (isDev) {
      return build;
    }

    const served = await fingerprintServedVault(app);

    return createHash('sha256').update(build).update(served).digest('hex').slice(0, 12);
  };

  app.withTypeProvider<ZodTypeProvider>().get('/api/version', {
    schema: {
      response: {
        200: z.object({ version: z.string() }),
      },
    },
    handler: async () => {
      version ??= computeVersion().catch((error: unknown) => {
        // Asked again on the next request rather than kept failing.
        version = undefined;
        throw error;
      });

      return { version: await version };
    },
  });
}
