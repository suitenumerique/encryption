import Fastify, { type FastifyInstance } from 'fastify';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// Mutable, so a test can change the configuration before building the app; the plugins
// read it when they're registered, as in production.
const env = vi.hoisted(() => ({
  UI_HOST: 'encryption.example.org',
  VAULT_HOST: 'data.encryption.example.org',
  UI_URL: 'https://encryption.example.org',
  VAULT_URL: 'https://data.encryption.example.org',
  ALLOWED_FRAME_ANCESTORS: 'https://docs.example.org',
  OIDC_ISSUER: 'https://auth.example.org',
  OIDC_CLIENT_ID: 'encryption',
  VAULT_DEVICE_INACTIVITY_DAYS: 90,
}));
const defaults = { ...env };

vi.mock('@encryption/src/server/env', () => ({ env }));

// The vault's Service Worker keeps the vault files, headers included, and only fetches
// them again when /api/version changes: a configuration that changes them must change it.
describe('GET /api/version', () => {
  const apps: FastifyInstance[] = [];

  beforeEach(() => {
    const root = mkdtempSync(join(tmpdir(), 'dist-'));

    mkdirSync(join(root, 'dist/vault'), { recursive: true });
    mkdirSync(join(root, 'dist/client'), { recursive: true });
    writeFileSync(join(root, 'dist/vault/bridge.html'), '<html><head></head><body>bridge</body></html>');
    writeFileSync(join(root, 'dist/vault/vault.js'), 'vault');
    writeFileSync(join(root, 'dist/client/client.js'), 'client');
    vi.spyOn(process, 'cwd').mockReturnValue(root);
  });

  afterEach(async () => {
    await Promise.all(apps.splice(0).map((app) => app.close()));
    Object.assign(env, defaults);
    vi.restoreAllMocks();
  });

  // Registered as server.ts does.
  async function buildApp(config: Partial<typeof env> = {}): Promise<FastifyInstance> {
    Object.assign(env, defaults, config);

    const { securityHeadersPlugin } = await import('@encryption/src/server/plugins/security-headers');
    const { staticVaultPlugin } = await import('@encryption/src/server/plugins/static-vault');
    const { versionRoute } = await import('@encryption/src/server/routes/versions');
    const app = Fastify();

    apps.push(app);
    app.register(securityHeadersPlugin);
    app.register(staticVaultPlugin);
    app.register(versionRoute);
    await app.ready();

    return app;
  }

  async function versionOf(app: FastifyInstance, host = env.UI_HOST): Promise<string> {
    const response = await app.inject({ method: 'GET', url: '/api/version', headers: { host } });

    expect(response.statusCode).toBe(200);

    return response.json<{ version: string }>().version;
  }

  async function versionWith(config: Partial<typeof env> = {}): Promise<string> {
    return versionOf(await buildApp(config));
  }

  it('stays the same for the same files and configuration', async () => {
    expect(await versionWith()).toBe(await versionWith());
  });

  it('changes with the products allowed to embed the vault', async () => {
    // Both the CSP's frame-ancestors and the configuration injected into the page change.
    const before = await versionWith();
    const after = await versionWith({ ALLOWED_FRAME_ANCESTORS: 'https://docs.example.org, https://grist.example.org' });

    expect(after).not.toBe(before);
  });

  it('changes with a setting injected into the vault page only', async () => {
    expect(await versionWith({ VAULT_DEVICE_INACTIVITY_DAYS: 30 })).not.toBe(await versionWith());
  });

  it('does not change with a setting the vault files do not depend on', async () => {
    expect(await versionWith({ OIDC_CLIENT_ID: 'another-client' })).toBe(await versionWith());
  });

  it('gives the same answer to every request of a server, on either host', async () => {
    const app = await buildApp();
    const versions = await Promise.all([env.UI_HOST, env.VAULT_HOST, env.UI_HOST].map((host) => versionOf(app, host)));

    expect(new Set(versions).size).toBe(1);
  });
});
