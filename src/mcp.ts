import { createInterface } from 'node:readline';
import { once } from 'node:events';
import { pathToFileURL } from 'node:url';
import { auditRaw, isRecord, AuditInputError, type AuditInput } from './engine/rules.ts';

const protocols = ['2024-11-05', '2025-03-26', '2025-06-18', '2025-11-25'];

const tools = [
  {
    name: 'audit_oauth_config',
    description:
      'Audit OAuth 2.0/2.1 client configuration JSON, OIDC discovery metadata and/or an authorization URL against 14 deterministic security rules (implicit/password grants, missing PKCE S256, wildcard or http redirect URIs, state/nonce CSRF gaps, public client secrets, auth method mismatch, broad scopes, secrets in URL, discovery issuer/endpoints, unsafe ID token algorithms, refresh rotation/TTL). Runs locally and never echoes secrets.',
    inputSchema: {
      type: 'object',
      properties: {
        config: {
          description: 'OAuth/OIDC client config JSON string or object',
          oneOf: [{ type: 'string' }, { type: 'object' }],
        },
        discovery: {
          description: 'OIDC discovery document JSON string or object',
          oneOf: [{ type: 'string' }, { type: 'object' }],
        },
        authorization_url: {
          type: 'string',
          description: 'Authorization request URL (https://idp.example.com/authorize?...). Also accepts authorizationUrl or url.',
        },
        authorizationUrl: { type: 'string' },
        url: { type: 'string' },
        content: {
          description: 'Raw JSON or authorization URL to auto-detect',
          oneOf: [{ type: 'string' }, { type: 'object' }],
        },
        filename: { type: 'string', default: 'oauth-config.json' },
      },
    },
  },
  {
    name: 'audit_authorization_url',
    description:
      'Audit an OAuth/OIDC authorization request URL for implicit response_type, missing or plain PKCE, wildcard/http redirect_uri, missing state or OIDC nonce, broad scopes and secrets in query parameters. Returns deterministic findings plus a hardened authorization code + PKCE S256 URL rewrite.',
    inputSchema: {
      type: 'object',
      required: ['url'],
      properties: {
        url: {
          type: 'string',
          description: 'Authorization request URL (https://idp.example.com/authorize?...)',
        },
        authorization_url: { type: 'string' },
        authorizationUrl: { type: 'string' },
        config: {
          description: 'Optional OAuth/OIDC client config JSON string or object for combined analysis',
          oneOf: [{ type: 'string' }, { type: 'object' }],
        },
        discovery: {
          description: 'Optional OIDC discovery JSON string or object',
          oneOf: [{ type: 'string' }, { type: 'object' }],
        },
        filename: { type: 'string', default: 'authorization-url.txt' },
      },
    },
  },
];

function validConfigValue(value: unknown): boolean {
  if (value === undefined || value === null || value === '') return true;
  if (typeof value === 'string') return value.length <= 2_000_000;
  return isRecord(value);
}

export function rpc(line: string): Record<string, unknown> | undefined {
  let request: unknown;
  try {
    request = JSON.parse(line);
  } catch {
    return { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } };
  }
  if (
    !isRecord(request) ||
    request.jsonrpc !== '2.0' ||
    typeof request.method !== 'string' ||
    ('id' in request &&
      request.id !== null &&
      !['number', 'string'].includes(typeof request.id))
  ) {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid request' } };
  }
  if (!('id' in request)) return undefined;
  const id = request.id as string | number | null;
  const base = { jsonrpc: '2.0', id };
  const error = (code: number, message: string) => ({ ...base, error: { code, message } });
  const params = isRecord(request.params) ? request.params : {};
  if (request.method === 'initialize') {
    const requested = params.protocolVersion;
    return {
      ...base,
      result: {
        protocolVersion:
          typeof requested === 'string' && protocols.includes(requested)
            ? requested
            : '2025-06-18',
        capabilities: { tools: {} },
        serverInfo: { name: 'oauthlint', version: '1.0.0' },
      },
    };
  }
  if (request.method === 'ping') return { ...base, result: {} };
  if (request.method === 'tools/list') return { ...base, result: { tools } };
  if (request.method !== 'tools/call') return error(-32601, 'Method not found');
  const args = isRecord(params.arguments) ? params.arguments : {};
  const name = params.name;
  if (name !== 'audit_oauth_config' && name !== 'audit_authorization_url')
    return error(-32602, 'Unknown tool');
  try {
    const filename =
      typeof args.filename === 'string' && args.filename.trim()
        ? args.filename.trim().slice(0, 120)
        : name === 'audit_authorization_url'
          ? 'authorization-url.txt'
          : 'oauth-config.json';
    const rawConfig = args.config ?? args.client_config ?? args.client;
    const rawDiscovery = args.discovery ?? args.discovery_document ?? args.oidc;
    const rawUrl =
      args.authorization_url ?? args.authorizationUrl ?? args.url ?? args.auth_url;
    const rawContent = args.content ?? args.raw;
    if (!validConfigValue(rawConfig) || !validConfigValue(rawDiscovery) || !validConfigValue(rawContent))
      return error(-32602, 'Invalid tool or arguments');
    if (rawUrl !== undefined && (typeof rawUrl !== 'string' || rawUrl.length > 65_536))
      return error(-32602, 'Invalid tool or arguments');
    if (typeof rawContent === 'string' && rawContent.length > 2_000_000)
      return error(-32602, 'Invalid tool or arguments');
    if (name === 'audit_authorization_url' && !rawUrl && !rawConfig && !rawDiscovery && !rawContent)
      return error(-32602, 'Invalid tool or arguments');
    if (
      name === 'audit_oauth_config' &&
      rawConfig === undefined &&
      rawDiscovery === undefined &&
      rawUrl === undefined &&
      rawContent === undefined
    )
      return error(-32602, 'Invalid tool or arguments');
    const input: AuditInput = {
      filename,
      ...(rawConfig !== undefined && rawConfig !== null && rawConfig !== ''
        ? { config: rawConfig }
        : {}),
      ...(rawDiscovery !== undefined && rawDiscovery !== null && rawDiscovery !== ''
        ? { discovery: rawDiscovery }
        : {}),
      ...(typeof rawUrl === 'string' && rawUrl.trim() ? { authorizationUrl: rawUrl.trim() } : {}),
      ...(rawContent !== undefined && rawContent !== null && rawContent !== ''
        ? { content: rawContent }
        : {}),
    };
    const output = auditRaw(input);
    return {
      ...base,
      result: {
        isError: output.errors.length > 0,
        content: [{ type: 'text', text: JSON.stringify(output) }],
      },
    };
  } catch (err) {
    const message =
      err instanceof AuditInputError || err instanceof Error
        ? err.message
        : 'Invalid arguments';
    return {
      ...base,
      result: {
        isError: true,
        content: [{ type: 'text', text: message }],
      },
    };
  }
}

export async function serveMcp(): Promise<void> {
  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of lines) {
    if (!line.trim()) continue;
    const reply = rpc(line);
    if (reply && !process.stdout.write(JSON.stringify(reply) + '\n'))
      await once(process.stdout, 'drain');
  }
}
export const mcp = serveMcp;

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await serveMcp();
