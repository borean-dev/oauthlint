#!/usr/bin/env bun
import { readFile, writeFile } from 'node:fs/promises';
import { basename } from 'node:path';
import {
  auditRaw,
  rules,
  RULE_IDS,
  AuditInputError,
  type AuditInput,
  type Finding,
  type Report,
} from './engine/rules.ts';
import { formats, render, type Format } from './engine/export.ts';
import { serveMcp } from './mcp.ts';
import { demo } from './web/demo.ts';

const usage = `oauthlint check <oauth-client.json|openid-configuration.json|authorization-url|-> [--config <json|file>] [--discovery <json|file>] [--url <url>] [--format text|json|markdown|sarif|annotations] [--fail-on critical|high|medium|low|none] [-o report] [--summary file.md]
oauthlint rules
oauthlint demo [--format text|json|markdown|sarif|annotations]
oauthlint mcp`;

async function readText(path: string, label: string): Promise<string> {
  const data = await readFile(path);
  if (data.byteLength > 5_000_000) throw new Error(`${label} exceeds 5 MB`);
  return data.toString('utf8');
}

function parseFlags(args: string[]): { positional: string[]; flags: Map<string, string | true> } {
  const positional: string[] = [];
  const flags = new Map<string, string | true>();
  const valueFlags = new Set([
    '--format',
    '--fail-on',
    '-o',
    '--output',
    '--summary',
    '--config',
    '--config-file',
    '--discovery',
    '--discovery-file',
    '--url',
    '--authorization-url',
    '--url-file',
  ]);
  const boolFlags = new Set(['--help', '-h']);
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === '--') {
      positional.push(...args.slice(i + 1));
      break;
    }
    if (arg.startsWith('-') && arg !== '-') {
      if (boolFlags.has(arg)) {
        flags.set(arg, true);
        continue;
      }
      if (!valueFlags.has(arg) || i + 1 >= args.length || flags.has(arg))
        throw new Error(usage);
      flags.set(arg, args[++i]);
      continue;
    }
    positional.push(arg);
  }
  return { positional, flags };
}

async function valueOrFile(value: string, label: string): Promise<string> {
  if (value.startsWith('@')) return readText(value.slice(1), label);
  const trimmed = value.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[') || /^https?:\/\//i.test(trimmed))
    return value;
  try {
    return await readText(value, label);
  } catch {
    return value;
  }
}

const severityRank: Record<Finding['severity'], number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function failOnRank(raw: string): number {
  const key = raw.trim().toLowerCase();
  if (key === 'none' || key === 'never' || key === 'off') return Number.POSITIVE_INFINITY;
  if (key === 'critical') return 4;
  if (key === 'high') return 3;
  if (key === 'medium') return 2;
  if (key === 'low') return 1;
  if (key === 'info') return 0;
  throw new Error(`Unknown --fail-on level: ${raw}`);
}

async function main(argv: string[]): Promise<number> {
  const [command, ...rest] = argv;
  if (!command || command === '--help' || command === '-h') {
    console.log(usage);
    return command ? 0 : 2;
  }
  if (command === 'mcp') {
    await serveMcp();
    return 0;
  }
  if (command === 'rules') {
    for (const id of RULE_IDS) {
      const rule = rules[id];
      console.log(`${rule.id} ${rule.severity.toUpperCase()} ${rule.title} — ${rule.summary}`);
    }
    return 0;
  }
  if (command === 'demo') {
    const { flags } = parseFlags(rest);
    const format = (flags.get('--format') as Format | undefined) ?? 'text';
    if (!formats.includes(format)) throw new Error(`Unknown format: ${String(format)}`);
    const report = auditRaw({
      filename: demo.filename,
      config: demo.config,
      ...(demo.discovery ? { discovery: demo.discovery } : {}),
      ...(demo.url ? { authorizationUrl: demo.url } : {}),
    });
    console.log(render(report, format));
    return 0;
  }
  if (command !== 'check') throw new Error(usage);
  const { positional, flags } = parseFlags(rest);
  if (flags.has('--help') || flags.has('-h')) {
    console.log(usage);
    return 0;
  }
  if (positional.length > 1) throw new Error(usage);
  const format = (flags.get('--format') as Format | undefined) ?? 'text';
  if (!formats.includes(format)) throw new Error(`Unknown format: ${String(format)}`);
  const threshold = failOnRank((flags.get('--fail-on') as string | undefined) ?? 'low');

  let config: unknown;
  let discovery: unknown;
  let authorizationUrl: string | undefined;
  let filename = 'oauth-config.json';
  let raw: string | undefined;
  const path = positional[0];
  if (path !== undefined) {
    if (path === '-') {
      raw = await new Response(Bun.stdin.stream()).text();
      filename = 'stdin.json';
    } else if (/^https?:\/\//i.test(path.trim())) {
      raw = path.trim();
      filename = 'authorization-url.txt';
    } else {
      raw = await readText(path, 'Input file');
      filename = basename(path);
    }
  }

  if (flags.has('--config')) config = await valueOrFile(String(flags.get('--config')), 'Client config');
  if (flags.has('--config-file'))
    config = await readText(String(flags.get('--config-file')), 'Client config file');
  if (flags.has('--discovery'))
    discovery = await valueOrFile(String(flags.get('--discovery')), 'Discovery document');
  if (flags.has('--discovery-file'))
    discovery = await readText(String(flags.get('--discovery-file')), 'Discovery document file');
  if (flags.has('--url'))
    authorizationUrl = (await valueOrFile(String(flags.get('--url')), 'Authorization URL')).trim();
  if (flags.has('--authorization-url'))
    authorizationUrl = (
      await valueOrFile(String(flags.get('--authorization-url')), 'Authorization URL')
    ).trim();
  if (flags.has('--url-file'))
    authorizationUrl = (
      await readText(String(flags.get('--url-file')), 'Authorization URL file')
    ).trim();

  if (
    config === undefined &&
    discovery === undefined &&
    authorizationUrl === undefined &&
    raw === undefined
  )
    throw new Error('Expected an input file, authorization URL, or --config/--discovery/--url');

  if (filename === 'oauth-config.json' && discovery !== undefined && config === undefined)
    filename = 'openid-configuration.json';
  if (
    filename === 'oauth-config.json' &&
    authorizationUrl !== undefined &&
    config === undefined &&
    discovery === undefined
  )
    filename = 'authorization-url.txt';

  const input: AuditInput = {
    filename,
    raw,
    ...(config !== undefined ? { config } : {}),
    ...(discovery !== undefined ? { discovery } : {}),
    ...(authorizationUrl !== undefined ? { authorizationUrl } : {}),
  };
  let report: Report;
  try {
    report = auditRaw(input);
  } catch (err) {
    if (err instanceof AuditInputError) throw new Error(err.message);
    throw err;
  }
  const result = render(report, format);
  const outputPath = (flags.get('-o') ?? flags.get('--output')) as string | undefined;
  if (outputPath) await writeFile(outputPath, result + '\n');
  else console.log(result);
  const summaryPath = flags.get('--summary') as string | undefined;
  if (summaryPath) await writeFile(summaryPath, render(report, 'markdown') + '\n');
  if (report.errors.length) throw new Error(report.errors.join('; '));
  const failed = report.findings.some((f) => severityRank[f.severity] >= threshold);
  return failed ? 1 : 0;
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (error) {
  console.error(
    'oauthlint:',
    error instanceof Error ? error.message.replace(/[\r\n]+/g, ' ') : 'Command failed',
  );
  process.exitCode = 2;
}
