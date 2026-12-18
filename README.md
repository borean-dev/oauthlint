# OAuthLint

> Audit OAuth 2.1 clients, OIDC discovery, and auth URLs in CI for PKCE and open redirects.

**Live Browser Tool, Rule Docs & Hosted Team Workspaces:** [https://oauthlint.borean.dev](https://oauthlint.borean.dev)

## Quick Start (CLI)

```bash
bun run src/cli.ts --help
```

## GitHub Action

```yaml
- uses: borean-dev/oauthlint@v1
```

## Model Context Protocol (MCP) Server

Run natively over stdio under Node (`node` via the `.mcpb` Desktop Extension in Releases) or `bun run src/mcp.ts`:

- `audit_oauth_config`
- `audit_authorization_url`

## Zero Dependencies

Pure TypeScript engine and MCP stdio server — zero runtime npm dependencies.

## License

MIT — © 2026 [Borea](https://borean.dev)
