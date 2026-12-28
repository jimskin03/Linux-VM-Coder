import crypto from "crypto";
import fs from "fs";
import path from "path";
import express from "express";
import type { RequestHandler } from "express";

/**
 * Built-in, self-hosted OAuth 2.1 authorization server for the MCP endpoint.
 *
 * Implements the pieces MCP clients (e.g. Gemini custom connected apps) expect:
 *  - RFC 9728 protected resource metadata
 *  - RFC 8414 authorization server metadata
 *  - RFC 7591 dynamic client registration (optional)
 *  - Authorization code grant with PKCE (S256) and an owner consent page
 *  - Refresh token rotation and RFC 7009 revocation
 *
 * No external identity provider is required. Tokens and codes are opaque random
 * values; only their SHA-256 hashes are persisted to disk.
 */

export interface OAuthServerConfig {
  enabled: boolean;
  issuer: string;
  clientId: string;
  clientSecret: string;
  adminPassword: string;
  allowDcr: boolean;
  allowedRedirectUris: string[];
  accessTokenTtl: number;
  refreshTokenTtl: number;
  storePath: string;
}

const SCOPE = "mcp:tools";
const AUTH_CODE_TTL_MS = 5 * 60 * 1000;
const CSRF_TTL_MS = 15 * 60 * 1000;
const MAX_LOGIN_FAILURES = 10;
const LOGIN_LOCK_MS = 15 * 60 * 1000;
const CSRF_COOKIE = "mcp_oauth_csrf";

function envBool(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value.trim() === "") return fallback;
  return ["1", "true", "yes", "on"].includes(value.trim().toLowerCase());
}

function envInt(value: string | undefined, fallback: number): number {
  const n = parseInt((value || "").trim(), 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

export function loadOAuthConfig(env: NodeJS.ProcessEnv = process.env): OAuthServerConfig {
  return {
    enabled: envBool(env.OAUTH_ENABLED, false),
    issuer: (env.OAUTH_ISSUER || "").trim().replace(/\/+$/, ""),
    clientId: (env.OAUTH_CLIENT_ID || "").trim(),
    clientSecret: (env.OAUTH_CLIENT_SECRET || "").trim(),
    adminPassword: env.OAUTH_ADMIN_PASSWORD || "",
    allowDcr: envBool(env.OAUTH_ALLOW_DCR, true),
    allowedRedirectUris: (env.OAUTH_ALLOWED_REDIRECT_URIS || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
    accessTokenTtl: envInt(env.OAUTH_ACCESS_TOKEN_TTL, 3600),
    refreshTokenTtl: envInt(env.OAUTH_REFRESH_TOKEN_TTL, 2592000),
    storePath: (env.OAUTH_STORE_PATH || ".mcp-oauth-server.json").trim(),
  };
}

/** Returns a human-readable configuration error, or null when the config is usable. */
export function validateOAuthConfig(cfg: OAuthServerConfig): string | null {
  if (!cfg.enabled) return null;
  if (!cfg.adminPassword) {
    return "OAUTH_ENABLED=true requires OAUTH_ADMIN_PASSWORD (passphrase for the consent page).";
  }
  if (Boolean(cfg.clientId) !== Boolean(cfg.clientSecret)) {
    return "OAUTH_CLIENT_ID and OAUTH_CLIENT_SECRET must be set together.";
  }
  if (!cfg.clientId && !cfg.allowDcr) {
    return "OAUTH_ENABLED=true requires OAUTH_CLIENT_ID + OAUTH_CLIENT_SECRET, or OAUTH_ALLOW_DCR=true.";
  }
  if (cfg.issuer) {
    try {
      const u = new URL(cfg.issuer);
      if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error("scheme");
    } catch {
      return "OAUTH_ISSUER must be an absolute http(s) URL, e.g. https://your-mcp-host.example.com";
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

interface StoredClient {
  client_id: string;
  client_secret_hash: string | null;
  redirect_uris: string[];
  token_endpoint_auth_method: string;
  client_name?: string;
  issued_at: number;
}

interface StoredCode {
  client_id: string;
  redirect_uri: string;
  code_challenge: string | null;
  scope: string;
  resource: string | null;
  expires_at: number;
}

interface StoredToken {
  client_id: string;
  scope: string;
  expires_at: number;
  /** For access tokens: hash of the paired refresh token (and vice versa). */
  pair_hash?: string;
}

interface StoreData {
  version: 1;
  clients: StoredClient[];
  codes: Record<string, StoredCode>;
  access_tokens: Record<string, StoredToken>;
  refresh_tokens: Record<string, StoredToken>;
}

function sha256(value: string): string {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("base64url");
}

function safeEqual(a: string, b: string): boolean {
  const ha = crypto.createHash("sha256").update(a, "utf8").digest();
  const hb = crypto.createHash("sha256").update(b, "utf8").digest();
  return crypto.timingSafeEqual(ha, hb);
}

class OAuthStore {
  private data: StoreData;
  readonly file: string;

  constructor(file: string) {
    this.file = path.resolve(file);
    this.data = { version: 1, clients: [], codes: {}, access_tokens: {}, refresh_tokens: {} };
    if (fs.existsSync(this.file)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(this.file, "utf8")) as Partial<StoreData>;
        this.data = {
          version: 1,
          clients: Array.isArray(parsed.clients) ? parsed.clients : [],
          codes: parsed.codes || {},
          access_tokens: parsed.access_tokens || {},
          refresh_tokens: parsed.refresh_tokens || {},
        };
      } catch {
        console.error("[OAuth] Could not parse OAuth store; starting with an empty store.");
      }
    }
    this.prune();
  }

  private prune(): void {
    const now = Date.now();
    for (const [k, v] of Object.entries(this.data.codes)) if (v.expires_at <= now) delete this.data.codes[k];
    for (const [k, v] of Object.entries(this.data.access_tokens)) if (v.expires_at <= now) delete this.data.access_tokens[k];
    for (const [k, v] of Object.entries(this.data.refresh_tokens)) if (v.expires_at <= now) delete this.data.refresh_tokens[k];
  }

  save(): void {
    this.prune();
    const tmp = this.file + ".tmp";
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    fs.writeFileSync(tmp, JSON.stringify(this.data, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, this.file);
    try {
      fs.chmodSync(this.file, 0o600);
    } catch {
      /* best effort on platforms without POSIX modes */
    }
  }

  get d(): StoreData {
    return this.data;
  }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function firstHeader(value: string | string[] | undefined): string {
  const v = Array.isArray(value) ? value[0] : value;
  return (v || "").split(",")[0].trim();
}

export function resolveIssuer(cfg: OAuthServerConfig, req: express.Request): string {
  if (cfg.issuer) return cfg.issuer;
  const proto = firstHeader(req.headers["x-forwarded-proto"]) || req.protocol || "http";
  const host = firstHeader(req.headers["x-forwarded-host"]) || req.get("host") || "localhost";
  return proto + "://" + host;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]" || hostname === "::1";
}

/** Default redirect URI policy when no explicit allowlist is configured. */
function isSafeRedirectUri(uri: string): boolean {
  if (uri.includes("#")) return false;
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    return false;
  }
  if (u.hash) return false;
  if (u.protocol === "https:") return true;
  if (u.protocol === "http:" && isLoopbackHost(u.hostname)) return true;
  return false;
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx < 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

function str(value: unknown): string {
  if (typeof value === "string") return value;
  if (Array.isArray(value) && typeof value[0] === "string") return value[0];
  return "";
}

interface ClientInfo {
  client_id: string;
  secret_hash: string | null;
  confidential: boolean;
  redirect_uris: string[] | null; // null = static client (policy-based)
  name: string;
}

// ---------------------------------------------------------------------------
// Mount
// ---------------------------------------------------------------------------

export interface MountedOAuth {
  /** Express middleware that enforces a valid Bearer access token. */
  requireBearer: express.RequestHandler;
}

export function mountOAuthServer(app: express.Express, cfg: OAuthServerConfig): MountedOAuth {
  const store = new OAuthStore(cfg.storePath);
  const loginFailures = new Map<string, { count: number; lockedUntil: number }>();

  app.set("trust proxy", 1);

  const findClient = (clientId: string): ClientInfo | null => {
    if (!clientId) return null;
    if (cfg.clientId && safeEqual(clientId, cfg.clientId)) {
      return {
        client_id: cfg.clientId,
        secret_hash: cfg.clientSecret ? sha256(cfg.clientSecret) : null,
        confidential: Boolean(cfg.clientSecret),
        redirect_uris: null,
        name: cfg.clientId,
      };
    }
    const c = store.d.clients.find((x) => x.client_id === clientId);
    if (!c) return null;
    return {
      client_id: c.client_id,
      secret_hash: c.client_secret_hash,
      confidential: Boolean(c.client_secret_hash),
      redirect_uris: c.redirect_uris,
      name: c.client_name || c.client_id,
    };
  };

  const redirectAllowed = (client: ClientInfo, uri: string): boolean => {
    if (!uri || uri.includes("#")) return false;
    if (client.redirect_uris) {
      return client.redirect_uris.includes(uri) && isSafeRedirectUri(uri);
    }
    if (cfg.allowedRedirectUris.length > 0) {
      return cfg.allowedRedirectUris.includes(uri) && isSafeRedirectUri(uri);
    }
    return isSafeRedirectUri(uri);
  };

  const redirectWithError = (
    res: express.Response,
    redirectUri: string,
    state: string,
    error: string,
    description: string
  ): void => {
    const u = new URL(redirectUri);
    u.searchParams.set("error", error);
    u.searchParams.set("error_description", description);
    if (state) u.searchParams.set("state", state);
    res.redirect(302, u.toString());
  };

  const htmlError = (res: express.Response, status: number, message: string): void => {
    res
      .status(status)
      .set("Content-Type", "text/html; charset=utf-8")
      .set("Cache-Control", "no-store")
      .send(pageShell("Authorization error", '<p class="err">' + escapeHtml(message) + "</p>"));
  };

  const pageShell = (title: string, body: string): string => '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">' +
    "<title>" + escapeHtml(title) + " · Linux VM Coder</title><style>" +
    "body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0f1115;color:#e6e6e6;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}" +
    ".card{background:#181b22;border:1px solid #2a2f3a;border-radius:12px;padding:28px 32px;max-width:460px;width:92%;box-shadow:0 10px 30px rgba(0,0,0,.4)}" +
    "h1{font-size:20px;margin:0 0 6px}p{color:#aab2c0;font-size:14px;line-height:1.5}" +
    "dl{display:grid;grid-template-columns:auto 1fr;gap:6px 14px;font-size:13px;margin:16px 0;padding:12px;background:#11141a;border-radius:8px}" +
    "dt{color:#8b93a3}dd{margin:0;word-break:break-all;color:#e6e6e6}" +
    "label{display:block;font-size:13px;margin:14px 0 6px;color:#c5cbd6}" +
    "input[type=password]{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #333a47;background:#0f1115;color:#fff;font-size:15px}" +
    ".row{display:flex;gap:10px;margin-top:18px}.row button{flex:1;padding:10px;border-radius:8px;border:0;font-size:15px;cursor:pointer}" +
    ".approve{background:#3b82f6;color:#fff}.deny{background:#2a2f3a;color:#e6e6e6}" +
    ".err{color:#f87171}.warn{color:#fbbf24;font-size:12px}" +
    "</style></head><body><div class=\"card\">" + body + "</div></body></html>";

  // ----- Discovery -------------------------------------------------------

  const protectedResource = (req: express.Request, res: express.Response): void => {
    const issuer = resolveIssuer(cfg, req);
    res.set("Cache-Control", "no-store").json({
      resource: issuer + "/mcp",
      authorization_servers: [issuer],
      bearer_methods_supported: ["header"],
      scopes_supported: [SCOPE],
      resource_name: "Linux VM Coder MCP",
    });
  };
  app.get("/.well-known/oauth-protected-resource", protectedResource);
  app.get("/.well-known/oauth-protected-resource/mcp", protectedResource);
  app.get("/.well-known/oauth-protected-resource/mcp/{*rest}", protectedResource);

  const authServerMetadata = (req: express.Request, res: express.Response): void => {
    const issuer = resolveIssuer(cfg, req);
    const meta: Record<string, unknown> = {
      issuer,
      authorization_endpoint: issuer + "/oauth/authorize",
      token_endpoint: issuer + "/oauth/token",
      revocation_endpoint: issuer + "/oauth/revoke",
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
      revocation_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
      scopes_supported: [SCOPE],
    };
    if (cfg.allowDcr) meta.registration_endpoint = issuer + "/oauth/register";
    res.set("Cache-Control", "no-store").json(meta);
  };
  app.get("/.well-known/oauth-authorization-server", authServerMetadata);
  app.get("/.well-known/oauth-authorization-server/mcp", authServerMetadata);
  app.get("/.well-known/openid-configuration", authServerMetadata);

  // ----- Dynamic client registration ------------------------------------

  app.post("/oauth/register", (req, res) => {
    res.set("Cache-Control", "no-store").set("Pragma", "no-cache");
    if (!cfg.allowDcr) {
      res.status(404).json({ error: "not_found", error_description: "Dynamic client registration is disabled" });
      return;
    }
    const body = (req.body && typeof req.body === "object" ? req.body : {}) as Record<string, unknown>;
    const redirectUris = Array.isArray(body.redirect_uris) ? body.redirect_uris : [];
    if (redirectUris.length === 0 || !redirectUris.every((u) => typeof u === "string")) {
      res.status(400).json({ error: "invalid_redirect_uri", error_description: "redirect_uris must be a non-empty array of strings" });
      return;
    }
    const uris = redirectUris as string[];
    const bad = uris.find((u) => !isSafeRedirectUri(u));
    if (bad !== undefined) {
      res.status(400).json({ error: "invalid_redirect_uri", error_description: "redirect_uris must be https:// URLs (or http://localhost) without fragments" });
      return;
    }
    let method = typeof body.token_endpoint_auth_method === "string" ? body.token_endpoint_auth_method : "client_secret_basic";
    if (!["client_secret_basic", "client_secret_post", "none"].includes(method)) {
      res.status(400).json({ error: "invalid_client_metadata", error_description: "Unsupported token_endpoint_auth_method" });
      return;
    }
    const grantTypes = Array.isArray(body.grant_types) ? (body.grant_types as unknown[]) : ["authorization_code", "refresh_token"];
    if (!grantTypes.every((g) => g === "authorization_code" || g === "refresh_token")) {
      res.status(400).json({ error: "invalid_client_metadata", error_description: "Only authorization_code and refresh_token grants are supported" });
      return;
    }
    if (Array.isArray(body.response_types) && !(body.response_types as unknown[]).every((r) => r === "code")) {
      res.status(400).json({ error: "invalid_client_metadata", error_description: "Only response_type code is supported" });
      return;
    }

    const clientId = "mcp-" + randomToken(16);
    const isPublic = method === "none";
    const clientSecret = isPublic ? null : randomToken(32);
    const issuedAt = Math.floor(Date.now() / 1000);
    const clientName = typeof body.client_name === "string" ? body.client_name.slice(0, 200) : undefined;
    store.d.clients.push({
      client_id: clientId,
      client_secret_hash: clientSecret ? sha256(clientSecret) : null,
      redirect_uris: uris,
      token_endpoint_auth_method: method,
      client_name: clientName,
      issued_at: issuedAt,
    });
    store.save();

    const out: Record<string, unknown> = {
      client_id: clientId,
      client_id_issued_at: issuedAt,
      redirect_uris: uris,
      token_endpoint_auth_method: method,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    };
    if (clientName) out.client_name = clientName;
    if (clientSecret) {
      out.client_secret = clientSecret;
      out.client_secret_expires_at = 0;
    }
    res.status(201).json(out);
  });

  // ----- Authorization endpoint -----------------------------------------

  interface AuthzParams {
    response_type: string;
    client_id: string;
    redirect_uri: string;
    scope: string;
    state: string;
    code_challenge: string;
    code_challenge_method: string;
    resource: string;
  }

  const readAuthzParams = (src: Record<string, unknown>): AuthzParams => ({
    response_type: str(src.response_type),
    client_id: str(src.client_id),
    redirect_uri: str(src.redirect_uri),
    scope: str(src.scope),
    state: str(src.state),
    code_challenge: str(src.code_challenge),
    code_challenge_method: str(src.code_challenge_method),
    resource: str(src.resource),
  });

  type AuthzCheck =
    | { ok: true; client: ClientInfo; redirectUri: string; scope: string }
    | { ok: false; redirect: boolean; redirectUri: string; state: string; error: string; description: string };

  const checkAuthz = (p: AuthzParams): AuthzCheck => {
    const client = findClient(p.client_id);
    if (!client) {
      return { ok: false, redirect: false, redirectUri: "", state: p.state, error: "invalid_client", description: "Unknown client_id" };
    }
    let redirectUri = p.redirect_uri;
    if (!redirectUri && client.redirect_uris && client.redirect_uris.length === 1) {
      redirectUri = client.redirect_uris[0];
    }
    if (!redirectUri || !redirectAllowed(client, redirectUri)) {
      return { ok: false, redirect: false, redirectUri: "", state: p.state, error: "invalid_request", description: "redirect_uri is missing or not allowed for this client" };
    }
    const fail = (error: string, description: string): AuthzCheck => ({
      ok: false, redirect: true, redirectUri, state: p.state, error, description,
    });
    if (p.response_type !== "code") return fail("unsupported_response_type", "response_type must be code");
    if (p.code_challenge) {
      if (p.code_challenge_method !== "S256") return fail("invalid_request", "code_challenge_method must be S256");
      if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(p.code_challenge)) return fail("invalid_request", "Invalid code_challenge");
    } else if (!client.confidential) {
      return fail("invalid_request", "PKCE code_challenge (S256) is required for public clients");
    }
    const scopes = p.scope.split(/\s+/).filter(Boolean);
    if (scopes.some((s) => s !== SCOPE)) return fail("invalid_scope", "Unsupported scope");
    return { ok: true, client, redirectUri, scope: SCOPE };
  };

  const hiddenFields = (p: AuthzParams, csrf: string): string => {
    const fields: Record<string, string> = { ...p, csrf_token: csrf };
    return Object.entries(fields)
      .filter(([, v]) => v !== "")
      .map(([k, v]) => '<input type="hidden" name="' + escapeHtml(k) + '" value="' + escapeHtml(v) + '">')
      .join("\n");
  };

  const renderConsent = (
    req: express.Request,
    res: express.Response,
    p: AuthzParams,
    client: ClientInfo,
    redirectUri: string,
    scope: string,
    errorMessage?: string
  ): void => {
    const csrf = randomToken(24);
    const secure = resolveIssuer(cfg, req).startsWith("https://");
    res.setHeader(
      "Set-Cookie",
      CSRF_COOKIE + "=" + csrf + "; Path=/oauth; HttpOnly; SameSite=Lax; Max-Age=" + Math.floor(CSRF_TTL_MS / 1000) + (secure ? "; Secure" : "")
    );
    const body =
      "<h1>Authorize access</h1>" +
      "<p>An application wants to connect to this <strong>Linux VM Coder</strong> MCP server. Only approve if you started this connection.</p>" +
      "<dl>" +
      "<dt>Client</dt><dd>" + escapeHtml(client.name) + "</dd>" +
      "<dt>Client ID</dt><dd>" + escapeHtml(client.client_id) + "</dd>" +
      "<dt>Scope</dt><dd>" + escapeHtml(scope) + "</dd>" +
      "<dt>Redirect</dt><dd>" + escapeHtml(redirectUri) + "</dd>" +
      "</dl>" +
      (errorMessage ? '<p class="err">' + escapeHtml(errorMessage) + "</p>" : "") +
      '<form method="post" action="/oauth/authorize" autocomplete="off">' +
      hiddenFields({ ...p, redirect_uri: redirectUri }, csrf) +
      '<label for="admin_password">Owner passphrase</label>' +
      '<input id="admin_password" type="password" name="admin_password" required autofocus>' +
      '<p class="warn">Approving grants the client the ability to use this server\'s tools, which may include shell access.</p>' +
      '<div class="row">' +
      '<button class="deny" type="submit" name="decision" value="deny" formnovalidate>Deny</button>' +
      '<button class="approve" type="submit" name="decision" value="approve">Approve</button>' +
      "</div></form>";
    res
      .status(errorMessage ? 401 : 200)
      .set("Content-Type", "text/html; charset=utf-8")
      .set("Cache-Control", "no-store")
      .set("X-Frame-Options", "DENY")
      .set("Referrer-Policy", "no-referrer")
      .send(pageShell("Authorize access", body));
  };

  app.get("/oauth/authorize", (req, res) => {
    const p = readAuthzParams(req.query as Record<string, unknown>);
    const check = checkAuthz(p);
    if (!check.ok) {
      if (check.redirect) redirectWithError(res, check.redirectUri, check.state, check.error, check.description);
      else htmlError(res, 400, check.description);
      return;
    }
    renderConsent(req, res, p, check.client, check.redirectUri, check.scope);
  });

  const urlencoded: RequestHandler = express.urlencoded({ extended: false, limit: "1mb" });

  app.post("/oauth/authorize", urlencoded, (req, res) => {
    const body = (req.body && typeof req.body === "object" ? req.body : {}) as Record<string, unknown>;
    const p = readAuthzParams(body);
    const check = checkAuthz(p);
    if (!check.ok) {
      if (check.redirect) redirectWithError(res, check.redirectUri, check.state, check.error, check.description);
      else htmlError(res, 400, check.description);
      return;
    }

    const cookies = parseCookies(req.headers.cookie);
    const cookieCsrf = cookies[CSRF_COOKIE] || "";
    const formCsrf = str(body.csrf_token);
    if (!cookieCsrf || !formCsrf || !safeEqual(cookieCsrf, formCsrf)) {
      htmlError(res, 403, "Invalid or expired authorization form. Please restart the connection from your MCP client.");
      return;
    }

    if (str(body.decision) === "deny") {
      redirectWithError(res, check.redirectUri, p.state, "access_denied", "The resource owner denied the request");
      return;
    }

    const ip = req.ip || req.socket.remoteAddress || "unknown";
    const failure = loginFailures.get(ip);
    if (failure && failure.lockedUntil > Date.now()) {
      htmlError(res, 429, "Too many failed attempts. Try again later.");
      return;
    }

    const password = str(body.admin_password);
    if (!password || !safeEqual(password, cfg.adminPassword)) {
      const f = failure && failure.lockedUntil <= Date.now() && failure.count >= MAX_LOGIN_FAILURES ? { count: 0, lockedUntil: 0 } : failure || { count: 0, lockedUntil: 0 };
      f.count += 1;
      if (f.count >= MAX_LOGIN_FAILURES) f.lockedUntil = Date.now() + LOGIN_LOCK_MS;
      loginFailures.set(ip, f);
      renderConsent(req, res, p, check.client, check.redirectUri, check.scope, "Incorrect passphrase.");
      return;
    }
    loginFailures.delete(ip);

    const code = randomToken(32);
    store.d.codes[sha256(code)] = {
      client_id: check.client.client_id,
      redirect_uri: check.redirectUri,
      code_challenge: p.code_challenge || null,
      scope: check.scope,
      resource: p.resource || null,
      expires_at: Date.now() + AUTH_CODE_TTL_MS,
    };
    store.save();

    const u = new URL(check.redirectUri);
    u.searchParams.set("code", code);
    if (p.state) u.searchParams.set("state", p.state);
    res.set("Cache-Control", "no-store").redirect(302, u.toString());
  });

  // ----- Client authentication for token/revoke --------------------------

  interface ClientAuth {
    clientId: string;
    secret: string | null;
    viaBasic: boolean;
  }

  const readClientAuth = (req: express.Request, body: Record<string, unknown>): ClientAuth | { error: string } => {
    const header = req.headers.authorization || "";
    if (/^basic\s+/i.test(header)) {
      let decoded: string;
      try {
        decoded = Buffer.from(header.replace(/^basic\s+/i, "").trim(), "base64").toString("utf8");
      } catch {
        return { error: "Malformed Basic authorization header" };
      }
      const idx = decoded.indexOf(":");
      if (idx < 0) return { error: "Malformed Basic authorization header" };
      const dec = (s: string): string => {
        try {
          return decodeURIComponent(s);
        } catch {
          return s;
        }
      };
      return { clientId: dec(decoded.slice(0, idx)), secret: dec(decoded.slice(idx + 1)), viaBasic: true };
    }
    return { clientId: str(body.client_id), secret: str(body.client_secret) || null, viaBasic: false };
  };

  const authenticateClient = (
    req: express.Request,
    body: Record<string, unknown>
  ): { ok: true; client: ClientInfo } | { ok: false; status: number; error: string; description: string } => {
    const auth = readClientAuth(req, body);
    if ("error" in auth) return { ok: false, status: 401, error: "invalid_client", description: auth.error };
    const client = findClient(auth.clientId);
    if (!client) return { ok: false, status: 401, error: "invalid_client", description: "Client authentication failed" };
    if (client.confidential) {
      if (!auth.secret || !client.secret_hash || !safeEqual(sha256(auth.secret), client.secret_hash)) {
        return { ok: false, status: 401, error: "invalid_client", description: "Client authentication failed" };
      }
    }
    return { ok: true, client };
  };

  const issueTokens = (clientId: string, scope: string): Record<string, unknown> => {
    const access = randomToken(32);
    const refresh = randomToken(32);
    const accessHash = sha256(access);
    const refreshHash = sha256(refresh);
    const now = Date.now();
    store.d.access_tokens[accessHash] = {
      client_id: clientId,
      scope,
      expires_at: now + cfg.accessTokenTtl * 1000,
      pair_hash: refreshHash,
    };
    store.d.refresh_tokens[refreshHash] = {
      client_id: clientId,
      scope,
      expires_at: now + cfg.refreshTokenTtl * 1000,
      pair_hash: accessHash,
    };
    return {
      access_token: access,
      token_type: "Bearer",
      expires_in: cfg.accessTokenTtl,
      refresh_token: refresh,
      scope,
    };
  };

  const tokenError = (res: express.Response, status: number, error: string, description: string): void => {
    if (status === 401) res.set("WWW-Authenticate", 'Basic realm="oauth"');
    res.status(status).json({ error, error_description: description });
  };

  // ----- Token endpoint ---------------------------------------------------

  app.post("/oauth/token", urlencoded, (req, res) => {
    res.set("Cache-Control", "no-store").set("Pragma", "no-cache");
    const body = (req.body && typeof req.body === "object" ? req.body : {}) as Record<string, unknown>;
    const grant = str(body.grant_type);

    const auth = authenticateClient(req, body);
    if (!auth.ok) {
      tokenError(res, auth.status, auth.error, auth.description);
      return;
    }
    const client = auth.client;

    if (grant === "authorization_code") {
      const code = str(body.code);
      const redirectUri = str(body.redirect_uri);
      const verifier = str(body.code_verifier);
      if (!code) {
        tokenError(res, 400, "invalid_request", "code is required");
        return;
      }
      const hash = sha256(code);
      const stored = store.d.codes[hash];
      // Single use: consume immediately, whether or not the rest validates.
      if (stored) {
        delete store.d.codes[hash];
        store.save();
      }
      if (!stored || stored.expires_at <= Date.now()) {
        tokenError(res, 400, "invalid_grant", "Authorization code is invalid, expired, or already used");
        return;
      }
      if (stored.client_id !== client.client_id) {
        tokenError(res, 400, "invalid_grant", "Authorization code was issued to another client");
        return;
      }
      if (!redirectUri || redirectUri !== stored.redirect_uri) {
        tokenError(res, 400, "invalid_grant", "redirect_uri is missing or does not match the authorization request");
        return;
      }
      if (stored.code_challenge) {
        if (!verifier || !/^[A-Za-z0-9\-._~]{43,128}$/.test(verifier)) {
          tokenError(res, 400, "invalid_grant", "code_verifier is required");
          return;
        }
        const computed = crypto.createHash("sha256").update(verifier, "ascii").digest("base64url");
        if (!safeEqual(computed, stored.code_challenge)) {
          tokenError(res, 400, "invalid_grant", "PKCE verification failed");
          return;
        }
      }
      const tokens = issueTokens(client.client_id, stored.scope);
      store.save();
      res.json(tokens);
      return;
    }

    if (grant === "refresh_token") {
      const refresh = str(body.refresh_token);
      if (!refresh) {
        tokenError(res, 400, "invalid_request", "refresh_token is required");
        return;
      }
      const hash = sha256(refresh);
      const stored = store.d.refresh_tokens[hash];
      if (!stored || stored.expires_at <= Date.now() || stored.client_id !== client.client_id) {
        tokenError(res, 400, "invalid_grant", "Refresh token is invalid, expired, or revoked");
        return;
      }
      // Rotation: invalidate the old refresh token and its paired access token.
      delete store.d.refresh_tokens[hash];
      if (stored.pair_hash) delete store.d.access_tokens[stored.pair_hash];
      const tokens = issueTokens(client.client_id, stored.scope);
      store.save();
      res.json(tokens);
      return;
    }

    tokenError(res, 400, "unsupported_grant_type", "grant_type must be authorization_code or refresh_token");
  });

  // ----- Revocation -------------------------------------------------------

  app.post("/oauth/revoke", urlencoded, (req, res) => {
    res.set("Cache-Control", "no-store").set("Pragma", "no-cache");
    const body = (req.body && typeof req.body === "object" ? req.body : {}) as Record<string, unknown>;
    const auth = authenticateClient(req, body);
    if (!auth.ok) {
      tokenError(res, auth.status, auth.error, auth.description);
      return;
    }
    const token = str(body.token);
    if (token) {
      const hash = sha256(token);
      const access = store.d.access_tokens[hash];
      const refresh = store.d.refresh_tokens[hash];
      if (access && access.client_id === auth.client.client_id) {
        delete store.d.access_tokens[hash];
        if (access.pair_hash) delete store.d.refresh_tokens[access.pair_hash];
      }
      if (refresh && refresh.client_id === auth.client.client_id) {
        delete store.d.refresh_tokens[hash];
        if (refresh.pair_hash) delete store.d.access_tokens[refresh.pair_hash];
      }
      store.save();
    }
    res.status(200).json({});
  });

  // ----- Bearer protection ------------------------------------------------

  const requireBearer: express.RequestHandler = (req, res, next) => {
    const issuer = resolveIssuer(cfg, req);
    const challenge = (error?: string): string =>
      'Bearer resource_metadata="' + issuer + '/.well-known/oauth-protected-resource"' +
      (error ? ', error="' + error + '"' : "");
    const header = req.headers.authorization || "";
    const m = /^Bearer\s+(.+)$/i.exec(header.trim());
    if (!m) {
      res.set("WWW-Authenticate", challenge()).status(401).json({
        error: "unauthorized",
        error_description: "Missing Bearer access token",
      });
      return;
    }
    const entry = store.d.access_tokens[sha256(m[1].trim())];
    if (!entry || entry.expires_at <= Date.now()) {
      res.set("WWW-Authenticate", challenge("invalid_token")).status(401).json({
        error: "invalid_token",
        error_description: "Access token is invalid, expired, or revoked",
      });
      return;
    }
    next();
  };

  return { requireBearer };
}
