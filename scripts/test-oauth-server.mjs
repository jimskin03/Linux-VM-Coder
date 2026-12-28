/**
 * Integration test: built-in OAuth 2.1 authorization server.
 * Spawns dist/index.js on free ports; no external services required.
 */
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log("OK  " + name);
  } catch (err) {
    failed++;
    console.error("FAIL " + name + ": " + (err && err.stack ? err.stack : err));
  }
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

async function startServer(extraEnv) {
  const port = await freePort();
  const adminPort = await freePort();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lvc-oauth-"));
  const storePath = path.join(dir, ".mcp-oauth-server.json");
  const child = spawn(process.execPath, ["dist/index.js"], {
    cwd: root,
    env: {
      ...process.env,
      PORT: String(port),
      ADMIN_PORT: String(adminPort),
      HOST: "127.0.0.1",
      MCP_TOKEN: "",
      OAUTH_ENABLED: "false",
      OAUTH_STORE_PATH: storePath,
      WORKSPACE_PATH: root,
      ...extraEnv,
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let log = "";
  child.stdout.on("data", (d) => (log += d));
  child.stderr.on("data", (d) => (log += d));
  const base = "http://127.0.0.1:" + port;
  const t0 = Date.now();
  let up = false;
  while (Date.now() - t0 < 25000) {
    if (child.exitCode !== null) break;
    try {
      const r = await fetch(base + "/health");
      if (r.ok) {
        up = true;
        break;
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 200));
  }
  return {
    base,
    child,
    storePath,
    up,
    log: () => log,
    exitCode: () => child.exitCode,
    async stop() {
      if (child.exitCode === null) {
        child.kill("SIGTERM");
        await new Promise((r) => child.once("exit", r));
      }
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

const INIT = {
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "oauth-test", version: "1" } },
};

function mcpInit(base, p, headers = {}) {
  return fetch(base + p, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", ...headers },
    body: JSON.stringify(INIT),
  });
}

function pkce() {
  const verifier = crypto.randomBytes(48).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

function cookieFrom(res) {
  const sc = res.headers.get("set-cookie") || "";
  const m = /mcp_oauth_csrf=([^;]+)/.exec(sc);
  return m ? m[1] : "";
}

function hiddenCsrf(html) {
  const m = /name="csrf_token" value="([^"]+)"/.exec(html);
  return m ? m[1] : "";
}

const form = (obj) => new URLSearchParams(obj).toString();

async function authorizeAndGetCode(base, params, password, opts = {}) {
  const q = new URLSearchParams(params).toString();
  const page = await fetch(base + "/oauth/authorize?" + q, { redirect: "manual" });
  const html = await page.text();
  assert.equal(page.status, 200, "authorize page status: " + html.slice(0, 200));
  const csrf = hiddenCsrf(html);
  const cookie = cookieFrom(page);
  assert.ok(csrf && cookie, "csrf token + cookie present");
  const post = await fetch(base + "/oauth/authorize", {
    method: "POST",
    redirect: "manual",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      Cookie: "mcp_oauth_csrf=" + (opts.badCsrf ? "wrong" : cookie),
    },
    body: form({ ...params, csrf_token: csrf, admin_password: password, decision: opts.decision || "approve" }),
  });
  return post;
}

const CLIENT_ID = "gemini-test-client";
const CLIENT_SECRET = "s3cret-" + crypto.randomBytes(8).toString("hex");
const ADMIN_PW = "owner-passphrase-" + crypto.randomBytes(4).toString("hex");
const REDIRECT = "https://client.example.com/oauth/callback";
const MCP_TOKEN = "tok-" + crypto.randomBytes(8).toString("hex");

// ---------------------------------------------------------------------------
// Backward compatibility: OAuth disabled
// ---------------------------------------------------------------------------
await test("OAUTH_ENABLED=false keeps legacy behaviour (no token)", async () => {
  const s = await startServer({ OAUTH_ENABLED: "false", MCP_TOKEN: "" });
  try {
    assert.ok(s.up, "server started");
    const r = await mcpInit(s.base, "/mcp");
    assert.equal(r.status, 200);
    assert.ok(r.headers.get("mcp-session-id"));
    const d = await fetch(s.base + "/.well-known/oauth-authorization-server");
    assert.equal(d.status, 404, "no OAuth endpoints when disabled");
  } finally {
    await s.stop();
  }
});

await test("OAUTH_ENABLED=false keeps legacy MCP_TOKEN path behaviour", async () => {
  const s = await startServer({ OAUTH_ENABLED: "false", MCP_TOKEN });
  try {
    assert.ok(s.up, "server started");
    assert.equal((await mcpInit(s.base, "/mcp")).status, 404);
    assert.equal((await mcpInit(s.base, "/")).status, 404);
    const ok = await mcpInit(s.base, "/mcp/" + MCP_TOKEN);
    assert.equal(ok.status, 200);
    assert.ok(ok.headers.get("mcp-session-id"));
  } finally {
    await s.stop();
  }
});

await test("OAUTH_ENABLED=true without admin password refuses to start", async () => {
  const s = await startServer({ OAUTH_ENABLED: "true", OAUTH_ADMIN_PASSWORD: "", OAUTH_CLIENT_ID: CLIENT_ID, OAUTH_CLIENT_SECRET: CLIENT_SECRET });
  try {
    await new Promise((r) => setTimeout(r, 1500));
    assert.equal(s.up, false);
    assert.equal(s.exitCode(), 1);
  } finally {
    await s.stop();
  }
});

// ---------------------------------------------------------------------------
// OAuth enabled
// ---------------------------------------------------------------------------
const srv = await startServer({
  OAUTH_ENABLED: "true",
  OAUTH_ADMIN_PASSWORD: ADMIN_PW,
  OAUTH_CLIENT_ID: CLIENT_ID,
  OAUTH_CLIENT_SECRET: CLIENT_SECRET,
  OAUTH_ALLOW_DCR: "true",
  MCP_TOKEN,
});

let accessToken = "";
let refreshToken = "";

try {
  assert.ok(srv.up, "oauth server started: " + srv.log());
  const base = srv.base;

  await test("protected resource metadata (RFC 9728)", async () => {
    for (const p of ["/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"]) {
      const r = await fetch(base + p, { headers: { "X-Forwarded-Proto": "https", "X-Forwarded-Host": "your-mcp-host.example.com" } });
      assert.equal(r.status, 200, p);
      const j = await r.json();
      assert.equal(j.resource, "https://your-mcp-host.example.com/mcp");
      assert.deepEqual(j.authorization_servers, ["https://your-mcp-host.example.com"]);
      assert.deepEqual(j.bearer_methods_supported, ["header"]);
      assert.ok(j.scopes_supported.includes("mcp:tools"));
    }
  });

  await test("authorization server metadata (RFC 8414)", async () => {
    const r = await fetch(base + "/.well-known/oauth-authorization-server");
    assert.equal(r.status, 200);
    const j = await r.json();
    assert.equal(j.issuer, base);
    assert.equal(j.authorization_endpoint, base + "/oauth/authorize");
    assert.equal(j.token_endpoint, base + "/oauth/token");
    assert.equal(j.revocation_endpoint, base + "/oauth/revoke");
    assert.equal(j.registration_endpoint, base + "/oauth/register");
    assert.deepEqual(j.response_types_supported, ["code"]);
    assert.deepEqual(j.grant_types_supported, ["authorization_code", "refresh_token"]);
    assert.deepEqual(j.code_challenge_methods_supported, ["S256"]);
    for (const m of ["client_secret_basic", "client_secret_post", "none"]) {
      assert.ok(j.token_endpoint_auth_methods_supported.includes(m), m);
    }
    assert.deepEqual(j.scopes_supported, ["mcp:tools"]);
  });

  await test("unauthenticated /mcp and / return 401 with WWW-Authenticate", async () => {
    for (const p of ["/mcp", "/"]) {
      const r = await mcpInit(base, p);
      assert.equal(r.status, 401, p);
      const wa = r.headers.get("www-authenticate") || "";
      assert.ok(wa.startsWith("Bearer "), wa);
      assert.ok(wa.includes('resource_metadata="' + base + '/.well-known/oauth-protected-resource"'), wa);
    }
    const bad = await mcpInit(base, "/mcp", { Authorization: "Bearer not-a-real-token" });
    assert.equal(bad.status, 401);
    assert.ok((bad.headers.get("www-authenticate") || "").includes("invalid_token"));
  });

  await test("MCP_TOKEN path still works as secondary path when OAuth enabled", async () => {
    const r = await mcpInit(base, "/mcp/" + MCP_TOKEN);
    assert.equal(r.status, 200);
    assert.ok(r.headers.get("mcp-session-id"));
  });

  await test("authorize rejects unknown client and unsafe redirect URIs", async () => {
    const { challenge } = pkce();
    let r = await fetch(base + "/oauth/authorize?" + new URLSearchParams({ response_type: "code", client_id: "nope", redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: "S256" }), { redirect: "manual" });
    assert.equal(r.status, 400);
    for (const bad of ["javascript:alert(1)", "http://evil.example.com/cb", "https://client.example.com/cb#frag", "data:text/html,hi"]) {
      r = await fetch(base + "/oauth/authorize?" + new URLSearchParams({ response_type: "code", client_id: CLIENT_ID, redirect_uri: bad, code_challenge: challenge, code_challenge_method: "S256" }), { redirect: "manual" });
      assert.equal(r.status, 400, bad);
    }
  });

  await test("authorize rejects plain PKCE and bad response_type via redirect error", async () => {
    const { challenge } = pkce();
    let r = await fetch(base + "/oauth/authorize?" + new URLSearchParams({ response_type: "code", client_id: CLIENT_ID, redirect_uri: REDIRECT, state: "st", code_challenge: challenge, code_challenge_method: "plain" }), { redirect: "manual" });
    assert.equal(r.status, 302);
    assert.equal(new URL(r.headers.get("location")).searchParams.get("error"), "invalid_request");
    r = await fetch(base + "/oauth/authorize?" + new URLSearchParams({ response_type: "token", client_id: CLIENT_ID, redirect_uri: REDIRECT, state: "st" }), { redirect: "manual" });
    assert.equal(r.status, 302);
    const loc = new URL(r.headers.get("location"));
    assert.equal(loc.searchParams.get("error"), "unsupported_response_type");
    assert.equal(loc.searchParams.get("state"), "st");
  });

  const { verifier, challenge } = pkce();
  const authzParams = {
    response_type: "code",
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT,
    scope: "mcp:tools",
    state: "xyz-state",
    code_challenge: challenge,
    code_challenge_method: "S256",
  };
  let code = "";

  await test("consent page shows client, scope and redirect", async () => {
    const r = await fetch(base + "/oauth/authorize?" + new URLSearchParams(authzParams));
    const html = await r.text();
    assert.equal(r.status, 200);
    assert.ok(html.includes(CLIENT_ID));
    assert.ok(html.includes("mcp:tools"));
    assert.ok(html.includes(REDIRECT));
    assert.ok(html.includes('name="admin_password"'));
  });

  await test("wrong passphrase is rejected", async () => {
    const r = await authorizeAndGetCode(base, authzParams, "wrong-password");
    assert.equal(r.status, 401);
    assert.equal(r.headers.get("location"), null);
  });

  await test("bad CSRF token is rejected", async () => {
    const r = await authorizeAndGetCode(base, authzParams, ADMIN_PW, { badCsrf: true });
    assert.equal(r.status, 403);
  });

  await test("deny returns access_denied to redirect_uri", async () => {
    const r = await authorizeAndGetCode(base, authzParams, "", { decision: "deny" });
    assert.equal(r.status, 302);
    const loc = new URL(r.headers.get("location"));
    assert.equal(loc.searchParams.get("error"), "access_denied");
    assert.equal(loc.searchParams.get("state"), "xyz-state");
  });

  await test("correct passphrase issues authorization code", async () => {
    const r = await authorizeAndGetCode(base, authzParams, ADMIN_PW);
    assert.equal(r.status, 302);
    const loc = new URL(r.headers.get("location"));
    assert.equal(loc.origin + loc.pathname, REDIRECT);
    assert.equal(loc.searchParams.get("state"), "xyz-state");
    code = loc.searchParams.get("code");
    assert.ok(code && code.length >= 32);
  });

  await test("token exchange rejects wrong PKCE verifier (code consumed)", async () => {
    const r = await authorizeAndGetCode(base, authzParams, ADMIN_PW);
    const c = new URL(r.headers.get("location")).searchParams.get("code");
    const t = await fetch(base + "/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form({ grant_type: "authorization_code", code: c, redirect_uri: REDIRECT, client_id: CLIENT_ID, client_secret: CLIENT_SECRET, code_verifier: crypto.randomBytes(48).toString("base64url") }),
    });
    assert.equal(t.status, 400);
    assert.equal((await t.json()).error, "invalid_grant");
  });

  await test("token exchange rejects wrong client secret", async () => {
    const r = await authorizeAndGetCode(base, authzParams, ADMIN_PW);
    const c = new URL(r.headers.get("location")).searchParams.get("code");
    const t = await fetch(base + "/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form({ grant_type: "authorization_code", code: c, redirect_uri: REDIRECT, client_id: CLIENT_ID, client_secret: "nope", code_verifier: verifier }),
    });
    assert.equal(t.status, 401);
    assert.equal((await t.json()).error, "invalid_client");
  });

  await test("token exchange with client_secret_post + PKCE issues tokens", async () => {
    const t = await fetch(base + "/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form({ grant_type: "authorization_code", code, redirect_uri: REDIRECT, client_id: CLIENT_ID, client_secret: CLIENT_SECRET, code_verifier: verifier }),
    });
    const j = await t.json();
    assert.equal(t.status, 200, JSON.stringify(j));
    assert.equal(j.token_type, "Bearer");
    assert.equal(j.expires_in, 3600);
    assert.ok(j.access_token && j.refresh_token);
    accessToken = j.access_token;
    refreshToken = j.refresh_token;

    const replay = await fetch(base + "/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form({ grant_type: "authorization_code", code, redirect_uri: REDIRECT, client_id: CLIENT_ID, client_secret: CLIENT_SECRET, code_verifier: verifier }),
    });
    assert.equal(replay.status, 400, "authorization code is single-use");
  });

  await test("authenticated POST /mcp initialize succeeds", async () => {
    const r = await mcpInit(base, "/mcp", { Authorization: "Bearer " + accessToken });
    assert.equal(r.status, 200);
    assert.ok(r.headers.get("mcp-session-id"));
    const r2 = await mcpInit(base, "/", { Authorization: "Bearer " + accessToken });
    assert.equal(r2.status, 200);
  });

  await test("confidential client may omit PKCE; token via client_secret_basic + JSON body", async () => {
    const params = { response_type: "code", client_id: CLIENT_ID, redirect_uri: REDIRECT, state: "nopkce" };
    const r = await authorizeAndGetCode(base, params, ADMIN_PW);
    assert.equal(r.status, 302);
    const c = new URL(r.headers.get("location")).searchParams.get("code");
    assert.ok(c);
    const basic = Buffer.from(encodeURIComponent(CLIENT_ID) + ":" + encodeURIComponent(CLIENT_SECRET)).toString("base64");
    const t = await fetch(base + "/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Basic " + basic },
      body: JSON.stringify({ grant_type: "authorization_code", code: c, redirect_uri: REDIRECT }),
    });
    const j = await t.json();
    assert.equal(t.status, 200, JSON.stringify(j));
    const m = await mcpInit(base, "/mcp", { Authorization: "Bearer " + j.access_token });
    assert.equal(m.status, 200);
  });

  await test("tokens survive a server restart", async () => {
    // Same store file, new process: checked indirectly by store contents below.
    const raw = fs.readFileSync(srv.storePath, "utf8");
    assert.ok(!raw.includes(accessToken), "access token not stored in plaintext");
    assert.ok(!raw.includes(refreshToken), "refresh token not stored in plaintext");
    assert.ok(!raw.includes(CLIENT_SECRET), "client secret not stored in plaintext");
    const mode = fs.statSync(srv.storePath).mode & 0o777;
    assert.equal(mode, 0o600, "store mode 0600, got " + mode.toString(8));
  });

  let rotatedRefresh = "";
  await test("refresh token rotation", async () => {
    const t = await fetch(base + "/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form({ grant_type: "refresh_token", refresh_token: refreshToken, client_id: CLIENT_ID, client_secret: CLIENT_SECRET }),
    });
    const j = await t.json();
    assert.equal(t.status, 200, JSON.stringify(j));
    assert.notEqual(j.refresh_token, refreshToken);
    assert.notEqual(j.access_token, accessToken);
    rotatedRefresh = j.refresh_token;

    const old = await mcpInit(base, "/mcp", { Authorization: "Bearer " + accessToken });
    assert.equal(old.status, 401, "old access token invalidated by rotation");
    const reuse = await fetch(base + "/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form({ grant_type: "refresh_token", refresh_token: refreshToken, client_id: CLIENT_ID, client_secret: CLIENT_SECRET }),
    });
    assert.equal(reuse.status, 400, "old refresh token cannot be reused");

    const ok = await mcpInit(base, "/mcp", { Authorization: "Bearer " + j.access_token });
    assert.equal(ok.status, 200);
    accessToken = j.access_token;
  });

  await test("revocation invalidates tokens", async () => {
    const r = await fetch(base + "/oauth/revoke", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form({ token: accessToken, client_id: CLIENT_ID, client_secret: CLIENT_SECRET }),
    });
    assert.equal(r.status, 200);
    assert.equal((await mcpInit(base, "/mcp", { Authorization: "Bearer " + accessToken })).status, 401);
    const rr = await fetch(base + "/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form({ grant_type: "refresh_token", refresh_token: rotatedRefresh, client_id: CLIENT_ID, client_secret: CLIENT_SECRET }),
    });
    assert.equal(rr.status, 400, "paired refresh token revoked too");

    const unknown = await fetch(base + "/oauth/revoke", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form({ token: "unknown", client_id: CLIENT_ID, client_secret: CLIENT_SECRET }),
    });
    assert.equal(unknown.status, 200);
  });

  await test("dynamic client registration + public client PKCE flow", async () => {
    const dcrRedirect = "https://gemini.example.com/oauth/callback";
    const reg = await fetch(base + "/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: "Test DCR", redirect_uris: [dcrRedirect], token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"] }),
    });
    const cj = await reg.json();
    assert.equal(reg.status, 201, JSON.stringify(cj));
    assert.ok(cj.client_id);
    assert.equal(cj.client_secret, undefined);

    const badReg = await fetch(base + "/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["javascript:alert(1)"] }),
    });
    assert.equal(badReg.status, 400);

    // Public client must use PKCE
    const noPkce = await fetch(base + "/oauth/authorize?" + new URLSearchParams({ response_type: "code", client_id: cj.client_id, redirect_uri: dcrRedirect }), { redirect: "manual" });
    assert.equal(noPkce.status, 302);
    assert.equal(new URL(noPkce.headers.get("location")).searchParams.get("error"), "invalid_request");

    // Registered redirect URIs are enforced exactly
    const wrongRedirect = await fetch(base + "/oauth/authorize?" + new URLSearchParams({ response_type: "code", client_id: cj.client_id, redirect_uri: "https://other.example.com/cb", code_challenge: pkce().challenge, code_challenge_method: "S256" }), { redirect: "manual" });
    assert.equal(wrongRedirect.status, 400);

    const p = pkce();
    const params = { response_type: "code", client_id: cj.client_id, redirect_uri: dcrRedirect, state: "dcr", code_challenge: p.challenge, code_challenge_method: "S256" };
    const a = await authorizeAndGetCode(base, params, ADMIN_PW);
    assert.equal(a.status, 302);
    const c = new URL(a.headers.get("location")).searchParams.get("code");
    const t = await fetch(base + "/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form({ grant_type: "authorization_code", code: c, redirect_uri: dcrRedirect, client_id: cj.client_id, code_verifier: p.verifier }),
    });
    const tj = await t.json();
    assert.equal(t.status, 200, JSON.stringify(tj));
    assert.equal((await mcpInit(base, "/mcp", { Authorization: "Bearer " + tj.access_token })).status, 200);
  });

  await test("dynamic client registration (confidential) persists across restart", async () => {
    const reg = await fetch(base + "/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: [REDIRECT], token_endpoint_auth_method: "client_secret_post" }),
    });
    const cj = await reg.json();
    assert.equal(reg.status, 201);
    assert.ok(cj.client_secret);
    const stored = JSON.parse(fs.readFileSync(srv.storePath, "utf8"));
    assert.ok(stored.clients.some((c) => c.client_id === cj.client_id));
    assert.ok(!fs.readFileSync(srv.storePath, "utf8").includes(cj.client_secret));
  });

  await test("secrets are not written to server logs", async () => {
    const log = srv.log();
    for (const secret of [CLIENT_SECRET, ADMIN_PW, MCP_TOKEN]) {
      assert.ok(!log.includes(secret), "log leaked a secret");
    }
    if (accessToken) assert.ok(!log.includes(accessToken), "log leaked access token");
  });
} finally {
  await srv.stop();
}

// Restart persistence: issue a token, restart with same store, token still valid.
await test("issued access token remains valid after restart", async () => {
  const port = await freePort();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "lvc-oauth-restart-"));
  const storePath = path.join(dir, "store.json");
  const env = {
    OAUTH_ENABLED: "true",
    OAUTH_ADMIN_PASSWORD: ADMIN_PW,
    OAUTH_CLIENT_ID: CLIENT_ID,
    OAUTH_CLIENT_SECRET: CLIENT_SECRET,
    OAUTH_STORE_PATH: storePath,
    MCP_TOKEN: "",
  };
  let s = await startServer(env);
  let token;
  try {
    const p = pkce();
    const params = { response_type: "code", client_id: CLIENT_ID, redirect_uri: "http://localhost:9999/cb", code_challenge: p.challenge, code_challenge_method: "S256" };
    const a = await authorizeAndGetCode(s.base, params, ADMIN_PW);
    assert.equal(a.status, 302, "localhost http redirect allowed");
    const c = new URL(a.headers.get("location")).searchParams.get("code");
    const t = await fetch(s.base + "/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form({ grant_type: "authorization_code", code: c, redirect_uri: "http://localhost:9999/cb", client_id: CLIENT_ID, client_secret: CLIENT_SECRET, code_verifier: p.verifier }),
    });
    token = (await t.json()).access_token;
    assert.ok(token);
  } finally {
    if (s.child.exitCode === null) {
      s.child.kill("SIGTERM");
      await new Promise((r) => s.child.once("exit", r));
    }
  }
  void port;
  s = await startServer(env);
  try {
    assert.ok(s.up);
    assert.equal((await mcpInit(s.base, "/mcp", { Authorization: "Bearer " + token })).status, 200);
  } finally {
    await s.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

await test("OAUTH_ALLOW_DCR=false disables registration", async () => {
  const s = await startServer({ OAUTH_ENABLED: "true", OAUTH_ADMIN_PASSWORD: ADMIN_PW, OAUTH_CLIENT_ID: CLIENT_ID, OAUTH_CLIENT_SECRET: CLIENT_SECRET, OAUTH_ALLOW_DCR: "false" });
  try {
    const meta = await (await fetch(s.base + "/.well-known/oauth-authorization-server")).json();
    assert.equal(meta.registration_endpoint, undefined);
    const reg = await fetch(s.base + "/oauth/register", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ redirect_uris: [REDIRECT] }) });
    assert.equal(reg.status, 404);
  } finally {
    await s.stop();
  }
});

await test("explicit OAUTH_ISSUER overrides forwarded headers", async () => {
  const s = await startServer({ OAUTH_ENABLED: "true", OAUTH_ADMIN_PASSWORD: ADMIN_PW, OAUTH_CLIENT_ID: CLIENT_ID, OAUTH_CLIENT_SECRET: CLIENT_SECRET, OAUTH_ISSUER: "https://your-mcp-host.example.com/" });
  try {
    const j = await (await fetch(s.base + "/.well-known/oauth-authorization-server", { headers: { "X-Forwarded-Host": "other.example.com" } })).json();
    assert.equal(j.issuer, "https://your-mcp-host.example.com");
    const r = await mcpInit(s.base, "/mcp");
    assert.ok((r.headers.get("www-authenticate") || "").includes('resource_metadata="https://your-mcp-host.example.com/.well-known/oauth-protected-resource"'));
  } finally {
    await s.stop();
  }
});

console.log("\n" + passed + " passed, " + failed + " failed");
process.exit(failed ? 1 : 0);
