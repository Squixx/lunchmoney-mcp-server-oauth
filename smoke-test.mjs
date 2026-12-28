// Smoke test: boots server.mjs with dummy credentials and exercises the
// complete OAuth 2.1 flow plus authenticated MCP calls. Run by CI (see
// .github/workflows/lunchmoney-mcp-image.yml) and usable locally:
//
//   node smoke-test.mjs
//
// Makes no outbound calls — the Lunch Money API is only contacted by tool
// invocations, which this test does not perform.

import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";

const PORT = 3199;
const BASE = `http://127.0.0.1:${PORT}`;
const SECRET = "smoke-test-secret-0123456789abcdef0123456789abcdef";
const LIMITED = "smoke-test-limited-0123456789abcdef0123456789abcd";
let failures = 0;
const check = (name, cond, extra = "") => {
  console.log(`${cond ? "PASS" : "FAIL"}: ${name}${cond ? "" : " — " + extra}`);
  if (!cond) failures++;
};

const spawnServer = (port, allowedRedirectUris = "") =>
  spawn("node", ["server.mjs"], {
    env: {
      ...process.env,
      PORT: String(port),
      BASE_URL: `http://127.0.0.1:${port}`,
      MCP_AUTH_TOKEN: SECRET,
      MCP_LIMITED_TOKEN: LIMITED,
      LUNCHMONEY_API_TOKEN: "fake-token-for-smoke-test",
      ALLOWED_REDIRECT_URIS: allowedRedirectUris,
    },
    stdio: ["ignore", "pipe", "inherit"],
  });
const listening = (proc) =>
  new Promise((res, rej) => {
    proc.stdout.on("data", (d) => d.toString().includes("listening") && res());
    proc.on("exit", (c) => rej(new Error(`server exited with ${c} before listening`)));
    setTimeout(() => rej(new Error("startup timeout")), 5000).unref();
  });

const srv = spawnServer(PORT);
await listening(srv);
// Same secret, wider redirect allowlist (started further down).
const WIDE_PORT = 3198;
const WIDE = `http://127.0.0.1:${WIDE_PORT}`;
let wideSrv;

const form = (path, body) =>
  fetch(BASE + path, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(body),
    redirect: "manual",
  });

try {
  // Discovery (RFC 8414 + RFC 9728, bare and /mcp-suffixed variants)
  for (const p of [
    "/.well-known/oauth-authorization-server",
    "/.well-known/oauth-authorization-server/mcp",
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-protected-resource/mcp",
  ]) {
    const r = await fetch(BASE + p);
    const j = await r.json();
    check(`discovery ${p}`, r.status === 200 && (j.issuer === BASE || j.resource === `${BASE}/mcp`), JSON.stringify(j));
    check(`discovery ${p} lists both scopes`, j.scopes_supported?.join(" ") === "lunchmoney:full lunchmoney:limited");
  }

  // Dynamic client registration
  const redirectUri = "https://claude.ai/api/mcp/auth_callback";
  let r = await fetch(`${BASE}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [redirectUri], client_name: "smoke" }),
  });
  const reg = await r.json();
  check("DCR returns client_id", r.status === 201 && !!reg.client_id);

  r = await fetch(`${BASE}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: ["ftp://evil.example"] }),
  });
  check("DCR rejects non-https redirect_uri", r.status === 400);

  // Authorization request → consent form
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const authQs = (overrides = {}) =>
    new URLSearchParams({
      client_id: reg.client_id,
      redirect_uri: redirectUri,
      response_type: "code",
      code_challenge: challenge,
      code_challenge_method: "S256",
      state: "xyz123",
      ...overrides,
    });
  r = await fetch(`${BASE}/authorize?${authQs()}`);
  const page = await r.text();
  const txn = /name="txn" value="([^"]+)"/.exec(page)?.[1];
  check("authorize renders consent form", r.status === 200 && !!txn);

  const cspOk = (resp, html) => {
    const csp = resp.headers.get("content-security-policy") ?? "";
    const nonce = /style-src 'nonce-([^']+)'/.exec(csp)?.[1];
    return (
      ["default-src 'none'", "frame-ancestors 'none'", "base-uri 'none'"].every((d) => csp.split("; ").includes(d)) &&
      !!nonce && html.includes(`<style nonce="${nonce}">`)
    );
  };
  check("authorize page has a CSP", cspOk(r, page), r.headers.get("content-security-policy"));

  r = await fetch(`${BASE}/authorize?${authQs({ client_id: "bogus" })}`);
  check("authorize rejects bogus client_id (no redirect)", r.status === 400);
  r = await fetch(`${BASE}/authorize?${authQs({ redirect_uri: "https://evil.example/cb" })}`);
  check("authorize rejects unregistered redirect_uri", r.status === 400);

  // Consent: wrong password refused, right password redirects with code
  r = await form("/consent", { txn, password: "wrong" });
  const retryPage = await r.text();
  check("consent rejects wrong password", r.status === 401);
  check("wrong-password page has a CSP", cspOk(r, retryPage), r.headers.get("content-security-policy"));
  const retryTxn = /name="txn" value="([^"]+)"/.exec(retryPage)?.[1];
  check("wrong-password page keeps the txn", retryTxn === txn, retryTxn);

  // A txn must match byte for byte what the server signed, and markup added
  // to it must never reach the page.
  for (const [name, suffix] of [
    ["an extra part", '."><b>injected</b>'],
    ["= plus markup after the MAC", '="><b>injected</b>'],
  ]) {
    r = await form("/consent", { txn: txn + suffix, password: "wrong" });
    const body = await r.text();
    check(`txn with ${name} rejected`, r.status === 400, String(r.status));
    check(`txn with ${name} not echoed`, !body.includes("injected"), body.slice(-300));
  }

  r = await form("/consent", { txn: retryTxn, password: SECRET });
  const loc = new URL(r.headers.get("location"));
  const code = loc.searchParams.get("code");
  check("consent redirects with code + state", r.status === 303 && !!code && loc.searchParams.get("state") === "xyz123");

  // Token endpoint: PKCE enforced, single-use codes, refresh rotation
  const exchange = (c, v) =>
    form("/token", { grant_type: "authorization_code", code: c, client_id: reg.client_id, redirect_uri: redirectUri, code_verifier: v });
  r = await exchange(code, "not-the-verifier");
  check("token rejects bad PKCE verifier", r.status === 400 && (await r.json()).error === "invalid_grant");

  // A code is burned on its first redemption attempt — get a fresh one.
  r = await form("/consent", { txn, password: SECRET });
  const code2 = new URL(r.headers.get("location")).searchParams.get("code");
  r = await exchange(code2, verifier);
  const tok = await r.json();
  check("token exchange succeeds", r.status === 200 && !!tok.access_token && !!tok.refresh_token && tok.token_type === "Bearer");
  check("no scope requested + full password → full", tok.scope === "lunchmoney:full", tok.scope);
  r = await exchange(code2, verifier);
  check("code replay rejected", r.status === 400);

  r = await form("/token", { grant_type: "refresh_token", refresh_token: tok.refresh_token, client_id: reg.client_id });
  const tok2 = await r.json();
  check("refresh grant rotates tokens", r.status === 200 && !!tok2.access_token && tok2.refresh_token !== tok.refresh_token);

  // Refresh tokens are bound to the client they were issued to
  r = await fetch(`${BASE}/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [redirectUri], client_name: "other" }),
  });
  const otherReg = await r.json();
  check("second client registered", r.status === 201 && !!otherReg.client_id && otherReg.client_id !== reg.client_id);
  for (const [name, client] of [
    ["missing", {}],
    ["bogus", { client_id: "bogus" }],
    ["another client's", { client_id: otherReg.client_id }],
  ]) {
    r = await form("/token", { grant_type: "refresh_token", refresh_token: tok.refresh_token, ...client });
    const body = await r.json();
    check(`refresh rejects ${name} client_id`, r.status === 400 && body.error === "invalid_grant", `${r.status} ${body.error}`);
  }

  // MCP endpoint: 401 without token, JSON-RPC with token
  const initBody = {
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "smoke", version: "0" } },
  };
  const mcp = (body, auth, method = "POST") =>
    fetch(`${BASE}/mcp`, {
      method,
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...(auth ? { authorization: `Bearer ${auth}` } : {}),
      },
      body: method === "POST" ? JSON.stringify(body) : undefined,
    });
  r = await mcp(initBody, null);
  check("unauthenticated /mcp → 401 + resource_metadata", r.status === 401 && (r.headers.get("www-authenticate") ?? "").includes("resource_metadata"));
  r = await mcp(initBody, "forged.token");
  check("forged bearer rejected", r.status === 401);

  r = await mcp(initBody, tok2.access_token);
  const init = await r.json();
  check("authed initialize returns serverInfo", r.status === 200 && !!init.result?.serverInfo, JSON.stringify(init).slice(0, 200));
  r = await mcp({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }, tok2.access_token);
  const tools = await r.json();
  check("tools/list returns tools", r.status === 200 && (tools.result?.tools?.length ?? 0) > 0);

  // Null-argument sanitizer: a client sending an unset optional as `null`
  // must not trip upstream validation. (Dummy API token, so the call fails
  // downstream on execution — but it must get PAST input validation, i.e. no
  // -32602 "Expected string, received null".) See sanitize.mjs.
  // Upstream surfaces zod failures both ways depending on path; collapse
  // top-level error + tool-result content into one searchable string.
  const errText = (j) =>
    (j.error?.message ?? "") + " " + (j.result?.content ?? []).map((c) => c.text ?? "").join(" ");
  const callTool = async (name, args) => {
    const resp = await mcp({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name, arguments: args } }, tok2.access_token);
    return resp.json();
  };
  const nullDate = await callTool("get_transactions", { start_date: "2026-01-01", end_date: null });
  check(
    "get_transactions with end_date:null clears input validation",
    !/Input validation error/i.test(errText(nullDate)),
    errText(nullDate).slice(0, 200),
  );
  // Control: the sanitizer only removes schema-forbidden nulls — genuinely
  // invalid values must still be rejected, proving validation isn't disabled.
  const badDate = await callTool("get_transactions", { start_date: "not-a-date" });
  check("get_transactions with malformed start_date still rejected", /Input validation error/i.test(errText(badDate)), errText(badDate).slice(0, 200));

  // Scopes: the password sets the ceiling, the request can only narrow it.
  const tokenFor = async (password, scope) => {
    const q = authQs(scope ? { scope } : {});
    const t = /name="txn" value="([^"]+)"/.exec(await (await fetch(`${BASE}/authorize?${q}`)).text())?.[1];
    const c = new URL((await form("/consent", { txn: t, password })).headers.get("location")).searchParams.get("code");
    return (await exchange(c, verifier)).json();
  };
  const limTok = await tokenFor(LIMITED, "lunchmoney:full");
  check("limited password asking for full → limited", limTok.scope === "lunchmoney:limited", limTok.scope);
  const narrowed = await tokenFor(SECRET, "lunchmoney:limited");
  check("full password asking for limited → limited", narrowed.scope === "lunchmoney:limited", narrowed.scope);
  r = await form("/token", { grant_type: "refresh_token", refresh_token: limTok.refresh_token, client_id: reg.client_id });
  const limTok2 = await r.json();
  check("refresh keeps the limited scope", r.status === 200 && limTok2.scope === "lunchmoney:limited", limTok2.scope);

  const listAs = async (token) =>
    ((await (await mcp({ jsonrpc: "2.0", id: 4, method: "tools/list", params: {} }, token)).json()).result?.tools ?? []).map((t) => t.name);
  const fullNames = await listAs(tok2.access_token);
  check("full scope lists delete tools", fullNames.includes("delete_transaction") && fullNames.includes("create_transactions"));
  const limNames = await listAs(limTok2.access_token);
  check(
    "limited scope lists reads and organising writes",
    ["get_transactions", "get_budget_summary", "update_transaction", "update_transactions_bulk", "split_transaction", "create_tag", "upsert_budget"].every((n) => limNames.includes(n)),
    limNames.join(","),
  );
  check(
    "limited scope hides money-changing tools",
    !limNames.some((n) => n.startsWith("delete_") || ["create_transactions", "create_manual_account", "update_manual_account", "update_account_settings", "attach_file_to_transaction", "upsert_account_balance_history"].includes(n)),
    limNames.filter((n) => !n.startsWith("get_")).join(","),
  );
  const callAs = async (token, name, args) =>
    (await mcp({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name, arguments: args } }, token)).json();
  const refused = (j) => /not (available|writable) with the lunchmoney:limited scope/.test(errText(j));
  check("limited: delete_transaction refused", refused(await callAs(limTok2.access_token, "delete_transaction", { transaction_id: 1 })));
  for (const f of ["amount", "date", "currency", "manual_account_id", "plaid_account_id"]) {
    const j = await callAs(limTok2.access_token, "update_transaction", { transaction_id: 1, update: { [f]: f === "date" ? "2026-01-01" : 1 } });
    check(`limited: update_transaction.${f} refused`, refused(j), errText(j).slice(0, 200));
  }
  let j = await callAs(limTok2.access_token, "update_transactions_bulk", { transactions: [{ id: 1, category_id: 2 }, { id: 2, date: "2026-01-01" }] });
  check("limited: bulk with a date refused", refused(j) && /transactions\[1\]\.date/.test(errText(j)), errText(j).slice(0, 200));
  j = await callAs(limTok2.access_token, "update_transaction", { transaction_id: 1, update: { category_id: 2, payee: "x", status: "reviewed", additional_tag_ids: [3] } });
  check("limited: category/payee/status/tags pass the scope check", !refused(j), errText(j).slice(0, 200));
  j = await callAs(limTok2.access_token, "split_transaction", { transaction_id: 1, child_transactions: [{ amount: 1, date: "2026-01-01" }, { amount: 2, date: "2026-01-02" }] });
  check("limited: split with child dates passes the scope check", !refused(j), errText(j).slice(0, 200));
  j = await callAs(tok2.access_token, "update_transaction", { transaction_id: 1, update: { amount: 1 } });
  check("full: update_transaction.amount passes", !refused(j), errText(j).slice(0, 200));

  // Redirect allowlist: the owner of the redirect URI receives the code.
  const register = (base, uris, name = "smoke") =>
    fetch(`${base}/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: uris, client_name: name }),
    });
  for (const uri of [
    "https://other.example/cb",
    "https://claude.ai.other.example/api/mcp/auth_callback",
    "https://claude.ai@other.example/api/mcp/auth_callback",
    "https://user@claude.ai/api/mcp/auth_callback",
    "https://claude.ai:8443/api/mcp/auth_callback",
    "https://claude.ai/api/mcp/auth_callback/",
    "https://claude.ai/api/mcp/auth_callback/../other",
    "https://claude.ai/api/mcp/AUTH_CALLBACK",
    "https://claude.ai/api/mcp/auth_callback?x=1",
    "http://claude.ai/api/mcp/auth_callback",
    "https://localhost/cb",
    "http://localhost.other.example/cb",
    "http://localhost@other.example/cb",
    "http://user@localhost/cb",
    [redirectUri],
  ])
    check(`DCR refuses ${JSON.stringify(uri)}`, (await register(BASE, [uri])).status === 400);
  check("DCR refuses a mix of allowed and other redirects", (await register(BASE, [redirectUri, "https://other.example/cb"])).status === 400);

  const evilName = `<img src=x onerror="alert(1)">&'Evil`;
  const evilNameHtml = "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&amp;&#39;Evil";
  const showsClient = (html, host) =>
    html.includes(`<strong>${host}</strong>`) && html.includes(evilNameHtml) && !html.includes("<img") && /unverified/i.test(html);
  // The whole flow up to the code, checking the consent page on the way.
  const consentFlow = async (base, uri) => {
    const { host } = new URL(uri);
    const reg = await (await register(base, [uri], evilName)).json();
    const qs = authQs({ client_id: reg.client_id, redirect_uri: uri });
    const page = await (await fetch(`${base}/authorize?${qs}`)).text();
    check(`consent page shows ${host} and the escaped client name`, showsClient(page, host), page.slice(-900));
    const txn = /name="txn" value="([^"]+)"/.exec(page)?.[1] ?? "";
    const post = (password) =>
      fetch(`${base}/consent`, { method: "POST", body: new URLSearchParams({ txn, password }), redirect: "manual" });
    const retry = await post("wrong");
    const retryPage = await retry.text();
    check(`consent page still shows ${host} after a wrong password`, retry.status === 401 && showsClient(retryPage, host), retryPage.slice(-900));
    const loc = (await post(SECRET)).headers.get("location") ?? "";
    check(`${uri} receives the code`, loc.startsWith(`${uri}?code=`), loc);
    return { qs, txn };
  };
  await consentFlow(BASE, redirectUri);
  for (const uri of ["http://localhost:3118/callback", "http://127.0.0.1:54321/callback", "http://[::1]:6274/oauth/callback"])
    await consentFlow(BASE, uri);

  const extraUri = "https://client.example/oauth/cb";
  wideSrv = spawnServer(WIDE_PORT, ` https://first.example/cb, ${extraUri},`);
  await listening(wideSrv);
  const extra = await consentFlow(WIDE, extraUri);
  check("ALLOWED_REDIRECT_URIS keeps the claude.ai callback", (await register(WIDE, [redirectUri])).status === 201);
  check("ALLOWED_REDIRECT_URIS allows nothing else", (await register(WIDE, ["https://other.example/cb"])).status === 400);

  // Validly signed artifacts from the wider list, replayed on the strict server.
  r = await fetch(`${BASE}/authorize?${extra.qs}`, { redirect: "manual" });
  check("authorize refuses an old client_id outside the allowlist", r.status === 400 && /not allowed/.test(await r.text()), String(r.status));
  // An OAuth error must not be redirected there either.
  extra.qs.set("response_type", "token");
  r = await fetch(`${BASE}/authorize?${extra.qs}`, { redirect: "manual" });
  check("authorize sends no error redirect outside the allowlist", r.status === 400, String(r.status));
  r = await form("/consent", { txn: extra.txn, password: SECRET });
  check("consent issues no code outside the allowlist", r.status === 400 && !r.headers.get("location"), String(r.status));

  wideSrv.kill("SIGTERM");
  await new Promise((res) => wideSrv.on("exit", res));
  for (const bad of ["http://client.example/cb", "client.example/cb", "https://*.example/cb", "https://user@client.example/cb", `${extraUri},nope`]) {
    wideSrv = spawnServer(WIDE_PORT, bad);
    const exited = new Promise((res) => wideSrv.on("exit", res));
    const started = await listening(wideSrv).then(() => true, () => false);
    if (started) wideSrv.kill("SIGTERM");
    check(`startup refuses ALLOWED_REDIRECT_URIS=${bad}`, (await exited) === 1 && !started);
  }

  r = await mcp(null, tok2.access_token, "GET");
  check("GET /mcp → 405 (stateless)", r.status === 405);

  r = await fetch(`${BASE}/healthz`);
  check("healthz unauthenticated", r.status === 200 && (await r.text()) === "ok");
} finally {
  srv.kill("SIGTERM");
  wideSrv?.kill("SIGTERM");
}

console.log(failures === 0 ? "\nALL PASS" : `\n${failures} FAILURE(S)`);
process.exit(failures === 0 ? 0 : 1);
