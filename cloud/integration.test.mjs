import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, pbkdf2Sync, randomBytes } from 'node:crypto';
import { build } from 'esbuild';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';

test('Worker enforces OAuth, browser-bound consent, PKCE, scopes and an authenticated computer socket', { timeout: 90000 }, async t => {
  const { outputFiles } = await build({ entryPoints: [new URL('./index.mjs', import.meta.url).pathname.replace(/^\/([A-Z]:)/, '$1')], bundle: true, write: false, format: 'esm', platform: 'browser', target: 'es2022', external: ['cloudflare:workers'] });
  const origin = 'https://bridge.example.test';
  const password = randomBytes(24).toString('base64url');
  const secret = randomBytes(32).toString('base64url');
  const salt = randomBytes(16);
  const passwordHash = `pbkdf2-sha256$100000$${salt.toString('base64url')}$${pbkdf2Sync(password, salt, 100000, 32, 'sha256').toString('base64url')}`;
  const instance = new Miniflare(convertV4MiniflareOptions({ name: 'gateway',
    modules: [{ type: 'ESModule', path: 'index.mjs', contents: outputFiles[0].text }],
    compatibilityDate: '2026-10-28', compatibilityFlags: ['nodejs_compat', 'global_fetch_strictly_public'],
    durableObjects: { RELAY: { className: 'BridgeRelay', useSQLite: true }, AUTH: { className: 'AuthCoordinator', useSQLite: true } },
    bindings: { PUBLIC_ORIGIN: origin, BRIDGE_TOKEN: secret, OWNER_PASSWORD_HASH: passwordHash },
  }));
  t.after(() => instance.dispose());
  const request = (path, init) => instance.dispatchFetch(`${origin}${path}`, { ...init, redirect: 'manual' });

  assert.equal((await request('/healthz')).status, 503);
  assert.equal((await request('/mcp', { method: 'POST', body: '{}' })).status, 401);
  assert.equal((await request('/mcp', { method: 'POST', headers: { origin: 'https://evil.example' }, body: '{}' })).status, 403);
  assert.equal((await request('/mcp', { method: 'POST', headers: { 'mcp-protocol-version': '1900-01-01' }, body: '{}' })).status, 400);
  assert.equal((await request('/bridge', { headers: { upgrade: 'websocket' } })).status, 401);
  const metadata = await (await request('/.well-known/oauth-authorization-server')).json();
  assert.equal(metadata.issuer, origin);
  assert.ok(metadata.code_challenge_methods_supported.includes('S256'));
  const resource = await (await request('/.well-known/oauth-protected-resource/mcp')).json();
  assert.equal(resource.resource, `${origin}/mcp`);

  const badRegistration = await request('/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: 'Unsafe', redirect_uris: ['http://evil.example/callback'], token_endpoint_auth_method: 'none' }) });
  assert.equal(badRegistration.status, 400);
  const registered = await request('/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: '<img src=x onerror=alert(1)>', redirect_uris: ['https://chatgpt.com/connector/oauth/test'], token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'] }) });
  assert.equal(registered.status, 201);
  const client = await registered.json();
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const parameters = new URLSearchParams({ client_id: client.client_id, redirect_uri: 'https://chatgpt.com/connector/oauth/test', response_type: 'code', code_challenge_method: 'S256', code_challenge: challenge, scope: 'computer:read computer:write computer:execute offline_access', resource: `${origin}/mcp`, state: 'opaque-test-state' });
  const consent = await request(`/authorize?${parameters}`);
  assert.equal(consent.status, 200);
  const policies = consent.headers.get('content-security-policy').split(',').map(value => value.trim());
  const pagePolicy = policies.find(value => value.includes("default-src 'none'"));
  assert.ok(pagePolicy, 'Provider consent headers must not replace the page CSP');
  for (const directive of ["form-action 'self' https://chatgpt.com", "base-uri 'none'", "frame-ancestors 'none'", "style-src 'unsafe-inline'"]) {
    assert.ok(pagePolicy.split(';').map(value => value.trim()).includes(directive), directive);
  }
  assert.ok(policies.includes("frame-ancestors 'none'"), 'The provider CSP remains enforced alongside the page policy');
  assert.equal(consent.headers.get('x-frame-options'), 'DENY');
  assert.equal(consent.headers.get('cache-control'), 'no-store');
  const page = await consent.text();
  assert.ok(!page.includes('<img src=x'));
  assert.ok(page.includes('&#60;img src=x'));
  const handle = page.match(/name="handle" value="([^"]+)"/)?.[1];
  assert.ok(handle);
  const cookie = consent.headers.getSetCookie().map(value => value.split(';')[0]).join('; ');
  const form = new URLSearchParams({ handle, password, decision: 'approve' });
  const noCookie = await request('/authorize', { method: 'POST', headers: { origin, 'content-type': 'application/x-www-form-urlencoded' }, body: form.toString() });
  assert.equal(noCookie.status, 400);
  const authorizations = await Promise.all([0, 1].map(() => request('/authorize', { method: 'POST', headers: { origin, cookie, 'content-type': 'application/x-www-form-urlencoded' }, body: form.toString() })));
  assert.deepEqual(authorizations.map(response => response.status).sort(), [303, 400]);
  const authorization = authorizations.find(response => response.status === 303);
  assert.equal(authorization.status, 303);
  const redirect = new URL(authorization.headers.get('location'));
  assert.equal(redirect.origin, 'https://chatgpt.com');
  assert.equal(redirect.searchParams.get('state'), 'opaque-test-state');
  assert.equal(redirect.searchParams.get('iss'), origin);
  const code = redirect.searchParams.get('code');
  assert.ok(code);
  const tokenForm = { grant_type: 'authorization_code', client_id: client.client_id, code, code_verifier: verifier, redirect_uri: parameters.get('redirect_uri'), resource: `${origin}/mcp` };
  const wrongAudience = await request('/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ ...tokenForm, resource: 'https://evil.example/mcp' }).toString() });
  assert.equal(wrongAudience.status, 400);
  const wrongPkce = await request('/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ ...tokenForm, code_verifier: randomBytes(32).toString('base64url') }).toString() });
  assert.equal(wrongPkce.status, 400);
  const exchanges = await Promise.all([0, 1].map(() => request('/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(tokenForm).toString() })));
  assert.deepEqual(exchanges.map(response => response.status).sort(), [200, 400]);
  const exchange = exchanges.find(response => response.status === 200);
  assert.equal(exchange.status, 200);
  const revokedTokens = await exchange.json();
  assert.ok(revokedTokens.access_token && revokedTokens.refresh_token);
  // RFC 9700 / OAuth 2.1 §4.1.2: duplicate code exchange revokes the issued grant and its tokens.
  assert.equal((await request('/mcp', { method: 'POST', headers: { authorization: `Bearer ${revokedTokens.access_token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) })).status, 401);
  assert.equal((await request('/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'refresh_token', client_id: client.client_id, refresh_token: revokedTokens.refresh_token, resource: `${origin}/mcp` }).toString() })).status, 400);

  // Acquire a fresh single-use grant without replay to continue the integration flow.
  const freshVerifier = randomBytes(32).toString('base64url');
  const freshChallenge = createHash('sha256').update(freshVerifier).digest('base64url');
  const freshParameters = new URLSearchParams({ client_id: client.client_id, redirect_uri: 'https://chatgpt.com/connector/oauth/test', response_type: 'code', code_challenge_method: 'S256', code_challenge: freshChallenge, scope: 'computer:read computer:write computer:execute offline_access', resource: `${origin}/mcp`, state: 'opaque-test-state-2' });
  const freshConsent = await request(`/authorize?${freshParameters}`);
  assert.equal(freshConsent.status, 200);
  const freshHandle = (await freshConsent.text()).match(/name="handle" value="([^"]+)"/)?.[1];
  assert.ok(freshHandle);
  const freshCookie = freshConsent.headers.getSetCookie().map(value => value.split(';')[0]).join('; ');
  const freshAuthorization = await request('/authorize', { method: 'POST', headers: { origin, cookie: freshCookie, 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ handle: freshHandle, password, decision: 'approve' }).toString() });
  assert.equal(freshAuthorization.status, 303);
  const freshCode = new URL(freshAuthorization.headers.get('location')).searchParams.get('code');
  assert.ok(freshCode);
  const freshExchange = await request('/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'authorization_code', client_id: client.client_id, code: freshCode, code_verifier: freshVerifier, redirect_uri: freshParameters.get('redirect_uri'), resource: `${origin}/mcp` }).toString() });
  assert.equal(freshExchange.status, 200);
  const tokens = await freshExchange.json();
  assert.ok(tokens.access_token && tokens.refresh_token);
  const authHeaders = { authorization: `Bearer ${tokens.access_token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
  assert.equal((await request('/mcp', { method: 'POST', headers: authHeaders, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }) })).status, 503);
  const connection = await request('/bridge', { headers: { upgrade: 'websocket', authorization: `Bearer ${secret}` } });
  assert.equal(connection.status, 101);
  const socket = connection.webSocket;
  socket.accept();
  t.after(() => socket.close(1000));
  const heartbeat = new Promise(resolve => {
    const listen = event => { if (event.data === '{"type":"pong"}') { socket.removeEventListener('message', listen); resolve(); } };
    socket.addEventListener('message', listen);
  });
  socket.send('{"type":"ping"}');
  await heartbeat;
  const held = [];
  socket.addEventListener('message', event => {
    const message = JSON.parse(event.data);
    if (message.body?.method === 'test/hold') { held.push(message); return; }
    if (message.type === 'request' && message.stream === true && message.body?.params?.arguments?.streamDemo === true) {
      socket.send(JSON.stringify({
        type: 'stream_chunk',
        id: message.id,
        seq: 0,
        body: { jsonrpc: '2.0', method: 'notifications/loomward/chunk', params: { chunk: { text: 'hello-' } } },
      }));
      socket.send(JSON.stringify({
        type: 'stream_chunk',
        id: message.id,
        seq: 1,
        body: { jsonrpc: '2.0', method: 'notifications/loomward/chunk', params: { chunk: { text: 'world' } } },
      }));
      socket.send(JSON.stringify({
        type: 'stream_end',
        id: message.id,
        body: { jsonrpc: '2.0', id: message.body.id, result: { streamed: true } },
      }));
      return;
    }
    if (message.type === 'request') socket.send(JSON.stringify({ type: 'response', id: message.id, body: 'id' in message.body ? { jsonrpc: '2.0', id: message.body.id, result: { tools: [], echo: message.body.method } } : null }));
  });
  assert.equal((await request('/bridge', { headers: { upgrade: 'websocket', authorization: `Bearer ${secret}` } })).status, 409);
  assert.equal((await request('/healthz')).status, 200);
  const rpc = await request('/mcp', { method: 'POST', headers: authHeaders, body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' }) });
  assert.equal(rpc.status, 200);
  assert.equal((await rpc.json()).result.echo, 'tools/list');
  const notification = await request('/mcp', { method: 'POST', headers: authHeaders, body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) });
  assert.equal(notification.status, 202);
  assert.equal(await notification.text(), '');
  const burst = Array.from({ length: 20 }, (_, id) => request('/mcp', { method: 'POST', headers: authHeaders, body: JSON.stringify({ jsonrpc: '2.0', id: `burst-${id}`, method: 'test/hold' }) }));
  const deadline = Date.now() + 5000;
  while (held.length < 16 && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(held.length, 16);
  // Let the remaining calls finish admission before releasing the occupied slots.
  await new Promise(resolve => setTimeout(resolve, 50));
  for (const item of held) socket.send(JSON.stringify({ type: 'response', id: item.id, body: { jsonrpc: '2.0', id: item.body.id, result: {} } }));
  const burstResults = await Promise.all(burst);
  assert.equal(burstResults.filter(response => response.status === 200).length, 16);
  assert.equal(burstResults.filter(response => response.status === 429).length, 4);
  const refresh = await request('/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'refresh_token', client_id: client.client_id, refresh_token: tokens.refresh_token, resource: `${origin}/mcp` }).toString() });
  assert.equal(refresh.status, 200);
  const refreshed = await refresh.json();
  assert.ok(refreshed.access_token && refreshed.refresh_token);
  assert.notEqual(refreshed.access_token, tokens.access_token);
  parameters.set('scope', 'computer:read');
  const readonlyConsent = await request(`/authorize?${parameters}`);
  const readonlyPage = await readonlyConsent.text();
  const readonlyHandle = readonlyPage.match(/name="handle" value="([^"]+)"/)?.[1];
  const readonlyCookie = readonlyConsent.headers.getSetCookie().map(value => value.split(';')[0]).join('; ');
  const readonlyAuthorization = await request('/authorize', { method: 'POST', headers: { origin, cookie: readonlyCookie, 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ handle: readonlyHandle, password, decision: 'approve' }).toString() });
  assert.equal(readonlyAuthorization.status, 303);
  const readonlyCode = new URL(readonlyAuthorization.headers.get('location')).searchParams.get('code');
  const readonlyExchange = await request('/oauth/token', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ ...tokenForm, code: readonlyCode }).toString() });
  assert.equal(readonlyExchange.status, 200);
  const readonlyTokens = await readonlyExchange.json();
  assert.equal(readonlyTokens.refresh_token, undefined);
  const readonlyHeaders = { ...authHeaders, authorization: `Bearer ${readonlyTokens.access_token}` };
  assert.equal((await request('/mcp', { method: 'POST', headers: readonlyHeaders, body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/list' }) })).status, 200);
  assert.equal((await request('/mcp', { method: 'POST', headers: readonlyHeaders, body: JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'write_file', arguments: {} } }) })).status, 403);
  assert.equal((await request('/mcp', { method: 'POST', headers: readonlyHeaders, body: JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'exec_command', arguments: {} } }) })).status, 403);

  // Native Streamable SSE (Accept: text/event-stream) delivers sequential chunks and degraded single-response fallback.
  const sseRes = await request('/mcp', {
    method: 'POST',
    headers: { ...readonlyHeaders, accept: 'text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'computer_context', arguments: { streamDemo: true } } }),
  });
  assert.equal(sseRes.status, 200);
  assert.match(sseRes.headers.get('content-type') || '', /^text\/event-stream/);
  const sseBody = await sseRes.text();
  const ssePayloads = sseBody
    .split('\n\n')
    .filter(Boolean)
    .map(frame => JSON.parse(frame.replace(/^event: message\ndata: /, '')));
  assert.equal(ssePayloads.length, 3);
  assert.equal(ssePayloads[0].params.chunk.text, 'hello-');
  assert.equal(ssePayloads[1].params.chunk.text, 'world');
  assert.equal(ssePayloads[2].id, 6);
  assert.equal(ssePayloads[2].result.streamed, true);

  const fallbackSseRes = await request('/mcp', {
    method: 'POST',
    headers: { ...readonlyHeaders, accept: 'text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'computer_context', arguments: {} } }),
  });
  assert.equal(fallbackSseRes.status, 200);
  const fallbackPayloads = (await fallbackSseRes.text())
    .split('\n\n')
    .filter(Boolean)
    .map(frame => JSON.parse(frame.replace(/^event: message\ndata: /, '')));
  assert.equal(fallbackPayloads.length, 1);
  assert.equal(fallbackPayloads[0].id, 7);
  assert.equal(fallbackPayloads[0].result.echo, 'tools/call');

  // Security & HTTP boundary regression checks:
  assert.equal((await instance.dispatchFetch(`http://bridge.example.test/healthz`, { redirect: 'manual' })).status, 400);
  const plainPkce = await request(`/authorize?${new URLSearchParams({ client_id: client.client_id, redirect_uri: 'https://chatgpt.com/connector/oauth/test', response_type: 'code', code_challenge_method: 'plain', code_challenge: verifier, state: 'x' })}`);
  assert.equal(plainPkce.status, 302);
  assert.equal(new URL(plainPkce.headers.get('location')).searchParams.get('error'), 'invalid_request');
  assert.equal((await request(`/authorize?${new URLSearchParams({ client_id: client.client_id, redirect_uri: 'https://chatgpt.com/connector/oauth/test', response_type: 'code', code_challenge_method: 'S256', code_challenge: challenge, scope: 'computer:read bogus:scope', state: 'x' })}`)).status, 400);
  assert.equal((await request('/authorize', { method: 'POST', headers: { origin: 'https://chatgpt.com', 'content-type': 'application/x-www-form-urlencoded' }, body: 'handle=x&decision=approve&password=y' })).status, 403);
  assert.equal((await request('/authorize', { method: 'POST', headers: { origin: 'null', 'content-type': 'application/x-www-form-urlencoded' }, body: 'handle=x&decision=approve&password=y' })).status, 403);
  assert.equal((await request('/authorize', { method: 'POST', headers: { origin, 'content-type': 'application/json' }, body: '{}' })).status, 415);
  assert.equal((await request('/mcp/extra', { method: 'POST', body: '{}' })).status, 404);
  const htmlCors = await request('/', { headers: { origin: 'https://chatgpt.com' } });
  assert.equal(htmlCors.headers.get('access-control-allow-origin'), null);
  assert.ok(htmlCors.headers.get('content-security-policy').split(';').map(value => value.trim()).includes("form-action 'self'"));
  const apiCors = await request('/mcp', { method: 'POST', headers: { origin: 'https://chatgpt.com' }, body: '{}' });
  assert.equal(apiCors.headers.get('access-control-allow-origin'), 'https://chatgpt.com');
  assert.ok(apiCors.headers.get('access-control-expose-headers')?.includes('Retry-After'));
  const geminiCors = await request('/mcp', { method: 'POST', headers: { origin: 'https://gemini.google.com' }, body: '{}' });
  assert.equal(geminiCors.headers.get('access-control-allow-origin'), 'https://gemini.google.com');

  // IPv6 loopback and Gemini OAuth callback form-action scoping:
  const ipv6Reg = await request('/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: 'IPv6 Loopback Client', redirect_uris: ['http://[::1]:4321/callback', 'https://oauth-redirect.googleusercontent.com/r/test'], token_endpoint_auth_method: 'none', grant_types: ['authorization_code'], response_types: ['code'] }) });
  assert.equal(ipv6Reg.status, 201);
  const ipv6Client = await ipv6Reg.json();
  const ipv6Consent = await request(`/authorize?${new URLSearchParams({ client_id: ipv6Client.client_id, redirect_uri: 'http://[::1]:4321/callback', response_type: 'code', code_challenge_method: 'S256', code_challenge: challenge, scope: 'computer:read', resource: `${origin}/mcp`, state: 'ipv6-state' })}`);
  assert.equal(ipv6Consent.status, 200);
  const ipv6PagePolicy = ipv6Consent.headers.get('content-security-policy').split(',').map(v => v.trim()).find(v => v.includes("default-src 'none'"));
  assert.ok(ipv6PagePolicy.split(';').map(v => v.trim()).includes("form-action 'self' http://[::1]:4321"));
  const ipv6Handle = (await ipv6Consent.text()).match(/name="handle" value="([^"]+)"/)?.[1];
  const ipv6Cookie = ipv6Consent.headers.getSetCookie().map(v => v.split(';')[0]).join('; ');
  const ipv6Auth = await request('/authorize', { method: 'POST', headers: { origin, cookie: ipv6Cookie, 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ handle: ipv6Handle, password, decision: 'approve' }).toString() });
  assert.equal(ipv6Auth.status, 303);
  assert.equal(new URL(ipv6Auth.headers.get('location')).origin, 'http://[::1]:4321');

  const geminiConsent = await request(`/authorize?${new URLSearchParams({ client_id: ipv6Client.client_id, redirect_uri: 'https://oauth-redirect.googleusercontent.com/r/test', response_type: 'code', code_challenge_method: 'S256', code_challenge: challenge, scope: 'computer:read', resource: `${origin}/mcp`, state: 'gemini-state' })}`);
  assert.equal(geminiConsent.status, 200);
  const geminiPagePolicy = geminiConsent.headers.get('content-security-policy').split(',').map(v => v.trim()).find(v => v.includes("default-src 'none'"));
  assert.ok(geminiPagePolicy.split(';').map(v => v.trim()).includes("form-action 'self' https://oauth-redirect.googleusercontent.com https://gemini.google.com"));
});
