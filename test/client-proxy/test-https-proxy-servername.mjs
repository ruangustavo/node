// This tests that an agent configured with proxyEnv sends the proxy's host name
// as SNI when it connects to an https:// proxy, and sends no SNI when the proxy
// is an IP address.

import * as common from '../common/index.mjs';
import fixtures from '../common/fixtures.js';
import assert from 'node:assert';
import http from 'node:http';
import { once } from 'node:events';

if (!common.hasCrypto)
  common.skip('missing crypto');

// https and tls must be dynamically imported so that builds without crypto
// support can skip it.
const { default: https } = await import('node:https');
const { default: tls } = await import('node:tls');

const cert = fixtures.readKey('agent9-cert.pem');
const key = fixtures.readKey('agent9-key.pem');
let servernames = [];
const proxy = tls.createServer({
  cert,
  key,
  SNICallback(servername, callback) {
    servernames.push(servername);
    callback(null, tls.createSecureContext({ cert, key }));
  },
});
proxy.listen(0);
await once(proxy, 'listening');
const { port } = proxy.address();

// The proxy's certificate is not trusted, so the request always fails after the
// ClientHello, which is where the SNI is sent.
async function servernamesSentBy(mod, protocol, proxyEnv) {
  servernames = [];
  const agent = new mod.Agent({ proxyEnv });
  const req = mod.get(`${protocol}//example.com/`, { agent });
  await once(req, 'error');
  return servernames;
}

assert.deepStrictEqual(
  await servernamesSentBy(https, 'https:', { HTTPS_PROXY: `https://localhost:${port}` }),
  ['localhost'],
);
assert.deepStrictEqual(
  await servernamesSentBy(http, 'http:', { HTTP_PROXY: `https://localhost:${port}` }),
  ['localhost'],
);
assert.deepStrictEqual(
  await servernamesSentBy(https, 'https:', { HTTPS_PROXY: `https://127.0.0.1:${port}` }),
  [],
);

proxy.close();
