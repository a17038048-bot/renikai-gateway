// Cloudflare Pages Reverse Proxy Function for RenikAI Gateway
// Routes API & Admin traffic cleanly through your Cloudflare Pages / custom domain
// (no `-gateway.onrender.com` visible in client Base URLs).

const API_PREFIXES = ['/v1', '/auth', '/admin', '/ui', '/health', '/updates'];

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const path = url.pathname;

  const isGatewayPath = API_PREFIXES.some(
    (prefix) => path === prefix || path.startsWith(prefix + '/')
  );
  if (!isGatewayPath) {
    return env.ASSETS.fetch(request);
  }

  const upstreamOrigin = (env.GATEWAY_ORIGIN || 'https://renikai-gateway.onrender.com').replace(/\/+$/, '');
  const targetUrl = upstreamOrigin + path + url.search;

  const headers = new Headers(request.headers);
  headers.set('x-forwarded-host', url.host);
  headers.set('x-forwarded-proto', url.protocol.replace(':', ''));
  headers.delete('host');

  const init = {
    method: request.method,
    headers,
    redirect: 'manual',
  };
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    init.body = request.body;
  }

  return fetch(targetUrl, init);
}
