require('dotenv').config();
const express = require('express');
const crypto  = require('crypto');
const fs      = require('fs');
const path    = require('path');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const {
  SHOPIFY_API_KEY,
  SHOPIFY_API_SECRET,
  APP_URL,
  PORT = 3000,
} = process.env;

const STORE       = 'chocohugsuk.myshopify.com';
const API_VERSION = '2024-10';
const TOKEN_FILE  = path.join(__dirname, '.shopify-token');

// ── Token storage ─────────────────────────────────────────────────────────────
// Checks env var first (set this after first install), falls back to file.

function saveToken(token) {
  try { fs.writeFileSync(TOKEN_FILE, token, 'utf8'); } catch { /* read-only fs (Vercel) — use env var */ }
}

function loadToken() {
  if (process.env.SHOPIFY_ACCESS_TOKEN) return process.env.SHOPIFY_ACCESS_TOKEN;
  try { return fs.readFileSync(TOKEN_FILE, 'utf8').trim(); } catch { return null; }
}

// ── OAuth: Step 1 — redirect to Shopify consent page ─────────────────────────

app.get('/auth', (req, res) => {
  const nonce       = crypto.randomBytes(16).toString('hex');
  const redirectUri = `${APP_URL}/auth/callback`;
  const authUrl     = `https://${STORE}/admin/oauth/authorize`
    + `?client_id=${SHOPIFY_API_KEY}`
    + `&scope=read_orders`
    + `&redirect_uri=${encodeURIComponent(redirectUri)}`
    + `&state=${nonce}`;
  res.redirect(authUrl);
});

// ── OAuth: Step 2 — exchange code for permanent access token ──────────────────

app.get('/auth/callback', async (req, res) => {
  try {
    const { code, shop, hmac, state, ...rest } = req.query;

    // Verify Shopify signature
    const message      = Object.entries(rest).sort(([a],[b]) => a.localeCompare(b)).map(([k,v]) => `${k}=${v}`).join('&');
    const expectedHmac = crypto.createHmac('sha256', SHOPIFY_API_SECRET).update(message).digest('hex');
    if (expectedHmac !== hmac) return res.status(403).send('Invalid signature.');

    // Exchange code → access token
    const tokenRes = await fetch(`https://${shop}/admin/oauth/access_token`, {
      method  : 'POST',
      headers : { 'Content-Type': 'application/json' },
      body    : JSON.stringify({ client_id: SHOPIFY_API_KEY, client_secret: SHOPIFY_API_SECRET, code }),
    });
    const { access_token, error } = await tokenRes.json();
    if (!access_token) throw new Error(error || 'No token returned');

    saveToken(access_token);
    console.log(`\n✅ Installed! SHOPIFY_ACCESS_TOKEN=${access_token}\n`);

    const host = Buffer.from(`${shop}/admin`).toString('base64url');

    // If token already in env (re-install), go straight to app
    if (process.env.SHOPIFY_ACCESS_TOKEN) {
      return res.redirect(`/?shop=${shop}&host=${host}`);
    }

    // First install on Vercel: show token so it can be saved as env var
    res.send(`<!DOCTYPE html><html><head><meta charset="UTF-8">
      <title>Almost done!</title>
      <style>
        body{font-family:Arial,sans-serif;max-width:600px;margin:60px auto;padding:20px;color:#222}
        h2{color:#008060}
        .token{background:#f4f4f4;border:1px solid #ccc;border-radius:6px;padding:14px;font-family:monospace;font-size:13px;word-break:break-all;margin:16px 0}
        .steps{background:#f0faf7;border:1px solid #b5e0d5;border-radius:8px;padding:20px;line-height:2}
        a.btn{display:inline-block;margin-top:20px;padding:10px 20px;background:#008060;color:#fff;border-radius:6px;text-decoration:none;font-weight:700}
      </style></head><body>
      <h2>✅ App installed — one more step</h2>
      <p>Copy your access token below and save it in Vercel so it persists:</p>
      <div class="token">${access_token}</div>
      <div class="steps">
        <strong>In Vercel:</strong><br>
        1. Go to your project → <strong>Settings → Environment Variables</strong><br>
        2. Add <code>SHOPIFY_ACCESS_TOKEN</code> = the token above<br>
        3. Click <strong>Redeploy</strong> (top right → Deployments → Redeploy)<br>
        4. Come back and visit <strong>/auth</strong> one more time — you're done!
      </div>
      <a class="btn" href="/?shop=${shop}&host=${host}">Open Packing Report now →</a>
    </body></html>`);

  } catch (err) {
    console.error('OAuth error:', err.message);
    res.status(500).send(`<h2>Installation failed</h2><p>${err.message}</p><a href="/auth">Try again</a>`);
  }
});

// ── Root: serve app or redirect to install ────────────────────────────────────

app.get('/', (req, res) => {
  if (!loadToken()) return res.redirect('/auth');
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ── Orders API ────────────────────────────────────────────────────────────────

const ORDER_QUERY = `
  query GetOrders($first: Int!, $after: String, $query: String) {
    orders(first: $first, after: $after, query: $query) {
      edges {
        cursor
        node {
          name
          createdAt
          note
          email
          billingAddress { firstName lastName }
          lineItems(first: 100) {
            edges {
              node {
                title
                sku
                quantity
                variantTitle
                variant { id }
                fulfillmentStatus
                customAttributes { key value }
              }
            }
          }
        }
      }
      pageInfo { hasNextPage }
    }
  }
`;

app.get('/api/orders', async (req, res) => {
  const token = loadToken();
  if (!token) return res.status(401).json({ ok: false, error: 'App not installed. Visit /auth' });

  try {
    const { status = 'unfulfilled', from, to } = req.query;
    const parts = [];
    if (status === 'unfulfilled') parts.push('fulfillment_status:unfulfilled');
    if (from) parts.push(`created_at:>='${from}'`);
    if (to)   parts.push(`created_at:<='${to}'`);

    let orders = [], cursor = null, hasNext = true;
    while (hasNext) {
      const response = await fetch(`https://${STORE}/admin/api/${API_VERSION}/graphql.json`, {
        method  : 'POST',
        headers : { 'X-Shopify-Access-Token': token, 'Content-Type': 'application/json' },
        body    : JSON.stringify({ query: ORDER_QUERY, variables: { first: 50, after: cursor, query: parts.join(' AND ') || null } }),
      });
      const json = await response.json();
      if (json.errors) throw new Error(json.errors[0].message);

      const edges = json.data.orders.edges;
      for (const { node } of edges) orders.push(node);
      hasNext = json.data.orders.pageInfo.hasNextPage;
      cursor  = edges.length ? edges[edges.length - 1].cursor : null;
    }

    res.json({ ok: true, orders });
  } catch (err) {
    res.status(500).json({ ok: false, error: err.message });
  }
});

app.listen(PORT, () => {
  console.log(`\nChocHugs Packing App running on port ${PORT}`);
  if (!loadToken()) console.log(`Install at: ${APP_URL}/auth`);
  else console.log('App ready ✅');
});
