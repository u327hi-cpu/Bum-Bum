const SESSION_COOKIE = "bum_bum_session";
const CUSTOMER_SESSION_SECONDS = 60 * 60 * 24 * 7;
const ADMIN_SESSION_SECONDS = 60 * 60 * 2;
const PASSWORD_ITERATIONS = 120000;
const SIZES = ["Klein", "Mittel", "Groß"];
const encoder = new TextEncoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...headers,
    },
  });
}

function fail(message, status = 400) {
  return json({ error: message }, status);
}

function cookieOptions(maxAge) {
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

function sessionCookie(token, maxAge) {
  return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

function getCookie(request, name) {
  const cookies = request.headers.get("cookie") || "";
  for (const part of cookies.split(";")) {
    const [key, ...value] = part.trim().split("=");
    if (key === name) return value.join("=");
  }
  return "";
}

function bytesToHex(bytes) {
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(value) {
  if (!/^(?:[0-9a-f]{2})+$/i.test(value)) throw new Error("Invalid hash");
  return Uint8Array.from(value.match(/.{2}/g), (byte) => parseInt(byte, 16));
}

async function sha256(value) {
  return bytesToHex(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
}

async function passwordHash(password, saltHex) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: hexToBytes(saltHex), iterations: PASSWORD_ITERATIONS, hash: "SHA-256" },
    key,
    256,
  );
  return bytesToHex(bits);
}

function constantTimeEqual(left, right) {
  const a = encoder.encode(left);
  const b = encoder.encode(right);
  let difference = a.length ^ b.length;
  for (let index = 0; index < Math.max(a.length, b.length); index += 1) {
    difference |= (a[index] || 0) ^ (b[index] || 0);
  }
  return difference === 0;
}

async function readJson(request) {
  const length = Number(request.headers.get("content-length") || 0);
  if (length > 16_384) return null;
  const text = await request.text();
  if (text.length > 16_384) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function validUsername(value) {
  return typeof value === "string" && /^[\p{L}\p{N}_. -]{2,40}$/u.test(value.trim());
}

function validPassword(value) {
  return typeof value === "string" && value.length >= 12 && value.length <= 256;
}

function safeUser(user) {
  return { id: user.id, username: user.username, premium: Boolean(user.premium) };
}

async function currentSession(request, env) {
  const token = getCookie(request, SESSION_COOKIE);
  if (!token || token.length > 200) return null;
  const tokenHash = await sha256(token);
  const session = await env.DB.prepare(
    "SELECT role, user_id, username, expires_at FROM sessions WHERE token_hash = ? AND expires_at > ?",
  ).bind(tokenHash, Math.floor(Date.now() / 1000)).first();
  return session || null;
}

async function requireSession(request, env, role) {
  const session = await currentSession(request, env);
  if (!session) return { error: fail("Bitte melde dich erneut an.", 401) };
  if (role && session.role !== role) return { error: fail("Keine Berechtigung.", 403) };
  return { session };
}

async function createSession(env, role, userId, username, maxAge) {
  const token = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
  const tokenHash = await sha256(token);
  const expiry = Math.floor(Date.now() / 1000) + maxAge;
  await env.DB.prepare(
    "INSERT INTO sessions (token_hash, role, user_id, username, expires_at) VALUES (?, ?, ?, ?, ?)",
  ).bind(tokenHash, role, userId, username, expiry).run();
  await env.DB.prepare("DELETE FROM sessions WHERE expires_at <= ?")
    .bind(Math.floor(Date.now() / 1000)).run();
  return token;
}

function adminName(env) {
  return (env.ADMIN_NAME || "").trim();
}

async function login(request, env, adminOnly = false) {
  const body = await readJson(request);
  if (!body || !validUsername(body.username) || typeof body.password !== "string") {
    return fail("Name oder Passwort stimmt nicht.", 401);
  }
  const username = body.username.trim();
  const configuredAdmin = adminName(env);
  const isAdmin = configuredAdmin && username.toLowerCase() === configuredAdmin.toLowerCase();
  if (adminOnly && !isAdmin) return fail("Name oder Passwort stimmt nicht.", 401);
  if (isAdmin) {
    if (!adminOnly) return fail("Bitte melde dich über die Entwickler-Version an.", 403);
    if (!env.ADMIN_PASSWORD || env.ADMIN_PASSWORD.length < 16) {
      return fail("Der Entwicklerzugang ist noch nicht sicher eingerichtet.", 503);
    }
    if (!constantTimeEqual(body.password, env.ADMIN_PASSWORD)) {
      return fail("Name oder Passwort stimmt nicht.", 401);
    }
    const token = await createSession(env, "admin", null, configuredAdmin, ADMIN_SESSION_SECONDS);
    return json(
      { user: { username: configuredAdmin, admin: true } },
      200,
      { "set-cookie": sessionCookie(token, ADMIN_SESSION_SECONDS) },
    );
  }
  if (adminOnly) return fail("Name oder Passwort stimmt nicht.", 401);

  const user = await env.DB.prepare(
    "SELECT id, username, password_salt, password_hash, premium FROM users WHERE username = ? COLLATE NOCASE",
  ).bind(username).first();
  if (!user || !validPassword(body.password)) return fail("Name oder Passwort stimmt nicht.", 401);
  const candidate = await passwordHash(body.password, user.password_salt);
  if (!constantTimeEqual(candidate, user.password_hash)) return fail("Name oder Passwort stimmt nicht.", 401);

  const token = await createSession(env, "customer", user.id, user.username, CUSTOMER_SESSION_SECONDS);
  return json(
    { user: safeUser(user), admin: false },
    200,
    { "set-cookie": sessionCookie(token, CUSTOMER_SESSION_SECONDS) },
  );
}

async function signup(request, env) {
  const body = await readJson(request);
  if (!body || !validUsername(body.username) || !validPassword(body.password)) {
    return fail("Name (2–40 Zeichen) und ein Passwort mit mindestens 12 Zeichen sind erforderlich.");
  }
  const username = body.username.trim();
  if (adminName(env) && username.toLowerCase() === adminName(env).toLowerCase()) {
    return fail("Dieser Name ist bereits vergeben.");
  }
  const salt = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
  const hash = await passwordHash(body.password, salt);
  try {
    const result = await env.DB.prepare(
      "INSERT INTO users (username, password_salt, password_hash) VALUES (?, ?, ?)",
    ).bind(username, salt, hash).run();
    const token = await createSession(env, "customer", result.meta.last_row_id, username, CUSTOMER_SESSION_SECONDS);
    return json(
      { user: { username, premium: false }, admin: false },
      201,
      { "set-cookie": sessionCookie(token, CUSTOMER_SESSION_SECONDS) },
    );
  } catch (error) {
    if (String(error).includes("UNIQUE")) return fail("Den Namen gibt es schon.", 409);
    throw error;
  }
}

function validTime(value) {
  return typeof value === "string" && /^([01]\d|2[0-3]):[0-5]\d$/.test(value);
}

function validateSettings(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  if (!Array.isArray(value.waren) || value.waren.length < 1 || value.waren.length > 50) return false;
  if (value.waren.some((item) =>
    !item || typeof item.name !== "string" || !item.name.trim() || item.name.length > 100 ||
    !Number.isFinite(item.price) || item.price < 0 || item.price > 10000)) return false;
  if (![value.r1, value.r2].every((n) => Number.isFinite(n) && n >= 0 && n <= 100)) return false;
  if (!Number.isFinite(value.step) || value.step < 0 || value.step > 10000) return false;
  if (!Array.isArray(value.tage) || value.tage.some((day) => !Number.isInteger(day) || day < 0 || day > 6)) return false;
  if (!validTime(value.von) || !validTime(value.bis) || value.von >= value.bis) return false;
  if (!["auto", "auf", "zu"].includes(value.modus)) return false;
  return typeof value.ort === "string" && value.ort.length <= 250;
}

async function api(request, env) {
  if (!env.DB || !env.ASSETS) return fail("Die Anwendung ist noch nicht vollständig eingerichtet.", 503);
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method;

  if (method !== "GET" && request.headers.get("origin") !== url.origin) {
    return fail("Ungültige Anfrage.", 403);
  }

  if (path === "/api/settings" && method === "GET") {
    const row = await env.DB.prepare("SELECT value FROM settings WHERE id = 1").first();
    return row ? json(JSON.parse(row.value)) : fail("Einstellungen fehlen.", 500);
  }

  if (path === "/api/signup" && method === "POST") return signup(request, env);
  if (path === "/api/login" && method === "POST") return login(request, env);
  if (path === "/api/admin-login" && method === "POST") return login(request, env, true);

  if (path === "/api/logout" && method === "POST") {
    const token = getCookie(request, SESSION_COOKIE);
    if (token) {
      await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(token)).run();
    }
    return json({ ok: true }, 200, { "set-cookie": cookieOptions(0) });
  }

  if (path === "/api/me" && method === "GET") {
    const session = await currentSession(request, env);
    if (!session) return json({ user: null, admin: false });
    if (session.role === "admin") {
      return json({ user: { username: session.username, admin: true }, admin: true });
    }
    const user = await env.DB.prepare("SELECT id, username, premium FROM users WHERE id = ?")
      .bind(session.user_id).first();
    return user
      ? json({ user: safeUser(user), admin: false })
      : json({ user: null, admin: false }, 401, { "set-cookie": cookieOptions(0) });
  }

  if (path === "/api/orders" && method === "POST") {
    const auth = await requireSession(request, env, "customer");
    if (auth.error) return auth.error;
    const body = await readJson(request);
    if (!body || !Number.isInteger(body.product) || !Number.isInteger(body.size) ||
        body.size < 0 || body.size > 2 || typeof body.address !== "string" ||
        body.address.trim().length < 6 || body.address.length > 250 || !/\d/.test(body.address)) {
      return fail("Bitte prüfe Produkt, Größe und Lieferadresse mit Hausnummer.");
    }
    const row = await env.DB.prepare("SELECT value FROM settings WHERE id = 1").first();
    if (!row) return fail("Einstellungen fehlen.", 500);
    const settings = JSON.parse(row.value);
    const product = settings.waren[body.product];
    if (!product) return fail("Dieses Produkt gibt es nicht mehr.", 400);
    const user = await env.DB.prepare("SELECT premium FROM users WHERE id = ?")
      .bind(auth.session.user_id).first();
    if (!user) return fail("Bitte melde dich erneut an.", 401);
    const discount = user.premium ? settings.r2 : settings.r1;
    const priceCents = Math.round((product.price + body.size * settings.step) * (1 - discount / 100) * 100);
    const id = crypto.randomUUID();
    await env.DB.prepare(
      "INSERT INTO orders (id, user_id, item, size, price_cents, address) VALUES (?, ?, ?, ?, ?, ?)",
    ).bind(id, auth.session.user_id, product.name, SIZES[body.size], priceCents, body.address.trim()).run();
    return json({ ok: true, price: priceCents / 100 }, 201);
  }

  const auth = await requireSession(request, env, "admin");
  if (auth.error) return auth.error;

  if (path === "/api/settings" && method === "PUT") {
    const body = await readJson(request);
    if (!validateSettings(body)) return fail("Einstellungen sind ungültig.");
    await env.DB.prepare("UPDATE settings SET value = ? WHERE id = 1")
      .bind(JSON.stringify(body)).run();
    return json({ ok: true });
  }

  if (path === "/api/customers" && method === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT id, username, premium FROM users ORDER BY username COLLATE NOCASE",
    ).all();
    return json(results.map(safeUser));
  }

  const premiumMatch = path.match(/^\/api\/customers\/(\d+)\/premium$/);
  if (premiumMatch && method === "PATCH") {
    const body = await readJson(request);
    if (!body || typeof body.premium !== "boolean") return fail("Ungültiger Premium-Status.");
    const result = await env.DB.prepare("UPDATE users SET premium = ? WHERE id = ?")
      .bind(body.premium ? 1 : 0, Number(premiumMatch[1])).run();
    if (!result.meta.changes) return fail("Kunde nicht gefunden.", 404);
    return json({ ok: true });
  }

  if (path === "/api/orders" && method === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT orders.id, users.username AS kunde, orders.item, orders.size, orders.price_cents, " +
      "orders.address, orders.status, orders.created_at FROM orders " +
      "JOIN users ON users.id = orders.user_id ORDER BY orders.created_at DESC LIMIT 200",
    ).all();
    return json(results.map((order) => ({ ...order, price: order.price_cents / 100 })));
  }

  const orderMatch = path.match(/^\/api\/orders\/([0-9a-f-]+)\/complete$/i);
  if (orderMatch && method === "PATCH") {
    const result = await env.DB.prepare("UPDATE orders SET status = 'complete' WHERE id = ?")
      .bind(orderMatch[1]).run();
    if (!result.meta.changes) return fail("Bestellung nicht gefunden.", 404);
    return json({ ok: true });
  }

  return fail("Nicht gefunden.", 404);
}

export default {
  async fetch(request, env) {
    try {
      if (new URL(request.url).pathname.startsWith("/api/")) return await api(request, env);
      const response = await env.ASSETS.fetch(request);
      const headers = new Headers(response.headers);
      headers.set("x-content-type-options", "nosniff");
      headers.set("referrer-policy", "strict-origin-when-cross-origin");
      headers.set("x-frame-options", "DENY");
      headers.set("permissions-policy", "camera=(), microphone=(), geolocation=()");
      headers.set(
        "content-security-policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
        "img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
      );
      return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
    } catch (error) {
      console.error("Request failed", error);
      return fail("Interner Fehler.", 500);
    }
  },
};
