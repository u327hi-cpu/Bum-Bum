import assert from "node:assert/strict";
import test from "node:test";
import worker from "../src/worker.js";

class TestDatabase {
  settings = {
    waren: [{ name: "Chips", price: 2 }],
    r1: 10,
    r2: 20,
    step: 0.5,
    tage: [1, 2, 3, 4, 5],
    von: "16:00",
    bis: "18:00",
    modus: "auto",
    ort: "",
  };
  sessions = new Map();

  prepare(query) {
    let values = [];
    const statement = {
      bind: (...bound) => {
        values = bound;
        return statement;
      },
      first: async () => {
        if (query.includes("FROM settings")) return { value: JSON.stringify(this.settings) };
        if (query.includes("FROM sessions")) {
          const session = this.sessions.get(values[0]);
          return session?.expires_at > values[1] ? session : null;
        }
        throw new Error(`Unexpected first query: ${query}`);
      },
      run: async () => {
        if (query.startsWith("INSERT INTO sessions")) {
          this.sessions.set(values[0], {
            role: values[1],
            user_id: values[2],
            username: values[3],
            expires_at: values[4],
          });
          return { meta: { changes: 1 } };
        }
        if (query.startsWith("DELETE FROM sessions")) {
          for (const [hash, session] of this.sessions) {
            if (session.expires_at <= values[0] || hash === values[0]) this.sessions.delete(hash);
          }
          return { meta: { changes: 1 } };
        }
        if (query.startsWith("UPDATE settings")) {
          this.settings = JSON.parse(values[0]);
          return { meta: { changes: 1 } };
        }
        throw new Error(`Unexpected run query: ${query}`);
      },
    };
    return statement;
  }
}

function request(path, method, body, cookie) {
  const headers = { origin: "https://bum-bum.example" };
  if (body !== undefined) headers["content-type"] = "application/json";
  if (cookie) headers.cookie = cookie;
  return new Request(`https://bum-bum.example${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

test("admin secret gates settings and the server session authorizes updates", async () => {
  const env = {
    DB: new TestDatabase(),
    ASSETS: { fetch: async () => new Response("static") },
    ADMIN_NAME: "Dzenan",
    ADMIN_PASSWORD: "a-secure-test-password-123",
  };

  const denied = await worker.fetch(request("/api/settings", "PUT", env.DB.settings), env);
  assert.equal(denied.status, 401);

  const wrongLogin = await worker.fetch(
    request("/api/admin-login", "POST", { username: "Dzenan", password: "wrong-password" }),
    env,
  );
  assert.equal(wrongLogin.status, 401);

  const customerLogin = await worker.fetch(
    request("/api/login", "POST", { username: "Dzenan", password: env.ADMIN_PASSWORD }),
    env,
  );
  assert.equal(customerLogin.status, 403);

  const login = await worker.fetch(
    request("/api/admin-login", "POST", { username: "Dzenan", password: env.ADMIN_PASSWORD }),
    env,
  );
  assert.equal(login.status, 200);
  const setCookie = login.headers.get("set-cookie");
  assert.match(setCookie, /HttpOnly/);
  assert.match(setCookie, /Secure/);
  assert.match(setCookie, /SameSite=Strict/);

  const update = { ...env.DB.settings, ort: "Hauptstraße 1, Berlin" };
  const saved = await worker.fetch(
    request("/api/settings", "PUT", update, setCookie.split(";")[0]),
    env,
  );
  assert.equal(saved.status, 200);

  const result = await worker.fetch(request("/api/settings", "GET"), env);
  assert.equal(result.status, 200);
  assert.equal((await result.json()).ort, update.ort);
});

test("developer login refuses an unset or weak Cloudflare secret", async () => {
  const env = {
    DB: new TestDatabase(),
    ASSETS: { fetch: async () => new Response("static") },
    ADMIN_NAME: "Dzenan",
  };
  for (const password of [undefined, "short"]) {
    env.ADMIN_PASSWORD = password;
    const response = await worker.fetch(
      request("/api/admin-login", "POST", { username: "Dzenan", password: password || "some-password" }),
      env,
    );
    assert.equal(response.status, 503);
  }
});
