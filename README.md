# Bum Bum

Mobile-first shop and delivery page in German. The HTML is served by a Cloudflare Worker; customer accounts, settings, orders and premium status are stored in Cloudflare D1. The developer password is a Cloudflare secret and is never included in the public source.

## Set up Cloudflare

You need a Cloudflare account with Workers and D1 enabled, Node.js/npm, and Wrangler. Run these commands from the repository root:

1. Install Wrangler or run it through `npx`:

   ```sh
   npm install --save-dev wrangler
   npx wrangler login
   ```

2. Create the database:

   ```sh
   npx wrangler d1 create bum-bum
   ```

   Copy the returned database ID into `wrangler.toml`, replacing `REPLACE_WITH_D1_DATABASE_ID`.

3. Create the tables and default shop settings:

   ```sh
   npx wrangler d1 execute bum-bum --remote --file=./schema.sql
   ```

4. Configure the developer password as a Cloudflare secret. Wrangler prompts for its value; use a new password of at least 16 characters, not a password already published in source:

   ```sh
   npx wrangler secret put ADMIN_PASSWORD
   ```

   `ADMIN_NAME` is configured in `wrangler.toml` (default: `Dzenan`). Set the secret before publishing the Worker.

5. Deploy:

   ```sh
   npx wrangler deploy
   ```

The deployed `workers.dev` URL serves the app and its API from the same origin. Do not publish the site separately as a static GitHub Pages site: GitHub Pages cannot run the Worker or protect the developer password. Keep the Cloudflare secret private and enable Cloudflare rate limiting for `/api/login`, `/api/admin-login`, and `/api/signup` in production.

## Security notes

- Admin-only settings, customer lists, premium changes and order management are checked by the Worker on every request.
- Customer passwords are salted and hashed with PBKDF2 before storage. Login sessions use random, server-validated tokens in `HttpOnly`, `Secure`, `SameSite=Strict` cookies.
- Product prices and discounts are recalculated on the server when an order is submitted; browser-supplied prices are not trusted.
- Configure and rotate secrets in Cloudflare, never in `index.html`, `wrangler.toml`, or GitHub.
