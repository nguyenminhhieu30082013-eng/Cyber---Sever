# Cyber - Sever

Cloudflare Worker + D1 admin service for the CYBER key system.

## Included
- Admin password login with an 8-hour signed session token.
- Create keys by hour, day, or 30-day month.
- List, count, and revoke keys.
- Public key verification endpoint for Cyber - GetKey and the CYBER app.
- Responsive dark-purple admin dashboard.

## Cloudflare setup
1. Create a D1 database named `cyber-sever-db`.
2. Run `schema.sql` against that database.
3. Replace `REPLACE_WITH_D1_DATABASE_ID` in `wrangler.toml` with the D1 database ID.
4. Configure Worker secrets `ADMIN_PASSWORD` and `ADMIN_SECRET`. Use a long random value for `ADMIN_SECRET`.
5. Deploy this repository as a Cloudflare Worker using Wrangler.

## API
- `POST /api/admin/login` body: `{"password":"..."}`
- `GET /api/admin/keys` header: `Authorization: Bearer <token>`
- `POST /api/admin/keys` body: `{"amount":7,"unit":"day"}`
- `DELETE /api/admin/keys/:id`
- `POST /api/verify` body: `{"key":"CYBER-..."}`

The admin password and signing secret must be configured as Cloudflare Worker secrets. Never commit them to Git.
