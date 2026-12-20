# Signet

Signet uses Reclaim's gov voter portal AI provider to verify a person's name from an active gov session.

## Verification flow

1. Enter your full name.
2. Start the Reclaim verification.
3. Log in to the gov voter portal.
4. Reclaim proves the name from your active gov session.
5. Signet stores only a salted fingerprint of the verified name.

The gov login credentials and other profile fields are not stored.

## Run

Node.js 20 or newer is required.

```bash
npm install
cp .env.example .env
npm start
```

Open `http://localhost:3000`.

## Reclaim gov provider

Create an organization/application at https://build.reclaimprotocol.org. Applications created on the old
`dev.reclaimprotocol.org` site cannot start sessions.

Set `RECLAIM_ORG_ID`, `RECLAIM_ORG_SECRET`, and `RECLAIM_PROVIDER_ID` in `.env`.
Fill in your organization ID and secret before starting the server.
The provider ID for the gov AI name provider is:

`df5a1dde-5c44-4a1a-8828-0115d9ba9258`

## Data

The demo database is `data/db.json`. Delete it to reset the demo.

## Email invitations

SMTP settings are optional. Without them, invitation emails are saved under `data/outbox`.

## Files

- `server.js`: API and JSON storage
- `public/`: enrollment, meetings, and join pages
