# FogChatLine

A dark community-chat platform built with Express, PostgreSQL, sessions and Socket.IO.

## What is included

- Email/password registration and sign-in (no phone number).
- Optional Google and Microsoft OAuth.
- User profiles and server creation.
- Servers, text channels, channel membership and persistent messages.
- Live channel message updates using Socket.IO.
- One-to-one private text conversations: search a username, open the conversation, send and receive messages (auto-refreshes while open).
- Owner-only moderation API and UI: account ban/permanent ban/unban, suspension, deletion, staff role, unrank, server moderation, badge creation/editing with image upload, badge assignment/removal and audit log.
- Uploaded brand asset used as favicon and app branding.
- Render deployment blueprint and environment-variable template.

## Important deployment truth

This is a deployable source package, not an already-published hosted website. A public address requires creating a hosting account and connecting a database. OAuth also requires provider credentials. Those steps cannot be completed without your accounts and approval.

The owner username is checked on the server. Do **not** put the owner name, database URL or session secret in browser JavaScript. Set `OWNER_USERNAME` privately in the hosting dashboard. The username string is not itself a password; create that account with a unique long password and keep its email account protected.

## Deploy without localhost

1. Create a free PostgreSQL database at Neon and copy its connection string.
2. Create a Render account and choose **New + → Blueprint**.
3. Connect this project repository (GitHub) or upload the project to a Git repository first.
4. Render reads `render.yaml`. Set `DATABASE_URL`, `OWNER_USERNAME`, `OWNER_BOOTSTRAP_KEY`, and `SESSION_SECRET` in the service environment.
5. Deploy. Render provides a public `https://...onrender.com` address. Free instances may sleep when inactive; free hosting is not guaranteed 24/7.
6. For Google sign-in, create OAuth credentials in Google Cloud and add `https://YOUR-DOMAIN/auth/google/callback` as an authorized redirect URI. Set the three `GOOGLE_*` variables.
7. For Microsoft sign-in, register an app in Microsoft Entra and add `https://YOUR-DOMAIN/auth/microsoft/callback` as a redirect URI. Set the three `MICROSOFT_*` variables.
8. Redeploy after changing environment variables.

## Local development (optional)

```bash
npm install
cp .env.example .env
# Fill in DATABASE_URL and SESSION_SECRET
npm start
```

## What this build does and does not do

The main use case supported now is **private one-to-one text chat**. After deployment, both people create accounts, search each other's exact username in the top search field (you can type `@username`), and send messages. Messages are stored in PostgreSQL and load again when the conversation is reopened.

This is not a full Telegram/Discord replacement. It does not include group DMs, voice/video calls, file sharing, end-to-end encryption, push notifications, password reset/email verification, or a complete friends/invites system. Google/Microsoft sign-in only works after the OAuth credentials are configured. Voice channel entries are not live voice calls.

Before opening registration to the public, configure database backups, strong secrets, HTTPS, email verification/password recovery, reporting/abuse handling and additional security review. Free Render instances may sleep when idle and are not guaranteed 24/7. Do not advertise this package as a fully audited enterprise production service.
