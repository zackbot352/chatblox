# Chatblox

Chatblox is an original community-platform starter inspired by common chat-server patterns. It is not Discord and does not provide actual Discord Nitro.

## Included
- Email/password registration and login (bcrypt password hashing)
- First-owner account setup, protected by a private setup key
- Main server named **Chatblox**, created for the first owner
- Create servers, join servers, server chat, member lists
- Server ownership and member/admin/moderator roles
- Owner-only admin API and control panel
- Chatblox Plus entitlement grants up to 72 months
- User profile picture URL and direct-message privacy preference (DMs are intentionally not implemented yet)
- CSRF protection, rate limits, security headers, server-side sessions, SQLite storage

## Important honest defaults
- The 72K figure is a community target, not a fabricated member count.
- The included starter does not create fake human accounts or fake typing activity. If you later add automated helpers, identify them as BOT accounts.
- Chatblox Plus is an original platform entitlement. It is not Discord Nitro and cannot be redeemed on Discord.
- The owner account is not pre-created and no password is embedded in the source. You create it yourself during first registration using your private owner setup key.
- There is no live hosting or public URL included. You must deploy the app and configure its environment.

## Requirements
Node.js 20+ and npm.

## First-time setup
1. Extract this folder.
2. Run `npm install`.
3. Copy `.env.example` to `.env`.
4. Set `SESSION_SECRET` to a random string of 32+ characters.
5. Set `OWNER_EMAIL` to the email address you want to use for the owner account.
6. Set `OWNER_SETUP_KEY` to a separate random secret of 24+ characters. Keep it private; do not share it.
7. Run `npm run dev`.
8. Open `http://localhost:3000`.
9. Create the first account with your configured owner email, username `Chatblox`, a strong unique password, and your owner setup key. The first owner receives the owner role and 72 months of Chatblox Plus.
10. After owner setup, remove or rotate `OWNER_SETUP_KEY` in the hosting environment. Do not publish it.

## Production launch checklist
- Deploy behind HTTPS and set `NODE_ENV=production` and `BASE_URL` to the exact HTTPS origin.
- Use a managed database and persistent session storage for multi-instance deployment.
- Add email verification, password reset, account deletion/export, moderation/report queues, spam controls, backup/restore, and monitoring.
- Add real-time chat with WebSockets only after adding message moderation and abuse controls.
- Add a robust avatar upload pipeline (file size/type validation, image processing, malware scanning, storage isolation).
- Add a real friend/consent model before enabling direct messages.
- Add accessibility, privacy policy, terms, age-appropriate safety features, and a moderation team before public launch.
- Have the app security-reviewed before accepting public users.

## Owner security
The admin UI is hidden from non-owners, but more importantly every `/api/admin/*` endpoint checks the authenticated database owner flag on the server. Never add a client-side-only admin bypass. Keep the setup key private and use a strong owner password.
