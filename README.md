# HemoDrop

Connects blood donors with people who need blood. Stack: **Node 20.6+, Express, MongoDB (native driver), vanilla-JS SPA**.
HemoDrop only introduces people. It gives no medical advice, and blood-bank staff decide eligibility and compatibility.

## Setup
1. Install Node 20.6+ and MongoDB (local `mongod`, or a free MongoDB Atlas cluster; use its connection string).
2. `cp .env.example .env` and set `MONGODB_URI`, `DB_NAME`, `PORT`, and `JWT_SECRET` (32+ random chars, e.g. `openssl rand -hex 32`).
3. `npm install && npm run seed && npm start`, then open http://localhost:3000.
4. Demo logins (password `Demo#Pass123`): `admin@example.test`, `donor1@example.test`..`donor4@example.test`, `requester@example.test`, `pending-donor@example.test`, `pending-requester@example.test`. All data is fictional.
In production set `NODE_ENV=production`, serve over HTTPS, and use a DB user with only readWrite on this database.

## Architecture
Express serves the JSON API (`/api/*`) and static SPA from `public/`. All authorization is server-side: a JWT in an httpOnly, SameSite=Strict cookie is re-checked against the user's live `status` and `role` on every request, so suspensions take effect immediately. The browser bundle contains no admin logic that works without the server's role check.

## Collections (MongoDB)
- `users`: email (unique), name, phone, passHash (bcrypt, cost 12), role (donor|requester|admin), status (pending|approved|rejected|suspended|blocked), warnings.
- `donors`: userId, bloodGroup, age, city, loc{lat,lng} (never returned by any API), available, lastDonation.
- `requests`: requesterId, bloodGroup, units, urgency, hospital, contact, loc, status.
- `matches`: requestId, requesterId, donorId, status (pending|accepted|declined|blocked).
- `messages`: matchId, from, text, at. Chat opens only when `matches.status = accepted`.
- `supportMsgs`: userId (thread owner), from (user|admin), kind (text|details_request|details), text, at, seenByAdmin. One private thread per user with the admins.
- `contacts`: userId (unique), address, phone, updatedAt. Written only through the admin-requested form; **read only by `GET /api/admin/contacts/:id`** (admin role, audited).
- `reports`: matchId, reporterId, reportedId, reason, evidence (snapshot of last 50 messages), status, resolution.
- `notifications`: userId, text, link, read, at. Admins are notified on registrations and reports.
- `audit`: adminId, action, target, note, at. Written on approvals, status changes, report resolutions and evidence views.

Why MongoDB: documents map naturally to these nested, evolving records, and indexes cover the queries (email, bloodGroup+available, matchId+at).

## Matching
Donor blood group must be compatible with the requested group (standard ABO/Rh table), donor `available`, account `approved`, and not donated within 90 days (assumption; blood banks decide). Results are sorted by haversine distance and shown only as "about N km" (rounded to 5 km) with a city name, labelled **potential matches**. The requester sees no phone, address or coordinates; the donor must accept first.

## Admin chat and private contact details
Donors and requesters (including pending ones) use **Admin chat** to talk to admins. An admin can press *Ask for address and phone*; the user then sees a private form, and the answer is stored in `contacts`. No user-facing API ever returns it, so other donors and requesters never see an address or phone number. Admins open it from the thread with *View address and phone*, and every view is written to the audit log. In the donor-to-requester chat, phone numbers and emails are replaced with `[hidden]` server-side (best effort; it cannot catch every spelling), so contact is arranged through admins.

## Security and privacy
- Donors answering "yes" to the blood-borne disease question get the required message; **nothing is stored and no account is created**.
- Server-side validation on every endpoint, bcrypt hashing, login and registration rate limits, Helmet with a strict CSP, 20kb body limit, JSON-only writes, output escaping in the UI.
- Least privilege: role checks per route; only conversation participants can read messages; admins see chat only via a report's snapshot, and each view is audited. Admin accounts cannot be modified through the API.
- Retention: chats deleted after 90 days, rejected accounts after 30, notifications after 60 (daily job). Users can erase their account, profile, requests and chats from the dashboard.

## Assumptions and limits
Admins are created by seeding (no public admin signup). Chat uses 5-second polling rather than WebSockets. Location areas are a small preset list (no geocoding API). Chat messages and contact numbers are not field-level encrypted; use MongoDB encryption at rest and add client-side field encryption for production. Add email verification and password reset before launch. Photos are not included; the home page uses an inline SVG illustration with alt text.
