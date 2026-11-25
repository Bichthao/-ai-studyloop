# AI StudyLoop — deployment-ready starter (Node.js + PostgreSQL + OpenAI + n8n)

**Status:** source code prepared for deployment, **not deployed**. Dependencies, database, external APIs, email delivery, and end-to-end operation have **not** been verified in a live hosted environment. Do not use real student/patient data until institution-level security/privacy review.

## Features
- Student signup/login and teacher login; password hashing with Node `scrypt`, random server-side sessions, HttpOnly/Secure/SameSite cookies.
- Role-based access on every protected endpoint; students only see their own reports.
- Fixed answer-key grading in Node.js; question endpoint never reveals answer key.
- OpenAI analyzes de-identified topic scores and wrong-question explanations, using structured JSON; fallback rule-based plan if API is unavailable. Plans are **drafts**, never self-approved.
- Teacher review and audit trail; students see detailed explanations and plan **only after approval**.
- PostgreSQL persistence and n8n event webhook (best effort). UI is in Vietnamese.

## Deployment: Supabase + Render + GitHub
1. Create a **private** GitHub repository. Upload the contents of this folder to its root. Never commit `.env`.
2. Create a Supabase project. In **Project Settings > Database**, obtain the Postgres connection string appropriate for a persistent Node server (use session pooler if direct IPv6 connectivity is unavailable). Replace placeholders with the actual database password; URL-encode reserved password characters. Supabase credentials and pooler formats can change: follow the current dashboard.
3. Create a Render **Web Service** from the GitHub repository (or use `render.yaml` Blueprint). Runtime Node, build command `npm install --omit=dev`, start command `npm start`, health check `/api/health`. A paid plan may be necessary depending on current plan availability.
4. Add environment variables in Render (do **not** paste them into frontend):
   - `NODE_ENV=production`
   - `DATABASE_URL` = Supabase Postgres URL
   - `DATABASE_SSL=true` if your database connection requires verified TLS (default Node `pg` TLS verification is enabled with this setting; use the provider's CA setup if necessary; **do not disable verification to silence errors**).
   - `APP_ORIGIN=https://YOUR-RENDER-HOSTNAME.onrender.com` (exact scheme + hostname, no trailing slash)
   - `TEACHER_EMAIL`, `TEACHER_PASSWORD` (at least 16 characters, unique random secret), `TEACHER_NAME` optional.
   - `OPENAI_API_KEY`, `OPENAI_MODEL=gpt-4.1-mini` (model must be available to your account and support JSON mode).
   - `N8N_WEBHOOK_URL`, `N8N_WEBHOOK_SECRET` optional. The webhook URL must use HTTPS.
5. Deploy. On startup the app runs idempotent `sql/schema.sql` and creates the first teacher account if it doesn't exist. Visit `https://YOUR-RENDER-HOSTNAME.onrender.com` and sign in as the teacher. Students can register with email and password.
6. **Critical:** Registration currently allows any email as a student (no email ownership verification). Restrict to approved students / add email verification before real deployment. The initial teacher password is set only on initial account creation; updating the env var later does not reset it.
7. After deployment, update `APP_ORIGIN` if you switch to a custom domain and redeploy.

## n8n workflow
- Add a **Webhook** node with POST method and production URL. Validate the `X-StudyLoop-Secret` header in a subsequent node against a securely stored secret. Reject requests with incorrect secret.
- Use an IF node: only act on `event=report.reviewed` and `status=approved`.
- Send an email notification with a **link to the authenticated website** (not the report data). The current event intentionally contains only report ID and status, **not student email or health information**. For personalized delivery, build an authenticated server-side notification endpoint or secured outbox; do not expose teacher APIs to n8n without dedicated authorization.
- Configure Gmail credentials inside n8n; no Gmail credentials are required by the website.
- The webhook is **best effort**: production-grade delivery needs a persistent outbox, retries, deduplication and monitoring.

## Local development
- Node.js 22+ and PostgreSQL. `npm install` then copy `.env.example` to `.env` and fill in local settings.
- Set `NODE_ENV=development`, `APP_ORIGIN=http://localhost:3000`, `DATABASE_SSL=false` for a local non-TLS database.
- Run `npm start`, visit http://localhost:3000.
- In development, browsers may omit `Origin` on some requests; in production every write must come from the configured origin.

## Routes
- `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`
- `GET /api/questions`, `POST /api/submit`, `GET /api/reports`
- Teacher only: `GET /api/users`, `PATCH /api/reports/:id`
- `GET /api/health`

## Before real students use it
- Add verified email enrollment, password reset, account lockout / MFA for teachers, privacy notice and consent as applicable, deletion/export policy, data retention, backups, access monitoring, incident response, managed secrets rotation, and database migration tooling.
- Test concurrent requests, load, audit logs, webhook retry, model output safety, and teacher approval in a staging environment. Add dedicated rate limiting for costly AI requests and per-student submission quotas.
- Review all questions and model-generated plans with nursing faculty. The included 6 questions are sample content only.
- API key billing and third-party platform costs may apply. This code does **not** provision hosting or grant you an OpenAI API key.
