# Campus Find It

Campus Find It is a role-aware lost-and-found web application for a college community. It has a React + TypeScript frontend and a FastAPI + SQLAlchemy backend. The API enforces authentication, authorization, and HOD department scoping.

## Implemented features

- Separate student, faculty, HOD, and admin sign-in portals.
- Student registration with institutional email verification and a unique student ID in `##B81A####` format: two digits, literal `B81A`, then four letters or digits. IDs are stored uppercase; student sign-in is case-insensitive.
- Argon2 password hashing, expiring single-use OTPs for email verification and password reset, cooldowns, and attempt limits.
- Short-lived access tokens with rotating, hashed refresh sessions, replay detection, logout revocation, and password-reset session invalidation.
- Admin-provisioned faculty, HOD, and student accounts; HOD accounts require a department.
- Authenticated lost/found reports, student-private claim evidence, faculty/HOD/admin claim review, handover confirmation, and admin audit events.
- HOD report and claim access limited by the HOD's assigned department in backend queries.
- Responsive role-aware dashboard shell, API authorization, database migrations, Docker Compose for local use, and GitHub Actions CI.

## Current feature boundaries

The repository is a verified foundation, not the full AI-enabled scope. Image upload and private image storage, pretrained visual embeddings and AI matching, match notifications, WebSockets, QR handover receipts, in-app notification preferences, and full production analytics are **not implemented**. The API currently stores report text fields only. The interface does not display generated sample student data or claim that matches exist.

Email OTP delivery depends on a real institutional SMTP relay; automated tests replace the mail sender with a local test double and do not send real email. Configure the institution's exact allowed email domain before enabling registration.

## Tech stack

- Frontend: React 18, TypeScript, Vite, React Router, Axios.
- Backend: Python 3.11, FastAPI, Pydantic Settings, SQLAlchemy, Alembic, local PostgreSQL (`psycopg`); SQLite is used only for isolated tests, Argon2, JWT.
- CI: GitHub Actions with backend pytest/compile checks and frontend Node tests/typecheck/build.

## Local development

1. Create backend environment and install dependencies:

   ```sh
   cd backend
   python -m venv .venv
   source .venv/bin/activate
   pip install -r requirements.txt
   cp .env.example .env
   ```

2. Edit `backend/.env`. Set a unique random `JWT_SECRET`, the institution's confirmed `COLLEGE_EMAIL_DOMAINS`, and SMTP settings if you want email OTPs to be delivered. Keep this file private; it is ignored by Git.

3. Initialize the local database and start the API:

   ```sh
   alembic upgrade head
   uvicorn app.main:app --reload
   ```

   The API is at `http://localhost:8000`; interactive API docs are at `http://localhost:8000/docs`.

4. In another terminal, start the frontend:

   ```sh
   cd frontend
   npm ci
   npm run dev
   ```

5. Create the first admin interactively from `backend` with `python -m app.bootstrap_admin`. Admin and HOD accounts cannot self-register.

## Local Docker deployment

Docker Compose runs PostgreSQL, the API, and the static frontend on the same machine. Host ports bind to `127.0.0.1` only; this prevents network clients from reaching the local application by default.

```sh
cp backend/.env.example backend/.env
# Edit backend/.env with a unique JWT_SECRET and institution settings.
export POSTGRES_PASSWORD="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
docker compose up --build
```

Open `http://localhost:8080`. PostgreSQL data persists in a local Docker volume. Protect the host account and its Docker data. Do not expose the database port, publish local uploads/backups, or forward these ports from a router.

## Privacy and hosting boundary

- `.env` files, SQLite files, uploads, backups, logs, caches, dependencies, and build output are excluded from Git.
- `.env.example` contains placeholders only. Never commit real accounts, student IDs, reports, claims, database files, uploaded images, or secrets.
- API endpoints that return user, report, claim, or audit data require a bearer token; privileged routes also check roles. `/health` reports configuration booleans only.
- The requested deployment target keeps student records on the user's own local system. This repository does not deploy a cloud database or copy records to cloud storage. A remote frontend/backend that needs to read the local database would require a separately reviewed, secured connectivity design; no live remote deployment is configured here.
- Set `APP_ENV=production` for any production-mode API. It rejects the development JWT secret, short secrets, SQLite databases, missing institutional domains, and localhost CORS origins. Production deployment still needs a privacy-approved data location and operational review.

## Verification

From `backend`: `.venv/bin/pytest -q` and `python -m compileall -q app tests migrations`.

From `frontend`: `npm test`, `npm run typecheck`, and `npm run build`.

The tests cover student ID validation and case-insensitive login, mocked registration/reset OTP flows, authentication for all roles, API permission checks, HOD department scoping, claim evidence privacy, claim review and recovery, and production settings validation. They do not verify external SMTP delivery, deployed services, image upload, AI matching, or notifications because those integrations are not implemented/configured.
