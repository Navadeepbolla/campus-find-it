# Campus Find It

Campus Find It is a role-aware lost-and-found web application for a college community. It has a React + TypeScript frontend and a FastAPI + SQLAlchemy backend. The API enforces authentication, authorization, and HOD department scoping.

## Implemented features

- Separate student, faculty, HOD, and admin sign-in portals.
- Student registration requires an email matching the registered ID exactly in the form `XXB81AXXXX@cvr.ac.in`: two digits, `B81A`, four letters or digits, and the fixed `cvr.ac.in` domain. ID and email comparisons ignore case; IDs and stored emails are normalized to uppercase and lowercase respectively. Faculty, HOD, and Admin addresses follow the separately configured institutional domain policy.
- Argon2 password hashing, expiring single-use OTPs for email verification and password reset, cooldowns, and attempt limits.
- Short-lived access tokens with rotating, hashed refresh sessions, replay detection, logout revocation, and password-reset session invalidation.
- Admin-provisioned faculty, HOD, and student accounts; HOD accounts require a department.
- Authenticated lost/found reports, student-private claim evidence, faculty/HOD/admin claim review, handover confirmation, and admin audit events.
- HOD report and claim access limited by the HOD's assigned department in backend queries.
- Responsive role-aware dashboard shell, API authorization, database migrations, Docker Compose for local use, and GitHub Actions CI.

## Current feature boundaries

The repository is a verified foundation, not the full AI-enabled scope. Image upload and private image storage, pretrained visual embeddings and AI matching, match notifications, WebSockets, QR handover receipts, in-app notification preferences, and full production analytics are **not implemented**. The API currently stores report text fields only. The interface does not display generated sample student data or claim that matches exist.

Email OTP delivery depends on a real institutional SMTP relay; automated tests replace the mail sender with a local test double and do not send real email. Student email addresses are restricted to the exact `cvr.ac.in` format above. Configure the institution's confirmed allowed email domain for staff accounts and real SMTP credentials before enabling production OTP delivery.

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

2. Edit `backend/.env`. Set a unique random `JWT_SECRET`, the institution's confirmed `COLLEGE_EMAIL_DOMAINS` for staff accounts, and SMTP settings if you want email OTPs to be delivered. Student addresses must independently match the fixed CVR format. Keep this file private; it is ignored by Git.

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

Docker Compose runs PostgreSQL, the API, and the static frontend on the same machine. Host ports bind to `127.0.0.1` only; PostgreSQL has no published host port.

On macOS, install and launch Docker Desktop from Docker's official Apple silicon or Intel installer. In a new Terminal window, make Docker Desktop's bundled CLI, credential helper, and Compose plugin available for the current shell:

```sh
export PATH="/Applications/Docker.app/Contents/Resources/bin:$PATH"
export DOCKER_CLI_PLUGIN_EXTRA_DIRS="/Applications/Docker.app/Contents/Resources/cli-plugins"
docker --version
docker compose version
```

From the repository root, create local configuration only when it does not already exist. This preserves existing local secrets:

```sh
if [ ! -f .env ]; then cp .env.example .env; fi
if [ ! -f backend/.env ]; then cp backend/.env.example backend/.env; fi
chmod 600 .env backend/.env
```

Edit `.env` and `backend/.env` before starting. Set unique local `POSTGRES_PASSWORD` and `JWT_SECRET` values. Set `COLLEGE_EMAIL_DOMAINS` only to the institution's confirmed domain for faculty, HOD, and admin provisioning; configure SMTP only with valid institutional credentials. Student signup validates the fixed `XXB81AXXXX@cvr.ac.in` address-to-ID mapping. OTP registration and recovery require SMTP delivery to be configured.

Validate the Compose configuration and start the services:

```sh
docker compose config --quiet
docker compose up --build -d
docker compose ps
```

The backend applies Alembic migrations before starting FastAPI. Its `/health` endpoint checks PostgreSQL connectivity, and Compose waits for backend health before starting the frontend. After the services are healthy, create the first administrator with an approved institutional email:

```sh
docker compose exec backend python -m app.bootstrap_admin
```

This command prompts for the administrator's email, name, and password. Open `http://localhost:8080`; the API and Swagger docs are at `http://localhost:8000` and `http://localhost:8000/docs`.

PostgreSQL persists in the `postgres_data` named volume inside Docker Desktop's local data disk. Inspect it with `docker volume inspect <compose-project>_postgres_data`. Stop services with `docker compose down`; this preserves the database volume. Do not add `-v` unless you intend to delete the local database.

Image upload and private image storage are not implemented yet, so the application does not write report images to disk. Do not treat the database volume as image storage. Protect the Mac account and Docker data; do not publish local backups or forward these ports from a router.

## Privacy and hosting boundary

- `.env` files, SQLite files, uploads, backups, logs, caches, dependencies, and build output are excluded from Git.
- `.env.example` contains placeholders only. Never commit real accounts, student IDs, reports, claims, database files, uploaded images, or secrets.
- API endpoints that return user, report, claim, or audit data require a bearer token; privileged routes also check roles. `/health` runs a database connectivity check and reports only service status and non-sensitive configuration booleans; Compose uses it for backend readiness.
- The requested deployment target keeps student records on the user's own local system. This repository does not deploy a cloud database or copy records to cloud storage. A remote frontend/backend that needs to read the local database would require a separately reviewed, secured connectivity design; no live remote deployment is configured here.
- Set `APP_ENV=production` for any production-mode API. It rejects the development JWT secret, short secrets, SQLite databases, missing institutional domains, and localhost CORS origins. Production deployment still needs a privacy-approved data location and operational review.

## Verification

From `backend`: `.venv/bin/pytest -q` and `python -m compileall -q app tests migrations`.

From `frontend`: `npm test`, `npm run typecheck`, and `npm run build`.

The tests cover student ID and matching `cvr.ac.in` email validation (including case-insensitive matching), mocked registration/reset OTP flows, authentication for all roles, API permission checks, HOD department scoping, claim evidence privacy, claim review and recovery, and production settings validation. They do not verify external SMTP delivery, deployed services, image upload, AI matching, or notifications because those integrations are not implemented/configured.
