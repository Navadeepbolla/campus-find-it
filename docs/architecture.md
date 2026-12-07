# Architecture and data model

```mermaid
flowchart LR
  Browser[React + TypeScript] -->|Bearer JWT / JSON| API[FastAPI REST API]
  API --> DB[(Local PostgreSQL; SQLite isolated tests only)]
  API --> SMTP[Institutional SMTP]
```

The React client is a presentation layer. FastAPI verifies signed, short-lived access JWTs and checks role and department on protected requests. SQLAlchemy models hold users, one-time authentication challenges, item reports, claims, hashed refresh sessions and audit events. SMTP is an external dependency configured only through environment variables. Image storage and visual matching are planned; no student data is sent to a hosted AI service.

```mermaid
erDiagram
  USERS ||--o{ ITEMS : reports
  USERS ||--o{ AUDIT_LOGS : performs
  USERS ||--o{ AUTH_OTPS : authenticates
  USERS ||--o{ REFRESH_SESSIONS : refreshes
  USERS ||--o{ CLAIMS : submits
  ITEMS ||--o{ CLAIMS : receives
  USERS { int id PK string email UK string role string department bool verified bool active }
  ITEMS { int id PK int owner_id FK string kind string category string status string department }
  AUTH_OTPS { int id PK string email string purpose string digest datetime expires_at int attempts bool consumed }
  REFRESH_SESSIONS { int id PK int user_id FK string token_digest UK datetime expires_at datetime revoked_at int replaced_by_id FK }
  CLAIMS { int id PK int item_id FK int claimant_id FK string status int reviewer_id datetime created_at }
  AUDIT_LOGS { int id PK int actor_id string action string detail datetime created_at }
```

## Security decisions

- No public endpoint accepts a requested role. Registration always creates a student; provisioning of privileged roles requires an administrator token.
- HOD reports are scoped to the HOD's assigned department in the query itself.
- Institutional domains come from `COLLEGE_EMAIL_DOMAINS`, which must be confirmed by the deploying institution.
- Passwords use Argon2. OTPs are one-use and only their HMAC digest is stored. Public reset responses do not reveal if an account exists.
- Access JWTs are short-lived. Refresh tokens are random, stored only as digests, rotated on use, revoked on logout and password reset, and trigger revocation of active sessions if a consumed token is replayed.
- Migrations `0002_refresh_sessions` and `0003_session_version` add revocable refresh sessions and immediate access-token invalidation after password changes, while checking for the session-version column when upgrading; SQLite is used only for isolated testing.
- PostgreSQL and student records are intended to remain on the local system. The public repository contains source/configuration only.
