# Architecture and data model

```mermaid
flowchart LR
  Browser[React + TypeScript] -->|Bearer JWT / JSON| API[FastAPI REST API]
  API --> DB[(PostgreSQL in deployment / SQLite local)]
  API --> SMTP[Institutional SMTP]
  API --> AI[Planned visual feature service]
```

The React client is a presentation layer. FastAPI verifies signed, expiring JWTs and checks role and department on protected requests. SQLAlchemy models hold users, one-time authentication challenges, item reports and audit events. SMTP is an external dependency configured only through environment variables.

```mermaid
erDiagram
  USERS ||--o{ ITEMS : reports
  USERS ||--o{ AUDIT_LOGS : performs
  USERS ||--o{ AUTH_OTPS : authenticates
  USERS { int id PK string email UK string role string department bool verified bool active }
  ITEMS { int id PK int owner_id FK string kind string category string status string department }
  AUTH_OTPS { int id PK string email string purpose string digest datetime expires_at int attempts bool consumed }
  AUDIT_LOGS { int id PK int actor_id string action string detail datetime created_at }
```

## Security decisions

- No public endpoint accepts a requested role. Registration always creates a student; provisioning of privileged roles requires an administrator token.
- HOD reports are scoped to the HOD's assigned department in the query itself.
- Institutional domains come from `COLLEGE_EMAIL_DOMAINS`, which must be confirmed by the deploying institution.
- Passwords use Argon2. OTPs are one-use and only their keyed digest is stored. Public reset responses do not reveal if an account exists.
- This initial version uses short-lived access JWTs and no refresh token table/rotation. Production deployment should add a persisted refresh/session store and migration management.
