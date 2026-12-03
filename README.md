# IPON TITAN

**Intelligence, Beyond Limits.** A separate, modular AI workspace built independently from IPON AI.

## First release

- Dark, responsive TITAN command center
- User registration and login (bcrypt password hashing, signed JWT sessions)
- Private per-user projects and tasks
- User-controlled memory notes
- TITAN CORE chat endpoint using Groq's OpenAI-compatible API
- Health endpoint and initial module directory

## Run locally

Requirements: Node.js 20+ and PostgreSQL.

1. Install dependencies: `npm install`
2. Create a PostgreSQL database.
3. Set environment variables (see below).
4. Start: `npm start`
5. Open `http://localhost:10000`

## Environment variables

Set these in your hosting provider's secret/environment settings. Never commit them.

- `DATABASE_URL` — PostgreSQL connection string
- `TOKEN_SECRET` — long, random secret used to sign sessions
- `GROQ_API_KEY` — optional; enables TITAN CORE
- `TITAN_MODEL` — optional; defaults to `llama-3.3-70b-versatile`
- `PORT` — optional; hosting platforms normally provide this

The service can start without a database, but account, project, task, memory and chat endpoints require PostgreSQL. The AI key is optional until you enable chat.

## Deploy on Render

Create a new **Web Service** from this repository. Runtime: Node. Build command: `npm install`. Start command: `npm start`. Add the environment variables above in Render's Environment settings. Use a PostgreSQL database and set its connection string as `DATABASE_URL`.

Do not connect this repository to the existing IPON AI service. TITAN is a separate app.

## Modules

| Module | Purpose | Status |
|---|---|---|
| TITAN CORE | Main AI assistant | First implementation |
| TITAN SWARM | Specialist AI task teams | Planned |
| TITAN WORLD | Projects and tasks | First implementation |
| TITAN FACTORY | Code and app creation tools | Planned |
| TITAN CLOUD | File and workspace storage | Planned |
| TITAN LAB | Experiments and testing | Planned |
| TITAN STUDIO | Creative production | Planned |
| TITAN NETWORK | Service integrations | Planned |
| TITAN MEMORY | User-controlled notes | First implementation |
| TITAN EVOLUTION | Platform improvement tools | Planned |

## Security notes

Passwords are hashed. API keys and signing secrets belong only in server-side environment variables. Every project, task and memory query is scoped to the authenticated user. Public hosting does not make user data public.
