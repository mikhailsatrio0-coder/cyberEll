# CyberTools — IP Tracker (Frontend + Backend)

This repository contains a frontend (static HTML) and a backend (Node.js) AI proxy with encrypted provider keys and auto-rotate.

## Quickstart (local)

1. Clone repository and place files with the structure described.
2. Backend:
   - `cd backend`
   - Copy `.env.example` to `.env` and set `MASTER_KEY` (generate a secure random 32-byte value, base64 is fine) and `ADMIN_TOKEN`.
   - `npm install`
   - `npm start`
3. Frontend:
   - Serve `frontend/` directory via a static server (e.g., `npx http-server frontend`), or place behind reverse proxy.
4. Add provider key:
   ```bash
   curl -X POST http://localhost:3000/admin/keys -H "Content-Type: application/json" -H "x-admin-token: <ADMIN_TOKEN>" -d '{"key":"sk-...","meta":{"desc":"openai main"}}'
   ```
5. In browser, open frontend URL. The AI panel will call `/api/ai` (set header `x-client-token` by the frontend — demo uses `demo-client-1`).

## Production notes
- Use HTTPS, proper authentication (no client-stored admin tokens), and place backend behind a firewall / load balancer.
- Consider using AWS/GCP KMS to protect MASTER_KEY and use a database (Postgres/Redis) for keys and usage metrics.
- Implement rate-limiting and monitoring.


## Docker Compose

To build and run using Docker Compose:

```
# from project root
export MASTER_KEY=$(node -e "console.log(require('crypto').randomBytes(32).toString('base64'))")
docker-compose up --build
```

This starts the server on port 3000 and serves the frontend static files.

## Mobile APK (Capacitor)

See BUILD_APK.txt for step-by-step. The frontend folder is configured as the webDir in `capacitor.config.json`.


## APK Build for cyberELL (step-by-step)

1. Install Node.js, npm, Java JDK, Android Studio, and Android SDK.\n2. From project root:\n   - `npm install -g @capacitor/cli`\n   - `npx cap init cyberELL com.cyberell.app --web-dir=frontend`\n   - `npx cap add android`\n   - `npx cap copy`\n   - Open `android` folder in Android Studio, build APK (Build > Build Bundle(s) / APK(s)).\n
Note: ensure backend is running (docker-compose) and reachable by the app for AI features.
