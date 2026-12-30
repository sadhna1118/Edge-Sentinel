# EdgeSentinel Deployment Guide

EdgeSentinel runs cleanly in production across **100% free, zero-credit-card** platforms (**Vercel + Hugging Face Spaces**), with optional **Render** and **VPS + Docker Compose + Caddy** setups included.

---

## 0. Generate Strong Production Secrets (Never Commit These)

Run once locally to generate fresh secrets for your hosting dashboard:

```bash
python3 -c '
import secrets
print(f"JWT_SECRET={secrets.token_urlsafe(48)}")
print(f"COLLECTOR_HMAC_SECRET={secrets.token_urlsafe(48)}")
print(f"CSRF_SECRET={secrets.token_urlsafe(48)}")
print(f"DEMO_ADMIN_PASSWORD=ES-Admin-{secrets.token_urlsafe(12)}")
print(f"DEMO_RESPONDER_PASSWORD=ES-Resp-{secrets.token_urlsafe(12)}")
print(f"DEMO_ANALYST_PASSWORD=ES-Anl-{secrets.token_urlsafe(12)}")
print(f"DEMO_AUDITOR_PASSWORD=ES-Aud-{secrets.token_urlsafe(12)}")
'
```

---

## 1. Free Zero-Card Production Setup: Hugging Face Spaces + Vercel (Recommended)

### Step A — Deploy Backend on Hugging Face Spaces (Docker SDK)
1. Create a **new Space** on https://huggingface.co/spaces → SDK: **Docker** → Visibility: **Public** or **Private** → Hardware: **CPU basic (Free)**.
2. In the Space repository, place:
   - `Dockerfile` copied from [Dockerfile.huggingface](../Dockerfile.huggingface)
   - `README.md` copied from [huggingface_space_README.md](./huggingface_space_README.md) (keeps `sdk: docker` and `app_port: 7860`)
   - `backend/` directory from this repo
   *(Or push directly from local checkout using `git` to your Space remote.)*
3. In Space **Settings → Variables and secrets**, add:
   - **Secrets:** `JWT_SECRET`, `COLLECTOR_HMAC_SECRET`, `CSRF_SECRET`, `DEMO_ADMIN_PASSWORD`, `DEMO_RESPONDER_PASSWORD`, `DEMO_ANALYST_PASSWORD`, `DEMO_AUDITOR_PASSWORD`
   - **Variables:**
     - `APP_ENV=production`
     - `COOKIE_SECURE=true`
     - `DATABASE_URL=sqlite:////tmp/edgesentinel.db`
     - `STORAGE_BACKEND=sqlite`
     - `CORS_ORIGINS=https://<your-vercel-app>.vercel.app` *(update right after Step B)*
4. Once built, note your backend URL: `https://<hf-username>-<space-name>.hf.space` and confirm `GET /api/v1/health` returns `{"status":"ok",...}`.

> **Storage note:** SQLite on Hugging Face Spaces lives in `/tmp/edgesentinel.db` (ephemeral on rebuild/restart). On every cold boot, `seed.py` automatically initializes the 6 emulated devices, roles, baselines, sample tickets, and initial LOFO run.

### Step B — Deploy Frontend on Vercel (Hobby Free)
1. Go to https://vercel.com/new and import your GitHub repository.
2. Set **Root Directory** to `frontend` (uses [vercel.json](../frontend/vercel.json)).
3. Add **Environment Variables**:
   - `BACKEND_INTERNAL_URL=https://<hf-username>-<space-name>.hf.space`
   - `NEXT_PUBLIC_WS_URL=wss://<hf-username>-<space-name>.hf.space/ws/telemetry`
4. Click **Deploy**.
5. Copy the resulting `https://<your-vercel-app>.vercel.app` URL back into the Hugging Face Space's `CORS_ORIGINS` variable (no trailing slash) and restart the Space.

Because Next.js rewrites `/api/*` → `BACKEND_INTERNAL_URL/api/*`, authentication cookies remain strictly first-party (`HttpOnly; SameSite=Strict; Secure`) with double-submit CSRF validation.

---

## 2. Alternative Free Fallback: Render Blueprint (`render.yaml`)

1. Go to https://dashboard.render.com → **New → Blueprint** and connect the repository.
2. Render reads [render.yaml](../render.yaml) automatically (`SKIP_INITIAL_LOFO=true` and `OMP_NUM_THREADS=1` keep RAM usage low on the 512 MB free tier; run LOFO live from the UI when needed).
3. Fill in the prompted `CORS_ORIGINS` and `DEMO_*_PASSWORD` values.
4. Connect Vercel frontend env vars to the Render HTTPS/WSS URL.

---

## 3. Always-On VPS Deployment (Docker Compose + Auto-HTTPS Caddy)

```bash
# On an Ubuntu VPS with Docker + Caddy installed
git clone <your-repo-url>
cd Edge-Sentinel
# Create .env with APP_ENV=production, COOKIE_SECURE=true, DATABASE_URL=sqlite:////app/data/edgesentinel.db, CORS_ORIGINS=https://edge.example.com, and generated secrets
chmod 600 .env
docker compose up -d --build
sudo cp deploy/Caddyfile /etc/caddy/Caddyfile
# Edit domain in /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

The backend container runs as non-root UID `1000`, exposes a built-in `/api/v1/health` check, persists SQLite in the `es_sqlite` volume, and uses `restart: unless-stopped`.

---

## Production Security Checklist
- Keep **1 Uvicorn worker** per instance while using SQLite and in-memory JWT revocation / HMAC replay / rate-limit caches.
- `APP_ENV=production` automatically disables `/docs`, `/redoc`, and `/openapi.json` and enables `HSTS`.
- Never commit `.env` or real passwords/tokens to Git.
