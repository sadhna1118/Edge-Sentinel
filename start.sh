#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND="$ROOT/backend"
FRONTEND="$ROOT/frontend"
ENV_FILE="$ROOT/.env"

gen_secret() {
  python3 -c "import secrets; print(secrets.token_urlsafe(48))"
}

if [[ ! -f "$ENV_FILE" ]]; then
  echo "[EdgeSentinel] Generating .env with CSPRNG secrets..."
  (
    umask 077
    cat > "$ENV_FILE" <<EOF
APP_ENV=development
APP_HOST=127.0.0.1
APP_PORT=8000
DATABASE_URL=sqlite:///./edgesentinel.db
STORAGE_BACKEND=sqlite
CLICKHOUSE_URL=
OPENSEARCH_URL=
JWT_SECRET=$(gen_secret)
COLLECTOR_HMAC_SECRET=$(gen_secret)
CSRF_SECRET=$(gen_secret)
JWT_EXPIRE_MINUTES=60
COOKIE_SECURE=false
CORS_ORIGINS=http://127.0.0.1:3000,http://localhost:3000
MAX_PAYLOAD_BYTES=524288
RATE_LIMIT_PER_MINUTE=180
HMAC_MAX_SKEW_SECONDS=300
DEMO_ADMIN_PASSWORD=ES-Admin-$(python3 -c "import secrets; print(secrets.token_urlsafe(8))")
DEMO_RESPONDER_PASSWORD=ES-Resp-$(python3 -c "import secrets; print(secrets.token_urlsafe(8))")
DEMO_ANALYST_PASSWORD=ES-Anl-$(python3 -c "import secrets; print(secrets.token_urlsafe(8))")
DEMO_AUDITOR_PASSWORD=ES-Aud-$(python3 -c "import secrets; print(secrets.token_urlsafe(8))")
EOF
  )
  chmod 600 "$ENV_FILE"
fi

if [[ ! -d "$BACKEND/.venv" ]]; then
  python3 -m venv --system-site-packages "$BACKEND/.venv"
fi
"$BACKEND/.venv/bin/pip" install --quiet -r "$BACKEND/requirements.txt"

if [[ ! -d "$FRONTEND/node_modules" ]]; then
  (cd "$FRONTEND" && npm install)
fi

(cd "$FRONTEND" && npm run build)

(cd "$BACKEND" && exec "$BACKEND/.venv/bin/python" -m uvicorn app.main:app --host 127.0.0.1 --port 8000) &
BACK_PID=$!
(cd "$FRONTEND" && exec npm run start -- -H 127.0.0.1 -p 3000) &
FRONT_PID=$!

trap 'kill $BACK_PID $FRONT_PID 2>/dev/null || true' EXIT
echo "[EdgeSentinel] Running on http://127.0.0.1:3000 (API: http://127.0.0.1:8000)"
wait
