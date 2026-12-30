---
title: EdgeSentinel API
emoji: 🛡️
colorFrom: green
colorTo: gray
sdk: docker
app_port: 7860
pinned: false
---

# EdgeSentinel Backend API (Hugging Face Space)

FastAPI + NetworkX + PyTorch + scikit-learn backend serving EdgeSentinel zero-day edge behaviour detection and reversible response APIs.

- Health probe: `GET /api/v1/health`
- WebSocket stream: `wss://<your-space>.hf.space/ws/telemetry`
- Configure required secrets in Space **Settings → Variables and secrets**.
