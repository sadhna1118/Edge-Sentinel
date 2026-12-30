# EdgeSentinel — Behaviour-Based Zero-Day Detection & Reversible Response

> *"One odd event is a weak signal. A chain of them is an attack."*

EdgeSentinel detects zero-day attacks on **agentless edge devices** (routers, perimeter firewalls, VPN gateways) using only the logs, config diffs, flows, routing updates, and change tickets they already produce — then explains the entire attack chain and offers a **one-step cryptographically undoable** containment action.

---

## Architecture Overview

| Layer | Implementation |
| --- | --- |
| **Vendor-Neutral Collector** | Plugin registry (`BaseParser`) + 6 working parsers (`vyos_syslog`, `config_diff`, `netflow_ipfix`, `frr_routing`, `openwrt_fw`, `ticket_feed`) + One-Clock/One-Identity UTC normalizer |
| **Behavioural Baseline & Cold Start** | Per-device, per-role, per-time-window Welford baseline with cold-start blending: `alpha = n / (n + k)` (`k = 50`), `B_eff = alpha * B_device + (1 - alpha) * B_role` |
| **Ticket Suppression + Anti-Abuse** | Matches active approved tickets & windows; flags **`TICKET_SCOPE_VIOLATION`** (piggybacking) when an approved ticket is abused for out-of-scope sensitive changes |
| **Multi-Plane Chain Detector** | Sliding-window `NetworkX` temporal event graph + structural scorer + CPU-friendly **PyTorch `NeuralChainScorer`** (zero fixed attack signatures) |
| **Reversible Response Engine** | 6 sandboxed edge devices, 4 allow-listed actions (`ROLLBACK_CONFIG`, `CLOSE_ROGUE_TUNNEL`, `TERMINATE_ADMIN_SESSION`, `REVERT_ROUTE_UPDATE`), SHA-256 pre-action snapshots + **One-Step Undo** proof |
| **Validation & LOFO Lab** | 10 zero-day attack scenarios (`ATK-01..10`), 10 legitimate admin scenarios (`LEG-01..10`), 6 dataset replay adapters (`CIC-IDS2017`, `CSE-CIC-IDS2018`, `UNSW-NB15`, `NFv2`, `LANL`, `RIPE-RIS`), live 10-fold LOFO vs Suricata & IsolationForest |
| **Hardening & Audit Ledger** | Argon2id + `HttpOnly; SameSite=Strict` JWT cookies + double-submit CSRF + RBAC (`ADMIN`, `RESPONDER`, `ANALYST`, `AUDITOR`) + HMAC-SHA256 collector auth + rate limiting (`429`) + CSP/security headers + SHA-256 hash-chained audit ledger |
| **Lab IaC** | Ready-to-run configs under `lab/` (Containerlab, Suricata, Zeek, rsyslog, Oxidized) |

---

## Quick Start

### Windows (PowerShell)
```powershell
cd edgesentinel
.\start.ps1
```

### Linux / macOS
```bash
cd edgesentinel
chmod +x start.sh && ./start.sh
```

- **SOC Web Dashboard:** `http://127.0.0.1:3000`
- **FastAPI Docs:** `http://127.0.0.1:8000/docs`
- **Secrets & Sandbox Accounts:** Auto-generated in `edgesentinel/.env` (gitignored, never hardcoded).
- **24×7 Production Deployment (Vercel + Hugging Face Spaces / Render / VPS):** See [deploy/DEPLOY.md](deploy/DEPLOY.md).

---

## 2-Minute Live Demo Flow

1. **Command Overview:** Point out the 6-device fleet, highlighting `edge-rtr-02` (newly onboarded cold-start device showing its live `13.8%` maturity gauge weighted `86.2%` to the `border-router` role baseline).
2. **Legitimate Work Stays Quiet (`Scenario Studio` → `LEG-01`):** Launch *Emergency Break-Glass Recovery* under an active approved ticket → instant **`SUPPRESSED_CLEANLY`** verdict (0 false incidents).
3. **Zero-Day Chain Detection (`Scenario Studio` → `ATK-03`):** Launch *Rogue WireGuard Tunnel + Covert Egress* → correlated single incident with interactive **React Flow** graph (`login → config diff → tunnel → flows`), color-coded config diff (`wg-rogue0`), and score breakdown.
4. **Safe-by-Design Response & One-Step Undo (`Incident Chain Explorer`):** Click **Execute Reversible Containment** (`CLOSE_ROGUE_TUNNEL`) → state snapshot captured (`pre_action_sha256`). Click **One-Step Undo / Restore** → exact **`SHA-256 State Verified`** proof badge with diff.
5. **Ticket-Piggybacking Catch (`Scenario Studio` → `ATK-06`):** Launch approved `ntp_update` ticket abused to inject a stealth SSH key & WireGuard tunnel → **`ESCALATED_TICKET_VIOLATION`** alert instead of suppression.
6. **LOFO Benchmark & Tamper-Evident Audit:** Open **LOFO Benchmark Lab** to show live zero-day generalization vs Suricata & IsolationForest (plus CSV/JSON export), then verify the SHA-256 hash chain on **Audit Chain & Parser Registry**.
