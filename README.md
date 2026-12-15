# Supplier Intelligence Platform (Full-Stack)

Enterprise supplier due diligence, rule-based risk engine, binary document vault, and executive analytics dashboard.

## Run Locally

```powershell
cd C:\Users\anany\.gemini\antigravity\scratch\supplier-intelligence-pro
python server.py
```

Open `http://127.0.0.1:8765` in your browser.

## Demo Credentials

- **Administrator**: `admin@company.com` / `demo1234` (or click **Demo: Administrator**)
- **Procurement Manager**: `manager@company.com` / `demo1234` (or click **Demo: Procurement Manager**)

## Added Capabilities

- **SQLite + Disk Storage Backend (`server.py`)**: Persists all 200 seeded suppliers, assessments, document files (`uploads/`), decisions, users, risk history snapshots, and audit logs across refreshes and restarts (with automatic `localStorage` + `IndexedDB` fallback if opened offline).
- **Landing Page**: Overview, live metrics, and an interactive Risk Engine simulator.
- **Animated Login & Transitions**:
  - Shuffled car & engine parts assemble into a complete vehicle and drive across the stage.
  - Live keystroke ignition telemetry (RPM gauge, firing cylinders, and email format lock) reacts as you type.
  - Express vehicle handoff animation carries you from Login to the Dashboard.
  - Slide-transit shuttle vehicle animates whenever switching pages or wizard steps.
  - Clicking any headline triggers a jump and champagne-gold highlight animation.
- **Full Reports & Analytics**: Portfolio trend chart, document compliance breakdown, category drill-down, CSV export, and printable summary.
- **Interactive User Management (Admin)**: Create, edit, suspend, and remove users.
- **Real Document Storage & Preview**: Uploads store file bytes on disk and open in an in-app preview/download modal.
- **Risk Trend History**: Multi-month baseline snapshots plus live event tracking in Risk Analysis.
