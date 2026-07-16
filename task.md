# SentinelIQ Visual Redesign Tasks

- `[x]` UI Redesign Foundation (index.css)
  - `[x]` Define main layout, sticky sidebar, main pane grid
  - `[x]` Configure dark cyber theme variables & keyframes
  - `[x]` Add custom scrollbars, active tab states, and SOAR diagram styles
- `[x]` Dashboard Refactoring (App.jsx)
  - `[x]` Implement sticky Sidebar layout (Dashboard, Incidents, Investigation, SOAR Playbooks, Audit Trail)
  - `[x]` Refactor Header: search bar, current UTC time, notifications bell, status indicator
  - `[x]` Update KPI Cards row (Total Events, Active Incidents, Anomalies, Locked Accounts)
  - `[x]` Refactor Dashboard view (Live feed, scoreboard, trend charts)
  - `[x]` Refactor Incidents view (collapsible cards with assigned analyst, SLA, MITRE tags)
  - `[x]` Refactor Investigation view (deep dive inspector, raw JSON schema, session details)
  - `[x]` Refactor SOAR Playbooks view (simulator triggers + visual execution node flow)
  - `[x]` Refactor Audit Trail view (decrypted logs browser)
  - `[x]` Refactor AI Insight Assistant (predefined incident details overview)
- `[x]` Verification
  - `[x]` Run Vite app and test live WebSockets telemetry
  - `[x]` Check incident generation and auto-locking
  - `[x]` Test AI Insight Assistant and visual SOAR flowchart animations
