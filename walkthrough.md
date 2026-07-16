# SentinelIQ Insider Threat Dashboard - Walkthrough

SentinelIQ is a modern, focused enterprise-grade SOC / UEBA command center. The layout is fully driven by real telemetry events streamed via WebSockets from the FastAPI backend.

## Key Features

### 1. Unified Navigation & Frame
*   **Sidebar Routing**: Left-hand navigation routes between:
    *   `Dashboard`: Operational monitoring, charts, and UEBA scoreboards.
    *   `Incidents Log`: Active case queue, SLA metrics, and mitigation controls.
    *   `Resolved Incidents`: History of resolved incidents, including resolution details and time-to-resolve.
    *   `Investigation`: Deep-dive event inspector, user timeline, and raw JSON logs.
    *   `SOAR Playbooks`: Simulation launchpad + visual flowchart.
    *   `Audit Trail`: Decrypted logs viewer.
*   **Heartbeat Monitor**: Bottom left corner displays real-time connection status (`LIVE COLLECTOR` or `DISCONNECTED`).
*   **Global Header**: Displays search bar, UTC system clock, notification bell with active alert badge, and profile credentials.

### 2. Premium Quantum-Safe Vault Card
*   **IBM Quantum Safe inspired design**: Futuristic glassmorphism card with glowing SVG circular gauge representing a **96% Quantum Safety Index**.
*   **PQC Compliance Metrics**: Displays symmetric cipher (`AES-256-GCM`), KEM (`ML-KEM-1024`), Harvest-Now-Decryption-Later protection (`ENABLED`), total encrypted log counts, key rotation intervals, and status indicators.

### 3. Dynamic Risk Score Color System
*   **Green (Low Risk, 0-39)**: Green borders, status dot indicators, and `🟢 LOW` badges.
*   **Yellow/Amber (Medium Risk, 40-69)**: Soft yellow left borders, amber status dots, and `🟡 MED` warning-pulsing badges.
*   **Red (High/Critical Risk, 70-100)**: Red left borders, red background tints, warning icons (`AlertTriangle`), and `🔴 HIGH` / `🔴 CRIT` pulsing alert badges.

### 4. Interactive SOAR & Incident Case Management
*   **Investigation Panel Action Buttons**: Allows manual administrative override with `[ Block User Account ]` and `[ Unblock & Restore Access ]` buttons.
*   **Status Selection**: Allows ticket status modification between `🔴 ACTIVE THREAT`, `🟡 UNDER INVESTIGATION`, `🟠 CONTAINED`, `🟢 RESOLVED`, and `⚫ CLOSED`.
*   **Resolution Audit Details**: Resolved tickets are moved to the `Resolved Incidents` tab showing the analyst name (`SOC_Analyst_01`), resolution time (`2m 31s`), action taken (`Account Restored`), and an animated success banner `✔ Incident Resolved Successfully`.

### 5. Groq Llama-3.3 AI Security Copilot
*   **Live Status Badge**: Displays `🟢 AI Copilot Online` (Model: `llama-3.3-70b-versatile`) when active, or `🔴 AI Copilot Offline` if the API key is missing.
*   **Automated Security Analysis**: Generates comprehensive structured incident briefings (Summary, Flagged/Blocked Reasons, Attack Type, MITRE techniques, severity, confidence, business impact, recommended actions, final verdict).
*   **Predefined Inquiries**: Quick clickable queries allowing analysts to ask:
    *   *Why was this user blocked?*
    *   *Is this a true positive?*
    *   *What attack does this resemble?*
    *   *What should the SOC analyst do next?*
    *   *Explain this event in simple terms.*

---

## Verification & Demo Flow

1.  **Open Dashboard**: Navigate to `http://localhost:5173`.
2.  **Verify Status**: Ensure the heartbeat displays `LIVE COLLECTOR` and the AI SOC Copilot displays `🟢 AI Copilot Online`.
3.  **Trigger Simulation**:
    *   Go to the `SOAR Playbooks` tab.
    *   Click **Playbook 1: Contractor Exfiltration (T1048)**.
    *   Observe the live feed scrolling. Low risk events will highlight in green; the exfiltration event will highlight in red with a warning icon.
4.  **Investigate Threat**:
    *   Select the high-risk exfiltration row from the feed.
    *   The view switches to `Investigation` automatically. Check the chronological user timeline, glowing MITRE matrix cells, and watch the **AI Security Copilot** analyze the incident.
    *   Click a predefined question (e.g. *Is this a true positive?*) to request immediate Groq insights.
5.  **Mitigate Case**:
    *   Click **Unblock & Restore Access** in the inspector, or select `🟢 RESOLVED` from the status dropdown on the incident card.
    *   Verify that the green animated transition banner overlay flashes in the top right.
    *   Navigate to the `Resolved Incidents` tab and verify that the incident has been logged inside history with resolution time metrics.
