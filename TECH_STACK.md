# Technology Stack & Architecture Decisions

| Layer | Choice | Why |
|---|---|---|
| Model | Python | Fast to script realistic-looking logs |
| Backend/API | FastAPI | Quick to stand up, serves both REST API and WebSocket for the live feed |
| Frontend | React + Recharts | Fast to build a clean live dashboard |
| Streaming simulation | Simple loop pushing events every 1-2s over WebSocket | No need for real Kafka in the prototype |
| Encryption | AES-256, with a clear "PQC-ready, Kyber integration in progress" note | Covers the Quantum-Proof Cryptography outcome without requiring a compiled liboqs dependency to run |
| Deployment | Docker Compose (backend + frontend, 2 containers) | Makes the "Ease of Deployment" story trivial to demo |

If liboqs-python install fails in your environment, don't spend more than 30 minutes on it — fall back to documenting the PQC design (which algorithm, where it sits in the flow, why Kyber/ML-KEM was chosen) and keep AES-256 running in the actual code. Be transparent about this trade-off if asked — a documented, honest scope decision is stronger than a broken build.
