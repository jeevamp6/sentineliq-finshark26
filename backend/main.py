import os
import json
import asyncio
import struct
import urllib.request
import urllib.error
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, BackgroundTasks, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from cryptography.fernet import Fernet
from backend.generator import LogGenerator, USERS
from backend.model import UEBAModel
from backend.soar import SOAREngine
from backend.pqc_vault import PQCQuantumSafeVault

# Manual dotenv parser
if os.path.exists(".env"):
    with open(".env", "r") as f:
        for line in f:
            line_str = line.strip()
            if line_str and not line_str.startswith("#") and "=" in line_str:
                key, val = line_str.split("=", 1)
                os.environ[key.strip()] = val.strip()

app = FastAPI(title="SentinelIQ Backend", version="1.0.0")

# Enable CORS for React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Core Instances
generator = LogGenerator()
model = UEBAModel()
soar_engine = SOAREngine()
pqc_vault = PQCQuantumSafeVault()

# Audit Log Encryption Setup
# Generate Fernet key (AES-128/256 symmetric encryption)
# NOTE: This AES-based encryption is a placeholder for a post-quantum Kyber/lattice-based encryption.
# In a production environment, this would be swapped out for post-quantum algorithms (e.g. ML-KEM)
# via the liboqs-python library to ensure security against future cryptographic threats.
fernet_key = Fernet.generate_key()
fernet = Fernet(fernet_key)
AUDIT_LOG_PATH = "audit_trail.enc"

# Store some sample secrets in PQC vault at startup
for uid in list(USERS.keys())[:5]:
    pqc_vault.store_secret(uid, "api_secret_key", f"pqc_sk_{uid}_xyz1024_hash_sig")
    pqc_vault.store_secret(uid, "db_password", f"db_pass_{uid}_super_secret_banking")

# WebSocket Connections
class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        # We broadcast as text containing JSON
        data = json.dumps(message)
        for connection in self.active_connections:
            try:
                await connection.send_text(data)
            except Exception:
                pass

manager = ConnectionManager()

# Queue for incoming events to be processed and streamed (demo attacks push here)
event_queue = asyncio.Queue()

def encrypt_and_log_audit(event):
    """
    Encrypts a flagged event with AES-256 (Fernet) and appends it to a local binary file.
    """
    event_str = json.dumps(event)
    encrypted_bytes = fernet.encrypt(event_str.encode("utf-8"))
    
    # Write length of encrypted bytes as 4-byte big-endian int, then the bytes
    with open(AUDIT_LOG_PATH, "ab") as f:
        f.write(struct.pack(">I", len(encrypted_bytes)))
        f.write(encrypted_bytes)

def read_and_decrypt_audit():
    """
    Reads the encrypted binary audit log, decrypts each record, and returns a list of dictionaries.
    """
    if not os.path.exists(AUDIT_LOG_PATH):
        return []
        
    events = []
    with open(AUDIT_LOG_PATH, "rb") as f:
        while True:
            len_bytes = f.read(4)
            if not len_bytes or len(len_bytes) < 4:
                break
            length = struct.unpack(">I", len_bytes)[0]
            encrypted_bytes = f.read(length)
            if len(encrypted_bytes) < length:
                break
            try:
                decrypted_bytes = fernet.decrypt(encrypted_bytes)
                events.append(json.loads(decrypted_bytes.decode("utf-8")))
            except Exception as e:
                print(f"Decryption error in audit trail: {e}")
    return events

# Background task generating normal logs continuously and pushing to queue
async def background_log_generator():
    await asyncio.sleep(2.0) # Wait for model to train
    while True:
        # If queue is empty, generate a normal event
        if event_queue.empty():
            normal_event = generator.generate_event()
            await event_queue.put(normal_event)
        await asyncio.sleep(1.2) # Generate log every 1.2s

# Processor task: reads events, scores them, updates SOAR, writes audit, broadcasts
async def event_processor():
    while True:
        event = await event_queue.get()
        
        # Check if user is already locked by SOAR
        user_id = event["user_id"]
        role = event["role"]
        current_state = soar_engine.get_user_state(user_id, role)
        
        if current_state["status"] == "locked":
            # If user is locked, restrict database, config change, and exports
            if event["action"] in ["db_query", "config_change", "data_export"]:
                event["status"] = "blocked"
                event["risk_score"] = 99
                event["explanation"] = f"SOAR Alert: Access BLOCKED because user account '{user_id}' is in a Locked state."
                event["mitre_techniques"] = [{"id": "T1562", "name": "SOAR Rule: Action Blocked", "tactic": "Response Automation"}]
                event["user_status"] = "locked"
                
                # Broadcast blocked event immediately
                await manager.broadcast(event)
                event_queue.task_done()
                continue

        # Score event using ML + Heuristic rules
        risk_score, explanation, mitre_mappings = model.score_event(event)
        
        # Evaluate with SOAR Engine
        state, triggered_actions = soar_engine.evaluate_event(event, risk_score, explanation, mitre_mappings)
        
        # Enrich event details
        event["risk_score"] = risk_score
        event["explanation"] = explanation
        event["mitre_techniques"] = mitre_mappings
        event["user_status"] = state["status"]
        if triggered_actions:
            event["soar_actions"] = triggered_actions
            
        # Log to local encrypted audit trail if risk score is high
        if risk_score >= 50:
            encrypt_and_log_audit(event)
            
        # Broadcast real-time event to clients
        await manager.broadcast(event)
        event_queue.task_done()

@app.on_event("startup")
async def startup_event():
    # 1. Train Model
    print("Generating baseline for model training...")
    baseline = generator.generate_baseline(10000)
    model.train(baseline)
    
    # 2. Start Background tasks
    asyncio.create_task(background_log_generator())
    asyncio.create_task(event_processor())
    print("SentinelIQ Engine started successfully.")

@app.websocket("/ws/events")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            # We keep the connection alive
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)

@app.post("/api/trigger-attack")
async def trigger_attack(payload: dict):
    attack_type = payload.get("attack_type")
    if not attack_type or attack_type not in [1, 2, 3, 4, 5]:
        raise HTTPException(status_code=400, detail="Invalid attack_type. Must be between 1 and 5.")
        
    # Generate the sequence of malicious logs
    sequence = {
        1: generator.trigger_attack_1,
        2: generator.trigger_attack_2,
        3: generator.trigger_attack_3,
        4: generator.trigger_attack_4,
        5: generator.trigger_attack_5,
    }[attack_type]()
    
    # Push sequence items into queue sequentially
    for evt in sequence:
        await event_queue.put(evt)
        
    return {"status": "triggered", "attack_type": attack_type, "events_injected": len(sequence)}

@app.get("/api/users/risk")
def get_user_risks():
    return soar_engine.get_all_states()

@app.get("/api/soar/incidents")
def get_incidents():
    return soar_engine.get_soc_queue()

@app.post("/api/unlock-user/{user_id}")
def unlock_user(user_id: str):
    success = soar_engine.unlock_user(user_id)
    if not success:
        raise HTTPException(status_code=404, detail="User not found in UEBA memory database.")
    return {"status": "success", "message": f"User {user_id} account unlocked successfully."}

@app.post("/api/lock-user/{user_id}")
def lock_user(user_id: str):
    success = soar_engine.lock_user(user_id)
    if not success:
        # If user not found in states, initialize them
        soar_engine.get_user_state(user_id, "employee")
        soar_engine.lock_user(user_id)
    return {"status": "success", "message": f"User {user_id} account locked successfully."}

@app.get("/api/audit-trail")
def get_audit_trail():
    events = read_and_decrypt_audit()
    return {
        "status": "decrypted",
        "file_size_bytes": os.path.exists(AUDIT_LOG_PATH) and os.path.getsize(AUDIT_LOG_PATH) or 0,
        "records_count": len(events),
        "events": events[::-1] # return newest first
    }

@app.get("/api/vault/status")
def get_vault_status():
    return pqc_vault.get_vault_status()

# AI Security Copilot Integrations
def query_groq_api(event_data: dict, question: str = None) -> str:
    api_key = os.environ.get("GROQ_API_KEY") or os.environ.get("VITE_GROQ_API_KEY")
    if not api_key:
        raise ValueError("Missing Groq API Key")
        
    url = "https://api.groq.com/openai/v1/chat/completions"
    
    system_prompt = (
        "You are SentinelIQ AI Security Copilot, an expert SOC analyst specializing in UEBA, "
        "Insider Threat Detection, SIEM investigations, MITRE ATT&CK, and incident response.\n"
        "Analyze the provided event data and provide concise but professional security analysis.\n"
        "Always answer in the following structure:\n\n"
        "1. Incident Summary\n"
        "2. Why User Was Flagged\n"
        "3. Why User Was Blocked\n"
        "4. Attack Type\n"
        "5. MITRE ATT&CK Techniques\n"
        "6. Severity\n"
        "7. Confidence Score\n"
        "8. Business Impact\n"
        "9. Recommended Actions\n"
        "10. Final Verdict."
    )
    
    user_content = f"Event Data:\n{json.dumps(event_data, indent=2)}"
    if question:
        user_content += f"\n\nAnalyst Inquiry:\n{question}"
        
    body = {
        "model": "llama-3.3-70b-versatile",
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content}
        ],
        "temperature": 0.2
    }
    
    req_data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=req_data,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        },
        method="POST"
    )
    
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            res_data = json.loads(response.read().decode("utf-8"))
            return res_data["choices"][0]["message"]["content"]
    except urllib.error.HTTPError as e:
        status_code = e.code
        try:
            error_body = e.read().decode("utf-8")
            print(f"Groq API HTTPError {status_code}: {error_body}")
            error_json = json.loads(error_body)
            error_message = error_json.get("error", {}).get("message", "API request failed")
        except Exception:
            error_message = f"HTTP Error {status_code}"
        raise HTTPException(status_code=status_code, detail=error_message)
    except urllib.error.URLError as e:
        print(f"Groq API URLError: {e.reason}")
        raise HTTPException(status_code=503, detail="Network connection to Groq API failed.")
    except Exception as e:
        print(f"Groq API Unexpected Error: {e}")
        raise HTTPException(status_code=500, detail="Internal server error calling Copilot API.")

@app.get("/api/copilot/status")
def get_copilot_status():
    api_key = os.environ.get("GROQ_API_KEY") or os.environ.get("VITE_GROQ_API_KEY")
    if not api_key:
        return {
            "status": "offline",
            "reason": "Missing Groq API Key"
        }
    return {
        "status": "online",
        "model": "llama-3.3-70b-versatile"
    }

@app.post("/api/copilot/analyze")
def analyze_event(payload: dict):
    event = payload.get("event")
    question = payload.get("question")
    if not event:
        raise HTTPException(status_code=400, detail="Event data is required.")
        
    try:
        analysis = query_groq_api(event, question)
        return {"status": "success", "analysis": analysis}
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
