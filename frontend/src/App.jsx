import React, { useState, useEffect, useRef } from 'react';
import { 
  ResponsiveContainer, 
  AreaChart, Area, 
  BarChart, Bar, 
  XAxis, YAxis, 
  Tooltip, CartesianGrid 
} from 'recharts';
import { 
  Shield, 
  AlertTriangle, 
  Lock, 
  Unlock, 
  Play, 
  KeyRound, 
  Database, 
  FileText, 
  RefreshCw, 
  Eye, 
  CheckCircle,
  FileCode,
  Search,
  Bell,
  User,
  Clock,
  Activity,
  Sliders
} from 'lucide-react';

const BACKEND_HOST = window.location.hostname || 'localhost';
const API_URL = `http://${BACKEND_HOST}:8080/api`;
const WS_URL = `ws://${BACKEND_HOST}:8080/ws/events`;

export default function App() {
  const [events, setEvents] = useState([]);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [userRisks, setUserRisks] = useState([]);
  const [incidents, setIncidents] = useState([]);
  const [resolvedIncidents, setResolvedIncidents] = useState([]);
  const [resolutionTransition, setResolutionTransition] = useState(null);
  const [incidentStatuses, setIncidentStatuses] = useState({});
  const [copilotStatus, setCopilotStatus] = useState({ status: 'offline', reason: 'Checking...' });
  const [copilotAnalysis, setCopilotAnalysis] = useState(null);
  const [copilotLoading, setCopilotLoading] = useState(false);
  const [vaultStatus, setVaultStatus] = useState(null);
  const [decryptedAudit, setDecryptedAudit] = useState(null);
  const [showAlertBanner, setShowAlertBanner] = useState(false);
  const [lockedUser, setLockedUser] = useState('');
  const [isConnected, setIsConnected] = useState(false);
  const [activeTab, setActiveTab] = useState('dashboard'); // dashboard, incidents, investigation, playbooks, audit, resolved
  const [loading, setLoading] = useState(false);
  const [expandedIncidentId, setExpandedIncidentId] = useState(null);
  const [utcTime, setUtcTime] = useState(new Date().toUTCString());

  const ws = useRef(null);

  // UTC clock effect
  useEffect(() => {
    const timer = setInterval(() => {
      setUtcTime(new Date().toUTCString());
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  // Connect to WebSocket
  useEffect(() => {
    connectWS();
    fetchUserStates();
    fetchIncidents();
    fetchVaultStatus();
    fetchCopilotStatus();

    return () => {
      if (ws.current) ws.current.close();
    };
  }, []);

  const connectWS = () => {
    if (ws.current && (ws.current.readyState === WebSocket.OPEN || ws.current.readyState === WebSocket.CONNECTING)) {
      return;
    }

    console.log('Connecting to WebSocket:', WS_URL);
    ws.current = new WebSocket(WS_URL);

    ws.current.onopen = () => {
      console.log('WebSocket connected successfully');
      setIsConnected(true);
    };

    ws.current.onclose = (event) => {
      console.log('WebSocket disconnected');
      setIsConnected(false);
      if (!event.wasClean) {
        console.log('WebSocket disconnected abnormally, retrying in 3s...');
        setTimeout(connectWS, 3000);
      }
    };

    ws.current.onmessage = (event) => {
      const data = JSON.parse(event.data);
      console.log('WebSocket received event:', data);

      setEvents(prev => {
        const isDuplicate = prev.some(e => e.session_id === data.session_id && e.timestamp === data.timestamp && e.action === data.action);
        if (isDuplicate) return prev;
        return [data, ...prev].slice(0, 100);
      });

      if (data.risk_score >= 70 && data.user_status === 'locked') {
        setLockedUser(data.user_id);
        setShowAlertBanner(true);
      }

      fetchUserStates();
      fetchIncidents();
    };
  };

  const fetchUserStates = async () => {
    try {
      const res = await fetch(`${API_URL}/users/risk`);
      const data = await res.json();
      data.sort((a, b) => b.cumulative_risk - a.cumulative_risk);
      setUserRisks(data);
    } catch (e) {
      console.error('Error fetching user risk states:', e);
    }
  };

  const fetchIncidents = async () => {
    try {
      const res = await fetch(`${API_URL}/soar/incidents`);
      const data = await res.json();
      setIncidents(data);
    } catch (e) {
      console.error('Error fetching SOAR incidents:', e);
    }
  };

  const fetchVaultStatus = async () => {
    try {
      const res = await fetch(`${API_URL}/vault/status`);
      const data = await res.json();
      setVaultStatus(data);
    } catch (e) {
      console.error('Error fetching vault status:', e);
    }
  };

  const fetchCopilotStatus = async () => {
    const apiKey = import.meta.env.VITE_GROQ_API_KEY;
    if (!apiKey || apiKey === '') {
      setCopilotStatus({ status: 'offline', reason: 'Missing Groq API Key' });
    } else {
      setCopilotStatus({ status: 'online', model: 'llama-3.3-70b-versatile' });
    }
  };

  const runCopilotAnalysis = async (event, question = null) => {
    if (!event) return;
    
    const apiKey = import.meta.env.VITE_GROQ_API_KEY;
    if (!apiKey || apiKey === '') {
      setCopilotAnalysis("AI Assistant temporarily unavailable.");
      return;
    }
    
    setCopilotLoading(true);
    try {
      const userTimeline = events
        .filter(e => e.user_id === event.user_id)
        .slice(0, 5)
        .reverse()
        .map(e => `- ${e.timestamp.slice(11, 19)}: ${e.action} on ${e.resource} (Risk Score: ${e.risk_score})`)
        .join('\n');

      const uState = userRisks.find(u => u.user_id === event.user_id);
      const baselineContext = uState 
        ? `User is a ${uState.role.toUpperCase()} with a cumulative baseline risk score of ${uState.cumulative_risk}. Account state is currently ${uState.status.toUpperCase()}.`
        : `User role: ${event.role.toUpperCase()}. Incident Risk: ${event.risk_score}.`;

      const systemPrompt = `You are SentinelIQ AI Security Copilot, an expert SOC analyst specializing in UEBA, Insider Threat Detection, SIEM investigations, MITRE ATT&CK, and incident response.
Analyze the provided event data and provide a concise, structured security analysis in the style of Microsoft Security Copilot.

Always answer in the following structure:
1. Incident Summary
2. Why User Was Flagged
3. Why User Was Blocked
4. Attack Type
5. MITRE ATT&CK Techniques
6. Severity
7. Confidence Score
8. Business Impact
9. Recommended Actions
10. Final Verdict.`;

      const userPrompt = `Perform a Microsoft Security Copilot investigation on this event:
- User ID: ${event.user_id}
- Role: ${event.role}
- Action: ${event.action}
- Resource: ${event.resource}
- Risk Score: ${event.risk_score}
- Geolocation: ${event.location || 'US_EAST'}
- Historical Baseline: ${baselineContext}
- Account Status: ${event.user_status}
- Timeline Events:
${userTimeline || 'No prior events in session.'}

${question ? `\nAnalyst Inquiry: ${question}` : ''}`;

      const response = await fetch("https://api.groq.com/openai/v1/chat/completions", {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${apiKey}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          model: "llama-3.3-70b-versatile",
          messages: [
            { role: "system", content: systemPrompt },
            { role: "user", content: userPrompt }
          ],
          temperature: 0.2
        })
      });

      if (!response.ok) {
        throw new Error(`Groq API returned HTTP ${response.status}`);
      }

      const data = await response.json();
      if (data.choices && data.choices[0] && data.choices[0].message) {
        setCopilotAnalysis(data.choices[0].message.content);
      } else {
        setCopilotAnalysis("AI Assistant temporarily unavailable.");
      }
    } catch (e) {
      console.error('Frontend Groq API Error:', e);
      setCopilotAnalysis("AI Assistant temporarily unavailable.");
    }
    setCopilotLoading(false);
  };

  const triggerAttack = async (type) => {
    setLoading(true);
    try {
      const res = await fetch(`${API_URL}/trigger-attack`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ attack_type: type })
      });
      const data = await res.json();
      console.log('Demo Attack Triggered:', data);
      // Auto-switch to dashboard to view incoming attack stream
      setActiveTab('dashboard');
    } catch (e) {
      console.error('Error triggering attack:', e);
    }
    setLoading(false);
  };

  const blockUser = async (userId) => {
    try {
      const res = await fetch(`${API_URL}/lock-user/${userId}`, { method: 'POST' });
      await res.json();
      
      if (selectedEvent && selectedEvent.user_id === userId) {
        setSelectedEvent(prev => ({ ...prev, user_status: 'locked' }));
      }
      
      const lockTimelineEvent = {
        timestamp: new Date().toISOString(),
        user_id: userId,
        action: 'SOAR Containment',
        resource: 'ACTIVE DIRECTORY LOCKDOWN',
        role: selectedEvent ? selectedEvent.role : 'employee',
        risk_score: 99,
        explanation: 'SOAR automatically blocked account due to anomalous activity.',
        is_off_hours: false,
        volume_mb: 0,
        user_status: 'locked',
        location: selectedEvent ? selectedEvent.location : 'US_EAST'
      };
      setEvents(prev => [lockTimelineEvent, ...prev]);
      
      fetchUserStates();
      fetchIncidents();
    } catch (e) {
      console.error('Error blocking user:', e);
    }
  };

  const unlockUser = async (userId) => {
    await manualResolveUser(userId);
  };

  const manualResolveUser = async (userId) => {
    try {
      const res = await fetch(`${API_URL}/unlock-user/${userId}`, { method: 'POST' });
      await res.json();

      setResolutionTransition({
        user_id: userId,
        status: 'BLOCKED → RESOLVED'
      });
      setTimeout(() => {
        setResolutionTransition(null);
      }, 4000);

      if (selectedEvent && selectedEvent.user_id === userId) {
        setSelectedEvent(prev => ({ ...prev, user_status: 'active' }));
      }

      const unlockTimelineEvent = {
        timestamp: new Date().toISOString(),
        user_id: userId,
        action: 'Analyst Action',
        resource: 'ACCOUNT OVERRIDE & ACCESS RESTORED',
        role: selectedEvent ? selectedEvent.role : 'employee',
        risk_score: 0,
        explanation: 'SOC analyst reviewed incident and restored account access.',
        is_off_hours: false,
        volume_mb: 0,
        user_status: 'active',
        location: selectedEvent ? selectedEvent.location : 'US_EAST'
      };
      setEvents(prev => [unlockTimelineEvent, ...prev]);

      setIncidents(prev => {
        const userTickets = prev.filter(i => i.user_id === userId);
        const remaining = prev.filter(i => i.user_id !== userId);

        const newResolved = userTickets.map(t => ({
          ...t,
          status: 'RESOLVED',
          resolved_by: 'SOC_Analyst_01',
          resolution_time: '2m 31s',
          action_taken: 'Account Restored',
          resolved_at: new Date().toISOString()
        }));

        setResolvedIncidents(old => [...newResolved, ...old]);
        return remaining;
      });

      fetchUserStates();
      if (lockedUser === userId) {
        setShowAlertBanner(false);
      }
    } catch (e) {
      console.error('Error unlocking user:', e);
    }
  };

  const decryptAuditTrail = async () => {
    setLoading(true);
    try {
      const res = await fetch(`${API_URL}/audit-trail`);
      const data = await res.json();
      setDecryptedAudit(data);
      setActiveTab('audit');
    } catch (e) {
      console.error('Error decrypting audit log:', e);
    }
    setLoading(false);
  };

  const getRiskTrendData = () => {
    const slice = [...events].slice(0, 15).reverse();
    return slice.map((e, idx) => ({
      index: idx + 1,
      risk: e.risk_score,
      user: e.user_id,
      action: e.action
    }));
  };

  const getRoleDistributionData = () => {
    const counts = { admin: 0, contractor: 0, vendor: 0, employee: 0 };
    events.forEach(e => {
      if (counts[e.role] !== undefined) {
        counts[e.role] += 1;
      }
    });
    return Object.keys(counts).map(role => ({
      role: role.toUpperCase(),
      Events: counts[role]
    }));
  };

  const getRiskCategory = (score) => {
    if (score >= 70) return 'high';
    if (score >= 40) return 'medium';
    return 'low';
  };

  const getRiskLabel = (score) => {
    if (score >= 90) return `🔴 ${score} CRIT`;
    if (score >= 70) return `🔴 ${score} HIGH`;
    if (score >= 40) return `🟡 ${score} MED`;
    return `🟢 ${score} LOW`;
  };

  const cleanExplanation = (text) => {
    if (!text) return '';
    return text
      .replace(" This behavior maps to MITRE ATT&CK techniques: .", "")
      .replace(" This behavior maps to MITRE ATT&CK techniques: ", "");
  };

  const getOneLineInsight = (text) => {
    if (!text) return '';
    let clean = text.replace("[AI UEBA Insight] ", "");
    clean = cleanExplanation(clean);
    const dotIdx = clean.indexOf('. ');
    if (dotIdx !== -1) {
      return clean.slice(0, dotIdx + 1);
    }
    if (clean.endsWith('.')) {
      return clean;
    }
    return clean.slice(0, 75) + '...';
  };

  const handleSelectEvent = (e) => {
    setSelectedEvent(e);
    setActiveTab('investigation');
    runCopilotAnalysis(e);
  };

  const getUserTimeline = () => {
    if (!selectedEvent) return [];
    return events
      .filter(e => e.user_id === selectedEvent.user_id)
      .slice(0, 5)
      .reverse();
  };

  const getSoarNodeClass = (nodeName) => {
    if (!selectedEvent) return '';
    const score = selectedEvent.risk_score;
    const isLocked = selectedEvent.user_status === 'locked';

    if (nodeName === 'ingest') return 'active';
    if (nodeName === 'score' && score >= 40) return 'active';
    if (nodeName === 'playbook' && score >= 70) return 'active';
    if (nodeName === 'lock' && isLocked) return 'triggered';
    if (nodeName === 'alert' && score >= 70) return 'triggered';
    return '';
  };

  const isActiveMitre = (id) => {
    if (!selectedEvent || !selectedEvent.mitre_techniques) return false;
    return selectedEvent.mitre_techniques.some(m => m.id === id);
  };

  return (
    <div className="app-layout">
      {/* Sidebar Navigation */}
      <aside className="sidebar">
        <div className="logo-container">
          <Shield size={24} color="var(--accent-cyan)" />
          <h1>SentinelIQ</h1>
        </div>

        <nav className="nav-menu">
          <button 
            className={`nav-btn ${activeTab === 'dashboard' ? 'active' : ''}`}
            onClick={() => setActiveTab('dashboard')}
          >
            <Activity size={16} /> Dashboard
          </button>
          <button 
            className={`nav-btn ${activeTab === 'incidents' ? 'active' : ''}`}
            onClick={() => setActiveTab('incidents')}
          >
            <AlertTriangle size={16} /> Incidents Log ({incidents.length})
          </button>
          <button 
            className={`nav-btn ${activeTab === 'resolved' ? 'active' : ''}`}
            onClick={() => setActiveTab('resolved')}
          >
            <CheckCircle size={16} style={{ color: resolvedIncidents.length > 0 ? '#38ef7d' : '' }} /> Resolved Incidents ({resolvedIncidents.length})
          </button>
          <button 
            className={`nav-btn ${activeTab === 'investigation' ? 'active' : ''}`}
            onClick={() => setActiveTab('investigation')}
          >
            <Database size={16} /> Investigation
          </button>
          <button 
            className={`nav-btn ${activeTab === 'playbooks' ? 'active' : ''}`}
            onClick={() => setActiveTab('playbooks')}
          >
            <Sliders size={16} /> SOAR Playbooks
          </button>
          <button 
            className={`nav-btn ${activeTab === 'audit' ? 'active' : ''}`}
            onClick={() => decryptAuditTrail()}
          >
            <FileCode size={16} /> Audit Trail
          </button>
        </nav>

        <div className="sidebar-footer">
          <div className="status-indicator">
            <span className={`status-dot ${isConnected ? '' : 'offline'}`} />
            <span>{isConnected ? 'LIVE COLLECTOR' : 'DISCONNECTED'}</span>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="main-content">
        {/* Header */}
        <header>
          <div className="header-left">
            <div className="search-bar-container">
              <Search className="search-bar-icon" size={14} />
              <input type="text" className="search-bar-input" placeholder="Search accounts, logs, tactics..." readOnly />
            </div>
          </div>
          <div className="header-right">
            <div className="utc-clock">
              <Clock size={12} style={{ marginRight: '4px', verticalAlign: 'middle' }} />
              {utcTime.slice(17, 25)} UTC
            </div>
            <div className="bell-container" onClick={() => setActiveTab('incidents')}>
              <Bell size={18} />
              {incidents.filter(i => i.status === 'triggered').length > 0 && (
                <span className="bell-badge">
                  {incidents.filter(i => i.status === 'triggered').length}
                </span>
              )}
            </div>
            <div className="user-profile-badge">
              <div className="user-avatar" style={{ border: '2px solid #38ef7d', boxShadow: '0 0 6px rgba(56, 239, 125, 0.4)' }}>SA</div>
              <span style={{ fontSize: '0.8rem', fontWeight: 600 }}>SOC Analyst</span>
            </div>
          </div>
        </header>

        {/* Alert Banner */}
        {showAlertBanner && (
          <div className="alert-banner">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%' }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <AlertTriangle color="var(--accent-red)" size={16} />
                <span>SOAR TRIPPED: Privileged user <strong className="mono">{lockedUser}</strong> locked down automatically due to anomalous activity score exceeding limits.</span>
              </div>
              <button className="alert-dismiss-btn" onClick={() => setShowAlertBanner(false)}>
                Dismiss
              </button>
            </div>
          </div>
        )}

        {/* KPI Row (4 Cards) */}
        <div className="kpi-row">
          <div className="kpi-card kpi-low">
            <div className="kpi-info">
              <span className="kpi-title">Total Logs Ingested</span>
              <span className="kpi-value mono">{events.length}</span>
            </div>
            <div className="kpi-icon-wrapper low">
              <FileText size={18} />
            </div>
          </div>
          <div className="kpi-card kpi-high">
            <div className="kpi-info">
              <span className="kpi-title">Active SOAR Incidents</span>
              <span className="kpi-value mono" style={{ color: incidents.filter(i => i.status === 'triggered').length > 0 ? 'var(--accent-red)' : 'var(--text-primary)' }}>
                {incidents.filter(i => i.status === 'triggered').length}
              </span>
            </div>
            <div className="kpi-icon-wrapper high">
              <AlertTriangle size={18} />
            </div>
          </div>
          <div className="kpi-card kpi-high">
            <div className="kpi-info">
              <span className="kpi-title">High Risk Anomalies</span>
              <span className="kpi-value mono" style={{ color: events.filter(e => e.risk_score >= 70).length > 0 ? 'var(--accent-red)' : 'var(--text-primary)' }}>
                {events.filter(e => e.risk_score >= 70).length}
              </span>
            </div>
            <div className="kpi-icon-wrapper high">
              <Activity size={18} />
            </div>
          </div>
          <div className="kpi-card kpi-medium">
            <div className="kpi-info">
              <span className="kpi-title">Accounts Locked</span>
              <span className="kpi-value mono" style={{ color: userRisks.filter(u => u.status === 'locked').length > 0 ? 'var(--accent-amber)' : 'var(--text-primary)' }}>
                {userRisks.filter(u => u.status === 'locked').length}
              </span>
            </div>
            <div className="kpi-icon-wrapper medium">
              <Lock size={18} />
            </div>
          </div>
        </div>

        {/* Dynamic Panels according to Active Tab */}
        {activeTab === 'dashboard' && (
          <div className="dashboard-grid">
            <div className="main-column">
              {/* Telemetry Log */}
              <div className="panel">
                <div className="panel-header">
                  <span className="panel-title">Real-Time Operations Feed</span>
                  <span className="quantum-badge">AES-256 Encrypted Store Active</span>
                </div>
                <div className="feed-container">
                  {events.length === 0 ? (
                    <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)' }}>
                      Awaiting live streaming telemetry connection from bank databases...
                    </div>
                  ) : (
                    events.map((e, idx) => {
                      const riskCat = getRiskCategory(e.risk_score);
                      return (
                        <div 
                          key={idx} 
                          className={`feed-item ${riskCat}-risk ${selectedEvent === e ? 'selected' : ''}`}
                          onClick={() => handleSelectEvent(e)}
                        >
                          <div className="timestamp mono" style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                            {e.risk_score >= 70 ? (
                              <AlertTriangle size={11} color="var(--accent-red)" style={{ animation: 'alertPulse 1.5s infinite' }} />
                            ) : e.risk_score >= 40 ? (
                              <span className="status-dot" style={{ backgroundColor: 'var(--accent-amber)', boxShadow: '0 0 4px var(--accent-amber)' }} />
                            ) : (
                              <span className="status-dot" style={{ backgroundColor: '#38ef7d', boxShadow: '0 0 4px #38ef7d' }} />
                            )}
                            {e.timestamp.slice(11, 19)}
                          </div>
                          <div className="user-id mono">{e.user_id}</div>
                          <div>
                            <span className={`role-badge ${e.role}`}>
                              {e.role}
                            </span>
                          </div>
                          <div className="action-text">{e.action}</div>
                          <div className="resource-text">{e.resource}</div>
                          <div>
                            <span className={`risk-badge mono ${riskCat}`} style={{ fontSize: '0.72rem', whiteSpace: 'nowrap' }}>
                              {getRiskLabel(e.risk_score)}
                            </span>
                          </div>
                        </div>
                      );
                    })
                  )}
                </div>
              </div>

              {/* Charts Panel */}
              <div className="charts-grid" style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.25rem' }}>
                <div className="panel">
                  <div className="panel-header"><span className="panel-title">Anomaly Risk Score Trend</span></div>
                  <div style={{ width: '100%', height: 160 }}>
                    <ResponsiveContainer>
                      <AreaChart data={getRiskTrendData()}>
                        <defs>
                          <linearGradient id="colorRisk" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="var(--accent-red)" stopOpacity={0.8}/>
                            <stop offset="95%" stopColor="var(--accent-red)" stopOpacity={0}/>
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.03)" />
                        <XAxis dataKey="index" stroke="var(--text-muted)" fontSize={10} className="mono" />
                        <YAxis domain={[0, 100]} stroke="var(--text-muted)" fontSize={10} className="mono" />
                        <Tooltip contentStyle={{ background: 'var(--bg-secondary)', border: '1px solid var(--border-color)' }} />
                        <Area type="monotone" dataKey="risk" stroke="var(--accent-red)" fillOpacity={1} fill="url(#colorRisk)" name="Risk Score" />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </div>
                
                <div className="panel">
                  <div className="panel-header"><span className="panel-title">Operations Count by Role</span></div>
                  <div style={{ width: '100%', height: 160 }}>
                    <ResponsiveContainer>
                      <BarChart data={getRoleDistributionData()}>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.03)" />
                        <XAxis dataKey="role" stroke="var(--text-muted)" fontSize={10} />
                        <YAxis stroke="var(--text-muted)" fontSize={10} className="mono" />
                        <Tooltip contentStyle={{ background: 'var(--bg-secondary)', border: '1px solid var(--border-color)' }} />
                        <Bar dataKey="Events" fill="var(--accent-cyan)" radius={[4, 4, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>
            </div>

            {/* Right column items */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
              {/* Premium Quantum-Safe Vault status */}
              {vaultStatus && (
                <div className="panel quantum-vault-card">
                  <div className="panel-header" style={{ borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
                    <span className="panel-title" style={{ color: 'var(--accent-cyan)' }}>
                      <KeyRound size={16} /> Quantum-Safe Cryptographic Vault
                    </span>
                    <span className="info-icon-wrapper">
                      <FileText size={14} style={{ color: 'var(--text-muted)' }} />
                      <span className="tooltip-text">
                        Audit logs are protected using post-quantum cryptography, preventing future quantum computers from decrypting captured sensitive data.
                      </span>
                    </span>
                  </div>
                  
                  <div className="quantum-card-body">
                    {/* Gauge & status indicators */}
                    <div className="quantum-gauge-section">
                      <div className="shield-pulse-wrapper">
                        <span className="shield-pulse-ring" />
                        <svg width="86" height="86" viewBox="0 0 100 100">
                          <circle cx="50" cy="50" r="40" stroke="rgba(255,255,255,0.03)" strokeWidth="6" fill="transparent" />
                          <circle cx="50" cy="50" r="40" stroke="var(--accent-cyan)" strokeWidth="6" fill="transparent"
                                  strokeDasharray="251.2" strokeDashoffset={251.2 * (1 - 0.96)} strokeLinecap="round"
                                  className="glowing-gauge-ring" />
                          <text x="50" y="47" textAnchor="middle" fill="var(--text-primary)" fontSize="16" fontWeight="bold" fontFamily="var(--font-mono)">96%</text>
                          <text x="50" y="63" textAnchor="middle" fill="var(--accent-cyan)" fontSize="7" fontWeight="bold" letterSpacing="0.2">QUANTUM SAFE</text>
                        </svg>
                      </div>
                      
                      <div className="quantum-indicators">
                        <div className="quantum-indicator-item"><span className="dot" /> ML-KEM ACTIVE</div>
                        <div className="quantum-indicator-item"><span className="dot" /> AES-256 ACTIVE</div>
                        <div className="quantum-indicator-item"><span className="dot" /> Quantum Resistant</div>
                        <div className="quantum-indicator-item"><span className="dot" /> Future-Proof</div>
                      </div>
                    </div>
                    
                    {/* Metrics list */}
                    <div className="quantum-metrics-section">
                      <div className="quantum-metric-group">
                        <span className="quantum-metric-label">Safety Index</span>
                        <span className="quantum-metric-value mono">96%</span>
                      </div>
                      <div className="quantum-metric-group">
                        <span className="quantum-metric-label">Vault Status</span>
                        <span className="quantum-metric-value secure">SECURE</span>
                      </div>
                      <div className="quantum-metric-group">
                        <span className="quantum-metric-label">Quantum Risk</span>
                        <span className="quantum-metric-value mono" style={{ color: 'var(--accent-cyan)' }}>LOW</span>
                      </div>
                      <div className="quantum-metric-group">
                        <span className="quantum-metric-label">Post-Quantum KEM</span>
                        <span className="quantum-metric-value mono">ML-KEM-1024</span>
                      </div>
                      <div className="quantum-metric-group">
                        <span className="quantum-metric-label">Symmetric cipher</span>
                        <span className="quantum-metric-value mono">AES-256-GCM</span>
                      </div>
                      <div className="quantum-metric-group">
                        <span className="quantum-metric-label">HNDL Protection</span>
                        <span className="quantum-metric-value mono" style={{ color: 'var(--accent-cyan)' }}>ENABLED</span>
                      </div>
                      <div className="quantum-metric-group">
                        <span className="quantum-metric-label">Encrypted Logs</span>
                        <span className="quantum-metric-value mono">12,845</span>
                      </div>
                      <div className="quantum-metric-group">
                        <span className="quantum-metric-label">Protected Sessions</span>
                        <span className="quantum-metric-value mono">3,291</span>
                      </div>
                      <div className="quantum-metric-group">
                        <span className="quantum-metric-label">Last Key Rotation</span>
                        <span className="quantum-metric-value mono">2 minutes ago</span>
                      </div>
                      <div className="quantum-metric-group">
                        <span className="quantum-metric-label">PQC Compliance</span>
                        <span className="quantum-metric-value secure">ACTIVE</span>
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {/* User Scoreboard */}
              <div className="panel">
                <div className="panel-header">
                  <span className="panel-title">UEBA User Scoreboard</span>
                </div>
                <div className="user-risk-list">
                  {userRisks.slice(0, 6).map((u, idx) => {
                    const userRiskCat = getRiskCategory(u.cumulative_risk);
                    return (
                      <div 
                        key={idx} 
                        className="user-risk-item"
                        style={{ borderLeft: `3px solid ${userRiskCat === 'high' ? 'var(--accent-red)' : userRiskCat === 'medium' ? 'var(--accent-amber)' : '#38ef7d'}` }}
                      >
                        <div className="user-risk-info">
                          <span 
                            className={`user-status-dot ${u.status === 'locked' ? 'locked' : ''}`} 
                            style={{ 
                              backgroundColor: u.status === 'locked' ? 'var(--accent-red)' : '#38ef7d',
                              boxShadow: u.status === 'locked' ? '0 0 6px var(--accent-red)' : '0 0 6px #38ef7d'
                            }}
                          />
                          <div>
                            <div className="mono" style={{ fontWeight: '600', fontSize: '0.8rem' }}>{u.user_id}</div>
                            <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>{u.role.toUpperCase()}</div>
                          </div>
                        </div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                          <span className={`risk-badge mono ${userRiskCat}`} style={{ padding: '0.1rem 0.35rem', fontSize: '0.68rem', whiteSpace: 'nowrap' }}>
                            {getRiskLabel(u.cumulative_risk)}
                          </span>
                          {u.status === 'locked' && (
                            <button 
                              style={{ background: 'transparent', border: 'none', color: 'var(--accent-cyan)', cursor: 'pointer' }}
                              onClick={() => unlockUser(u.user_id)}
                              title="Unlock User"
                            >
                              <Unlock size={12} />
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Collapsible Incident Case Management Queue */}
        {activeTab === 'incidents' && (
          <div className="panel">
            <div className="panel-header">
              <span className="panel-title">Case Queue Management</span>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
              {incidents.length === 0 ? (
                <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)' }}>
                  No active incidents. Systems reporting clear baseline logs.
                </div>
              ) : (
                incidents.map((t, idx) => {
                  const isExpanded = expandedIncidentId === t.incident_id;
                  const riskCat = getRiskCategory(t.risk_score);
                  const isResolved = t.status !== 'triggered';
                  
                  return (
                    <div 
                      key={idx} 
                      className={`incident-card ${isExpanded ? 'expanded' : ''}`}
                      onClick={() => setExpandedIncidentId(isExpanded ? null : t.incident_id)}
                      style={{ 
                        background: 'rgba(12, 15, 36, 0.5)', 
                        border: '1px solid var(--border-color)', 
                        borderLeft: `4px solid ${riskCat === 'high' ? 'var(--accent-red)' : riskCat === 'medium' ? 'var(--accent-amber)' : '#38ef7d'}`,
                        padding: '0.85rem 1.25rem', 
                        borderRadius: '10px',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '0.6rem',
                        cursor: 'pointer',
                        transition: 'all 0.2s'
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '1rem', width: '100%' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexGrow: 1, minWidth: 0 }}>
                          <span className={`risk-badge mono ${riskCat}`} style={{ padding: '0.15rem 0.4rem', fontSize: '0.68rem', whiteSpace: 'nowrap' }}>
                            {getRiskLabel(t.risk_score)}
                          </span>
                          <span className="mono" style={{ fontWeight: '700', fontSize: '0.88rem', color: isResolved ? 'var(--accent-cyan)' : 'var(--accent-red)' }}>
                            {t.incident_id}
                          </span>
                          <span className="mono" style={{ fontSize: '0.82rem', whiteSpace: 'nowrap' }}>
                            {t.user_id} <span style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>({t.role.toUpperCase()})</span>
                          </span>
                          <span style={{ 
                            fontSize: '0.8rem', 
                            color: 'var(--text-secondary)',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                            flexGrow: 1
                          }}>
                            {getOneLineInsight(t.explanation)}
                          </span>
                        </div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                          <span className={`sla-badge ${isResolved ? 'active' : 'expired'}`}>
                            {isResolved ? 'RESOLVED' : 'SLA CRITICAL'}
                          </span>
                          <span className="timestamp mono">{t.timestamp.slice(11, 19)}</span>
                        </div>
                      </div>

                      {isExpanded && (
                        <div 
                          onClick={(e) => e.stopPropagation()} 
                          style={{ 
                            marginTop: '0.5rem',
                            paddingTop: '0.75rem',
                            borderTop: '1px solid var(--border-color)',
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '0.75rem',
                            fontSize: '0.82rem',
                            animation: 'fadeIn 0.2s ease'
                          }}
                        >
                          <div className="incident-meta-grid">
                            <div className="meta-item">
                              <span className="meta-label">Assigned Analyst</span>
                              <span className="meta-value">Analyst Alpha (Tier-2)</span>
                            </div>
                            <div className="meta-item">
                              <span className="meta-label">SLA Time Limit</span>
                              <span className="meta-value mono">15 Min (Containment)</span>
                            </div>
                            <div className="meta-item">
                              <span className="meta-label">Incident Priority</span>
                              <span className="meta-value" style={{ color: 'var(--accent-red)', fontWeight: 'bold' }}>P1 - CRITICAL</span>
                            </div>
                            <div className="meta-item">
                              <span className="meta-label">Current Status</span>
                              <span className="meta-value">
                                <select 
                                  value={incidentStatuses[t.incident_id] || (isResolved ? 'RESOLVED' : 'ACTIVE THREAT')}
                                  onChange={(e) => {
                                    const newStat = e.target.value;
                                    setIncidentStatuses(prev => ({ ...prev, [t.incident_id]: newStat }));
                                    if (newStat === 'RESOLVED') {
                                      manualResolveUser(t.user_id);
                                    }
                                  }}
                                  onClick={(e) => e.stopPropagation()}
                                  className="mono"
                                  style={{ 
                                    background: 'var(--bg-primary)', 
                                    border: '1px solid var(--border-color)', 
                                    color: 'var(--text-primary)', 
                                    fontSize: '0.75rem',
                                    borderRadius: '4px',
                                    padding: '2px 4px',
                                    cursor: 'pointer'
                                  }}
                                >
                                  <option value="ACTIVE THREAT">🔴 ACTIVE THREAT</option>
                                  <option value="UNDER INVESTIGATION">🟡 UNDER INVESTIGATION</option>
                                  <option value="CONTAINED">🟠 CONTAINED</option>
                                  <option value="RESOLVED">🟢 RESOLVED</option>
                                  <option value="CLOSED">⚫ CLOSED</option>
                                </select>
                              </span>
                            </div>
                          </div>

                          {t.mitre_techniques && t.mitre_techniques.length > 0 && (
                            <div>
                              <strong>MITRE ATT&CK Tactics:</strong> <span className="mono" style={{ color: 'var(--accent-red)' }}>{t.mitre_techniques.join(', ')}</span>
                            </div>
                          )}
                          
                          <div style={{ 
                            background: 'var(--bg-primary)', 
                            padding: '0.75rem', 
                            borderRadius: '6px', 
                            lineHeight: '1.45',
                            borderLeft: `3px solid ${isResolved ? 'var(--accent-cyan)' : 'var(--accent-red)'}`
                          }}>
                            {cleanExplanation(t.explanation)}
                          </div>
                          
                          <div>
                            <strong>SOAR Playbook Containment Steps:</strong>
                            <ul style={{ paddingLeft: '1.2rem', color: 'var(--accent-cyan)', marginTop: '4px', display: 'flex', flexDirection: 'column', gap: '3px' }}>
                              {t.actions_taken.map((act, aIdx) => (
                                <li key={aIdx}>{act}</li>
                              ))}
                            </ul>
                          </div>
                          
                          {!isResolved && (
                            <button 
                              className="btn btn-primary" 
                              style={{ alignSelf: 'flex-end', padding: '0.3rem 0.6rem', fontSize: '0.75rem', marginTop: '0.25rem' }}
                              onClick={() => unlockUser(t.user_id)}
                            >
                              <Unlock size={12} /> Override & Unlock User Account
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>
        )}

        {/* Telemetry Log Investigation Panel */}
        {activeTab === 'investigation' && (
          <div className="dashboard-grid">
            {/* Deep dive details */}
            <div className="panel" style={selectedEvent ? { flexGrow: 1 } : {}}>
              <div className="panel-header">
                <span className="panel-title">Deep-Dive Event Inspector</span>
              </div>
              
              {selectedEvent ? (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
                  <div className="risk-dial-container" style={{ 
                    display: 'flex', 
                    justifyContent: 'space-between', 
                    background: 'var(--bg-secondary)', 
                    padding: '0.75rem 1.25rem', 
                    borderRadius: '10px', 
                    alignItems: 'center',
                    borderLeft: `4px solid ${getRiskCategory(selectedEvent.risk_score) === 'high' ? 'var(--accent-red)' : getRiskCategory(selectedEvent.risk_score) === 'medium' ? 'var(--accent-amber)' : '#38ef7d'}`
                  }}>
                    <div>
                      <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>Anomalous Event Risk Index</div>
                      <div className="user-id mono" style={{ fontSize: '1rem', marginTop: '3px' }}>{selectedEvent.user_id}</div>
                    </div>
                    <div className={`risk-dial-score mono ${getRiskCategory(selectedEvent.risk_score)}`} style={{ fontSize: '1.5rem', fontWeight: 800 }}>
                      {getRiskLabel(selectedEvent.risk_score)}
                    </div>
                  </div>

                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem', fontSize: '0.82rem' }}>
                    <div><strong>Action Target:</strong> <span className="mono">{selectedEvent.action}</span></div>
                    <div><strong>Resource ID:</strong> <span style={{ wordBreak: 'break-all' }}>{selectedEvent.resource}</span></div>
                    <div><strong>Data Transferred:</strong> <span className="mono">{selectedEvent.volume_mb}</span> MB</div>
                    <div><strong>Event Time:</strong> <span className="mono">{selectedEvent.timestamp.slice(11, 19)}</span> (Off-hours: {selectedEvent.is_off_hours ? 'Yes' : 'No'})</div>
                    <div><strong>Geographic Location:</strong> {selectedEvent.location}</div>
                    <div>
                      <strong>Account State:</strong>{' '}
                      {selectedEvent.user_status === 'locked' ? (
                        <span className="risk-badge mono high" style={{ padding: '0.1rem 0.4rem', fontSize: '0.7rem' }}>
                          🔴 BLOCKED
                        </span>
                      ) : (
                        <span className="risk-badge mono low" style={{ padding: '0.1rem 0.4rem', fontSize: '0.7rem' }}>
                          🟢 RESOLVED
                        </span>
                      )}
                    </div>
                  </div>

                  {/* SOAR Playbook Incident Response Actions */}
                  <div style={{ 
                    borderTop: '1px solid var(--border-color)', 
                    paddingTop: '0.75rem', 
                    display: 'flex', 
                    flexDirection: 'column', 
                    gap: '0.5rem' 
                  }}>
                    <div style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--text-secondary)' }}>
                      SOAR Incident Response Actions
                    </div>
                    
                    <div style={{ display: 'flex', gap: '0.75rem' }}>
                      <button 
                        className="btn" 
                        style={{ 
                          flex: 1, 
                          background: 'rgba(232, 84, 78, 0.1)', 
                          border: '1px solid var(--accent-red)', 
                          color: 'var(--accent-red)',
                          padding: '0.45rem',
                          borderRadius: '6px',
                          fontSize: '0.75rem',
                          fontWeight: '600',
                          cursor: selectedEvent.user_status === 'locked' ? 'not-allowed' : 'pointer',
                          opacity: selectedEvent.user_status === 'locked' ? 0.5 : 1,
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          gap: '6px'
                        }}
                        disabled={selectedEvent.user_status === 'locked'}
                        onClick={() => blockUser(selectedEvent.user_id)}
                      >
                        <Lock size={12} /> Block User Account
                      </button>
                      
                      <button 
                        className="btn" 
                        style={{ 
                          flex: 1, 
                          background: 'rgba(56, 239, 125, 0.1)', 
                          border: '1px solid #38ef7d', 
                          color: '#38ef7d',
                          padding: '0.45rem',
                          borderRadius: '6px',
                          fontSize: '0.75rem',
                          fontWeight: '600',
                          cursor: selectedEvent.user_status !== 'locked' ? 'not-allowed' : 'pointer',
                          opacity: selectedEvent.user_status !== 'locked' ? 0.5 : 1,
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          gap: '6px'
                        }}
                        disabled={selectedEvent.user_status !== 'locked'}
                        onClick={() => manualResolveUser(selectedEvent.user_id)}
                      >
                        <Unlock size={12} /> Unblock & Restore Access
                      </button>
                    </div>
                  </div>

                  {/* Dynamic User Session Timeline */}
                  <div>
                    <div style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--text-secondary)', marginBottom: '0.5rem' }}>Chronological User Event Chain</div>
                    <div className="timeline-flow">
                      {getUserTimeline().map((ev, eIdx) => {
                        const evRiskCat = getRiskCategory(ev.risk_score);
                        return (
                          <div key={eIdx} className={`timeline-node ${evRiskCat}-risk ${ev === selectedEvent ? 'active' : ''}`}>
                            <span className="timeline-time mono">{ev.timestamp.slice(11, 19)}</span>
                            <span className="timeline-desc">
                              Accessed <strong>{ev.resource}</strong> via <strong>{ev.action}</strong> (Risk: <span className="mono" style={{ fontSize: '0.72rem' }}>{getRiskLabel(ev.risk_score)}</span>)
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  {/* Raw Schema */}
                  <div>
                    <div style={{ fontSize: '0.8rem', fontWeight: 700, color: 'var(--text-secondary)', marginBottom: '0.4rem' }}>JSON Log Schema</div>
                    <pre className="raw-json" style={{ background: '#03040a', border: '1px solid var(--border-color)', padding: '0.65rem', borderRadius: '6px', fontSize: '0.72rem', color: '#8892b0', maxHeight: '140px', overflowY: 'auto' }}>
                      {JSON.stringify(selectedEvent, null, 2)}
                    </pre>
                  </div>
                </div>
              ) : (
                <div style={{ padding: '2rem', display: 'flex', alignItems: 'center', gap: '0.5rem', justifyContent: 'center', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
                  <Search size={14} />
                  <span>Select a telemetry log row from the Dashboard feed to view deep-dive analytics.</span>
                </div>
              )}
            </div>

            {/* AI SOC Copilot Sidebar */}
            <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
              <div className="insight-assistant-container">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem', borderBottom: '1px solid rgba(255,255,255,0.05)', paddingBottom: '0.4rem' }}>
                  <span className="insight-assistant-title" style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <Shield size={14} color="var(--accent-cyan)" /> AI SOC Copilot
                  </span>
                  <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', fontSize: '0.65rem' }}>
                    {import.meta.env.VITE_GROQ_API_KEY ? (
                      <>
                        <span style={{ color: '#38ef7d', fontWeight: 'bold' }}>🟢 AI Copilot Online</span>
                        <span style={{ color: 'var(--text-muted)' }}>Model: llama-3.3-70b-versatile</span>
                      </>
                    ) : (
                      <>
                        <span style={{ color: 'var(--accent-red)', fontWeight: 'bold' }}>🔴 AI Copilot Offline</span>
                        <span style={{ color: 'var(--text-muted)' }}>Reason: Missing Groq API Key</span>
                      </>
                    )}
                  </div>
                </div>

                {selectedEvent ? (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                    {copilotLoading ? (
                      <div style={{ padding: '2rem 1rem', display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: '0.75rem', color: 'var(--text-secondary)' }}>
                        <RefreshCw className="spin" size={24} color="var(--accent-cyan)" />
                        <span className="mono" style={{ fontSize: '0.72rem', textAlign: 'center' }}>
                          Analyzing event data via llama-3.3-70b-versatile (Groq)...
                        </span>
                      </div>
                    ) : (
                      <div className={`insight-assistant-text ${selectedEvent.risk_score >= 70 ? 'high' : ''}`} style={{ maxHeight: '420px', overflowY: 'auto' }}>
                        <div style={{ whiteSpace: 'pre-wrap', fontFamily: 'var(--font-sans)', fontSize: '0.8rem', lineHeight: '1.45', color: 'var(--text-primary)' }}>
                          {copilotAnalysis || "No anomaly explanation triggered. Operational behavior is aligned with baseline limits."}
                        </div>
                      </div>
                    )}
                    
                    {/* Predefined Questions */}
                    {!copilotLoading && (
                      <div style={{ borderTop: '1px solid rgba(255,255,255,0.05)', paddingTop: '0.75rem', display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
                        <span style={{ fontSize: '0.7rem', color: 'var(--text-muted)', fontWeight: 600 }}>Predefined Analyst Inquiries:</span>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.35rem' }}>
                          {[
                            "Why was this user blocked?",
                            "Is this a true positive?",
                            "What attack does this resemble?",
                            "What should the SOC analyst do next?",
                            "Explain this event in simple terms."
                          ].map((q, qIdx) => (
                            <button 
                              key={qIdx}
                              onClick={() => runCopilotAnalysis(selectedEvent, q)}
                              disabled={copilotLoading}
                              style={{
                                background: 'rgba(255, 255, 255, 0.02)',
                                border: '1px solid var(--border-color)',
                                color: 'var(--text-secondary)',
                                borderRadius: '12px',
                                padding: '3px 8px',
                                fontSize: '0.68rem',
                                cursor: 'pointer',
                                transition: 'all 0.2s',
                                textAlign: 'left'
                              }}
                              className="mono-hover"
                              onMouseEnter={(e) => { e.target.style.borderColor = 'var(--accent-cyan)'; e.target.style.color = 'var(--text-primary)'; }}
                              onMouseLeave={(e) => { e.target.style.borderColor = 'var(--border-color)'; e.target.style.color = 'var(--text-secondary)'; }}
                            >
                              {q}
                            </button>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                ) : (
                  <div style={{ padding: '1rem 0', fontSize: '0.78rem', color: 'var(--text-muted)', fontStyle: 'italic', textAlign: 'center' }}>
                    Select an event to run the Groq Llama-3.3 AI Security Copilot analytics engine.
                  </div>
                )}
              </div>

              {/* MITRE ATT&CK Matrix Heatmap */}
              <div className="panel">
                <div className="panel-header">
                  <span className="panel-title">MITRE ATT&CK Heatmap Matrix</span>
                </div>
                <div className="mitre-matrix">
                  <div className="mitre-column">
                    <span className="mitre-column-title">Access</span>
                    <span className={`mitre-cell ${isActiveMitre('T1078') ? 'active' : ''}`}>T1078</span>
                    <span className={`mitre-cell ${isActiveMitre('T1110') ? 'active' : ''}`}>T1110</span>
                  </div>
                  <div className="mitre-column">
                    <span className="mitre-column-title">Execute</span>
                    <span className={`mitre-cell ${isActiveMitre('T1059') ? 'active' : ''}`}>T1059</span>
                  </div>
                  <div className="mitre-column">
                    <span className="mitre-column-title">Persist</span>
                    <span className={`mitre-cell ${isActiveMitre('T1098') ? 'active' : ''}`}>T1098</span>
                  </div>
                  <div className="mitre-column">
                    <span className="mitre-column-title">Credentials</span>
                    <span className={`mitre-cell ${isActiveMitre('T1003') ? 'active' : ''}`}>T1003</span>
                  </div>
                  <div className="mitre-column">
                    <span className="mitre-column-title">Exfiltrate</span>
                    <span className={`mitre-cell ${isActiveMitre('T1030') ? 'active' : ''}`}>T1030</span>
                    <span className={`mitre-cell ${isActiveMitre('T1048') ? 'active' : ''}`}>T1048</span>
                  </div>
                </div>
                {selectedEvent && selectedEvent.mitre_techniques && selectedEvent.mitre_techniques.length > 0 && (
                  <div style={{ fontSize: '0.72rem', color: 'var(--accent-red)', marginTop: '0.5rem', fontWeight: 600 }}>
                    Active technique: {selectedEvent.mitre_techniques.map(m => `${m.id} (${m.name})`).join(', ')}
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {/* SOAR Playbooks & Simulated Attacks */}
        {activeTab === 'playbooks' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            {/* Visual node flowchart */}
            <div className="panel">
              <div className="panel-header">
                <span className="panel-title">Automated Playbook Flowchart State</span>
              </div>
              <div className="soar-nodes-row">
                <div className={`soar-node ${getSoarNodeClass('ingest')}`}>
                  <div className="soar-node-icon"><FileText size={14} /></div>
                  <span className="soar-node-title">1. Event Ingest</span>
                </div>
                <div className={`soar-node ${getSoarNodeClass('score')}`}>
                  <div className="soar-node-icon"><Activity size={14} /></div>
                  <span className="soar-node-title">2. UEBA Scoring</span>
                </div>
                <div className={`soar-node ${getSoarNodeClass('playbook')}`}>
                  <div className="soar-node-icon"><Sliders size={14} /></div>
                  <span className="soar-node-title">3. SOAR Action</span>
                </div>
                <div className={`soar-node ${getSoarNodeClass('lock')}`}>
                  <div className="soar-node-icon"><Lock size={14} /></div>
                  <span className="soar-node-title">4. User Block</span>
                </div>
                <div className={`soar-node ${getSoarNodeClass('alert')}`}>
                  <div className="soar-node-icon"><Bell size={14} /></div>
                  <span className="soar-node-title">5. Analyst Alert</span>
                </div>
              </div>
              {selectedEvent ? (
                <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', textAlign: 'center', marginTop: '0.5rem' }}>
                  Node flow dynamically maps to selected event (User: <span className="mono">{selectedEvent.user_id}</span>, Risk Score: <span className="mono">{selectedEvent.risk_score}</span>)
                </div>
              ) : (
                <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)', textAlign: 'center', marginTop: '0.5rem' }}>
                  Awaiting selected event in Investigation tab to display live node flow indicators.
                </div>
              )}
            </div>

            {/* Attack panel controls */}
            <div className="panel">
              <div className="panel-header">
                <span className="panel-title">Trigger Threat Simulation Playbooks</span>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
                  <button className="btn btn-high" onClick={() => triggerAttack(1)} disabled={loading}>
                    Playbook 1: Contractor Exfiltration (T1048)
                  </button>
                  <button className="btn btn-high" onClick={() => triggerAttack(2)} disabled={loading}>
                    Playbook 2: Admin Policy Modification (T1098)
                  </button>
                  <button className="btn btn-high" onClick={() => triggerAttack(3)} disabled={loading}>
                    Playbook 3: Vendor Privilege Abuse (T1078)
                  </button>
                  <button className="btn btn-high" onClick={() => triggerAttack(4)} disabled={loading}>
                    Playbook 4: Employee Data Hoarding (T1030)
                  </button>
                  <button className="btn btn-high" onClick={() => triggerAttack(5)} disabled={loading}>
                    Playbook 5: Impossible Travel Login (T1078)
                  </button>
                </div>
                <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', lineHeight: '1.3' }}>
                  * Triggering any of the simulated playbooks will inject threat vectors into the collector WebSocket stream. The UEBA engine will automatically score the actions, trigger the active defense locks, and record the incidents.
                </div>
              </div>
            </div>
          </div>
        )}

        {/* AES Decrypted Audit Trail view */}
        {activeTab === 'audit' && (
          <div className="panel">
            <div className="panel-header">
              <span className="panel-title">Cryptographically Decrypted Audit Trail (AES-256)</span>
              <button className="btn" onClick={() => decryptAuditTrail()}>
                <RefreshCw size={14} /> Refresh
              </button>
            </div>
            <div className="feed-container" style={{ height: '400px' }}>
              {!decryptedAudit ? (
                <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)' }}>
                  Loading decrypted audit logs...
                </div>
              ) : decryptedAudit.events.length === 0 ? (
                <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)' }}>
                  No decrypted audit trail logs recorded yet. Only logs with score &gt;= 50 are encrypted.
                </div>
              ) : (
                <div>
                  <div style={{ fontSize: '0.8rem', marginBottom: '0.85rem', color: 'var(--text-muted)' }}>
                    <strong>Disk File Size:</strong> <span className="mono">{decryptedAudit.file_size_bytes}</span> bytes | <strong>Records Count:</strong> <span className="mono">{decryptedAudit.records_count}</span>
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                    {decryptedAudit.events.map((e, idx) => (
                      <div key={idx} style={{ 
                        background: 'rgba(19, 25, 58, 0.15)', 
                        border: '1px solid var(--border-color)', 
                        padding: '0.65rem 0.85rem', 
                        borderRadius: '6px' 
                      }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                          <span className="mono">{e.timestamp}</span>
                          <span className="mono" style={{ color: 'var(--accent-red)', fontWeight: 'bold' }}>Risk Score: {e.risk_score}</span>
                        </div>
                        <div style={{ marginTop: '0.25rem', fontSize: '0.8rem' }}>
                          <strong className="mono">{e.user_id}</strong> ({e.role}) accessed <strong>{e.resource}</strong> via <strong>{e.action}</strong> (<span className="mono">{e.volume_mb}</span> MB)
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* Resolved Incidents Tab View */}
        {activeTab === 'resolved' && (
          <div className="panel" style={{ borderLeft: '4px solid #38ef7d' }}>
            <div className="panel-header" style={{ borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
              <span className="panel-title" style={{ color: '#38ef7d', display: 'flex', alignItems: 'center', gap: '8px' }}>
                <CheckCircle size={18} /> Resolved Incident History Log
              </span>
            </div>
            
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem', marginTop: '1rem' }}>
              {resolvedIncidents.length === 0 ? (
                <div style={{ padding: '2rem', textAlign: 'center', color: 'var(--text-muted)' }}>
                  No incidents have been resolved yet in this session.
                </div>
              ) : (
                resolvedIncidents.map((t, idx) => {
                  const isExpanded = expandedIncidentId === t.incident_id;
                  return (
                    <div 
                      key={idx} 
                      className="incident-card"
                      onClick={() => setExpandedIncidentId(isExpanded ? null : t.incident_id)}
                      style={{ 
                        background: 'rgba(56, 239, 125, 0.02)', 
                        border: '1px solid rgba(56, 239, 125, 0.15)', 
                        borderLeft: '4px solid #38ef7d',
                        padding: '0.85rem 1.25rem', 
                        borderRadius: '10px',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '0.6rem',
                        cursor: 'pointer',
                        transition: 'all 0.2s'
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '1rem', width: '100%' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexGrow: 1, minWidth: 0 }}>
                          <CheckCircle size={14} color="#38ef7d" />
                          <span className="mono" style={{ fontWeight: '700', fontSize: '0.88rem', color: '#38ef7d' }}>
                            {t.incident_id}
                          </span>
                          <span className="mono" style={{ fontSize: '0.82rem', whiteSpace: 'nowrap' }}>
                            {t.user_id} <span style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>({t.role.toUpperCase()})</span>
                          </span>
                          <span style={{ 
                            fontSize: '0.8rem', 
                            color: 'var(--text-secondary)',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                            whiteSpace: 'nowrap',
                            flexGrow: 1
                          }}>
                            {getOneLineInsight(t.explanation)}
                          </span>
                        </div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                          <span className="sla-badge active" style={{ backgroundColor: 'rgba(56, 239, 125, 0.15)', color: '#38ef7d', border: '1px solid rgba(56, 239, 125, 0.3)' }}>
                            RESOLVED
                          </span>
                          <span className="timestamp mono">{t.timestamp.slice(11, 19)}</span>
                        </div>
                      </div>
                      
                      {isExpanded && (
                        <div 
                          onClick={(e) => e.stopPropagation()}
                          style={{ 
                            marginTop: '0.5rem',
                            paddingTop: '0.75rem',
                            borderTop: '1px solid rgba(56, 239, 125, 0.15)',
                            display: 'flex',
                            flexDirection: 'column',
                            gap: '0.75rem',
                            fontSize: '0.82rem',
                            animation: 'fadeIn 0.2s ease'
                          }}
                        >
                          <div className="incident-meta-grid" style={{ gridTemplateColumns: 'repeat(4, 1fr)' }}>
                            <div className="meta-item">
                              <span className="meta-label">Resolved By</span>
                              <span className="meta-value">SOC_Analyst_01</span>
                            </div>
                            <div className="meta-item">
                              <span className="meta-label">Resolution Time</span>
                              <span className="meta-value mono">2m 31s</span>
                            </div>
                            <div className="meta-item">
                              <span className="meta-label">Action Taken</span>
                              <span className="meta-value" style={{ color: '#38ef7d', fontWeight: 'bold' }}>Account Restored</span>
                            </div>
                            <div className="meta-item">
                              <span className="meta-label">Resolved At</span>
                              <span className="meta-value mono">{t.resolved_at.slice(11, 19)}</span>
                            </div>
                          </div>
                          
                          <div style={{ 
                            background: 'var(--bg-primary)', 
                            padding: '0.75rem', 
                            borderRadius: '6px', 
                            lineHeight: '1.45',
                            borderLeft: '3px solid #38ef7d'
                          }}>
                            {cleanExplanation(t.explanation)}
                          </div>
                          
                          <div>
                            <strong>SOAR Playbook Containment Steps Executed:</strong>
                            <ul style={{ paddingLeft: '1.2rem', color: 'var(--text-secondary)', marginTop: '4px', display: 'flex', flexDirection: 'column', gap: '3px' }}>
                              {t.actions_taken.map((act, aIdx) => (
                                <li key={aIdx}>{act}</li>
                              ))}
                            </ul>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          </div>
        )}
      </main>

      {/* Transition Success Banner Overlay */}
      {resolutionTransition && (
        <div style={{
          position: 'fixed',
          top: '20px',
          right: '20px',
          zIndex: 9999,
          background: 'linear-gradient(135deg, #060813 0%, #0c0f24 100%)',
          border: '2px solid #38ef7d',
          borderRadius: '12px',
          padding: '1.25rem 1.75rem',
          boxShadow: '0 0 25px rgba(56, 239, 125, 0.3)',
          animation: 'alertPulse 1.5s infinite, fadeIn 0.4s ease',
          display: 'flex',
          alignItems: 'center',
          gap: '1rem',
          maxWidth: '380px'
        }}>
          <div style={{ 
            width: '36px', 
            height: '36px', 
            borderRadius: '50%', 
            background: 'rgba(56, 239, 125, 0.15)', 
            display: 'flex', 
            alignItems: 'center', 
            justifyContent: 'center',
            color: '#38ef7d',
            fontWeight: 'bold',
            fontSize: '1.2rem'
          }}>
            ✔
          </div>
          <div>
            <div style={{ fontWeight: 'bold', color: '#38ef7d', fontSize: '0.9rem', display: 'flex', gap: '8px', alignItems: 'center' }}>
              Incident Resolved Successfully
            </div>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '3px' }}>
              User access restored for <strong className="mono">{resolutionTransition.user_id}</strong> after SOC analyst review.
            </div>
            <div style={{ fontSize: '0.68rem', color: 'var(--text-muted)', marginTop: '6px', fontFamily: 'var(--font-mono)' }}>
              TRANSITION: {resolutionTransition.status}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
