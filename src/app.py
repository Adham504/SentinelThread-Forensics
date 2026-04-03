import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
from streamlit_agraph import agraph, Node, Edge, Config
import os
from pathlib import Path
import json
import time
from datetime import datetime
import random

# ============================================================
# MOCK DATA & CONFIGURATION (Replace with your actual imports)
# ============================================================

# Initialize paths
LOGS_DIR = Path("logs")
OUTPUT_DIR = Path("output")
LOGS_DIR.mkdir(exist_ok=True)
OUTPUT_DIR.mkdir(exist_ok=True)

def init_folders():
    LOGS_DIR.mkdir(exist_ok=True)
    OUTPUT_DIR.mkdir(exist_ok=True)

def sync_sigma_rules():
    time.sleep(1)
    return True

def execute_hayabusa(file_path):
    time.sleep(2)
    # Generate mock results
    mock_data = generate_mock_data()
    with open(OUTPUT_DIR / "results.jsonl", "w") as f:
        for item in mock_data:
            f.write(json.dumps(item) + "\n")
    return True

def generate_mock_data():
    """Generate realistic mock forensic data"""
    levels = ['crit', 'high', 'medium', 'low', 'info']
    computers = ['WORKSTATION-01', 'DC-PRIMARY', 'FILESERVER-02', 'WEB-SERVER-03', 'LAPTOP-EXEC', 'DEV-SERVER-01']
    tactics = ['Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 
               'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Exfiltration']
    rules = [
        'Suspicious PowerShell Command Line',
        'Credential Dumping Activity',
        'Remote Desktop Connection',
        'Service Installation',
        'Scheduled Task Creation',
        'WMI Event Subscription',
        'Registry Run Key Modification',
        'Process Hollowing Detected',
        'Mimikatz Usage Detected',
        'Kerberoasting Activity',
        'Pass-the-Hash Attempt',
        'Unusual Process Tree',
        'Encoded PowerShell Command',
        'DLL Side-Loading',
        'Suspicious Script Execution',
        'LSASS Memory Access',
        'DCSync Attack Detected',
        'Golden Ticket Creation',
        'Suspicious Network Connection',
        'Data Exfiltration via DNS'
    ]
    
    users = ['CORP\\admin', 'CORP\\jsmith', 'CORP\\analyst1', 'LOCAL\\SYSTEM', 'NT AUTHORITY\\NETWORK SERVICE']
    processes = ['powershell.exe', 'cmd.exe', 'mimikatz.exe', 'rundll32.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe']
    
    data = []
    for i in range(75):
        level = random.choices(levels, weights=[5, 15, 30, 30, 20])[0]
        computer = random.choice(computers)
        rule = random.choice(rules)
        tactic = random.choice(tactics)
        
        data.append({
            'Timestamp': f"2024-01-{random.randint(10,28):02d}T{random.randint(0,23):02d}:{random.randint(0,59):02d}:{random.randint(0,59):02d}Z",
            'Level': level,
            'RuleTitle': rule,
            'Computer': computer,
            'Details': json.dumps({
                'ProcessName': random.choice(processes),
                'CommandLine': f'C:\\Windows\\System32\\{random.choice(processes)} -NoProfile -ExecutionPolicy Bypass',
                'ParentProcess': 'explorer.exe',
                'User': random.choice(users),
                'ProcessId': random.randint(1000, 9999),
                'ParentProcessId': random.randint(100, 999)
            }),
            'MitreTags': tactic,
            'RuleFile': f"rule_{random.randint(1000,9999)}.yml",
            'EventID': random.randint(4000, 5000),
            'Status': random.choice(['New', 'New', 'New', 'In Review', 'Resolved', 'False Positive'])
        })
    return data

def load_results(path):
    data = []
    with open(path, 'r') as f:
        for line in f:
            if line.strip():
                data.append(json.loads(line))
    return pd.DataFrame(data)

def process_data(df):
    if df.empty:
        return df
    df['Timestamp'] = pd.to_datetime(df['Timestamp'])
    return df

def get_severity_metrics(df):
    total = len(df)
    crit = len(df[df['Level'] == 'crit'])
    high = len(df[df['Level'] == 'high'])
    return total, crit, high

def get_mitre_stats(df):
    if 'MitreTags' not in df.columns:
        return pd.DataFrame()
    mitre_counts = df['MitreTags'].value_counts().reset_index()
    mitre_counts.columns = ['Tactic', 'Count']
    return mitre_counts

def get_process_graph(df):
    nodes = [
        {'id': 'explorer.exe', 'label': 'explorer.exe', 'level': 'info'},
        {'id': 'powershell.exe', 'label': 'powershell.exe', 'level': 'crit'},
        {'id': 'cmd.exe', 'label': 'cmd.exe', 'level': 'high'},
        {'id': 'mimikatz.exe', 'label': 'mimikatz.exe', 'level': 'crit'},
        {'id': 'rundll32.exe', 'label': 'rundll32.exe', 'level': 'medium'}
    ]
    edges = [
        {'source': 'explorer.exe', 'target': 'powershell.exe', 'label': 'spawned'},
        {'source': 'explorer.exe', 'target': 'cmd.exe', 'label': 'spawned'},
        {'source': 'cmd.exe', 'target': 'mimikatz.exe', 'label': 'executed'},
        {'source': 'powershell.exe', 'target': 'rundll32.exe', 'label': 'invoke'}
    ]
    return nodes, edges

# ============================================================
# ENHANCED CSS STYLING
# ============================================================

def load_custom_css():
    st.markdown("""
    <style>
    /* CSS Variables for theming */
    :root {
        --bg-primary: #0a0e17;
        --bg-secondary: #111827;
        --bg-card: #1a1f2e;
        --bg-card-hover: #232d3f;
        --border-color: #2d3748;
        --border-hover: #4a5568;
        --text-primary: #f8fafc;
        --text-secondary: #94a3b8;
        --text-muted: #64748b;
        --accent-red: #ef4444;
        --accent-orange: #f97316;
        --accent-yellow: #eab308;
        --accent-green: #22c55e;
        --accent-blue: #3b82f6;
        --accent-purple: #8b5cf6;
        --accent-cyan: #06b6d4;
        --glow-red: rgba(239, 68, 68, 0.3);
        --glow-blue: rgba(59, 130, 246, 0.3);
    }
    
    /* Hide Streamlit branding */
    #MainMenu, footer, header {visibility: hidden;}
    
    /* Main app container */
    .stApp {
        background: linear-gradient(135deg, var(--bg-primary) 0%, #0f172a 50%, var(--bg-primary) 100%);
        background-attachment: fixed;
    }
    
    /* Animated background pattern */
    .stApp::before {
        content: '';
        position: fixed;
        top: 0;
        left: 0;
        width: 100%;
        height: 100%;
        background-image: 
            radial-gradient(ellipse at 20% 80%, rgba(59, 130, 246, 0.08) 0%, transparent 50%),
            radial-gradient(ellipse at 80% 20%, rgba(139, 92, 246, 0.08) 0%, transparent 50%),
            radial-gradient(ellipse at 40% 40%, rgba(6, 182, 212, 0.05) 0%, transparent 50%);
        pointer-events: none;
        z-index: 0;
    }
    
    /* Main content area */
    .main .block-container {
        padding-top: 2rem;
        padding-bottom: 2rem;
        z-index: 1;
    }
    
    /* Sidebar styling */
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0f172a 0%, #1e293b 100%);
        border-right: 1px solid var(--border-color);
    }
    
    section[data-testid="stSidebar"] .stMarkdown,
    section[data-testid="stSidebar"] .stCaption {
        color: var(--text-secondary) !important;
    }
    
    /* Cards and containers */
    .glass-card {
        background: rgba(26, 31, 46, 0.9);
        backdrop-filter: blur(12px);
        border: 1px solid rgba(45, 55, 72, 0.6);
        border-radius: 16px;
        padding: 1.5rem;
        transition: all 0.3s ease;
    }
    
    .glass-card:hover {
        border-color: rgba(59, 130, 246, 0.4);
        box-shadow: 0 0 30px rgba(59, 130, 246, 0.1);
    }
    
    /* Alert Card Styles */
    .alert-card {
        background: var(--bg-card);
        border: 1px solid var(--border-color);
        border-radius: 12px;
        padding: 1rem 1.25rem;
        margin-bottom: 0.75rem;
        transition: all 0.2s ease;
        cursor: pointer;
    }
    
    .alert-card:hover {
        background: var(--bg-card-hover);
        border-color: var(--border-hover);
        transform: translateX(4px);
    }
    
    .alert-card.selected {
        border-color: var(--accent-blue);
        background: rgba(59, 130, 246, 0.1);
        box-shadow: 0 0 20px rgba(59, 130, 246, 0.15);
    }
    
    .alert-card-crit {
        border-left: 4px solid var(--accent-red);
    }
    
    .alert-card-high {
        border-left: 4px solid var(--accent-orange);
    }
    
    .alert-card-medium {
        border-left: 4px solid var(--accent-yellow);
    }
    
    .alert-card-low {
        border-left: 4px solid var(--accent-green);
    }
    
    .alert-card-info {
        border-left: 4px solid var(--accent-blue);
    }
    
    .alert-header {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        margin-bottom: 0.5rem;
    }
    
    .alert-title {
        font-size: 0.95rem;
        font-weight: 600;
        color: var(--text-primary);
        line-height: 1.4;
        flex: 1;
        margin-right: 0.75rem;
    }
    
    .alert-meta {
        display: flex;
        align-items: center;
        gap: 1rem;
        font-size: 0.8rem;
        color: var(--text-muted);
    }
    
    .alert-meta-item {
        display: flex;
        align-items: center;
        gap: 0.35rem;
    }
    
    .alert-time {
        font-family: 'SF Mono', Monaco, monospace;
        font-size: 0.75rem;
        color: var(--text-muted);
    }
    
    /* Severity Tags */
    .severity-tag {
        display: inline-flex;
        align-items: center;
        padding: 0.2rem 0.6rem;
        border-radius: 6px;
        font-size: 0.7rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        white-space: nowrap;
    }
    
    .severity-crit {
        background: rgba(239, 68, 68, 0.2);
        color: #fca5a5;
        border: 1px solid rgba(239, 68, 68, 0.4);
    }
    
    .severity-high {
        background: rgba(249, 115, 22, 0.2);
        color: #fdba74;
        border: 1px solid rgba(249, 115, 22, 0.4);
    }
    
    .severity-medium {
        background: rgba(234, 179, 8, 0.2);
        color: #fde047;
        border: 1px solid rgba(234, 179, 8, 0.4);
    }
    
    .severity-low {
        background: rgba(34, 197, 94, 0.2);
        color: #86efac;
        border: 1px solid rgba(34, 197, 94, 0.4);
    }
    
    .severity-info {
        background: rgba(59, 130, 246, 0.2);
        color: #93c5fd;
        border: 1px solid rgba(59, 130, 246, 0.4);
    }
    
    /* Status Tags */
    .status-tag {
        display: inline-flex;
        align-items: center;
        padding: 0.15rem 0.5rem;
        border-radius: 4px;
        font-size: 0.65rem;
        font-weight: 600;
        text-transform: uppercase;
    }
    
    .status-new {
        background: rgba(139, 92, 246, 0.2);
        color: #c4b5fd;
    }
    
    .status-review {
        background: rgba(6, 182, 212, 0.2);
        color: #67e8f9;
    }
    
    .status-resolved {
        background: rgba(34, 197, 94, 0.2);
        color: #86efac;
    }
    
    .status-fp {
        background: rgba(100, 116, 139, 0.3);
        color: #94a3b8;
    }
    
    /* Detail Panel */
    .detail-panel {
        background: var(--bg-card);
        border: 1px solid var(--border-color);
        border-radius: 16px;
        padding: 1.5rem;
        height: fit-content;
        position: sticky;
        top: 1rem;
    }
    
    .detail-header {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        margin-bottom: 1.25rem;
        padding-bottom: 1rem;
        border-bottom: 1px solid var(--border-color);
    }
    
    .detail-section {
        margin-bottom: 1.25rem;
    }
    
    .detail-section-title {
        font-size: 0.75rem;
        font-weight: 600;
        color: var(--text-muted);
        text-transform: uppercase;
        letter-spacing: 0.08em;
        margin-bottom: 0.75rem;
    }
    
    .detail-grid {
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 0.75rem;
    }
    
    .detail-item {
        background: rgba(0, 0, 0, 0.2);
        border-radius: 8px;
        padding: 0.75rem;
    }
    
    .detail-item-label {
        font-size: 0.7rem;
        color: var(--text-muted);
        text-transform: uppercase;
        letter-spacing: 0.05em;
        margin-bottom: 0.25rem;
    }
    
    .detail-item-value {
        font-size: 0.875rem;
        color: var(--text-primary);
        font-family: 'SF Mono', Monaco, monospace;
    }
    
    /* Filter Bar */
    .filter-bar {
        background: var(--bg-card);
        border: 1px solid var(--border-color);
        border-radius: 12px;
        padding: 1rem 1.25rem;
        margin-bottom: 1.5rem;
    }
    
    .filter-chips {
        display: flex;
        gap: 0.5rem;
        flex-wrap: wrap;
        margin-top: 0.75rem;
    }
    
    .filter-chip {
        display: inline-flex;
        align-items: center;
        gap: 0.35rem;
        padding: 0.4rem 0.75rem;
        border-radius: 20px;
        font-size: 0.8rem;
        font-weight: 500;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid var(--border-color);
        color: var(--text-secondary);
        cursor: pointer;
        transition: all 0.2s ease;
    }
    
    .filter-chip:hover {
        background: rgba(255, 255, 255, 0.1);
        border-color: var(--border-hover);
    }
    
    .filter-chip.active {
        background: rgba(59, 130, 246, 0.2);
        border-color: var(--accent-blue);
        color: #93c5fd;
    }
    
    /* Alert List Container */
    .alert-list-container {
        max-height: 70vh;
        overflow-y: auto;
        padding-right: 0.5rem;
    }
    
    .alert-list-container::-webkit-scrollbar {
        width: 6px;
    }
    
    .alert-list-container::-webkit-scrollbar-track {
        background: var(--bg-secondary);
        border-radius: 3px;
    }
    
    .alert-list-container::-webkit-scrollbar-thumb {
        background: var(--border-color);
        border-radius: 3px;
    }
    
    /* Empty State */
    .empty-state {
        text-align: center;
        padding: 3rem 2rem;
        color: var(--text-muted);
    }
    
    .empty-state-icon {
        font-size: 3rem;
        margin-bottom: 1rem;
        opacity: 0.5;
    }
    
    /* Action Buttons */
    .action-btn-group {
        display: flex;
        gap: 0.5rem;
        margin-top: 1rem;
    }
    
    .action-btn {
        flex: 1;
        padding: 0.6rem;
        border-radius: 8px;
        font-size: 0.8rem;
        font-weight: 500;
        text-align: center;
        cursor: pointer;
        transition: all 0.2s ease;
        border: 1px solid var(--border-color);
        background: transparent;
        color: var(--text-secondary);
    }
    
    .action-btn:hover {
        background: rgba(255, 255, 255, 0.05);
        border-color: var(--border-hover);
        color: var(--text-primary);
    }
    
    .action-btn-primary {
        background: rgba(59, 130, 246, 0.2);
        border-color: var(--accent-blue);
        color: #93c5fd;
    }
    
    .action-btn-primary:hover {
        background: rgba(59, 130, 246, 0.3);
    }
    
    .action-btn-danger {
        background: rgba(239, 68, 68, 0.15);
        border-color: rgba(239, 68, 68, 0.4);
        color: #fca5a5;
    }
    
    .action-btn-danger:hover {
        background: rgba(239, 68, 68, 0.25);
    }
    
    /* Stats Bar */
    .stats-bar {
        display: flex;
        gap: 1.5rem;
        padding: 0.75rem 0;
        margin-bottom: 1rem;
        border-bottom: 1px solid var(--border-color);
    }
    
    .stat-item {
        display: flex;
        align-items: center;
        gap: 0.5rem;
    }
    
    .stat-dot {
        width: 8px;
        height: 8px;
        border-radius: 50%;
    }
    
    .stat-value {
        font-size: 1rem;
        font-weight: 700;
        color: var(--text-primary);
    }
    
    .stat-label {
        font-size: 0.75rem;
        color: var(--text-muted);
    }
    
    /* Pagination */
    .pagination {
        display: flex;
        align-items: center;
        justify-content: center;
        gap: 0.5rem;
        margin-top: 1rem;
        padding-top: 1rem;
        border-top: 1px solid var(--border-color);
    }
    
    .page-btn {
        padding: 0.5rem 0.75rem;
        border-radius: 6px;
        font-size: 0.8rem;
        background: var(--bg-card);
        border: 1px solid var(--border-color);
        color: var(--text-secondary);
        cursor: pointer;
        transition: all 0.2s ease;
    }
    
    .page-btn:hover {
        background: var(--bg-card-hover);
        border-color: var(--border-hover);
    }
    
    .page-btn.active {
        background: var(--accent-blue);
        border-color: var(--accent-blue);
        color: white;
    }
    
    /* Metric cards */
    div[data-testid="stMetric"] {
        background: linear-gradient(145deg, var(--bg-card) 0%, #232a3b 100%);
        padding: 1.25rem;
        border-radius: 12px;
        border: 1px solid var(--border-color);
        transition: all 0.3s ease;
    }
    
    div[data-testid="stMetric"]:hover {
        transform: translateY(-2px);
        box-shadow: 0 8px 25px rgba(0, 0, 0, 0.3);
    }
    
    div[data-testid="stMetric"] label {
        color: var(--text-secondary) !important;
        font-size: 0.875rem !important;
        font-weight: 500 !important;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    
    div[data-testid="stMetric"] div[data-testid="stMetricValue"] {
        color: var(--text-primary) !important;
        font-size: 2rem !important;
        font-weight: 700 !important;
    }
    
    /* Buttons */
    .stButton > button {
        background: linear-gradient(135deg, var(--bg-card) 0%, #232a3b 100%);
        border: 1px solid var(--border-color);
        color: var(--text-primary);
        border-radius: 10px;
        padding: 0.75rem 1.5rem;
        font-weight: 500;
        transition: all 0.2s ease;
        width: 100%;
    }
    
    .stButton > button:hover {
        border-color: var(--accent-blue);
        box-shadow: 0 0 20px var(--glow-blue);
        transform: translateY(-1px);
    }
    
    /* Input fields */
    .stTextInput > div > div > input {
        background: var(--bg-card) !important;
        border: 1px solid var(--border-color) !important;
        border-radius: 10px !important;
        color: var(--text-primary) !important;
        padding: 0.75rem 1rem !important;
    }
    
    .stTextInput > div > div > input:focus {
        border-color: var(--accent-blue) !important;
        box-shadow: 0 0 0 3px var(--glow-blue) !important;
    }
    
    .stTextInput > div > div > input::placeholder {
        color: var(--text-muted) !important;
    }
    
    .stSelectbox > div > div {
        background: var(--bg-card) !important;
        border: 1px solid var(--border-color) !important;
        border-radius: 10px !important;
    }
    
    /* Expanders */
    div[data-testid="stExpander"] {
        background: var(--bg-card);
        border: 1px solid var(--border-color);
        border-radius: 12px;
        overflow: hidden;
    }
    
    div[data-testid="stExpander"] summary {
        background: linear-gradient(135deg, rgba(45, 55, 72, 0.3) 0%, transparent 100%);
        padding: 1rem 1.25rem;
        font-weight: 500;
    }
    
    /* Tabs */
    .stTabs [data-baseweb="tab-list"] {
        gap: 0.5rem;
        background: transparent;
    }
    
    .stTabs [data-baseweb="tab"] {
        background: var(--bg-card);
        border: 1px solid var(--border-color);
        border-radius: 10px 10px 0 0;
        padding: 0.75rem 1.5rem;
        color: var(--text-secondary);
        transition: all 0.2s ease;
    }
    
    .stTabs [data-baseweb="tab"]:hover {
        background: rgba(59, 130, 246, 0.1);
        color: var(--text-primary);
    }
    
    .stTabs [aria-selected="true"] {
        background: var(--bg-card) !important;
        border-bottom: 2px solid var(--accent-blue) !important;
        color: var(--text-primary) !important;
    }
    
    /* Scrollbar */
    ::-webkit-scrollbar {
        width: 8px;
        height: 8px;
    }
    
    ::-webkit-scrollbar-track {
        background: var(--bg-secondary);
    }
    
    ::-webkit-scrollbar-thumb {
        background: var(--border-color);
        border-radius: 4px;
    }
    
    ::-webkit-scrollbar-thumb:hover {
        background: #4a5568;
    }
    
    /* MITRE Tag */
    .mitre-tag {
        display: inline-flex;
        align-items: center;
        padding: 0.2rem 0.5rem;
        border-radius: 4px;
        font-size: 0.7rem;
        font-weight: 500;
        background: rgba(139, 92, 246, 0.15);
        color: #c4b5fd;
        border: 1px solid rgba(139, 92, 246, 0.3);
    }
    
    /* Header */
    .app-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        margin-bottom: 2rem;
        padding-bottom: 1rem;
        border-bottom: 1px solid var(--border-color);
    }
    
    .app-title {
        font-size: 1.75rem;
        font-weight: 700;
        background: linear-gradient(135deg, #fff 0%, #94a3b8 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        background-clip: text;
    }
    
    .app-subtitle {
        color: var(--text-secondary);
        font-size: 0.875rem;
    }
    
    /* Welcome state */
    .welcome-container {
        text-align: center;
        padding: 4rem 2rem;
    }
    
    .welcome-icon {
        font-size: 4rem;
        margin-bottom: 1.5rem;
    }
    
    .welcome-title {
        font-size: 2rem;
        font-weight: 700;
        margin-bottom: 0.5rem;
        background: linear-gradient(135deg, var(--accent-blue), var(--accent-purple));
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        background-clip: text;
    }
    
    .welcome-description {
        color: var(--text-secondary);
        font-size: 1rem;
        max-width: 500px;
        margin: 0 auto 2rem;
    }
    
    .feature-grid {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 1rem;
        margin-top: 2rem;
    }
    
    .feature-card {
        background: var(--bg-card);
        border: 1px solid var(--border-color);
        border-radius: 12px;
        padding: 1.5rem;
        text-align: left;
        transition: all 0.2s ease;
    }
    
    .feature-card:hover {
        border-color: var(--accent-blue);
        transform: translateY(-2px);
    }
    
    /* Animations */
    @keyframes fadeIn {
        from { opacity: 0; transform: translateY(10px); }
        to { opacity: 1; transform: translateY(0); }
    }
    
    @keyframes pulse {
        0%, 100% { opacity: 1; }
        50% { opacity: 0.5; }
    }
    
    .animate-fade-in {
        animation: fadeIn 0.5s ease-out;
    }
    
    .animate-pulse {
        animation: pulse 2s infinite;
    }
    
    /* Dividers */
    hr {
        border: none;
        height: 1px;
        background: linear-gradient(90deg, transparent, var(--border-color), transparent);
        margin: 2rem 0;
    }
    </style>
    """, unsafe_allow_html=True)

# ============================================================
# UTILITY FUNCTIONS
# ============================================================

def get_severity_html(level):
    """Return HTML for severity tag"""
    level_lower = level.lower() if level else 'info'
    labels = {
        'crit': 'CRITICAL',
        'critical': 'CRITICAL',
        'high': 'HIGH',
        'medium': 'MEDIUM',
        'low': 'LOW',
        'info': 'INFO'
    }
    label = labels.get(level_lower, 'UNKNOWN')
    css_class = level_lower if level_lower in ['crit', 'high', 'medium', 'low', 'info'] else 'info'
    return f'<span class="severity-tag severity-{css_class}">{label}</span>'

def get_status_html(status):
    """Return HTML for status tag"""
    status_lower = status.lower() if status else 'new'
    css_map = {
        'new': 'new',
        'in review': 'review',
        'resolved': 'resolved',
        'false positive': 'fp'
    }
    css_class = css_map.get(status_lower, 'new')
    return f'<span class="status-tag status-{css_class}">{status}</span>'

def show_toast(message, type="success"):
    """Display a toast notification"""
    if type == "success":
        st.toast(f"✅ {message}", icon="✅")
    elif type == "error":
        st.toast(f"❌ {message}", icon="❌")
    elif type == "warning":
        st.toast(f"⚠️ {message}", icon="⚠️")
    else:
        st.toast(f"ℹ️ {message}", icon="ℹ️")

def filter_dataframe(df, search_query, severity_filter, host_filter, status_filter):
    """Apply all filters to dataframe"""
    filtered_df = df.copy()
    
    # Search filter - search across multiple columns
    if search_query and search_query.strip():
        search_lower = search_query.lower().strip()
        mask = (
            filtered_df['RuleTitle'].str.lower().str.contains(search_lower, na=False) |
            filtered_df['Computer'].str.lower().str.contains(search_lower, na=False) |
            filtered_df['MitreTags'].str.lower().str.contains(search_lower, na=False) |
            filtered_df['Level'].str.lower().str.contains(search_lower, na=False)
        )
        filtered_df = filtered_df[mask]
    
    # Severity filter
    if severity_filter and severity_filter != "All Severities":
        severity_map = {
            "🔴 Critical": "crit",
            "🟠 High": "high",
            "🟡 Medium": "medium",
            "🟢 Low": "low",
            "🔵 Info": "info"
        }
        target_severity = severity_map.get(severity_filter, "")
        if target_severity:
            filtered_df = filtered_df[filtered_df['Level'].str.lower() == target_severity]
    
    # Host filter
    if host_filter and host_filter != "All Hosts":
        filtered_df = filtered_df[filtered_df['Computer'] == host_filter]
    
    # Status filter
    if status_filter and status_filter != "All Status":
        filtered_df = filtered_df[filtered_df['Status'] == status_filter]
    
    return filtered_df

# ============================================================
# PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="Sentinel's Thread Pro | Forensic Analytics",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

init_folders()
load_custom_css()

# ============================================================
# SESSION STATE INITIALIZATION
# ============================================================

if 'global_filter' not in st.session_state:
    st.session_state.global_filter = "All"
if 'search_query' not in st.session_state:
    st.session_state.search_query = ""
if 'dark_mode' not in st.session_state:
    st.session_state.dark_mode = True
if 'analysis_complete' not in st.session_state:
    st.session_state.analysis_complete = False
if 'selected_alert_idx' not in st.session_state:
    st.session_state.selected_alert_idx = None
if 'page_number' not in st.session_state:
    st.session_state.page_number = 0
if 'alerts_per_page' not in st.session_state:
    st.session_state.alerts_per_page = 15

# ============================================================
# SIDEBAR
# ============================================================

with st.sidebar:
    # Logo and branding
    st.markdown("""
        <div style="text-align: center; padding: 1rem 0;">
            <div style="font-size: 2.5rem; margin-bottom: 0.5rem;">🛡️</div>
            <div style="font-size: 1.25rem; font-weight: 700; color: #f8fafc;">Sentinel's Thread</div>
            <div style="font-size: 0.75rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.1em;">Forensic Analytics Suite</div>
        </div>
    """, unsafe_allow_html=True)
    
    st.markdown("<div style='height: 1rem;'></div>", unsafe_allow_html=True)
    
    results_path = OUTPUT_DIR / "results.jsonl"
    
    # Status indicator
    if os.path.exists(results_path) and os.path.getsize(results_path) > 0:
        st.markdown("""
            <div style="display: flex; align-items: center; gap: 0.5rem; padding: 0.5rem 1rem; background: rgba(34, 197, 94, 0.1); border: 1px solid rgba(34, 197, 94, 0.3); border-radius: 20px;">
                <span style="width: 8px; height: 8px; border-radius: 50%; background: #22c55e; animation: pulse 2s infinite;"></span>
                <span style="color: #86efac; font-size: 0.875rem;">Data Loaded</span>
            </div>
        """, unsafe_allow_html=True)
    else:
        st.markdown("""
            <div style="display: flex; align-items: center; gap: 0.5rem; padding: 0.5rem 1rem; background: rgba(59, 130, 246, 0.1); border: 1px solid rgba(59, 130, 246, 0.3); border-radius: 20px;">
                <span style="width: 8px; height: 8px; border-radius: 50%; background: #3b82f6; animation: pulse 2s infinite;"></span>
                <span style="color: #93c5fd; font-size: 0.875rem;">Awaiting Data</span>
            </div>
        """, unsafe_allow_html=True)
    
    st.markdown("<div style='height: 1rem;'></div>", unsafe_allow_html=True)
    
    # Navigation
    st.markdown("**Navigation**")
    nav_options = {
        "📊 Dashboard": "Executive Dashboard",
        "🔍 Investigation": "Forensic Deep-Dive",
        "📋 Alert Triage": "Alert Triage"
    }
    nav_icons = list(nav_options.keys())
    nav_mode_display = st.radio(
        "Section",
        nav_icons,
        label_visibility="collapsed"
    )
    nav_mode = nav_options[nav_mode_display]
    
    st.markdown("<div style='height: 1rem;'></div>", unsafe_allow_html=True)
    st.divider()
    
    # Intelligence sync
    st.markdown("**Intelligence Feed**")
    col_sync1, col_sync2 = st.columns(2)
    with col_sync1:
        if st.button("🔄 Sync Rules", use_container_width=True):
            with st.spinner("Syncing..."):
                if sync_sigma_rules():
                    show_toast("Rules synchronized successfully")
                    st.rerun()
                else:
                    show_toast("Sync failed", "error")
    
    with col_sync2:
        if st.button("🗑️ Clear Data", use_container_width=True):
            if results_path.exists():
                results_path.unlink()
                show_toast("Data cleared")
                st.rerun()
    
    st.markdown("<div style='height: 1rem;'></div>", unsafe_allow_html=True)
    st.divider()
    
    # File upload
    st.markdown("**Data Ingestion**")
    uploaded_file = st.file_uploader(
        "Upload EVTX Log",
        type=['evtx'],
        label_visibility="collapsed",
        help="Upload Windows Event Log files for analysis"
    )
    
    # Analysis button
    st.markdown("<div style='height: 0.5rem;'></div>", unsafe_allow_html=True)
    
    if uploaded_file:
        st.info(f"📁 **{uploaded_file.name}** ready for analysis")
        
        if st.button("⚡ Start Deep Analysis", use_container_width=True, type="primary"):
            if results_path.exists():
                results_path.unlink()
            
            temp_path = LOGS_DIR / uploaded_file.name
            with open(temp_path, "wb") as f:
                f.write(uploaded_file.getbuffer())
            
            progress_bar = st.progress(0, text="Initializing analysis engine...")
            
            stages = [
                "Loading EVTX artifacts...",
                "Applying Sigma rules...",
                "Correlating events...",
                "Building threat model...",
                "Generating insights..."
            ]
            
            for i, stage in enumerate(stages):
                time.sleep(0.4)
                progress_bar.progress((i + 1) / len(stages), text=stage)
            
            if execute_hayabusa(str(temp_path)):
                progress_bar.empty()
                show_toast("Analysis complete! View results in Dashboard")
                st.session_state.analysis_complete = True
                st.balloons()
                time.sleep(0.5)
                st.rerun()
    
    # Keyboard shortcuts info
    st.markdown("<div style='height: 1rem;'></div>", unsafe_allow_html=True)
    st.divider()
    st.markdown("""
        <div style="font-size: 0.75rem; color: #64748b;">
            <div style="font-weight: 600; margin-bottom: 0.5rem;">⌨️ Keyboard Shortcuts</div>
            <div><kbd style="background: #1e293b; padding: 2px 6px; border-radius: 4px;">R</kbd> Refresh data</div>
            <div style="margin-top: 0.25rem;"><kbd style="background: #1e293b; padding: 2px 6px; border-radius: 4px;">F</kbd> Focus search</div>
        </div>
    """, unsafe_allow_html=True)

# ============================================================
# MAIN CONTENT
# ============================================================

results_path = OUTPUT_DIR / "results.jsonl"

# Check if results exist
if os.path.exists(results_path) and os.path.getsize(results_path) > 0:
    raw_df = load_results(str(results_path))
    df = process_data(raw_df)
    
    # Add Status column if not present
    if 'Status' not in df.columns:
        df['Status'] = 'New'
    
    if not df.empty:
        total, crit, high = get_severity_metrics(df)
        medium = len(df[df['Level'] == 'medium'])
        low = len(df[df['Level'] == 'low'])
        info_count = len(df[df['Level'] == 'info'])
        
        # ===== HEADER SECTION =====
        st.markdown("""
            <div class="app-header">
                <div>
                    <div class="app-title">🎯 Triage Command Center</div>
                    <div class="app-subtitle">Real-time forensic analysis and threat correlation</div>
                </div>
                <div style="display: flex; gap: 0.5rem; align-items: center;">
                    <span style="font-size: 0.875rem; color: #94a3b8;">Last updated: """ + datetime.now().strftime("%H:%M:%S") + """</span>
                </div>
            </div>
        """, unsafe_allow_html=True)
        
        # ===== GLOBAL FILTERS =====
        st.markdown("### 🎛️ Threat Level Filter")
        
        filter_cols = st.columns([1, 1, 1, 1, 1, 1])
        
        with filter_cols[0]:
            all_active = st.session_state.global_filter == "All"
            btn_type = "primary" if all_active else "secondary"
            if st.button(f"📊 All Events\n**{total}**", use_container_width=True, type=btn_type):
                st.session_state.global_filter = "All"
                st.session_state.page_number = 0
                st.rerun()
        
        with filter_cols[1]:
            crit_active = st.session_state.global_filter == "crit"
            btn_type = "primary" if crit_active else "secondary"
            if st.button(f"🔴 Critical\n**{crit}**", use_container_width=True, type=btn_type):
                st.session_state.global_filter = "crit"
                st.session_state.page_number = 0
                st.rerun()
        
        with filter_cols[2]:
            high_active = st.session_state.global_filter == "high"
            btn_type = "primary" if high_active else "secondary"
            if st.button(f"🟠 High\n**{high}**", use_container_width=True, type=btn_type):
                st.session_state.global_filter = "high"
                st.session_state.page_number = 0
                st.rerun()
        
        with filter_cols[3]:
            med_active = st.session_state.global_filter == "medium"
            btn_type = "primary" if med_active else "secondary"
            if st.button(f"🟡 Medium\n**{medium}**", use_container_width=True, type=btn_type):
                st.session_state.global_filter = "medium"
                st.session_state.page_number = 0
                st.rerun()
        
        with filter_cols[4]:
            low_active = st.session_state.global_filter == "low"
            btn_type = "primary" if low_active else "secondary"
            if st.button(f"🟢 Low\n**{low}**", use_container_width=True, type=btn_type):
                st.session_state.global_filter = "low"
                st.session_state.page_number = 0
                st.rerun()
        
        with filter_cols[5]:
            st.metric("Unique Hosts", df['Computer'].nunique())
        
        # Apply global filtering
        if st.session_state.global_filter != "All":
            active_df = df[df['Level'].str.lower() == st.session_state.global_filter].copy()
        else:
            active_df = df.copy()
        
        st.markdown("<div style='height: 1rem;'></div>", unsafe_allow_html=True)
        
        # ===== EXECUTIVE DASHBOARD =====
        if nav_mode == "Executive Dashboard":
            # Top metrics
            metric_cols = st.columns(4)
            
            with metric_cols[0]:
                st.metric(
                    "Detection Rate",
                    f"{(crit + high) / total * 100:.1f}%" if total > 0 else "0%",
                    delta=f"{crit} critical alerts"
                )
            
            with metric_cols[1]:
                top_tactic = df['MitreTags'].mode().iloc[0] if 'MitreTags' in df.columns and not df['MitreTags'].empty else "N/A"
                st.metric("Top Tactic", top_tactic)
            
            with metric_cols[2]:
                st.metric("Avg Events/Host", f"{total / df['Computer'].nunique():.1f}" if df['Computer'].nunique() > 0 else "0")
            
            with metric_cols[3]:
                unique_rules = df['RuleTitle'].nunique() if 'RuleTitle' in df.columns else 0
                st.metric("Unique Rules", unique_rules)
            
            st.markdown("<div style='height: 1rem;'></div>", unsafe_allow_html=True)
            
            # Charts row
            chart_cols = st.columns([2, 1])
            
            with chart_cols[0]:
                st.markdown("**🛡️ MITRE ATT&CK Coverage**")
                mitre_df = get_mitre_stats(active_df)
                if not mitre_df.empty:
                    fig = px.bar(
                        mitre_df, 
                        x='Tactic', 
                        y='Count',
                        color='Count',
                        template="plotly_dark",
                        color_continuous_scale=['#1e293b', '#3b82f6', '#8b5cf6', '#ec4899'],
                    )
                    fig.update_layout(
                        paper_bgcolor='rgba(0,0,0,0)',
                        plot_bgcolor='rgba(0,0,0,0)',
                        font=dict(color='#94a3b8'),
                        xaxis=dict(gridcolor='#1e293b'),
                        yaxis=dict(gridcolor='#1e293b'),
                        margin=dict(l=0, r=0, t=0, b=0)
                    )
                    st.plotly_chart(fig, use_container_width=True)
                else:
                    st.info("No MITRE ATT&CK data available")
            
            with chart_cols[1]:
                st.markdown("**⚖️ Severity Distribution**")
                level_counts = active_df['Level'].value_counts().reset_index()
                level_counts.columns = ['Level', 'Count']
                
                colors = {
                    'crit': '#ef4444',
                    'high': '#f97316', 
                    'medium': '#eab308',
                    'low': '#22c55e',
                    'info': '#3b82f6'
                }
                
                fig = px.pie(
                    level_counts,
                    names='Level',
                    values='Count',
                    hole=0.6,
                    color='Level',
                    color_discrete_map=colors
                )
                fig.update_traces(
                    textposition='inside',
                    textinfo='percent+label',
                    marker=dict(line=dict(color='#0a0e17', width=2))
                )
                fig.update_layout(
                    paper_bgcolor='rgba(0,0,0,0)',
                    font=dict(color='#94a3b8'),
                    margin=dict(l=0, r=0, t=0, b=0),
                    showlegend=False
                )
                st.plotly_chart(fig, use_container_width=True)
            
            # Timeline
            st.markdown("**📅 Alert Timeline**")
            if 'Timestamp' in active_df.columns:
                timeline_df = active_df.copy()
                timeline_df['Date'] = timeline_df['Timestamp'].dt.date
                daily_counts = timeline_df.groupby('Date').size().reset_index(name='Count')
                
                fig = px.area(
                    daily_counts,
                    x='Date',
                    y='Count',
                    template="plotly_dark",
                    color_discrete_sequence=['#3b82f6']
                )
                fig.update_layout(
                    paper_bgcolor='rgba(0,0,0,0)',
                    plot_bgcolor='rgba(0,0,0,0)',
                    font=dict(color='#94a3b8'),
                    xaxis=dict(gridcolor='#1e293b'),
                    yaxis=dict(gridcolor='#1e293b'),
                    margin=dict(l=0, r=0, t=0, b=0)
                )
                st.plotly_chart(fig, use_container_width=True)
        
        # ===== FORENSIC DEEP-DIVE =====
        elif nav_mode == "Forensic Deep-Dive":
            tab_graph, tab_timeline, tab_hosts = st.tabs([
                "🕸️ Process Graph", "⏳ Event Timeline", "💻 Host Analysis"
            ])
            
            with tab_graph:
                st.markdown("**Interactive Attack Chain Visualization**")
                st.caption("Visualize process relationships and attack paths")
                
                nodes_raw, edges_raw = get_process_graph(active_df)
                if nodes_raw:
                    nodes = [
                        Node(
                            id=n['id'], 
                            label=n['label'], 
                            size=20,
                            color="#ef4444" if n['level'] in ['crit', 'high'] else "#3b82f6",
                            font={'color': '#f8fafc', 'size': 12}
                        ) for n in nodes_raw
                    ]
                    edges = [
                        Edge(
                            source=e['source'], 
                            target=e['target'], 
                            label=e['label'],
                            color='#64748b'
                        ) for e in edges_raw
                    ]
                    config = Config(
                        width='100%',
                        height=500,
                        directed=True,
                        nodeHighlightBehavior=True,
                        highlightColor='#3b82f6',
                        collapsible=True
                    )
                    agraph(nodes=nodes, edges=edges, config=config)
                else:
                    st.info("No process graph data available")
            
            with tab_timeline:
                st.markdown("**Chronological Event Analysis**")
                
                # Search and filter
                search_col, filter_col = st.columns([3, 1])
                with search_col:
                    search_query = st.text_input(
                        "Search events...",
                        placeholder="Filter by rule name, host, or keyword",
                        label_visibility="collapsed"
                    )
                with filter_col:
                    host_filter = st.selectbox(
                        "Host",
                        ["All Hosts"] + list(df['Computer'].unique()),
                        label_visibility="collapsed"
                    )
                
                # Apply filters
                timeline_display = active_df.copy()
                if search_query:
                    mask = timeline_display['RuleTitle'].str.contains(search_query, case=False, na=False)
                    timeline_display = timeline_display[mask]
                if host_filter != "All Hosts":
                    timeline_display = timeline_display[timeline_display['Computer'] == host_filter]
                
                # Display timeline
                if not timeline_display.empty:
                    display_cols = ['Timestamp', 'Level', 'RuleTitle', 'Computer', 'MitreTags']
                    available_cols = [c for c in display_cols if c in timeline_display.columns]
                    
                    st.dataframe(
                        timeline_display[available_cols].sort_values('Timestamp', ascending=False),
                        use_container_width=True,
                        column_config={
                            'Timestamp': st.column_config.DatetimeColumn('Time', format='HH:mm:ss DD/MM'),
                            'Level': st.column_config.TextColumn('Severity'),
                            'RuleTitle': st.column_config.TextColumn('Detection Rule', width='large'),
                            'MitreTags': st.column_config.TextColumn('MITRE Tactic')
                        },
                        hide_index=True
                    )
                else:
                    st.warning("No events match your search criteria")
            
            with tab_hosts:
                st.markdown("**Host-based Threat Summary**")
                
                host_summary = active_df.groupby('Computer').agg({
                    'Level': lambda x: x.value_counts().to_dict(),
                    'RuleTitle': 'count'
                }).reset_index()
                host_summary.columns = ['Host', 'Severities', 'Total Events']
                
                if not host_summary.empty:
                    # Display as cards
                    for _, row in host_summary.iterrows():
                        with st.container():
                            col_name, col_stats, col_detail = st.columns([1, 2, 1])
                            with col_name:
                                st.markdown(f"**💻 {row['Host']}**")
                            with col_stats:
                                crit_count = row['Severities'].get('crit', 0)
                                high_count = row['Severities'].get('high', 0)
                                med_count = row['Severities'].get('medium', 0)
                                
                                badges = []
                                if crit_count > 0:
                                    badges.append(f"🔴 {crit_count}")
                                if high_count > 0:
                                    badges.append(f"🟠 {high_count}")
                                if med_count > 0:
                                    badges.append(f"🟡 {med_count}")
                                
                                st.markdown(" | ".join(badges) if badges else "🟢 No critical alerts")
                            with col_detail:
                                st.metric("Total", row['Total Events'])
                            st.divider()
        
        # ===== ALERT TRIAGE (ENHANCED) =====
        elif nav_mode == "Alert Triage":
            st.markdown("### 📋 Alert Investigation Panel")
            
            # Stats summary bar
            st.markdown(f"""
                <div class="stats-bar">
                    <div class="stat-item">
                        <span class="stat-dot" style="background: #ef4444;"></span>
                        <span class="stat-value">{crit}</span>
                        <span class="stat-label">Critical</span>
                    </div>
                    <div class="stat-item">
                        <span class="stat-dot" style="background: #f97316;"></span>
                        <span class="stat-value">{high}</span>
                        <span class="stat-label">High</span>
                    </div>
                    <div class="stat-item">
                        <span class="stat-dot" style="background: #eab308;"></span>
                        <span class="stat-value">{medium}</span>
                        <span class="stat-label">Medium</span>
                    </div>
                    <div class="stat-item">
                        <span class="stat-dot" style="background: #22c55e;"></span>
                        <span class="stat-value">{low}</span>
                        <span class="stat-label">Low</span>
                    </div>
                    <div class="stat-item">
                        <span class="stat-dot" style="background: #3b82f6;"></span>
                        <span class="stat-value">{info_count}</span>
                        <span class="stat-label">Info</span>
                    </div>
                </div>
            """, unsafe_allow_html=True)
            
            # Filter Section
            st.markdown('<div class="filter-bar">', unsafe_allow_html=True)
            
            filter_row1 = st.columns([2, 1, 1, 1])
            
            with filter_row1[0]:
                triage_search = st.text_input(
                    "🔍 Search",
                    placeholder="Search by rule name, host, tactic, or severity...",
                    key="triage_search_input"
                )
            
            with filter_row1[1]:
                severity_options = ["All Severities", "🔴 Critical", "🟠 High", "🟡 Medium", "🟢 Low", "🔵 Info"]
                severity_filter = st.selectbox(
                    "Severity",
                    severity_options,
                    label_visibility="collapsed"
                )
            
            with filter_row1[2]:
                host_options = ["All Hosts"] + sorted(df['Computer'].unique().tolist())
                host_filter = st.selectbox(
                    "Host",
                    host_options,
                    label_visibility="collapsed"
                )
            
            with filter_row1[3]:
                status_options = ["All Status", "New", "In Review", "Resolved", "False Positive"]
                status_filter = st.selectbox(
                    "Status",
                    status_options,
                    label_visibility="collapsed"
                )
            
            st.markdown('</div>', unsafe_allow_html=True)
            
            # Apply all filters
            filtered_df = filter_dataframe(
                active_df, 
                triage_search, 
                severity_filter, 
                host_filter, 
                status_filter
            )
            
            # Sort by severity then time
            severity_order = {'crit': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
            filtered_df['severity_rank'] = filtered_df['Level'].str.lower().map(severity_order).fillna(5)
            filtered_df = filtered_df.sort_values(['severity_rank', 'Timestamp'], ascending=[True, False])
            filtered_df = filtered_df.reset_index(drop=True)
            
            # Pagination
            total_alerts = len(filtered_df)
            total_pages = max(1, (total_alerts + st.session_state.alerts_per_page - 1) // st.session_state.alerts_per_page)
            
            # Ensure page number is valid
            if st.session_state.page_number >= total_pages:
                st.session_state.page_number = total_pages - 1
            if st.session_state.page_number < 0:
                st.session_state.page_number = 0
            
            start_idx = st.session_state.page_number * st.session_state.alerts_per_page
            end_idx = min(start_idx + st.session_state.alerts_per_page, total_alerts)
            
            page_df = filtered_df.iloc[start_idx:end_idx]
            
            # Results info
            st.markdown(f"""
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem;">
                    <span style="color: #94a3b8; font-size: 0.875rem;">
                        Showing {start_idx + 1}-{end_idx} of {total_alerts} alerts
                    </span>
                    <span style="color: #64748b; font-size: 0.8rem;">
                        Page {st.session_state.page_number + 1} of {total_pages}
                    </span>
                </div>
            """, unsafe_allow_html=True)
            
            # Main layout: Alert list and Detail panel
            col_list, col_detail = st.columns([3, 2])
            
            with col_list:
                if total_alerts == 0:
                    st.markdown("""
                        <div class="empty-state">
                            <div class="empty-state-icon">🔍</div>
                            <div style="font-size: 1.1rem; font-weight: 600; margin-bottom: 0.5rem;">No alerts found</div>
                            <div>Try adjusting your search or filter criteria</div>
                        </div>
                    """, unsafe_allow_html=True)
                else:
                    # Render alert cards
                    for idx, row in page_df.iterrows():
                        level_lower = row['Level'].lower()
                        is_selected = st.session_state.selected_alert_idx == idx
                        
                        severity_html = get_severity_html(row['Level'])
                        status_html = get_status_html(row.get('Status', 'New'))
                        
                        # Truncate rule title if too long
                        rule_title = row['RuleTitle']
                        if len(rule_title) > 60:
                            rule_title = rule_title[:60] + "..."
                        
                        # Format timestamp
                        timestamp_str = row['Timestamp'].strftime('%Y-%m-%d %H:%M:%S') if pd.notna(row['Timestamp']) else 'N/A'
                        time_short = row['Timestamp'].strftime('%H:%M:%S') if pd.notna(row['Timestamp']) else ''
                        
                        # Create clickable card
                        card_key = f"alert_card_{idx}"
                        
                        # Use a container with columns for the alert card
                        with st.container():
                            alert_col1, alert_col2 = st.columns([5, 1])
                            
                            with alert_col1:
                                st.markdown(f"""
                                    <div class="alert-card alert-card-{level_lower} {'selected' if is_selected else ''}">
                                        <div class="alert-header">
                                            <div class="alert-title">{rule_title}</div>
                                            {severity_html}
                                        </div>
                                        <div class="alert-meta">
                                            <div class="alert-meta-item">
                                                <span>💻</span>
                                                <span>{row['Computer']}</span>
                                            </div>
                                            <div class="alert-meta-item">
                                                <span class="mitre-tag">🎯 {row.get('MitreTags', 'N/A')}</span>
                                            </div>
                                            <div class="alert-meta-item">
                                                <span class="alert-time">🕐 {time_short}</span>
                                            </div>
                                        </div>
                                    </div>
                                """, unsafe_allow_html=True)
                            
                            with alert_col2:
                                if st.button("View", key=card_key, use_container_width=True):
                                    st.session_state.selected_alert_idx = idx
                                    st.rerun()
                    
                    # Pagination controls
                    st.markdown("<div style='height: 1rem;'></div>", unsafe_allow_html=True)
                    
                    pag_cols = st.columns([1, 1, 2, 1, 1])
                    
                    with pag_cols[0]:
                        if st.button("⏮️ First", disabled=st.session_state.page_number == 0, use_container_width=True):
                            st.session_state.page_number = 0
                            st.rerun()
                    
                    with pag_cols[1]:
                        if st.button("◀️ Prev", disabled=st.session_state.page_number == 0, use_container_width=True):
                            st.session_state.page_number -= 1
                            st.rerun()
                    
                    with pag_cols[2]:
                        st.markdown(f"""
                            <div style="text-align: center; padding: 0.5rem; color: #94a3b8;">
                                Page {st.session_state.page_number + 1} of {total_pages}
                            </div>
                        """, unsafe_allow_html=True)
                    
                    with pag_cols[3]:
                        if st.button("Next ▶️", disabled=st.session_state.page_number >= total_pages - 1, use_container_width=True):
                            st.session_state.page_number += 1
                            st.rerun()
                    
                    with pag_cols[4]:
                        if st.button("Last ⏭️", disabled=st.session_state.page_number >= total_pages - 1, use_container_width=True):
                            st.session_state.page_number = total_pages - 1
                            st.rerun()
            
            with col_detail:
                st.markdown('<div class="detail-panel">', unsafe_allow_html=True)
                
                if st.session_state.selected_alert_idx is not None and st.session_state.selected_alert_idx in filtered_df.index:
                    event = filtered_df.loc[st.session_state.selected_alert_idx]
                    
                    # Detail header
                    st.markdown(f"""
                        <div class="detail-header">
                            <div>
                                <div style="margin-bottom: 0.5rem;">{get_severity_html(event['Level'])}</div>
                                <div style="font-size: 1.1rem; font-weight: 600; color: #f8fafc; line-height: 1.4;">
                                    {event['RuleTitle']}
                                </div>
                            </div>
                        </div>
                    """, unsafe_allow_html=True)
                    
                    # Event context
                    st.markdown("""
                        <div class="detail-section">
                            <div class="detail-section-title">📋 Event Context</div>
                        </div>
                    """, unsafe_allow_html=True)
                    
                    detail_col1, detail_col2 = st.columns(2)
                    
                    with detail_col1:
                        st.markdown(f"""
                            <div class="detail-item">
                                <div class="detail-item-label">Timestamp</div>
                                <div class="detail-item-value">{event['Timestamp'].strftime('%Y-%m-%d %H:%M:%S')}</div>
                            </div>
                        """, unsafe_allow_html=True)
                        
                        st.markdown(f"""
                            <div class="detail-item" style="margin-top: 0.5rem;">
                                <div class="detail-item-label">Host</div>
                                <div class="detail-item-value">{event['Computer']}</div>
                            </div>
                        """, unsafe_allow_html=True)
                    
                    with detail_col2:
                        st.markdown(f"""
                            <div class="detail-item">
                                <div class="detail-item-label">MITRE Tactic</div>
                                <div class="detail-item-value">{event.get('MitreTags', 'N/A')}</div>
                            </div>
                        """, unsafe_allow_html=True)
                        
                        st.markdown(f"""
                            <div class="detail-item" style="margin-top: 0.5rem;">
                                <div class="detail-item-label">Event ID</div>
                                <div class="detail-item-value">{event.get('EventID', 'N/A')}</div>
                            </div>
                        """, unsafe_allow_html=True)
                    
                    st.markdown("<div style='height: 0.5rem;'></div>", unsafe_allow_html=True)
                    
                    # Rule info
                    st.markdown(f"""
                        <div class="detail-item" style="margin-top: 0.75rem;">
                            <div class="detail-item-label">Rule File</div>
                            <div class="detail-item-value">{event.get('RuleFile', 'N/A')}</div>
                        </div>
                    """, unsafe_allow_html=True)
                    
                    # Raw details expander
                    st.markdown("<div style='height: 1rem;'></div>", unsafe_allow_html=True)
                    
                    with st.expander("📄 Raw Event Data", expanded=False):
                        if 'Details' in event and event['Details']:
                            try:
                                details = json.loads(event['Details']) if isinstance(event['Details'], str) else event['Details']
                                st.json(details)
                            except:
                                st.code(str(event['Details']))
                        else:
                            st.info("No additional details available")
                    
                    # Actions
                    st.markdown("<div style='height: 1rem;'></div>", unsafe_allow_html=True)
                    st.markdown("""
                        <div class="detail-section-title">⚡ Quick Actions</div>
                    """, unsafe_allow_html=True)
                    
                    act_row1 = st.columns(2)
                    with act_row1[0]:
                        if st.button("📌 Mark for Review", use_container_width=True):
                            show_toast("Marked for review")
                    with act_row1[1]:
                        if st.button("✅ Resolve", use_container_width=True):
                            show_toast("Alert resolved")
                    
                    act_row2 = st.columns(2)
                    with act_row2[0]:
                        if st.button("🚫 False Positive", use_container_width=True):
                            show_toast("Marked as false positive")
                    with act_row2[1]:
                        if st.button("🔗 Related Events", use_container_width=True):
                            show_toast("Finding related events...")
                
                else:
                    st.markdown("""
                        <div class="empty-state">
                            <div class="empty-state-icon">👈</div>
                            <div style="font-size: 1rem; font-weight: 600; margin-bottom: 0.5rem;">Select an Alert</div>
                            <div style="font-size: 0.875rem;">Click "View" on any alert to see detailed information</div>
                        </div>
                    """, unsafe_allow_html=True)
                
                st.markdown('</div>', unsafe_allow_html=True)
            
            # Export section
            st.markdown("<div style='height: 2rem;'></div>", unsafe_allow_html=True)
            st.divider()
            st.markdown("### 📥 Export & Reporting")
            
            exp_col1, exp_col2, exp_col3, exp_col4 = st.columns(4)
            
            with exp_col1:
                csv = filtered_df.drop(columns=['severity_rank'], errors='ignore').to_csv(index=False).encode('utf-8')
                st.download_button(
                    "📊 Export CSV",
                    csv,
                    "sentinel_alerts.csv",
                    "text/csv",
                    use_container_width=True
                )
            
            with exp_col2:
                export_df = filtered_df.drop(columns=['severity_rank'], errors='ignore').copy()
                export_df['Timestamp'] = export_df['Timestamp'].astype(str)
                json_data = export_df.to_json(orient='records', indent=2)
                st.download_button(
                    "📋 Export JSON",
                    json_data,
                    "sentinel_alerts.json",
                    "application/json",
                    use_container_width=True
                )
            
            with exp_col3:
                if st.button("📄 Generate Report", use_container_width=True):
                    show_toast("Report generation started...")
            
            with exp_col4:
                if st.button("📧 Email Summary", use_container_width=True):
                    show_toast("Opening email client...")

# ===== WELCOME STATE (No Data) =====
else:
    st.markdown("""
        <div class="welcome-container">
            <div class="welcome-icon">🛡️</div>
            <div class="welcome-title">Sentinel's Thread Pro</div>
            <div class="welcome-description">
                Advanced forensic analytics platform for Windows Event Log analysis. 
                Upload your EVTX files to begin threat hunting and incident investigation.
            </div>
        </div>
    """, unsafe_allow_html=True)
    
    st.markdown("""
        <div class="feature-grid">
            <div class="feature-card">
                <div style="font-size: 1.5rem; margin-bottom: 0.75rem;">🔍</div>
                <div style="font-weight: 600; margin-bottom: 0.5rem; color: #f8fafc;">Deep Analysis</div>
                <div style="font-size: 0.875rem; color: #94a3b8;">
                    Sigma-based detection rules with Hayabusa engine integration for comprehensive threat detection.
                </div>
            </div>
            <div class="feature-card">
                <div style="font-size: 1.5rem; margin-bottom: 0.75rem;">🎯</div>
                <div style="font-weight: 600; margin-bottom: 0.5rem; color: #f8fafc;">MITRE ATT&CK</div>
                <div style="font-size: 0.875rem; color: #94a3b8;">
                    Automatic mapping to MITRE ATT&CK framework for tactical and technique identification.
                </div>
            </div>
            <div class="feature-card">
                <div style="font-size: 1.5rem; margin-bottom: 0.75rem;">🕸️</div>
                <div style="font-weight: 600; margin-bottom: 0.5rem; color: #f8fafc;">Process Trees</div>
                <div style="font-size: 0.875rem; color: #94a3b8;">
                    Interactive visualization of process relationships and attack chain analysis.
                </div>
            </div>
        </div>
    """, unsafe_allow_html=True)
    
    st.markdown("<div style='height: 2rem;'></div>", unsafe_allow_html=True)
    
    # Getting started guide
    with st.expander("🚀 Getting Started Guide", expanded=True):
        st.markdown("""
            ### Quick Start
            
            1. **Upload EVTX File** - Use the sidebar to upload your Windows Event Log files
            2. **Start Analysis** - Click "Start Deep Analysis" to begin processing
            3. **Explore Results** - Navigate between Dashboard, Investigation, and Triage views
            
            ### Supported Features
            
            - ✅ Real-time EVTX parsing and analysis
            - ✅ Sigma rule correlation
            - ✅ MITRE ATT&CK heatmap visualization
            - ✅ Interactive process graph
            - ✅ Severity-based filtering
            - ✅ CSV/JSON export
            
            ### Keyboard Shortcuts
            
            - `R` - Refresh data
            - `F` - Focus search field
        """)
    
    # Show demo data option
    st.markdown("<div style='height: 2rem;'></div>", unsafe_allow_html=True)
    
    if st.button("📊 Load Demo Data", use_container_width=True, type="primary"):
        with st.spinner("Generating demo data..."):
            mock_data = generate_mock_data()
            with open(OUTPUT_DIR / "results.jsonl", "w") as f:
                for item in mock_data:
                    f.write(json.dumps(item) + "\n")
            show_toast("Demo data loaded! Explore the dashboard.")
            st.rerun()