import pandas as pd
import json
import os

def load_results(file_path):
    """
    Stream Parser: Handles large files and malformed JSON blocks common in 
    long-running forensic scans.
    """
    if not os.path.exists(file_path) or os.path.getsize(file_path) == 0:
        return pd.DataFrame()

    results = []
    try:
        with open(file_path, 'r', encoding='utf-8-sig', errors='ignore') as f:
            content = f.read().strip()
        
        # Strategy 1: Attempt standard array load
        try:
            data = json.loads(content)
            return pd.DataFrame(data if isinstance(data, list) else [data])
        except json.JSONDecodeError:
            pass 

        # Strategy 2: Raw decoding for concatenated JSON objects (Extra Data fix)
        decoder = json.JSONDecoder()
        idx = 0
        while idx < len(content):
            while idx < len(content) and content[idx] not in '{[':
                idx += 1
            if idx >= len(content): break
            try:
                obj, next_idx = decoder.raw_decode(content, idx)
                if isinstance(obj, list): results.extend(obj)
                else: results.append(obj)
                idx = next_idx
            except json.JSONDecodeError:
                idx += 1
        return pd.DataFrame(results)
    except Exception as e:
        print(f"[!] Processor Failure: {e}")
        return pd.DataFrame()

def process_data(df):
    """
    Normalizes columns and prioritizes forensic fields.
    """
    if df is None or df.empty: return pd.DataFrame()

    # Field Normalization (Handle Ruletitle vs RuleTitle)
    if 'Ruletitle' in df.columns:
        df['RuleTitle'] = df['Ruletitle']

    # Standardize column casing for UI consistency
    cols_map = {c.lower(): c for c in df.columns}
    essential = {'timestamp': 'Timestamp', 'level': 'Level', 'computer': 'Computer'}
    for low, orig in essential.items():
        if low in cols_map: df.rename(columns={cols_map[low]: orig}, inplace=True)

    df = df.fillna("N/A")
    
    # Cast Timestamps correctly
    if 'Timestamp' in df.columns:
        if df['Timestamp'].dtype == object:
            df['Timestamp'] = df['Timestamp'].astype(str).str.extract(r"'(.*?)'")[0].fillna(df['Timestamp'])
        df['Timestamp'] = pd.to_datetime(df['Timestamp'], errors='coerce')
    
    return df.sort_values(by='Timestamp', ascending=False)

def get_mitre_stats(df):
    """
    Explodes MitreTactics and enforces strict column naming to 
    prevent Plotly ValueError across different Pandas versions.
    """
    if 'MitreTactics' not in df.columns: 
        return pd.DataFrame(columns=['Tactic', 'Count'])
    
    # تفكيك القائمة ومعالجة القيم المفقودة
    tactics = df['MitreTactics'].explode().dropna()
    
    if tactics.empty:
        return pd.DataFrame(columns=['Tactic', 'Count'])
        
    # حساب التكرارات وتحويلها لـ DataFrame
    counts = tactics.value_counts().reset_index()
    
    # فرض مسميات الأعمدة يدوياً (Manual Override)
    counts.columns = ['Tactic', 'Count'] 
    
    return counts

def get_process_graph(df):
    """
    Extracts nodes and edges for process relationship visualization.
    """
    # Filter for process creation events (Event ID 1)
    proc_df = df[df['EventID'] == 1].copy()
    nodes = []
    edges = []
    seen_nodes = set()

    for _, row in proc_df.iterrows():
        pguid = row.get('PGUID')
        parent_pguid = row.get('ParentPGUID')
        proc_path = row.get('Details', {}).get('Proc', 'Unknown')
        
        if pguid:
            if pguid not in seen_nodes:
                nodes.append({'id': pguid, 'label': os.path.basename(proc_path), 'level': row['Level']})
                seen_nodes.add(pguid)
            if parent_pguid:
                edges.append({'source': parent_pguid, 'target': pguid, 'label': row['RuleTitle']})
                
    return nodes, edges

def get_severity_metrics(df):
    if df.empty: return 0, 0, 0
    total = len(df)
    lvls = df['Level'].astype(str).str.lower()
    crit = lvls.str.contains('crit').sum()
    high = lvls.str.contains('high').sum()
    return total, crit, high