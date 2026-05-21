import sqlite3
import time
import os

DB_PATH = os.path.join(os.path.dirname(__file__), '..', 'network_data.db')

def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_connection()
    c = conn.cursor()
    # Create logs table
    c.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            module TEXT,
            severity TEXT,
            message TEXT
        )
    ''')
    # Create baseline route table
    c.execute('''
        CREATE TABLE IF NOT EXISTS route_baseline (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_ip TEXT,
            hop_number INTEGER,
            hop_ip TEXT,
            avg_latency_ms REAL,
            UNIQUE(target_ip, hop_number)
        )
    ''')
    conn.commit()
    conn.close()

def log_event(module, severity, message):
    conn = get_connection()
    c = conn.cursor()
    c.execute("INSERT INTO logs (module, severity, message) VALUES (?, ?, ?)", (module, severity, message))
    conn.commit()
    conn.close()

def get_all_logs():
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT * FROM logs ORDER BY timestamp DESC")
    rows = c.fetchall()
    conn.close()
    return rows

def get_route_baseline(target_ip):
    conn = get_connection()
    c = conn.cursor()
    c.execute("SELECT hop_number, hop_ip FROM route_baseline WHERE target_ip = ? ORDER BY hop_number", (target_ip,))
    rows = c.fetchall()
    conn.close()
    return {row['hop_number']: row['hop_ip'] for row in rows}

def update_route_baseline(target_ip, hop_number, hop_ip):
    conn = get_connection()
    c = conn.cursor()
    c.execute('''
        INSERT OR REPLACE INTO route_baseline (target_ip, hop_number, hop_ip, avg_latency_ms) 
        VALUES (?, ?, ?, 0.0)
    ''', (target_ip, hop_number, hop_ip))
    conn.commit()
    conn.close()

# Initialize DB on load
init_db()
