"""Database manager module for handling all database operations."""

import json
import logging
import os
import sqlite3

from cryptography.fernet import Fernet


class DatabaseManager:
    """Manages database operations for the Khetrapal application."""
    
    def __init__(self, db_path='database/khetrapal.db'):
        self.db_path = db_path
        self.key_path = 'database/.db_key'
        self.cipher = self._load_or_create_key()
        
    def _load_or_create_key(self):
        """Load or create encryption key for database"""
        if os.path.exists(self.key_path):
            with open(self.key_path, 'rb') as f:
                key = f.read()
        else:
            key = Fernet.generate_key()
            os.makedirs(os.path.dirname(self.key_path), exist_ok=True)
            with open(self.key_path, 'wb') as f:
                f.write(key)
        return Fernet(key)
    
    def initialize(self):
        """Initialize database tables"""
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            # Scan results table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS scan_results (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    scan_type TEXT,
                    results TEXT,
                    threats_count INTEGER,
                    warnings_count INTEGER
                )
            ''')
            
            # Alerts table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    type TEXT,
                    severity TEXT,
                    title TEXT,
                    message TEXT,
                    read BOOLEAN DEFAULT FALSE
                )
            ''')
            
            # Firewall logs table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS firewall_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    action TEXT,
                    ip_address TEXT,
                    reason TEXT
                )
            ''')
            
            # Honeypot logs table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS honeypot_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    attacker_ip TEXT,
                    target_port INTEGER,
                    payload TEXT
                )
            ''')
            
            # Settings table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            conn.commit()
            logging.info("Database initialized successfully")
    
    def save_scan_results(self, results):
        """Save scan results to database"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            # Encrypt results
            results_json = json.dumps(results).encode()
            encrypted_results = self.cipher.encrypt(results_json)
            
            # Count threats and warnings
            threats_count = sum(
                len(module.get('threats', []))
                for module in results.values()
            )
            warnings_count = sum(
                len(module.get('warnings', []))
                for module in results.values()
            )
            
            cursor.execute('''
                INSERT INTO scan_results (
                    scan_type, results, threats_count, warnings_count
                )
                VALUES (?, ?, ?, ?)
            ''', ('manual', encrypted_results, threats_count, warnings_count))
            
            scan_id = cursor.lastrowid
            conn.commit()
            return scan_id
    
    def get_scan_results(self, scan_id):
        """Get scan results by ID"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                'SELECT results FROM scan_results WHERE id = ?',
                (scan_id,)
            )
            row = cursor.fetchone()
            
            if row:
                # Decrypt results
                decrypted_data = self.cipher.decrypt(row[0])
                return json.loads(decrypted_data.decode())
            return None
    
    def save_alert(self, alert_type, severity, title, message):
        """Save alert to database"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO alerts (type, severity, title, message)
                VALUES (?, ?, ?, ?)
            ''', (alert_type, severity, title, message))
            conn.commit()
    
    def get_recent_alerts(self, limit=50):
        """Get recent alerts"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM alerts
                ORDER BY timestamp DESC
                LIMIT ?
            ''', (limit,))
            
            columns = [description[0] for description in cursor.description]
            alerts = [dict(zip(columns, row)) for row in cursor.fetchall()]
            return alerts
    
    def log_firewall_action(self, action, ip_address, reason):
        """Log firewall action"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO firewall_logs (action, ip_address, reason)
                VALUES (?, ?, ?)
            ''', (action, ip_address, reason))
            conn.commit()
    
    def log_honeypot_activity(self, attacker_ip, target_port, payload=None):
        """Log honeypot activity"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT INTO honeypot_logs (attacker_ip, target_port, payload)
                VALUES (?, ?, ?)
            ''', (attacker_ip, target_port, payload))
            conn.commit()
    
    def save_setting(self, key, value):
        """Save setting to database"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                INSERT OR REPLACE INTO settings (key, value, updated_at)
                VALUES (?, ?, CURRENT_TIMESTAMP)
            ''', (key, json.dumps(value)))
            conn.commit()
    
    def get_setting(self, key, default=None):
        """Get setting from database"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT value FROM settings WHERE key = ?', (key,))
            row = cursor.fetchone()
            
            if row:
                return json.loads(row[0])
            return default
