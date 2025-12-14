#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MongoDB Database Manager for Khetrapal v3.2 Cyber Defense Protocol
Handles two separate databases: logs_db and reports_db
"""

import logging
import platform
from datetime import datetime, timedelta
from typing import Dict, List, Any

try:
    from pymongo import MongoClient, ASCENDING, DESCENDING
    from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError
    PYMONGO_AVAILABLE = True
except ImportError:
    PYMONGO_AVAILABLE = False
    MongoClient = None
    ASCENDING = None
    DESCENDING = None
    ConnectionFailure = None
    ServerSelectionTimeoutError = None
    logging.warning("PyMongo not available. Install with: pip install pymongo")


class MongoDBManager:
    """MongoDB Manager for Khetrapal v3.2
    Handles logs and reports databases"""

    def __init__(self, connection_string: str = "mongodb://localhost:27017/"):
        """
        Initialize MongoDB Manager

        Args:
            connection_string: MongoDB connection string
        """
        self.connection_string = connection_string
        self.client = None
        self.logs_db = None
        self.reports_db = None
        self.logger = logging.getLogger(__name__)
        self.mongodb_available = False

        if not PYMONGO_AVAILABLE:
            self.logger.warning(
                "PyMongo not available. MongoDB features disabled.")
            return

        try:
            self._connect()
            self._setup_databases()
            self.mongodb_available = True
        except (ConnectionFailure, ServerSelectionTimeoutError,
                ImportError) as e:
            self.logger.warning(
                "MongoDB not available: %s. Running in offline mode.", e)
            self.mongodb_available = False

    def is_available(self) -> bool:
        """Check if MongoDB is available and connected"""
        return self.mongodb_available

    def _connect(self):
        """Establish MongoDB connection"""
        try:
            # Quick port accessibility check with shorter timeout
            import socket
            import errno
            
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.1)  # Very short timeout - 100ms
            
            try:
                result = sock.connect_ex(('127.0.0.1', 27017))
                sock.close()
                
                # If connection refused or timeout, MongoDB not running
                if result != 0:
                    raise ConnectionFailure(
                        f"MongoDB port 27017 not accessible (error: {result})")
                        
            except socket.timeout:
                sock.close()
                raise ConnectionFailure("MongoDB port check timeout")
            except Exception as e:
                sock.close()
                raise ConnectionFailure(f"Socket error: {e}")

            # If port is accessible, try PyMongo connection
            self.client = MongoClient(
                self.connection_string,
                serverSelectionTimeoutMS=500,   # 0.5 second timeout
                connectTimeoutMS=500,           # 0.5 second connection timeout
                socketTimeoutMS=500             # 0.5 second socket timeout
            )
            # Test connection
            self.client.admin.command('ping')
            self.logger.info("Successfully connected to MongoDB")

        except Exception as e:
            # Catch all exceptions to ensure graceful failure
            self.logger.warning(
                "MongoDB connection failed, running in offline mode: %s", e)
            raise ConnectionFailure(f"MongoDB not available: {e}")

    def _setup_databases(self):
        """Setup the two databases and their collections"""
        try:
            # Database 1: Logs and General Data
            self.logs_db = self.client['khetrapal_logs']

            # Database 2: Reports Data
            self.reports_db = self.client['khetrapal_reports']

            self._create_collections()
            self._create_indexes()

            self.logger.info("Databases and collections setup completed")

        except Exception as e:
            self.logger.error("Error setting up databases: %s", e)
            raise

    def _create_collections(self):
        """Create all required collections"""

        # Logs Database Collections
        self.logs_collections = {
            'system_logs': self.logs_db['system_logs'],
            'network_logs': self.logs_db['network_logs'],
            'security_events': self.logs_db['security_events'],
            'honeypot_attacks': self.logs_db['honeypot_attacks'],
            'firewall_logs': self.logs_db['firewall_logs'],
            'process_logs': self.logs_db['process_logs'],
            'alert_logs': self.logs_db['alert_logs'],
            'configuration_logs': self.logs_db['configuration_logs']
        }

        # Reports Database Collections
        self.reports_collections = {
            'security_reports': self.reports_db['security_reports'],
            'network_reports': self.reports_db['network_reports'],
            'threat_reports': self.reports_db['threat_reports'],
            'compliance_reports': self.reports_db['compliance_reports'],
            'performance_reports': self.reports_db['performance_reports'],
            'summary_reports': self.reports_db['summary_reports'],
            'scheduled_reports': self.reports_db['scheduled_reports']
        }

    def _create_indexes(self):
        """Create indexes for better query performance"""
        try:
            # Indexes for logs collections
            for collection in self.logs_collections.values():
                collection.create_index([("timestamp", DESCENDING)])
                collection.create_index([("severity", ASCENDING)])
                collection.create_index([("source_ip", ASCENDING)])

            # Indexes for reports collections
            for collection in self.reports_collections.values():
                collection.create_index([("created_at", DESCENDING)])
                collection.create_index([("report_type", ASCENDING)])
                collection.create_index([("status", ASCENDING)])

            # Specific indexes
            self.logs_collections['honeypot_attacks'].create_index([
                ("attacker_ip", ASCENDING),
                ("target_port", ASCENDING)
            ])

            self.logs_collections['security_events'].create_index([
                ("event_type", ASCENDING),
                ("risk_level", ASCENDING)
            ])

            self.logger.info("Database indexes created successfully")

        except Exception as e:
            self.logger.error("Error creating indexes: %s", e)

    # ===== LOGS DATABASE METHODS =====

    def log_system_event(self, event_data: Dict[str, Any]) -> str:
        """Log system events"""
        if not self.mongodb_available:
            self.logger.info(
                "MongoDB offline - System event not logged: %s",
                event_data.get('message', ''))
            return "offline"

        document = {
            'timestamp': datetime.utcnow(),
            'event_type': event_data.get('event_type', 'unknown'),
            'severity': event_data.get('severity', 'info'),
            'message': event_data.get('message', ''),
            'source': event_data.get('source', 'system'),
            'details': event_data.get('details', {}),
            'hostname': event_data.get('hostname', platform.uname().node)
        }

        result = self.logs_collections['system_logs'].insert_one(document)
        return str(result.inserted_id)

    def log_network_event(self, network_data: Dict[str, Any]) -> str:
        """Log network events"""
        document = {
            'timestamp': datetime.utcnow(),
            'source_ip': network_data.get('source_ip'),
            'destination_ip': network_data.get('destination_ip'),
            'port': network_data.get('port'),
            'protocol': network_data.get('protocol', 'tcp'),
            'event_type': network_data.get('event_type', 'connection'),
            'bytes_transferred': network_data.get('bytes_transferred', 0),
            'duration': network_data.get('duration', 0),
            'status': network_data.get('status', 'unknown')
        }

        result = self.logs_collections['network_logs'].insert_one(document)
        return str(result.inserted_id)

    def log_security_event(self, security_data: Dict[str, Any]) -> str:
        """Log security events"""
        if not self.mongodb_available:
            self.logger.info(
                "MongoDB offline - Security event not logged: %s",
                security_data.get('description', ''))
            return "offline"

        document = {
            'timestamp': datetime.utcnow(),
            'event_type': security_data.get('event_type'),
            'severity': security_data.get('severity', 'medium'),
            'risk_level': security_data.get('risk_level', 'low'),
            'source_ip': security_data.get('source_ip'),
            'target_ip': security_data.get('target_ip'),
            'description': security_data.get('description', ''),
            'indicators': security_data.get('indicators', []),
            'mitigation_taken': security_data.get('mitigation_taken', False),
            'alert_sent': security_data.get('alert_sent', False)
        }

        result = self.logs_collections['security_events'].insert_one(document)
        return str(result.inserted_id)

    def log_honeypot_attack(self, attack_data: Dict[str, Any]) -> str:
        """Log honeypot attacks"""
        document = {
            'timestamp': datetime.utcnow(),
            'attacker_ip': attack_data.get('attacker_ip'),
            'target_port': attack_data.get('target_port'),
            'attack_type': attack_data.get('attack_type'),
            'payload': attack_data.get('payload', ''),
            'duration': attack_data.get('duration', 0),
            'attempts': attack_data.get('attempts', 1),
            'geographic_location': attack_data.get(
                'geographic_location', 'Unknown'),
            'user_agent': attack_data.get('user_agent', ''),
            'blocked': attack_data.get('blocked', False)
        }

        result = self.logs_collections['honeypot_attacks'].insert_one(document)
        return str(result.inserted_id)

    def log_firewall_event(self, firewall_data: Dict[str, Any]) -> str:
        """Log firewall events"""
        document = {
            'timestamp': datetime.utcnow(),
            'action': firewall_data.get('action'),  # ALLOW, BLOCK, DROP
            'source_ip': firewall_data.get('source_ip'),
            'destination_ip': firewall_data.get('destination_ip'),
            'port': firewall_data.get('port'),
            'protocol': firewall_data.get('protocol'),
            'rule_name': firewall_data.get('rule_name', ''),
            'bytes': firewall_data.get('bytes', 0),
            'packets': firewall_data.get('packets', 0),
            'reason': firewall_data.get('reason', '')
        }

        result = self.logs_collections['firewall_logs'].insert_one(document)
        return str(result.inserted_id)

    def log_process_event(self, process_data: Dict[str, Any]) -> str:
        """Log process events"""
        document = {
            'timestamp': datetime.utcnow(),
            'pid': process_data.get('pid'),
            'process_name': process_data.get('process_name'),
            'command_line': process_data.get('command_line', ''),
            'parent_pid': process_data.get('parent_pid'),
            'user': process_data.get('user', ''),
            'cpu_percent': process_data.get('cpu_percent', 0),
            'memory_percent': process_data.get('memory_percent', 0),
            'event_type': process_data.get('event_type', 'started'),
            'suspicious': process_data.get('suspicious', False),
            'risk_score': process_data.get('risk_score', 0)
        }

        result = self.logs_collections['process_logs'].insert_one(document)
        return str(result.inserted_id)

    def log_alert(self, alert_data: Dict[str, Any]) -> str:
        """Log alert events"""
        document = {
            'timestamp': datetime.utcnow(),
            'alert_id': alert_data.get('alert_id'),
            'alert_type': alert_data.get('alert_type'),
            'severity': alert_data.get('severity'),
            'title': alert_data.get('title'),
            'message': alert_data.get('message'),
            'source': alert_data.get('source'),
            'channels': alert_data.get('channels', []),
            'delivered': alert_data.get('delivered', False),
            'acknowledged': alert_data.get('acknowledged', False),
            'response_time': alert_data.get('response_time', 0)
        }

        result = self.logs_collections['alert_logs'].insert_one(document)
        return str(result.inserted_id)

    # ===== REPORTS DATABASE METHODS =====

    def save_security_report(self, report_data: Dict[str, Any]) -> str:
        """Save security report"""
        document = {
            'created_at': datetime.utcnow(),
            'report_type': 'security',
            'report_id': report_data.get('report_id'),
            'title': report_data.get('title', 'Security Report'),
            'time_period': report_data.get('time_period', {}),
            'summary': report_data.get('summary', {}),
            'threats_detected': report_data.get('threats_detected', []),
            'vulnerabilities': report_data.get('vulnerabilities', []),
            'recommendations': report_data.get('recommendations', []),
            'metrics': report_data.get('metrics', {}),
            'file_path': report_data.get('file_path', ''),
            'file_size': report_data.get('file_size', 0),
            'status': report_data.get('status', 'completed')
        }

        result = self.reports_collections[
            'security_reports'].insert_one(document)
        return str(result.inserted_id)

    def save_network_report(self, report_data: Dict[str, Any]) -> str:
        """Save network report"""
        document = {
            'created_at': datetime.utcnow(),
            'report_type': 'network',
            'report_id': report_data.get('report_id'),
            'title': report_data.get('title', 'Network Report'),
            'devices_scanned': report_data.get('devices_scanned', []),
            'network_topology': report_data.get('network_topology', {}),
            'bandwidth_usage': report_data.get('bandwidth_usage', {}),
            'security_issues': report_data.get('security_issues', []),
            'performance_metrics': report_data.get('performance_metrics', {}),
            'file_path': report_data.get('file_path', ''),
            'status': report_data.get('status', 'completed')
        }

        result = self.reports_collections[
            'network_reports'].insert_one(document)
        return str(result.inserted_id)

    def save_threat_report(self, report_data: Dict[str, Any]) -> str:
        """Save threat intelligence report"""
        document = {
            'created_at': datetime.utcnow(),
            'report_type': 'threat_intelligence',
            'report_id': report_data.get('report_id'),
            'title': report_data.get('title', 'Threat Intelligence Report'),
            'threat_indicators': report_data.get('threat_indicators', []),
            'attack_patterns': report_data.get('attack_patterns', []),
            'ioc_analysis': report_data.get('ioc_analysis', {}),
            'risk_assessment': report_data.get('risk_assessment', {}),
            'countermeasures': report_data.get('countermeasures', []),
            'file_path': report_data.get('file_path', ''),
            'status': report_data.get('status', 'completed')
        }

        result = self.reports_collections[
            'threat_reports'].insert_one(document)
        return str(result.inserted_id)

    # ===== QUERY METHODS =====

    def get_recent_logs(self, collection_name: str,
                        hours: int = 24, limit: int = 100) -> List[Dict]:
        """Get recent logs from specified collection"""
        if not self.mongodb_available:
            self.logger.info(
                "MongoDB offline - Returning empty logs for %s",
                collection_name)
            return []

        try:
            since = datetime.utcnow() - timedelta(hours=hours)

            if collection_name in self.logs_collections:
                collection = self.logs_collections[collection_name]
            else:
                raise ValueError(f"Unknown collection: {collection_name}")

            cursor = collection.find(
                {'timestamp': {'$gte': since}}
            ).sort('timestamp', DESCENDING).limit(limit)

            return list(cursor)

        except Exception as e:
            self.logger.error("Error querying recent logs: %s", e)
            return []

    def get_security_events_by_severity(self, severity: str,
                                        hours: int = 24) -> List[Dict]:
        """Get security events by severity level"""
        try:
            since = datetime.utcnow() - timedelta(hours=hours)

            cursor = self.logs_collections['security_events'].find({
                'severity': severity,
                'timestamp': {'$gte': since}
            }).sort('timestamp', DESCENDING)

            return list(cursor)

        except Exception as e:
            self.logger.error("Error querying security events: %s", e)
            return []

    def get_honeypot_attacks_by_ip(self, attacker_ip: str) -> List[Dict]:
        """Get all attacks from specific IP"""
        try:
            cursor = self.logs_collections['honeypot_attacks'].find(
                {'attacker_ip': attacker_ip}
            ).sort('timestamp', DESCENDING)

            return list(cursor)

        except Exception as e:
            self.logger.error("Error querying honeypot attacks: %s", e)
            return []

    def get_reports_by_type(self, report_type: str,
                            limit: int = 10) -> List[Dict]:
        """Get reports by type"""
        try:
            collection_map = {
                'security': self.reports_collections['security_reports'],
                'network': self.reports_collections['network_reports'],
                'threat': self.reports_collections['threat_reports']
            }

            if report_type not in collection_map:
                raise ValueError(f"Unknown report type: {report_type}")

            cursor = (collection_map[report_type]
                      .find()
                      .sort('created_at', DESCENDING)
                      .limit(limit))

            return list(cursor)

        except Exception as e:
            self.logger.error("Error querying reports: %s", e)
            return []

    def get_attack_statistics(self, hours: int = 24) -> Dict[str, Any]:
        """Get attack statistics for dashboard"""
        try:
            since = datetime.utcnow() - timedelta(hours=hours)

            # Honeypot attacks
            honeypot_stats = self.logs_collections[
                'honeypot_attacks'].aggregate([
                    {'$match': {'timestamp': {'$gte': since}}},
                    {'$group': {
                        '_id': '$attack_type',
                        'count': {'$sum': 1},
                        'unique_ips': {'$addToSet': '$attacker_ip'}
                    }}
                ])

            # Security events
            security_stats = self.logs_collections[
                'security_events'].aggregate([
                    {'$match': {'timestamp': {'$gte': since}}},
                    {'$group': {
                        '_id': '$severity',
                        'count': {'$sum': 1}
                    }}
                ])

            # Firewall blocks
            firewall_stats = self.logs_collections['firewall_logs'].aggregate([
                {'$match': {
                    'timestamp': {'$gte': since},
                    'action': 'BLOCK'
                }},
                {'$group': {
                    '_id': None,
                    'total_blocks': {'$sum': 1},
                    'unique_blocked_ips': {'$addToSet': '$source_ip'}
                }}
            ])

            return {
                'honeypot_attacks': list(honeypot_stats),
                'security_events': list(security_stats),
                'firewall_blocks': list(firewall_stats),
                'time_period': f'Last {hours} hours'
            }

        except Exception as e:
            self.logger.error("Error getting attack statistics: %s", e)
            return {}

    def cleanup_old_logs(self, days: int = 30) -> Dict[str, int]:
        """Clean up old logs to save space"""
        try:
            cutoff_date = datetime.utcnow() - timedelta(days=days)
            deleted_counts = {}

            for name, collection in self.logs_collections.items():
                result = collection.delete_many({
                    'timestamp': {'$lt': cutoff_date}
                })
                deleted_counts[name] = result.deleted_count

            self.logger.info("Cleaned up logs older than %d days", days)
            return deleted_counts

        except Exception as e:
            self.logger.error("Error cleaning up logs: %s", e)
            return {}

    def close_connection(self):
        """Close MongoDB connection"""
        if self.client:
            self.client.close()
            self.logger.info("MongoDB connection closed")
