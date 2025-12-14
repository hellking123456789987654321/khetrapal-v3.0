import React, { useState } from 'react';
import { AlertTriangle, Bell, X, Check, RefreshCw } from 'lucide-react';

const AlertsPanel = () => {
  const [alerts] = useState([
    {
      id: 1,
      type: 'threat',
      severity: 'high',
      title: 'Malware Detected',
      message: 'Suspicious file detected in Downloads folder: trojan.exe',
      timestamp: '2025-08-22 14:35:00',
      read: false,
      source: 'System Scan'
    },
    {
      id: 2,
      type: 'network',
      severity: 'medium',
      title: 'Unauthorized Access Attempt',
      message: 'Multiple failed login attempts from IP 203.45.67.89',
      timestamp: '2025-08-22 14:30:15',
      read: false,
      source: 'Honeypot'
    },
    {
      id: 3,
      type: 'firewall',
      severity: 'low',
      title: 'IP Address Blocked',
      message: 'Automatically blocked suspicious IP 192.168.1.200',
      timestamp: '2025-08-22 14:25:30',
      read: true,
      source: 'Firewall'
    }
  ]);

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'high': return 'text-red-400 bg-red-500/20 border-red-500/30';
      case 'medium': return 'text-yellow-400 bg-yellow-500/20 border-yellow-500/30';
      case 'low': return 'text-green-400 bg-green-500/20 border-green-500/30';
      default: return 'text-gray-400 bg-gray-500/20 border-gray-500/30';
    }
  };

  const getTypeIcon = (type) => {
    switch (type) {
      case 'threat': return AlertTriangle;
      case 'network': return RefreshCw;
      case 'firewall': return Bell;
      default: return AlertTriangle;
    }
  };

  return (
    <div className="space-y-6">
      {/* Alert Summary */}
      <div className="cyber-card p-6">
        <h2 className="text-2xl font-bold text-cyber-100 mb-6 flex items-center">
          <AlertTriangle className="w-8 h-8 mr-3 text-neon-red" />
          Security Alerts
        </h2>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
          <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-4 text-center">
            <AlertTriangle className="w-8 h-8 text-red-400 mx-auto mb-2" />
            <h3 className="text-2xl font-bold text-red-400">1</h3>
            <p className="text-red-300">Critical</p>
          </div>
          
          <div className="bg-yellow-500/10 border border-yellow-500/30 rounded-lg p-4 text-center">
            <AlertTriangle className="w-8 h-8 text-yellow-400 mx-auto mb-2" />
            <h3 className="text-2xl font-bold text-yellow-400">1</h3>
            <p className="text-yellow-300">Warning</p>
          </div>
          
          <div className="bg-blue-500/10 border border-blue-500/30 rounded-lg p-4 text-center">
            <Bell className="w-8 h-8 text-blue-400 mx-auto mb-2" />
            <h3 className="text-2xl font-bold text-blue-400">1</h3>
            <p className="text-blue-300">Info</p>
          </div>
          
          <div className="bg-green-500/10 border border-green-500/30 rounded-lg p-4 text-center">
            <Check className="w-8 h-8 text-green-400 mx-auto mb-2" />
            <h3 className="text-2xl font-bold text-green-400">24</h3>
            <p className="text-green-300">Resolved</p>
          </div>
        </div>
      </div>

      {/* Recent Alerts */}
      <div className="cyber-card p-6">
        <h3 className="text-xl font-semibold text-cyber-100 mb-6">Recent Alerts</h3>
        
        <div className="space-y-4">
          {alerts.map((alert) => {
            const TypeIcon = getTypeIcon(alert.type);
            const severityColor = getSeverityColor(alert.severity);
            
            return (
              <div key={alert.id} className={`p-4 rounded-lg border transition-all ${
                alert.read 
                  ? 'bg-dark-800/30 border-cyber-400/20 opacity-60' 
                  : 'bg-dark-800/50 border-cyber-400/30'
              }`}>
                <div className="flex items-start justify-between">
                  <div className="flex items-start space-x-4">
                    <TypeIcon className={`w-6 h-6 mt-1 ${severityColor.split(' ')[0]}`} />
                    <div className="flex-1">
                      <div className="flex items-center space-x-3 mb-2">
                        <h4 className="font-semibold text-cyber-100">{alert.title}</h4>
                        <span className={`px-2 py-1 rounded text-xs font-semibold border ${severityColor}`}>
                          {alert.severity.toUpperCase()}
                        </span>
                      </div>
                      <p className="text-cyber-300 mb-2">{alert.message}</p>
                      <div className="flex items-center space-x-4 text-sm text-cyber-400">
                        <span>{alert.timestamp}</span>
                        <span>•</span>
                        <span>{alert.source}</span>
                      </div>
                    </div>
                  </div>
                  
                  <div className="flex items-center space-x-2">
                    {!alert.read && (
                      <div className="w-2 h-2 bg-neon-blue rounded-full animate-pulse"></div>
                    )}
                    <button className="p-1 hover:bg-cyber-500/20 rounded">
                      <X className="w-4 h-4 text-cyber-400" />
                    </button>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Alert Settings */}
      <div className="cyber-card p-6">
        <h3 className="text-xl font-semibold text-cyber-100 mb-6">Alert Configuration</h3>
        
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <div className="space-y-4">
            <h4 className="font-semibold text-cyber-200">WhatsApp Alerts</h4>
            <div className="space-y-2">
              <label className="flex items-center space-x-2">
                <input type="checkbox" className="rounded" defaultChecked />
                <span className="text-cyber-300">Critical threats</span>
              </label>
              <label className="flex items-center space-x-2">
                <input type="checkbox" className="rounded" defaultChecked />
                <span className="text-cyber-300">Scan completion</span>
              </label>
              <label className="flex items-center space-x-2">
                <input type="checkbox" className="rounded" />
                <span className="text-cyber-300">System status</span>
              </label>
            </div>
          </div>
          
          <div className="space-y-4">
            <h4 className="font-semibold text-cyber-200">Email Alerts</h4>
            <div className="space-y-2">
              <label className="flex items-center space-x-2">
                <input type="checkbox" className="rounded" defaultChecked />
                <span className="text-cyber-300">Daily reports</span>
              </label>
              <label className="flex items-center space-x-2">
                <input type="checkbox" className="rounded" defaultChecked />
                <span className="text-cyber-300">Security incidents</span>
              </label>
              <label className="flex items-center space-x-2">
                <input type="checkbox" className="rounded" />
                <span className="text-cyber-300">System updates</span>
              </label>
            </div>
          </div>
          
          <div className="space-y-4">
            <h4 className="font-semibold text-cyber-200">Teams Alerts</h4>
            <div className="space-y-2">
              <label className="flex items-center space-x-2">
                <input type="checkbox" className="rounded" defaultChecked />
                <span className="text-cyber-300">High priority alerts</span>
              </label>
              <label className="flex items-center space-x-2">
                <input type="checkbox" className="rounded" />
                <span className="text-cyber-300">Network events</span>
              </label>
              <label className="flex items-center space-x-2">
                <input type="checkbox" className="rounded" />
                <span className="text-cyber-300">Maintenance alerts</span>
              </label>
            </div>
          </div>
        </div>
        
        <div className="mt-6 flex space-x-4">
          <button className="cyber-button">Save Settings</button>
          <button className="cyber-button-success">Test Alerts</button>
        </div>
      </div>
    </div>
  );
};

export default AlertsPanel;
