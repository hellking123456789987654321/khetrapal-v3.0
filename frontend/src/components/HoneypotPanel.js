import React, { useState, useEffect } from 'react';
import { Eye, Play, Square, Shield, AlertTriangle, MapPin } from 'lucide-react';
import useApi from '../hooks/useApi';

const HoneypotPanel = () => {
  const [honeypotStatus, setHoneypotStatus] = useState({
    active: false,
    ports: [21, 22, 80, 443],
    logs: [],
    attackers: []
  });
  const [selectedPorts, setSelectedPorts] = useState('21,22,80,443');
  const { api, isBackendConnected } = useApi();

  useEffect(() => {
    if (isBackendConnected) {
      fetchHoneypotStatus();
      const interval = setInterval(fetchHoneypotStatus, 5000);
      return () => clearInterval(interval);
    }
  }, [isBackendConnected]);

  const fetchHoneypotStatus = async () => {
    try {
      const [status, logs] = await Promise.all([
        api.getHoneypotStatus(),
        api.getHoneypotLogs()
      ]);
      
      setHoneypotStatus({
        active: status.data.active,
        ports: status.data.ports || [21, 22, 80, 443],
        logs: logs.data.logs || [],
        attackers: logs.data.attackers || []
      });
    } catch (error) {
      console.error('Error fetching honeypot status:', error);
    }
  };

  const startHoneypot = async () => {
    const ports = selectedPorts.split(',').map(p => parseInt(p.trim())).filter(p => p > 0);
    try {
      await api.startHoneypot(ports);
      await fetchHoneypotStatus();
    } catch (error) {
      console.error('Error starting honeypot:', error);
    }
  };

  const stopHoneypot = async () => {
    try {
      await api.stopHoneypot();
      await fetchHoneypotStatus();
    } catch (error) {
      console.error('Error stopping honeypot:', error);
    }
  };

  return (
    <div className="space-y-6">
      {/* Honeypot Control */}
      <div className="cyber-card p-6">
        <h2 className="text-2xl font-bold text-cyber-100 mb-6 flex items-center">
          <Eye className="w-8 h-8 mr-3 text-neon-purple" />
          Honeypot System
        </h2>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="space-y-4">
            <div>
              <label className="block text-sm font-medium text-cyber-300 mb-2">
                Monitor Ports (comma-separated)
              </label>
              <input
                type="text"
                value={selectedPorts}
                onChange={(e) => setSelectedPorts(e.target.value)}
                placeholder="21,22,80,443"
                className="cyber-input"
                disabled={honeypotStatus.active}
              />
            </div>
            
            <div className="flex space-x-2">
              {!honeypotStatus.active ? (
                <button
                  onClick={startHoneypot}
                  disabled={!isBackendConnected}
                  className="cyber-button-success flex items-center space-x-2"
                >
                  <Play className="w-5 h-5" />
                  <span>Deploy Honeypot</span>
                </button>
              ) : (
                <button
                  onClick={stopHoneypot}
                  className="cyber-button-danger flex items-center space-x-2"
                >
                  <Square className="w-5 h-5" />
                  <span>Stop Honeypot</span>
                </button>
              )}
            </div>
          </div>

          <div className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20">
            <h3 className="font-semibold text-cyber-100 mb-3">Status</h3>
            <div className="space-y-2">
              <div className="flex justify-between">
                <span className="text-cyber-300">State:</span>
                <span className={`font-semibold ${honeypotStatus.active ? 'text-green-400' : 'text-red-400'}`}>
                  {honeypotStatus.active ? 'ACTIVE' : 'INACTIVE'}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-cyber-300">Monitored Ports:</span>
                <span className="text-cyber-100">{honeypotStatus.ports.join(', ')}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-cyber-300">Detected Attackers:</span>
                <span className="text-neon-red font-bold">{honeypotStatus.attackers.length}</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Detected Attackers */}
      <div className="cyber-card p-6">
        <h3 className="text-xl font-semibold text-cyber-100 mb-6">Detected Attackers</h3>
        
        {honeypotStatus.attackers.length > 0 ? (
          <div className="space-y-4">
            {honeypotStatus.attackers.map((attacker, index) => (
              <div key={index} className="bg-red-500/10 border border-red-500/30 rounded-lg p-4">
                <div className="flex items-center justify-between mb-3">
                  <div className="flex items-center space-x-3">
                    <AlertTriangle className="w-6 h-6 text-red-400" />
                    <div>
                      <h4 className="font-mono text-lg text-red-300">{attacker.ip}</h4>
                      <p className="text-sm text-red-400">{attacker.country || 'Unknown Location'}</p>
                    </div>
                  </div>
                  <span className="px-3 py-1 bg-red-500/20 text-red-300 rounded text-sm font-semibold">
                    BLOCKED
                  </span>
                </div>
                
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
                  <div>
                    <span className="text-cyber-400">First Seen:</span>
                    <p className="text-cyber-200">{attacker.firstSeen}</p>
                  </div>
                  <div>
                    <span className="text-cyber-400">Last Activity:</span>
                    <p className="text-cyber-200">{attacker.lastSeen}</p>
                  </div>
                  <div>
                    <span className="text-cyber-400">Attempts:</span>
                    <p className="text-red-300 font-bold">{attacker.attempts}</p>
                  </div>
                  <div>
                    <span className="text-cyber-400">Target Ports:</span>
                    <p className="text-cyber-200">{attacker.targetPorts?.join(', ')}</p>
                  </div>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="text-center py-12">
            <Shield className="w-16 h-16 text-cyber-400 mx-auto mb-4 opacity-50" />
            <h3 className="text-lg font-semibold text-cyber-300 mb-2">No Attackers Detected</h3>
            <p className="text-cyber-400">Your honeypot is monitoring for potential threats.</p>
          </div>
        )}
      </div>

      {/* Recent Logs */}
      <div className="cyber-card p-6">
        <h3 className="text-xl font-semibold text-cyber-100 mb-6">Recent Activity Logs</h3>
        
        <div className="bg-black/50 rounded-lg p-4 font-mono text-sm max-h-96 overflow-y-auto">
          {honeypotStatus.logs.slice(-20).map((log, index) => (
            <div key={index} className="text-green-400 mb-1">
              <span className="text-green-600">[{log.timestamp}]</span> {log.message}
            </div>
          ))}
          {honeypotStatus.logs.length === 0 && (
            <div className="text-cyber-400 text-center py-8">
              No activity logs yet. Deploy honeypot to start monitoring.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default HoneypotPanel;
