import React, { useState, useEffect } from 'react';
import { Lock, Shield, Ban, CheckCircle, AlertTriangle, Plus, X, RefreshCw } from 'lucide-react';
import useApi from '../hooks/useApi';

const FirewallPanel = () => {
  const [firewallStatus, setFirewallStatus] = useState({
    active: false,
    blockedIPs: [],
    allowedIPs: [],
    rules: []
  });
  const [newIP, setNewIP] = useState('');
  const [loading, setLoading] = useState(true);
  const { api, isBackendConnected } = useApi();

  useEffect(() => {
    if (isBackendConnected) {
      fetchFirewallStatus();
    }
  }, [isBackendConnected]);

  const fetchFirewallStatus = async () => {
    try {
      const [status, blockedIPs] = await Promise.all([
        api.getFirewallStatus(),
        api.getBlockedIPs()
      ]);
      
      setFirewallStatus({
        active: status.data.active,
        blockedIPs: blockedIPs.data.ips || [],
        allowedIPs: status.data.allowedIPs || [],
        rules: status.data.rules || []
      });
    } catch (error) {
      console.error('Error fetching firewall status:', error);
    } finally {
      setLoading(false);
    }
  };

  const blockIP = async () => {
    if (!newIP.trim()) return;
    
    try {
      await api.blockIP(newIP.trim());
      setNewIP('');
      await fetchFirewallStatus();
    } catch (error) {
      console.error('Error blocking IP:', error);
    }
  };

  const unblockIP = async (ip) => {
    try {
      await api.unblockIP(ip);
      await fetchFirewallStatus();
    } catch (error) {
      console.error('Error unblocking IP:', error);
    }
  };

  const validateIP = (ip) => {
    const ipRegex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
    return ipRegex.test(ip);
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-center">
          <RefreshCw className="w-8 h-8 text-cyber-400 animate-spin mx-auto mb-4" />
          <p className="text-cyber-300">Loading firewall status...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Firewall Status */}
      <div className="cyber-card p-6">
        <div className="flex items-center justify-between mb-6">
          <h2 className="text-2xl font-bold text-cyber-100 flex items-center">
            <Lock className="w-8 h-8 mr-3 text-neon-orange" />
            Firewall Control
          </h2>
          <div className="flex items-center space-x-3">
            <span className={`px-3 py-1 rounded-full text-sm font-semibold ${
              firewallStatus.active 
                ? 'bg-green-500/20 text-green-300 border border-green-500/30' 
                : 'bg-red-500/20 text-red-300 border border-red-500/30'
            }`}>
              {firewallStatus.active ? 'ACTIVE' : 'INACTIVE'}
            </span>
            <button className="cyber-button flex items-center space-x-2" onClick={fetchFirewallStatus}>
              <RefreshCw className="w-4 h-4" />
              <span>Refresh</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <div className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20 text-center">
            <Ban className="w-8 h-8 text-red-400 mx-auto mb-2" />
            <h3 className="text-2xl font-bold text-red-400">{firewallStatus.blockedIPs.length}</h3>
            <p className="text-cyber-300">Blocked IPs</p>
          </div>
          
          <div className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20 text-center">
            <CheckCircle className="w-8 h-8 text-green-400 mx-auto mb-2" />
            <h3 className="text-2xl font-bold text-green-400">{firewallStatus.allowedIPs.length}</h3>
            <p className="text-cyber-300">Allowed IPs</p>
          </div>
          
          <div className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20 text-center">
            <Shield className="w-8 h-8 text-blue-400 mx-auto mb-2" />
            <h3 className="text-2xl font-bold text-blue-400">{firewallStatus.rules.length}</h3>
            <p className="text-cyber-300">Active Rules</p>
          </div>
        </div>
      </div>

      {/* Block New IP */}
      <div className="cyber-card p-6">
        <h3 className="text-xl font-semibold text-cyber-100 mb-4">Block IP Address</h3>
        <div className="flex space-x-4">
          <div className="flex-1">
            <input
              type="text"
              value={newIP}
              onChange={(e) => setNewIP(e.target.value)}
              placeholder="Enter IP address (e.g., 192.168.1.100)"
              className="cyber-input"
            />
            {newIP && !validateIP(newIP) && (
              <p className="text-red-400 text-sm mt-1">Please enter a valid IP address</p>
            )}
          </div>
          <button
            onClick={blockIP}
            disabled={!newIP.trim() || !validateIP(newIP) || !isBackendConnected}
            className="cyber-button-danger flex items-center space-x-2"
          >
            <Ban className="w-4 h-4" />
            <span>Block IP</span>
          </button>
        </div>
      </div>

      {/* Blocked IPs */}
      <div className="cyber-card p-6">
        <h3 className="text-xl font-semibold text-cyber-100 mb-6">Blocked IP Addresses</h3>
        
        {firewallStatus.blockedIPs.length > 0 ? (
          <div className="space-y-3">
            {firewallStatus.blockedIPs.map((ip, index) => (
              <div key={index} className="flex items-center justify-between p-4 bg-dark-800/50 rounded-lg border border-red-400/20">
                <div className="flex items-center space-x-4">
                  <Ban className="w-5 h-5 text-red-400" />
                  <div>
                    <span className="font-mono text-cyber-100">{ip.address || ip}</span>
                    {ip.reason && (
                      <p className="text-sm text-cyber-400">Reason: {ip.reason}</p>
                    )}
                    {ip.blockedAt && (
                      <p className="text-xs text-cyber-500">Blocked: {new Date(ip.blockedAt).toLocaleString()}</p>
                    )}
                  </div>
                </div>
                
                <div className="flex items-center space-x-2">
                  {ip.threatLevel && (
                    <span className={`px-2 py-1 rounded text-xs font-semibold ${
                      ip.threatLevel === 'high' ? 'bg-red-500/20 text-red-300 border border-red-500/30' :
                      ip.threatLevel === 'medium' ? 'bg-yellow-500/20 text-yellow-300 border border-yellow-500/30' :
                      'bg-gray-500/20 text-gray-300 border border-gray-500/30'
                    }`}>
                      {ip.threatLevel.toUpperCase()}
                    </span>
                  )}
                  
                  <button
                    onClick={() => unblockIP(ip.address || ip)}
                    className="px-3 py-1 bg-green-500/20 text-green-300 border border-green-500/30 rounded text-sm hover:bg-green-500/30 transition-colors"
                  >
                    Unblock
                  </button>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="text-center py-12">
            <Lock className="w-16 h-16 text-cyber-400 mx-auto mb-4 opacity-50" />
            <h3 className="text-lg font-semibold text-cyber-300 mb-2">No Blocked IPs</h3>
            <p className="text-cyber-400">Your firewall hasn't blocked any IP addresses yet.</p>
          </div>
        )}
      </div>

      {/* Firewall Rules */}
      <div className="cyber-card p-6">
        <h3 className="text-xl font-semibold text-cyber-100 mb-6">Active Firewall Rules</h3>
        
        <div className="space-y-3">
          {[
            {
              id: 1,
              name: 'Block malicious IPs',
              description: 'Automatically block IPs detected by threat intelligence',
              type: 'AUTO',
              status: 'active',
              blocked: 12
            },
            {
              id: 2,
              name: 'Honeypot attackers',
              description: 'Block IPs that interact with honeypot services',
              type: 'AUTO',
              status: 'active',
              blocked: 8
            },
            {
              id: 3,
              name: 'Suspicious port scanning',
              description: 'Block IPs performing port scans',
              type: 'AUTO',
              status: 'active',
              blocked: 3
            },
            {
              id: 4,
              name: 'Manual blocks',
              description: 'User-defined IP blocks',
              type: 'MANUAL',
              status: 'active',
              blocked: firewallStatus.blockedIPs.length
            }
          ].map((rule) => (
            <div key={rule.id} className="flex items-center justify-between p-4 bg-dark-800/50 rounded-lg border border-cyber-400/20">
              <div className="flex items-center space-x-4">
                <Shield className="w-5 h-5 text-cyber-400" />
                <div>
                  <h4 className="font-semibold text-cyber-100">{rule.name}</h4>
                  <p className="text-sm text-cyber-400">{rule.description}</p>
                </div>
              </div>
              
              <div className="flex items-center space-x-4">
                <span className={`px-2 py-1 rounded text-xs font-semibold ${
                  rule.type === 'AUTO' 
                    ? 'bg-blue-500/20 text-blue-300 border border-blue-500/30'
                    : 'bg-purple-500/20 text-purple-300 border border-purple-500/30'
                }`}>
                  {rule.type}
                </span>
                
                <span className="text-sm text-cyber-300">
                  {rule.blocked} blocked
                </span>
                
                <span className={`px-2 py-1 rounded text-xs font-semibold ${
                  rule.status === 'active'
                    ? 'bg-green-500/20 text-green-300 border border-green-500/30'
                    : 'bg-gray-500/20 text-gray-300 border border-gray-500/30'
                }`}>
                  {rule.status.toUpperCase()}
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Recent Activity */}
      <div className="cyber-card p-6">
        <h3 className="text-xl font-semibold text-cyber-100 mb-6">Recent Firewall Activity</h3>
        
        <div className="space-y-3">
          {[
            {
              timestamp: '2025-08-22 14:35:00',
              action: 'BLOCKED',
              ip: '203.45.67.89',
              reason: 'Honeypot interaction',
              type: 'auto'
            },
            {
              timestamp: '2025-08-22 14:32:15',
              action: 'BLOCKED',
              ip: '192.168.1.200',
              reason: 'Manual block',
              type: 'manual'
            },
            {
              timestamp: '2025-08-22 14:28:43',
              action: 'UNBLOCKED',
              ip: '10.0.0.50',
              reason: 'Manual unblock',
              type: 'manual'
            },
            {
              timestamp: '2025-08-22 14:15:22',
              action: 'BLOCKED',
              ip: '157.230.45.123',
              reason: 'Port scanning detected',
              type: 'auto'
            }
          ].map((activity, index) => (
            <div key={index} className="flex items-center justify-between p-3 bg-dark-800/30 rounded border border-cyber-400/10">
              <div className="flex items-center space-x-4">
                <div className={`w-2 h-2 rounded-full ${
                  activity.action === 'BLOCKED' ? 'bg-red-400' : 'bg-green-400'
                }`}></div>
                <div>
                  <span className="font-mono text-cyber-100">{activity.ip}</span>
                  <span className={`ml-2 px-2 py-1 rounded text-xs font-semibold ${
                    activity.action === 'BLOCKED' 
                      ? 'bg-red-500/20 text-red-300'
                      : 'bg-green-500/20 text-green-300'
                  }`}>
                    {activity.action}
                  </span>
                </div>
              </div>
              
              <div className="text-right">
                <p className="text-sm text-cyber-300">{activity.reason}</p>
                <p className="text-xs text-cyber-400">{activity.timestamp}</p>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

export default FirewallPanel;
