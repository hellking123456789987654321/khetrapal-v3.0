import React, { useState, useEffect, useMemo, useCallback } from 'react';
import { Wifi, Router, Globe, MapPin, RefreshCw, Monitor, Smartphone, Laptop, Server, AlertTriangle } from 'lucide-react';
import useApi from '../hooks/useApi';

const NetworkPanel = () => {
  const [networkInfo, setNetworkInfo] = useState(null);
  const [connectedDevices, setConnectedDevices] = useState([]);
  const [scanning, setScanning] = useState(false);
  const [loading, setLoading] = useState(true);
  const { api, isBackendConnected } = useApi();

  const fetchNetworkInfo = useCallback(async () => {
    try {
      const response = await api.getNetworkInfo();
      setNetworkInfo(response.data);
    } catch (error) {
      console.error('Error fetching network info:', error);
    } finally {
      setLoading(false);
    }
  }, [api]);

  const fetchConnectedDevices = useCallback(async () => {
    try {
      const response = await api.getConnectedDevices();
      const devices = response.data.devices || [];
      // Only update if device list actually changed
      setConnectedDevices(prevDevices => {
        if (JSON.stringify(prevDevices) !== JSON.stringify(devices)) {
          return devices;
        }
        return prevDevices;
      });
    } catch (error) {
      console.error('Error fetching connected devices:', error);
    }
  }, [api]);

  useEffect(() => {
    if (isBackendConnected) {
      fetchNetworkInfo();
      fetchConnectedDevices();
      
      // Auto-refresh devices every 10 seconds (stabilized)
      const interval = setInterval(fetchConnectedDevices, 10000);
      return () => clearInterval(interval);
    }
  }, [isBackendConnected, fetchNetworkInfo, fetchConnectedDevices]);

  const handleNetworkScan = async () => {
    setScanning(true);
    try {
      await api.scanNetwork();
      await fetchConnectedDevices();
    } catch (error) {
      console.error('Error scanning network:', error);
    } finally {
      setScanning(false);
    }
  };

  const getDeviceIcon = (device) => {
    // Use the icon from backend if available
    if (device.device_icon) {
      return () => <span className="text-2xl">{device.device_icon}</span>;
    }
    
    // Fallback to icon based on device type
    const deviceType = device.device_type || device.type || '';
    switch (deviceType.toLowerCase()) {
      case 'smartphone':
      case 'mobile':
      case 'phone':
        return Smartphone;
      case 'laptop':
        return Laptop;
      case 'desktop':
      case 'computer':
        return Monitor;
      case 'server':
        return Server;
      case 'router':
      case 'gateway':
        return Router;
      default:
        return Monitor;
    }
  };

  const getThreatLevel = (device) => {
    // Use risk score from backend if available
    if (device.risk_score !== undefined) {
      if (device.risk_score >= 50) return 'high';
      if (device.risk_score >= 25) return 'medium';
      return 'low';
    }
    
    if (device.suspicious || device.threats > 0) return 'high';
    if (device.warnings > 0) return 'medium';
    return 'low';
  };

  const getThreatColor = (level) => {
    switch (level) {
      case 'high': return 'text-red-400 bg-red-500/20 border-red-500/30';
      case 'medium': return 'text-yellow-400 bg-yellow-500/20 border-yellow-500/30';
      default: return 'text-green-400 bg-green-500/20 border-green-500/30';
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-center">
          <RefreshCw className="w-8 h-8 text-cyber-400 animate-spin mx-auto mb-4" />
          <p className="text-cyber-300">Loading network information...</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Network Information Card */}
      <div className="cyber-card p-6">
        <div className="flex items-center justify-between mb-6">
          <h2 className="text-2xl font-bold text-cyber-100 flex items-center">
            <Globe className="w-8 h-8 mr-3 text-neon-green" />
            Network Information
          </h2>
          <button
            onClick={fetchNetworkInfo}
            disabled={!isBackendConnected}
            className="cyber-button flex items-center space-x-2"
          >
            <RefreshCw className="w-4 h-4" />
            <span>Refresh</span>
          </button>
        </div>

        {networkInfo ? (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-6">
            <div className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20">
              <h3 className="text-sm font-semibold text-cyber-400 mb-2">Active Interface</h3>
              <p className="text-lg font-mono text-cyber-100">{networkInfo.interface || 'N/A'}</p>
            </div>
            <div className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20">
              <h3 className="text-sm font-semibold text-cyber-400 mb-2">Local IP</h3>
              <p className="text-lg font-mono text-cyber-100">{networkInfo.local_ip || 'N/A'}</p>
            </div>
            <div className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20">
              <h3 className="text-sm font-semibold text-cyber-400 mb-2">Subnet</h3>
              <p className="text-lg font-mono text-cyber-100">{networkInfo.subnet || 'N/A'}</p>
            </div>
            <div className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20">
              <h3 className="text-sm font-semibold text-cyber-400 mb-2">Gateway</h3>
              <p className="text-lg font-mono text-cyber-100">{networkInfo.gateway || 'N/A'}</p>
            </div>
            <div className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20">
              <h3 className="text-sm font-semibold text-cyber-400 mb-2">DNS Primary</h3>
              <p className="text-lg font-mono text-cyber-100">{networkInfo.dns_primary || 'N/A'}</p>
            </div>
            <div className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20">
              <h3 className="text-sm font-semibold text-cyber-400 mb-2">DNS Secondary</h3>
              <p className="text-lg font-mono text-cyber-100">{networkInfo.dns_secondary || 'N/A'}</p>
            </div>
            <div className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20">
              <h3 className="text-sm font-semibold text-cyber-400 mb-2">MAC Address</h3>
              <p className="text-lg font-mono text-cyber-100">{networkInfo.mac_address || 'N/A'}</p>
            </div>
            <div className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20">
              <h3 className="text-sm font-semibold text-cyber-400 mb-2">Network Speed</h3>
              <p className="text-lg font-mono text-cyber-100">{networkInfo.speed || 'N/A'}</p>
            </div>
          </div>
        ) : (
          <div className="text-center py-8">
            <AlertTriangle className="w-12 h-12 text-yellow-400 mx-auto mb-4" />
            <p className="text-cyber-300">Unable to retrieve network information</p>
          </div>
        )}
      </div>

      {/* Connected Devices */}
      <div className="cyber-card p-6">
        <div className="flex items-center justify-between mb-6">
          <h2 className="text-2xl font-bold text-cyber-100 flex items-center">
            <Wifi className="w-8 h-8 mr-3 text-neon-blue" />
            Connected Devices ({connectedDevices.length})
          </h2>
          <button
            onClick={handleNetworkScan}
            disabled={scanning || !isBackendConnected}
            className="cyber-button flex items-center space-x-2"
          >
            <RefreshCw className={`w-4 h-4 ${scanning ? 'animate-spin' : ''}`} />
            <span>{scanning ? 'Scanning...' : 'Scan Network'}</span>
          </button>
        </div>

        {connectedDevices.length > 0 ? (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {connectedDevices.map((device, index) => {
              const DeviceIcon = getDeviceIcon(device);
              const threatLevel = getThreatLevel(device);
              const threatColor = getThreatColor(threatLevel);
              
              return (
                <div key={index} className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20 hover:border-cyber-400/40 transition-colors">
                  <div className="flex items-start justify-between mb-3">
                    <div className="flex items-center space-x-3">
                      <DeviceIcon className="w-6 h-6 text-cyber-400" />
                      <div>
                        <h3 className="font-semibold text-cyber-100">
                          {device.friendly_name || device.hostname || 'Unknown Device'}
                        </h3>
                        <p className="text-sm text-cyber-400">
                          {device.device_type || device.type || 'Unknown'} {device.os_hint && `• ${device.os_hint}`}
                        </p>
                      </div>
                    </div>
                    <div className="flex flex-col items-end space-y-1">
                      <span className={`px-2 py-1 rounded-full text-xs font-semibold border ${threatColor}`}>
                        {threatLevel.toUpperCase()}
                      </span>
                      {device.type_confidence && device.type_confidence > 0 && (
                        <span className="text-xs text-cyber-400">
                          {device.type_confidence}% confident
                        </span>
                      )}
                    </div>
                  </div>
                  
                  <div className="space-y-2 text-sm">
                    <div className="flex justify-between">
                      <span className="text-cyber-400">IP Address:</span>
                      <span className="font-mono text-cyber-200">{device.ip}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-cyber-400">MAC Address:</span>
                      <span className="font-mono text-cyber-200">{device.mac || 'N/A'}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-cyber-400">Vendor:</span>
                      <span className="text-cyber-200">{device.vendor || 'Unknown'}</span>
                    </div>
                    {device.risk_score !== undefined && (
                      <div className="flex justify-between">
                        <span className="text-cyber-400">Risk Score:</span>
                        <span className={`font-semibold ${device.risk_score >= 50 ? 'text-red-400' : device.risk_score >= 25 ? 'text-yellow-400' : 'text-green-400'}`}>
                          {device.risk_score}/100
                        </span>
                      </div>
                    )}
                    
                    {device.services && device.services.length > 0 && (
                      <div className="mt-3">
                        <span className="text-cyber-400 text-xs">Running Services:</span>
                        <div className="flex flex-wrap gap-1 mt-1">
                          {device.services.slice(0, 3).map((service, idx) => (
                            <span 
                              key={idx} 
                              className={`px-2 py-1 text-xs rounded ${
                                service.risk === 'high' ? 'bg-red-500/20 text-red-300' :
                                service.risk === 'medium' ? 'bg-yellow-500/20 text-yellow-300' :
                                'bg-green-500/20 text-green-300'
                              }`}
                              title={`${service.service} (Port ${service.port}) - ${service.risk} risk`}
                            >
                              {service.service}
                            </span>
                          ))}
                          {device.services.length > 3 && (
                            <span className="px-2 py-1 bg-cyber-500/20 text-cyber-300 text-xs rounded">
                              +{device.services.length - 3} more
                            </span>
                          )}
                        </div>
                        {device.high_risk_services > 0 && (
                          <div className="mt-2 text-xs text-red-400 flex items-center">
                            <AlertTriangle className="w-3 h-3 mr-1" />
                            {device.high_risk_services} high-risk service{device.high_risk_services > 1 ? 's' : ''}
                          </div>
                        )}
                      </div>
                    )}
                    
                    {device.open_ports && device.open_ports.length > 0 && !device.services && (
                      <div className="mt-3">
                        <span className="text-cyber-400 text-xs">Open Ports:</span>
                        <div className="flex flex-wrap gap-1 mt-1">
                          {device.open_ports.slice(0, 5).map((port) => (
                            <span key={port} className="px-2 py-1 bg-cyber-500/20 text-cyber-300 text-xs rounded">
                              {port}
                            </span>
                          ))}
                          {device.open_ports.length > 5 && (
                            <span className="px-2 py-1 bg-cyber-500/20 text-cyber-300 text-xs rounded">
                              +{device.open_ports.length - 5} more
                            </span>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        ) : (
          <div className="text-center py-12">
            <Monitor className="w-16 h-16 text-cyber-400 mx-auto mb-4 opacity-50" />
            <h3 className="text-lg font-semibold text-cyber-300 mb-2">No Devices Found</h3>
            <p className="text-cyber-400 mb-4">Click "Scan Network" to discover connected devices</p>
            <button
              onClick={handleNetworkScan}
              disabled={scanning || !isBackendConnected}
              className="cyber-button-success"
            >
              {scanning ? 'Scanning...' : 'Start Network Scan'}
            </button>
          </div>
        )}
      </div>

      {/* Network Security Status */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="cyber-card p-6">
          <h3 className="text-lg font-semibold text-cyber-100 mb-4">Network Security</h3>
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-cyber-300">Encryption</span>
              <span className="px-2 py-1 bg-green-500/20 text-green-300 text-xs rounded border border-green-500/30">
                WPA3
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-cyber-300">Firewall</span>
              <span className="px-2 py-1 bg-green-500/20 text-green-300 text-xs rounded border border-green-500/30">
                ACTIVE
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-cyber-300">VPN</span>
              <span className="px-2 py-1 bg-red-500/20 text-red-300 text-xs rounded border border-red-500/30">
                INACTIVE
              </span>
            </div>
          </div>
        </div>

        <div className="cyber-card p-6">
          <h3 className="text-lg font-semibold text-cyber-100 mb-4">Traffic Analysis</h3>
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-cyber-300">Incoming</span>
              <span className="text-cyber-100 font-mono">2.4 MB/s</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-cyber-300">Outgoing</span>
              <span className="text-cyber-100 font-mono">1.8 MB/s</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-cyber-300">Suspicious</span>
              <span className="text-red-400 font-mono">0 packets</span>
            </div>
          </div>
        </div>

        <div className="cyber-card p-6">
          <h3 className="text-lg font-semibold text-cyber-100 mb-4">Threat Summary</h3>
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-cyber-300">Blocked IPs</span>
              <span className="text-neon-orange font-bold">12</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-cyber-300">Suspicious Ports</span>
              <span className="text-yellow-400 font-bold">3</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-cyber-300">Malware Detected</span>
              <span className="text-green-400 font-bold">0</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default NetworkPanel;
