import React, { useState, useEffect } from 'react';
import { Play, Pause, Shield, AlertTriangle, CheckCircle, Clock, RotateCw, RotateCcw, Settings } from 'lucide-react';
import useApi from '../hooks/useApi';

const ScanPanel = () => {
  const [scanStatus, setScanStatus] = useState({
    scanning: false,
    automaticScan: false,
    interval: 60, // minutes
    progress: 0,
    currentModule: '',
    logs: []
  });
  const [scanResults, setScanResults] = useState(null);
  const [selectedInterval, setSelectedInterval] = useState(60);
  const { api, isBackendConnected } = useApi();

  useEffect(() => {
    if (isBackendConnected) {
      fetchScanStatus();
      const interval = setInterval(fetchScanStatus, 2000); // Update every 2 seconds
      return () => clearInterval(interval);
    }
  }, [isBackendConnected]);

  const fetchScanStatus = async () => {
    try {
      const response = await api.getScanStatus();
      setScanStatus(prev => ({
        ...prev,
        ...response.data
      }));
    } catch (error) {
      console.error('Error fetching scan status:', error);
    }
  };

  const startManualScan = async () => {
    try {
      await api.startManualScan();
      setScanStatus(prev => ({ ...prev, scanning: true, progress: 0 }));
    } catch (error) {
      console.error('Error starting manual scan:', error);
    }
  };

  const startAutomaticScan = async () => {
    try {
      await api.startAutomaticScan(selectedInterval);
      setScanStatus(prev => ({ 
        ...prev, 
        automaticScan: true, 
        interval: selectedInterval 
      }));
    } catch (error) {
      console.error('Error starting automatic scan:', error);
    }
  };

  const stopAutomaticScan = async () => {
    try {
      await api.stopAutomaticScan();
      setScanStatus(prev => ({ ...prev, automaticScan: false }));
    } catch (error) {
      console.error('Error stopping automatic scan:', error);
    }
  };

  const scanModules = [
    {
      id: 'system',
      name: 'System Deep Scan',
      description: 'Scan files and processes for threats',
      icon: Shield,
      status: 'completed',
      threats: 0,
      warnings: 2
    },
    {
      id: 'network',
      name: 'Network Malware Scan',
      description: 'Scan connected devices for malware',
      icon: Shield,
      status: 'running',
      threats: 0,
      warnings: 0
    },
    {
      id: 'storage',
      name: 'Shared Storage Scan',
      description: 'Scan NAS, USB, and network folders',
      icon: Shield,
      status: 'pending',
      threats: 0,
      warnings: 0
    },
    {
      id: 'reverse-shell',
      name: 'Reverse Shell Detection',
      description: 'Detect suspicious shell connections',
      icon: Shield,
      status: 'completed',
      threats: 0,
      warnings: 0
    },
    {
      id: 'device-counter',
      name: 'Device Counter',
      description: 'Count and analyze connected devices',
      icon: Shield,
      status: 'completed',
      threats: 0,
      warnings: 1
    }
  ];

  const getStatusColor = (status) => {
    switch (status) {
      case 'completed': return 'text-green-400';
      case 'running': return 'text-blue-400';
      case 'failed': return 'text-red-400';
      case 'pending': return 'text-gray-400';
      default: return 'text-gray-400';
    }
  };

  const getStatusIcon = (status) => {
    switch (status) {
      case 'completed': return CheckCircle;
      case 'running': return RotateCcw;
      case 'failed': return AlertTriangle;
      case 'pending': return Clock;
      default: return Clock;
    }
  };

  const intervalOptions = [
    { value: 15, label: '15 minutes' },
    { value: 30, label: '30 minutes' },
    { value: 60, label: '1 hour' },
    { value: 120, label: '2 hours' },
    { value: 180, label: '3 hours' },
    { value: 360, label: '6 hours' }
  ];

  return (
    <div className="space-y-6">
      {/* Scan Controls */}
      <div className="cyber-card p-6">
        <h2 className="text-2xl font-bold text-cyber-100 mb-6 flex items-center">
          <Shield className="w-8 h-8 mr-3 text-neon-green" />
          Security Scanning
        </h2>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Manual Scan */}
          <div className="bg-dark-800/50 p-6 rounded-lg border border-cyber-400/20">
            <h3 className="text-lg font-semibold text-cyber-100 mb-4">Manual Scan</h3>
            <p className="text-cyber-300 mb-4">
              Run a comprehensive security scan across all modules immediately.
            </p>
            <button
              onClick={startManualScan}
              disabled={scanStatus.scanning || !isBackendConnected}
              className={`w-full cyber-button-success flex items-center justify-center space-x-2 ${
                scanStatus.scanning ? 'opacity-50 cursor-not-allowed' : ''
              }`}
            >
              <Play className="w-5 h-5" />
              <span>{scanStatus.scanning ? 'Scanning in Progress...' : 'Start Manual Scan'}</span>
            </button>
          </div>

          {/* Automatic Scan */}
          <div className="bg-dark-800/50 p-6 rounded-lg border border-cyber-400/20">
            <h3 className="text-lg font-semibold text-cyber-100 mb-4">Automatic Scan</h3>
            <div className="space-y-4">
              <div>
                <label className="block text-sm font-medium text-cyber-300 mb-2">
                  Scan Interval
                </label>
                <select
                  value={selectedInterval}
                  onChange={(e) => setSelectedInterval(parseInt(e.target.value))}
                  className="cyber-select"
                  disabled={scanStatus.automaticScan}
                >
                  {intervalOptions.map((option) => (
                    <option key={option.value} value={option.value}>
                      {option.label}
                    </option>
                  ))}
                </select>
              </div>
              
              <div className="flex space-x-2">
                {!scanStatus.automaticScan ? (
                  <button
                    onClick={startAutomaticScan}
                    disabled={!isBackendConnected}
                    className="flex-1 cyber-button flex items-center justify-center space-x-2"
                  >
                    <Play className="w-5 h-5" />
                    <span>Enable Automatic Scan</span>
                  </button>
                ) : (
                  <button
                    onClick={stopAutomaticScan}
                    className="flex-1 cyber-button-danger flex items-center justify-center space-x-2"
                  >
                    <Pause className="w-5 h-5" />
                    <span>Disable Automatic Scan</span>
                  </button>
                )}
              </div>

              {scanStatus.automaticScan && (
                <div className="bg-green-500/10 border border-green-500/30 rounded-lg p-3">
                  <p className="text-green-300 text-sm">
                    Automatic scanning enabled - every {scanStatus.interval} minutes
                  </p>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Scan Progress */}
      {scanStatus.scanning && (
        <div className="cyber-card p-6">
          <h3 className="text-xl font-semibold text-cyber-100 mb-4">Scan Progress</h3>
          <div className="space-y-4">
            <div>
              <div className="flex items-center justify-between mb-2">
                <span className="text-cyber-300">Current Module: {scanStatus.currentModule}</span>
                <span className="text-cyber-200">{scanStatus.progress}%</span>
              </div>
              <div className="progress-bar">
                <div 
                  className="progress-fill" 
                  style={{ width: `${scanStatus.progress}%` }}
                ></div>
              </div>
            </div>
            
            <div className="bg-black/50 rounded-lg p-4 font-mono text-sm max-h-40 overflow-y-auto">
              {scanStatus.logs.slice(-10).map((log, index) => (
                <div key={index} className="text-green-400 mb-1">
                  <span className="text-green-600">[{new Date().toLocaleTimeString()}]</span> {log}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Scan Modules Status */}
      <div className="cyber-card p-6">
        <h3 className="text-xl font-semibold text-cyber-100 mb-6">Security Modules</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {scanModules.map((module) => {
            const StatusIcon = getStatusIcon(module.status);
            const statusColor = getStatusColor(module.status);
            
            return (
              <div key={module.id} className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20">
                <div className="flex items-start justify-between mb-3">
                  <div className="flex items-center space-x-3">
                    <Shield className="w-6 h-6 text-cyber-400" />
                    <div>
                      <h4 className="font-semibold text-cyber-100">{module.name}</h4>
                      <p className="text-sm text-cyber-400">{module.description}</p>
                    </div>
                  </div>
                  <StatusIcon className={`w-5 h-5 ${statusColor} ${module.status === 'running' ? 'animate-spin' : ''}`} />
                </div>
                
                <div className="flex items-center justify-between text-sm">
                  <span className={`px-2 py-1 rounded text-xs font-semibold ${statusColor} bg-current bg-opacity-20`}>
                    {module.status.toUpperCase()}
                  </span>
                  <div className="flex space-x-4">
                    {module.threats > 0 && (
                      <span className="text-red-400">
                        {module.threats} threats
                      </span>
                    )}
                    {module.warnings > 0 && (
                      <span className="text-yellow-400">
                        {module.warnings} warnings
                      </span>
                    )}
                    {module.threats === 0 && module.warnings === 0 && module.status === 'completed' && (
                      <span className="text-green-400">Clean</span>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Recent Scan Results */}
      <div className="cyber-card p-6">
        <h3 className="text-xl font-semibold text-cyber-100 mb-6">Recent Scan Results</h3>
        
        <div className="space-y-4">
          {[
            {
              id: 'scan-001',
              timestamp: '2025-08-22 14:30:00',
              type: 'Manual Scan',
              duration: '2m 45s',
              threats: 0,
              warnings: 3,
              status: 'completed'
            },
            {
              id: 'scan-002',
              timestamp: '2025-08-22 13:00:00',
              type: 'Automatic Scan',
              duration: '3m 12s',
              threats: 1,
              warnings: 2,
              status: 'completed'
            },
            {
              id: 'scan-003',
              timestamp: '2025-08-22 12:00:00',
              type: 'Automatic Scan',
              duration: '2m 58s',
              threats: 0,
              warnings: 1,
              status: 'completed'
            }
          ].map((scan) => (
            <div key={scan.id} className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20 flex items-center justify-between">
              <div className="flex items-center space-x-4">
                <div className="w-2 h-2 bg-green-400 rounded-full"></div>
                <div>
                  <h4 className="font-semibold text-cyber-100">{scan.type}</h4>
                  <p className="text-sm text-cyber-400">{scan.timestamp} • {scan.duration}</p>
                </div>
              </div>
              
              <div className="flex items-center space-x-6">
                <div className="text-center">
                  <p className="text-sm text-cyber-400">Threats</p>
                  <p className={`font-bold ${scan.threats > 0 ? 'text-red-400' : 'text-green-400'}`}>
                    {scan.threats}
                  </p>
                </div>
                <div className="text-center">
                  <p className="text-sm text-cyber-400">Warnings</p>
                  <p className={`font-bold ${scan.warnings > 0 ? 'text-yellow-400' : 'text-green-400'}`}>
                    {scan.warnings}
                  </p>
                </div>
                <button className="cyber-button-sm">
                  View Details
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Scan Statistics */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
        <div className="cyber-card p-6 text-center">
          <Shield className="w-8 h-8 text-green-400 mx-auto mb-2" />
          <h3 className="text-2xl font-bold text-green-400">127</h3>
          <p className="text-cyber-300">Total Scans</p>
        </div>
        
        <div className="cyber-card p-6 text-center">
          <AlertTriangle className="w-8 h-8 text-red-400 mx-auto mb-2" />
          <h3 className="text-2xl font-bold text-red-400">3</h3>
          <p className="text-cyber-300">Threats Found</p>
        </div>
        
        <div className="cyber-card p-6 text-center">
          <Clock className="w-8 h-8 text-yellow-400 mx-auto mb-2" />
          <h3 className="text-2xl font-bold text-yellow-400">2m 45s</h3>
          <p className="text-cyber-300">Avg Scan Time</p>
        </div>
        
        <div className="cyber-card p-6 text-center">
          <CheckCircle className="w-8 h-8 text-green-400 mx-auto mb-2" />
          <h3 className="text-2xl font-bold text-green-400">97.6%</h3>
          <p className="text-cyber-300">Clean Rate</p>
        </div>
      </div>
    </div>
  );
};

export default ScanPanel;
