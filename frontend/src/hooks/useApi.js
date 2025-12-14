import React, { createContext, useContext, useState, useEffect } from 'react';
import axios from 'axios';

const ApiContext = createContext();

const API_BASE_URL = 'http://localhost:5000';

export const ApiProvider = ({ children }) => {
  const [isBackendConnected, setIsBackendConnected] = useState(false);
  const [connectionError, setConnectionError] = useState(null);

  // Create axios instance
  const api = axios.create({
    baseURL: API_BASE_URL,
    timeout: 10000,
    headers: {
      'Content-Type': 'application/json',
    },
  });

  // Check backend connection
  const checkConnection = async () => {
    try {
      const response = await api.get('/health');
      setIsBackendConnected(true);
      setConnectionError(null);
      return true;
    } catch (error) {
      setIsBackendConnected(false);
      setConnectionError(error.message);
      return false;
    }
  };

  // API methods
  const apiMethods = {
    // Health check
    checkHealth: () => api.get('/health'),
    
    // Network detection
    getNetworkInfo: () => api.get('/api/network/info'),
    scanNetwork: () => api.post('/api/network/scan'),
    getConnectedDevices: () => api.get('/api/network/devices'),
    
    // Scanning
    startManualScan: () => api.post('/api/scan/manual'),
    startAutomaticScan: (interval) => api.post('/api/scan/automatic', { interval }),
    stopAutomaticScan: () => api.post('/api/scan/stop'),
    getScanStatus: () => api.get('/api/scan/status'),
    getScanResults: (scanId) => api.get(`/api/scan/results/${scanId}`),
    
    // System scan
    startSystemScan: () => api.post('/api/scan/system'),
    getSystemScanResults: () => api.get('/api/scan/system/results'),
    
    // Malware scan
    startMalwareScan: () => api.post('/api/scan/malware'),
    getMalwareResults: () => api.get('/api/scan/malware/results'),
    
    // Firewall
    getFirewallStatus: () => api.get('/api/firewall/status'),
    blockIP: (ip) => api.post('/api/firewall/block', { ip }),
    unblockIP: (ip) => api.post('/api/firewall/unblock', { ip }),
    getBlockedIPs: () => api.get('/api/firewall/blocked'),
    
    // Honeypot
    getHoneypotStatus: () => api.get('/api/honeypot/status'),
    startHoneypot: (ports) => api.post('/api/honeypot/start', { ports }),
    stopHoneypot: () => api.post('/api/honeypot/stop'),
    getHoneypotLogs: () => api.get('/api/honeypot/logs'),
    
    // Reverse shell detection
    startReverseShellDetection: () => api.post('/api/security/reverse-shell/start'),
    stopReverseShellDetection: () => api.post('/api/security/reverse-shell/stop'),
    getReverseShellAlerts: () => api.get('/api/security/reverse-shell/alerts'),
    
    // Reports
    generateReport: (scanId) => api.post('/api/reports/generate', { scanId }),
    getReports: () => api.get('/api/reports'),
    downloadReport: (reportId) => api.get(`/api/reports/download/${reportId}`, { responseType: 'blob' }),
    
    // Alerts
    getAlerts: () => api.get('/api/alerts'),
    markAlertAsRead: (alertId) => api.put(`/api/alerts/${alertId}/read`),
    configureAlerts: (config) => api.post('/api/alerts/config', config),
    testAlert: (type) => api.post('/api/alerts/test', { type }),
    
    // Logs
    getLogs: (limit = 100) => api.get(`/api/logs?limit=${limit}`),
    clearLogs: () => api.delete('/api/logs'),
    
    // Settings
    getSettings: () => api.get('/api/settings'),
    updateSettings: (settings) => api.put('/api/settings', settings),
    
    // Real-time events (for WebSocket alternative)
    getEvents: () => api.get('/api/events'),
  };

  useEffect(() => {
    // Initial connection check
    checkConnection();
    
    // Set up periodic connection check
    const interval = setInterval(checkConnection, 30000); // Check every 30 seconds
    
    return () => clearInterval(interval);
  }, []);

  // Add request interceptor for error handling
  api.interceptors.response.use(
    (response) => response,
    (error) => {
      if (error.code === 'ECONNABORTED' || error.message.includes('timeout')) {
        setConnectionError('Backend connection timeout');
      } else if (error.code === 'ECONNREFUSED' || error.message.includes('Network Error')) {
        setConnectionError('Backend server is not running');
        setIsBackendConnected(false);
      }
      return Promise.reject(error);
    }
  );

  const value = {
    api: apiMethods,
    isBackendConnected,
    connectionError,
    checkConnection,
  };

  return (
    <ApiContext.Provider value={value}>
      {children}
    </ApiContext.Provider>
  );
};

export const useApi = () => {
  const context = useContext(ApiContext);
  if (!context) {
    throw new Error('useApi must be used within an ApiProvider');
  }
  return context;
};

export default useApi;
