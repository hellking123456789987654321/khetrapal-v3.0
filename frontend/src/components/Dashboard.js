import React, { useState, useMemo, useCallback } from 'react';
import { motion } from 'framer-motion';
import { Shield, Settings, Activity, Wifi, FileText, Eye, Lock, Bell } from 'lucide-react';
import Header from './Header';
import NetworkPanel from './NetworkPanel';
import ScanPanel from './ScanPanel';
import FirewallPanel from './FirewallPanel';
import HoneypotPanel from './HoneypotPanel';
import AlertsPanel from './AlertsPanel';
import ReportsPanel from './ReportsPanel';
import SettingsPanel from './SettingsPanel';
import StatusBar from './StatusBar';
import OverviewPanel from './OverviewPanel';
import useSystemStatus from '../hooks/useSystemStatus';

const Dashboard = () => {
  const [activeTab, setActiveTab] = useState('overview');
  const { systemStatus, isLoading, isBackendConnected } = useSystemStatus();

  // Memoize tabs to prevent unnecessary re-renders
  const tabs = useMemo(() => [
    { id: 'overview', name: 'Overview', icon: Activity, description: 'System dashboard and analytics' },
    { id: 'network', name: 'Network', icon: Wifi, description: 'Network scanning and device management' },
    { id: 'scan', name: 'Security Scan', icon: Shield, description: 'Manual and automatic security scanning' },
    { id: 'firewall', name: 'Firewall', icon: Lock, description: 'IP blocking and firewall management' },
    { id: 'honeypot', name: 'Honeypot', icon: Eye, description: 'Intrusion detection and logging' },
    { id: 'alerts', name: 'Alerts', icon: Bell, description: 'Security alerts and notifications' },
    { id: 'reports', name: 'Reports', icon: FileText, description: 'Security reports and analytics' },
    { id: 'settings', name: 'Settings', icon: Settings, description: 'Application configuration' }
  ], []);

  // Memoize the tab change handler
  const handleTabChange = useCallback((tabId) => {
    setActiveTab(tabId);
  }, []);

  const renderActivePanel = useCallback(() => {
    const panelProps = {
      systemStatus,
      isLoading,
      isBackendConnected,
      onTabChange: handleTabChange
    };

    switch (activeTab) {
      case 'overview':
        return <OverviewPanel {...panelProps} />;
      case 'network':
        return <NetworkPanel />;
      case 'scan':
        return <ScanPanel />;
      case 'firewall':
        return <FirewallPanel />;
      case 'honeypot':
        return <HoneypotPanel />;
      case 'alerts':
        return <AlertsPanel />;
      case 'reports':
        return <ReportsPanel />;
      case 'settings':
        return <SettingsPanel />;
      default:
        return <OverviewPanel {...panelProps} />;
    }
  }, [activeTab, systemStatus, isLoading, isBackendConnected, handleTabChange]);

  return (
    <div className="min-h-screen bg-gradient-cyber">
      <Header />
      
      <div className="flex">
        {/* Enhanced Sidebar */}
        <motion.div 
          initial={{ x: -20, opacity: 0 }}
          animate={{ x: 0, opacity: 1 }}
          transition={{ duration: 0.3 }}
          className="w-72 bg-dark-900/90 backdrop-blur-md border-r border-cyber-400/30 min-h-[calc(100vh-80px)] relative"
        >
          {/* Sidebar Header */}
          <div className="p-6 border-b border-cyber-400/20">
            <div className="flex items-center space-x-3 mb-4">
              <div className="w-10 h-10 rounded-lg bg-gradient-to-r from-cyber-500 to-purple-600 flex items-center justify-center">
                <Shield className="w-6 h-6 text-white" />
              </div>
              <div>
                <h2 className="text-xl font-bold text-cyber-100">Khetrapal v3.5.0</h2>
                <p className="text-sm text-cyber-400">Cyber Defense Protocol</p>
              </div>
            </div>
            
            {/* Status Indicator - reduced animation */}
            <div className="flex items-center space-x-2 px-3 py-2 bg-green-500/10 border border-green-400/20 rounded-lg">
              <div className="w-2 h-2 bg-green-400 rounded-full"></div>
              <span className="text-sm text-green-400 font-medium">
                {isBackendConnected ? 'System Online' : 'System Offline'}
              </span>
            </div>
          </div>
          
          {/* Navigation */}
          <div className="p-4">
            <nav className="space-y-2">
              {tabs.map((tab, index) => {
                const Icon = tab.icon;
                const isActive = activeTab === tab.id;
                
                return (
                  <button
                    key={tab.id}
                    onClick={() => handleTabChange(tab.id)}
                    className={`group w-full flex items-center space-x-3 px-4 py-3 rounded-xl transition-all duration-200 relative overflow-hidden ${
                      isActive
                        ? 'bg-gradient-to-r from-cyber-500/30 to-purple-500/20 text-cyber-100 border border-cyber-400/50'
                        : 'text-cyber-400 hover:bg-cyber-500/10 hover:text-cyber-300'
                    }`}
                  >
                    {/* Active indicator - only show without animation */}
                    {isActive && (
                      <div className="absolute left-0 top-0 bottom-0 w-1 bg-gradient-to-b from-cyber-400 to-purple-500 rounded-r" />
                    )}
                    
                    {/* Icon - remove animation */}
                    <div className={`flex-shrink-0 ${isActive ? 'text-cyber-300' : 'text-cyber-400 group-hover:text-cyber-300'}`}>
                      <Icon className="w-5 h-5" />
                    </div>
                    
                    {/* Text content - remove animations */}
                    <div className="flex-1 text-left">
                      <div className={`font-medium transition-colors duration-200 ${
                        isActive ? 'text-cyber-100' : 'text-cyber-400 group-hover:text-cyber-200'
                      }`}>
                        {tab.name}
                      </div>
                      <div className={`text-xs transition-all duration-200 ${
                        isActive ? 'text-cyber-300 opacity-100' : 'text-cyber-500 opacity-60'
                      }`}>
                        {tab.description}
                      </div>
                    </div>
                  </button>
                );
              })}
            </nav>
          </div>

          {/* System Stats - Memoized to prevent unnecessary updates */}
          {useMemo(() => (
            <div className="absolute bottom-4 left-4 right-4">
              <div className="bg-dark-800/50 border border-cyber-400/20 rounded-lg p-4">
                <h3 className="text-sm font-medium text-cyber-200 mb-3">Quick Stats</h3>
                <div className="space-y-2 text-xs">
                  <div className="flex justify-between">
                    <span className="text-cyber-400">Active Threats</span>
                    <span className="text-red-400 font-bold">{systemStatus?.threatsDetected || 0}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-cyber-400">Blocked IPs</span>
                    <span className="text-orange-400 font-bold">{systemStatus?.blockedIPs || 0}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-cyber-400">Devices</span>
                    <span className="text-green-400 font-bold">{systemStatus?.connectedDevices || 0}</span>
                  </div>
                </div>
              </div>
            </div>
          ), [systemStatus?.threatsDetected, systemStatus?.blockedIPs, systemStatus?.connectedDevices])}
        </motion.div>

        {/* Enhanced Main Content */}
        <div className="flex-1">
          <div className="p-6 h-[calc(100vh-80px)] overflow-auto">
            {renderActivePanel()}
          </div>
        </div>
      </div>

      <StatusBar systemStatus={systemStatus} />
    </div>
  );
};

export default Dashboard;
