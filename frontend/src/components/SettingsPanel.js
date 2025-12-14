import React, { useState } from 'react';
import { Settings, Bell, Shield, Network, Save, TestTube } from 'lucide-react';

const SettingsPanel = () => {
  const [settings, setSettings] = useState({
    // General Settings
    autoStart: true,
    minimizeToTray: false,
    checkUpdates: true,
    
    // Scan Settings
    scanInterval: 60,
    deepScan: true,
    quarantineThreats: true,
    
    // Network Settings
    autoNetworkDetection: true,
    portScanTimeout: 30,
    
    // Alert Settings
    whatsappEnabled: false,
    whatsappNumber: '',
    emailEnabled: true,
    emailAddress: 'admin@company.com',
    teamsEnabled: false,
    teamsWebhook: '',
    
    // Advanced Settings
    logLevel: 'info',
    maxLogSize: 100,
    enableHoneypot: true,
    honeypotPorts: '21,22,80,443'
  });

  const handleSettingChange = (key, value) => {
    setSettings(prev => ({
      ...prev,
      [key]: value
    }));
  };

  const saveSettings = () => {
    // Save settings logic here
    console.log('Saving settings:', settings);
  };

  const testAlerts = () => {
    // Test alerts logic here
    console.log('Testing alerts...');
  };

  return (
    <div className="space-y-6">
      {/* Settings Header */}
      <div className="cyber-card p-6">
        <h2 className="text-2xl font-bold text-cyber-100 mb-6 flex items-center">
          <Settings className="w-8 h-8 mr-3 text-neon-green" />
          System Configuration
        </h2>
        
        <div className="flex space-x-4">
          <button onClick={saveSettings} className="cyber-button-success flex items-center space-x-2">
            <Save className="w-4 h-4" />
            <span>Save Settings</span>
          </button>
          <button onClick={testAlerts} className="cyber-button flex items-center space-x-2">
            <TestTube className="w-4 h-4" />
            <span>Test Alerts</span>
          </button>
        </div>
      </div>

      {/* General Settings */}
      <div className="cyber-card p-6">
        <h3 className="text-xl font-semibold text-cyber-100 mb-6 flex items-center">
          <Settings className="w-6 h-6 mr-2" />
          General Settings
        </h3>
        
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div className="space-y-4">
            <label className="flex items-center space-x-3">
              <input
                type="checkbox"
                checked={settings.autoStart}
                onChange={(e) => handleSettingChange('autoStart', e.target.checked)}
                className="rounded"
              />
              <span className="text-cyber-300">Start with Windows</span>
            </label>
            
            <label className="flex items-center space-x-3">
              <input
                type="checkbox"
                checked={settings.minimizeToTray}
                onChange={(e) => handleSettingChange('minimizeToTray', e.target.checked)}
                className="rounded"
              />
              <span className="text-cyber-300">Minimize to system tray</span>
            </label>
            
            <label className="flex items-center space-x-3">
              <input
                type="checkbox"
                checked={settings.checkUpdates}
                onChange={(e) => handleSettingChange('checkUpdates', e.target.checked)}
                className="rounded"
              />
              <span className="text-cyber-300">Check for updates automatically</span>
            </label>
          </div>
          
          <div className="space-y-4">
            <div>
              <label className="block text-sm font-medium text-cyber-300 mb-2">
                Log Level
              </label>
              <select
                value={settings.logLevel}
                onChange={(e) => handleSettingChange('logLevel', e.target.value)}
                className="cyber-select"
              >
                <option value="debug">Debug</option>
                <option value="info">Info</option>
                <option value="warning">Warning</option>
                <option value="error">Error</option>
              </select>
            </div>
            
            <div>
              <label className="block text-sm font-medium text-cyber-300 mb-2">
                Maximum Log Size (MB)
              </label>
              <input
                type="number"
                value={settings.maxLogSize}
                onChange={(e) => handleSettingChange('maxLogSize', parseInt(e.target.value))}
                className="cyber-input"
                min="10"
                max="1000"
              />
            </div>
          </div>
        </div>
      </div>

      {/* Scan Settings */}
      <div className="cyber-card p-6">
        <h3 className="text-xl font-semibold text-cyber-100 mb-6 flex items-center">
          <Shield className="w-6 h-6 mr-2" />
          Scan Settings
        </h3>
        
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div className="space-y-4">
            <div>
              <label className="block text-sm font-medium text-cyber-300 mb-2">
                Automatic Scan Interval (minutes)
              </label>
              <select
                value={settings.scanInterval}
                onChange={(e) => handleSettingChange('scanInterval', parseInt(e.target.value))}
                className="cyber-select"
              >
                <option value={15}>15 minutes</option>
                <option value={30}>30 minutes</option>
                <option value={60}>1 hour</option>
                <option value={120}>2 hours</option>
                <option value={180}>3 hours</option>
                <option value={360}>6 hours</option>
              </select>
            </div>
            
            <label className="flex items-center space-x-3">
              <input
                type="checkbox"
                checked={settings.deepScan}
                onChange={(e) => handleSettingChange('deepScan', e.target.checked)}
                className="rounded"
              />
              <span className="text-cyber-300">Enable deep scanning</span>
            </label>
          </div>
          
          <div className="space-y-4">
            <label className="flex items-center space-x-3">
              <input
                type="checkbox"
                checked={settings.quarantineThreats}
                onChange={(e) => handleSettingChange('quarantineThreats', e.target.checked)}
                className="rounded"
              />
              <span className="text-cyber-300">Automatically quarantine threats</span>
            </label>
          </div>
        </div>
      </div>

      {/* Network Settings */}
      <div className="cyber-card p-6">
        <h3 className="text-xl font-semibold text-cyber-100 mb-6 flex items-center">
          <Network className="w-6 h-6 mr-2" />
          Network Settings
        </h3>
        
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <div className="space-y-4">
            <label className="flex items-center space-x-3">
              <input
                type="checkbox"
                checked={settings.autoNetworkDetection}
                onChange={(e) => handleSettingChange('autoNetworkDetection', e.target.checked)}
                className="rounded"
              />
              <span className="text-cyber-300">Auto-detect network configuration</span>
            </label>
            
            <label className="flex items-center space-x-3">
              <input
                type="checkbox"
                checked={settings.enableHoneypot}
                onChange={(e) => handleSettingChange('enableHoneypot', e.target.checked)}
                className="rounded"
              />
              <span className="text-cyber-300">Enable honeypot module</span>
            </label>
          </div>
          
          <div className="space-y-4">
            <div>
              <label className="block text-sm font-medium text-cyber-300 mb-2">
                Port Scan Timeout (seconds)
              </label>
              <input
                type="number"
                value={settings.portScanTimeout}
                onChange={(e) => handleSettingChange('portScanTimeout', parseInt(e.target.value))}
                className="cyber-input"
                min="5"
                max="300"
              />
            </div>
            
            <div>
              <label className="block text-sm font-medium text-cyber-300 mb-2">
                Honeypot Ports
              </label>
              <input
                type="text"
                value={settings.honeypotPorts}
                onChange={(e) => handleSettingChange('honeypotPorts', e.target.value)}
                className="cyber-input"
                placeholder="21,22,80,443"
              />
            </div>
          </div>
        </div>
      </div>

      {/* Alert Settings */}
      <div className="cyber-card p-6">
        <h3 className="text-xl font-semibold text-cyber-100 mb-6 flex items-center">
          <Bell className="w-6 h-6 mr-2" />
          Alert Settings
        </h3>
        
        <div className="space-y-6">
          {/* WhatsApp Alerts */}
          <div className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20">
            <div className="flex items-center justify-between mb-4">
              <h4 className="font-semibold text-cyber-200">WhatsApp Alerts</h4>
              <label className="flex items-center space-x-2">
                <input
                  type="checkbox"
                  checked={settings.whatsappEnabled}
                  onChange={(e) => handleSettingChange('whatsappEnabled', e.target.checked)}
                  className="rounded"
                />
                <span className="text-cyber-300">Enable</span>
              </label>
            </div>
            
            {settings.whatsappEnabled && (
              <div>
                <label className="block text-sm font-medium text-cyber-300 mb-2">
                  Phone Number (with country code)
                </label>
                <input
                  type="text"
                  value={settings.whatsappNumber}
                  onChange={(e) => handleSettingChange('whatsappNumber', e.target.value)}
                  className="cyber-input"
                  placeholder="+1234567890"
                />
              </div>
            )}
          </div>

          {/* Email Alerts */}
          <div className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20">
            <div className="flex items-center justify-between mb-4">
              <h4 className="font-semibold text-cyber-200">Email Alerts</h4>
              <label className="flex items-center space-x-2">
                <input
                  type="checkbox"
                  checked={settings.emailEnabled}
                  onChange={(e) => handleSettingChange('emailEnabled', e.target.checked)}
                  className="rounded"
                />
                <span className="text-cyber-300">Enable</span>
              </label>
            </div>
            
            {settings.emailEnabled && (
              <div>
                <label className="block text-sm font-medium text-cyber-300 mb-2">
                  Email Address
                </label>
                <input
                  type="email"
                  value={settings.emailAddress}
                  onChange={(e) => handleSettingChange('emailAddress', e.target.value)}
                  className="cyber-input"
                  placeholder="admin@company.com"
                />
              </div>
            )}
          </div>

          {/* Teams Alerts */}
          <div className="bg-dark-800/50 p-4 rounded-lg border border-cyber-400/20">
            <div className="flex items-center justify-between mb-4">
              <h4 className="font-semibold text-cyber-200">Microsoft Teams Alerts</h4>
              <label className="flex items-center space-x-2">
                <input
                  type="checkbox"
                  checked={settings.teamsEnabled}
                  onChange={(e) => handleSettingChange('teamsEnabled', e.target.checked)}
                  className="rounded"
                />
                <span className="text-cyber-300">Enable</span>
              </label>
            </div>
            
            {settings.teamsEnabled && (
              <div>
                <label className="block text-sm font-medium text-cyber-300 mb-2">
                  Webhook URL
                </label>
                <input
                  type="url"
                  value={settings.teamsWebhook}
                  onChange={(e) => handleSettingChange('teamsWebhook', e.target.value)}
                  className="cyber-input"
                  placeholder="https://..."
                />
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Save Settings */}
      <div className="cyber-card p-6">
        <div className="flex items-center justify-between">
          <div>
            <h3 className="text-lg font-semibold text-cyber-100">Save Configuration</h3>
            <p className="text-cyber-400">Save your settings and restart services if needed.</p>
          </div>
          <div className="flex space-x-4">
            <button className="cyber-button">Reset to Defaults</button>
            <button onClick={saveSettings} className="cyber-button-success">
              Save All Settings
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};

export default SettingsPanel;
