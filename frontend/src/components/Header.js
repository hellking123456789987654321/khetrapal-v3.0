import React, { useState, useEffect } from 'react';
import { Shield, Minimize2, Maximize2, X, Settings, AlertCircle, Wifi, WifiOff } from 'lucide-react';
import useApi from '../hooks/useApi';

const Header = () => {
  const [currentTime, setCurrentTime] = useState(new Date());
  const { isBackendConnected, connectionError } = useApi();

  useEffect(() => {
    const timer = setInterval(() => {
      setCurrentTime(new Date());
    }, 1000);

    return () => clearInterval(timer);
  }, []);

  const handleMinimize = () => {
    if (window.electronAPI) {
      window.electronAPI.minimizeWindow();
    }
  };

  const handleMaximize = () => {
    if (window.electronAPI) {
      window.electronAPI.maximizeWindow();
    }
  };

  const handleClose = () => {
    if (window.electronAPI) {
      window.electronAPI.closeWindow();
    }
  };

  return (
    <header className="h-20 bg-dark-900/95 backdrop-blur-md border-b border-cyber-400/30 flex items-center justify-between px-6 relative">
      {/* Left Section - Logo and Title */}
      <div className="flex items-center space-x-4">
        <div className="flex items-center space-x-3">
          <div className="relative">
            <Shield className="w-10 h-10 text-neon-green glow-text" />
            <div className="absolute inset-0 w-10 h-10 text-neon-green animate-pulse opacity-50">
              <Shield className="w-10 h-10" />
            </div>
          </div>
          <div>
            <h1 className="text-xl font-cyber font-bold text-cyber-100 glow-text">
              KHETRAPAL v3.5.0
            </h1>
            <p className="text-sm text-cyber-400 font-mono">
              CYBER DEFENSE PROTOCOL
            </p>
          </div>
        </div>
      </div>

      {/* Center Section - Status Indicators */}
      <div className="flex items-center space-x-6">
        {/* Connection Status */}
        <div className="flex items-center space-x-2">
          {isBackendConnected ? (
            <>
              <Wifi className="w-5 h-5 text-neon-green" />
              <span className="text-sm font-medium text-neon-green">CONNECTED</span>
              <div className="w-2 h-2 bg-neon-green rounded-full animate-pulse"></div>
            </>
          ) : (
            <>
              <WifiOff className="w-5 h-5 text-neon-red" />
              <span className="text-sm font-medium text-neon-red">DISCONNECTED</span>
              <div className="w-2 h-2 bg-neon-red rounded-full animate-pulse"></div>
            </>
          )}
        </div>

        {/* System Status */}
        <div className="flex items-center space-x-2">
          <div className="w-3 h-3 bg-neon-green rounded-full animate-pulse"></div>
          <span className="text-sm font-medium text-cyber-200">SYSTEM ACTIVE</span>
        </div>

        {/* Threat Level */}
        <div className="flex items-center space-x-2">
          <AlertCircle className="w-5 h-5 text-neon-orange" />
          <span className="text-sm font-medium text-neon-orange">THREAT: LOW</span>
        </div>
      </div>

      {/* Right Section - Time and Window Controls */}
      <div className="flex items-center space-x-4">
        {/* Current Time */}
        <div className="text-right">
          <div className="text-sm font-mono text-cyber-100">
            {currentTime.toLocaleTimeString()}
          </div>
          <div className="text-xs font-mono text-cyber-400">
            {currentTime.toLocaleDateString()}
          </div>
        </div>

        {/* Window Controls */}
        <div className="flex items-center space-x-2">
          <button
            onClick={handleMinimize}
            className="w-8 h-8 flex items-center justify-center rounded hover:bg-cyber-500/20 text-cyber-400 hover:text-cyber-200 transition-colors"
            title="Minimize"
          >
            <Minimize2 className="w-4 h-4" />
          </button>
          <button
            onClick={handleMaximize}
            className="w-8 h-8 flex items-center justify-center rounded hover:bg-cyber-500/20 text-cyber-400 hover:text-cyber-200 transition-colors"
            title="Maximize"
          >
            <Maximize2 className="w-4 h-4" />
          </button>
          <button
            onClick={handleClose}
            className="w-8 h-8 flex items-center justify-center rounded hover:bg-red-500/20 text-cyber-400 hover:text-red-400 transition-colors"
            title="Close"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Scanning Effect Overlay */}
      <div className="absolute bottom-0 left-0 w-full h-1 bg-gradient-to-r from-transparent via-neon-green to-transparent opacity-20">
        <div className="h-full bg-neon-green animate-scan"></div>
      </div>

      {/* Connection Error Toast */}
      {connectionError && (
        <div className="absolute top-full left-1/2 transform -translate-x-1/2 mt-2 bg-red-900/90 border border-red-400/50 rounded-lg px-4 py-2 backdrop-blur-sm">
          <div className="flex items-center space-x-2">
            <AlertCircle className="w-4 h-4 text-red-400" />
            <span className="text-sm text-red-200">Backend: {connectionError}</span>
          </div>
        </div>
      )}
    </header>
  );
};

export default Header;
