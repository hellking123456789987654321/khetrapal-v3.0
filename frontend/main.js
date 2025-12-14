const { app, BrowserWindow, ipcMain, dialog } = require('electron');
const path = require('path');
const isDev = require('electron-is-dev');
const { spawn } = require('child_process');

let mainWindow;
let backendProcess;

function createWindow() {
  // Create the browser window
  mainWindow = new BrowserWindow({
    width: 1400,
    height: 900,
    webPreferences: {
      nodeIntegration: true,
      contextIsolation: false,
      enableRemoteModule: true
    },
    icon: path.join(__dirname, '../assets/icon.ico'),
    title: 'Khetrapal v3.2 - Cyber Defense Protocol',
    autoHideMenuBar: true,
    resizable: true,
    minimizable: true,
    maximizable: true,
    closable: true,
    frame: true,
    show: false,
    backgroundColor: '#0f0f23',
    webSecurity: false
  });

  // Load the app
  const startUrl = isDev 
    ? 'http://localhost:3000' 
    : `file://${path.join(__dirname, 'build/index.html')}`;
  
  console.log('Loading URL:', startUrl);
  
  mainWindow.loadURL(startUrl).catch(error => {
    console.error('Failed to load URL:', error);
    // Fallback: try to load a simple HTML page
    mainWindow.loadURL('data:text/html,<html><body style="background:#0f0f23;color:#00ff41;font-family:Arial;text-align:center;padding:50px;"><h1>Khetrapal v3.2 Loading...</h1><p>Please wait while the application initializes.</p></body></html>');
  });

  // Show window when ready
  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
    
    // Focus on the window
    if (isDev) {
      mainWindow.webContents.openDevTools();
    }
  });

  // Handle load failure
  mainWindow.webContents.on('did-fail-load', (event, errorCode, errorDescription) => {
    console.error('Page load failed:', errorCode, errorDescription);
  });

  // Handle window closed
  mainWindow.on('closed', () => {
    mainWindow = null;
  });

  // Debug: Log the URLs and paths being used
  console.log('Start URL:', startUrl);
  console.log('Resources path:', process.resourcesPath);
  console.log('Is Dev:', isDev);
}

function startBackend() {
  if (!isDev) {
    // In production, start the packaged Python backend
    const backendPath = path.join(process.resourcesPath, 'backend', 'khetrapal-backend.exe');
    console.log('Backend path:', backendPath);
    
    // Check if backend exists
    const fs = require('fs');
    if (!fs.existsSync(backendPath)) {
      console.error('Backend executable not found at:', backendPath);
      // Try alternative path
      const altBackendPath = path.join(__dirname, '..', 'resources', 'backend', 'khetrapal-backend.exe');
      console.log('Trying alternative path:', altBackendPath);
      if (fs.existsSync(altBackendPath)) {
        console.log('Found backend at alternative path');
        startBackendProcess(altBackendPath);
        return;
      }
      return;
    }
    
    startBackendProcess(backendPath);
  }
}

function startBackendProcess(backendPath) {
  backendProcess = spawn(backendPath, [], {
    detached: false,
    stdio: 'pipe'
  });
  
  backendProcess.on('error', (error) => {
    console.error('Backend process error:', error);
  });
  
  backendProcess.on('exit', (code) => {
    console.log(`Backend process exited with code ${code}`);
  });
  
  backendProcess.stdout.on('data', (data) => {
    console.log('Backend stdout:', data.toString());
  });
  
  backendProcess.stderr.on('data', (data) => {
    console.error('Backend stderr:', data.toString());
  });
}

function stopBackend() {
  if (backendProcess) {
    backendProcess.kill();
    backendProcess = null;
  }
}

// App event handlers
app.whenReady().then(() => {
  createWindow();
  startBackend();
  
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on('window-all-closed', () => {
  stopBackend();
  if (process.platform !== 'darwin') app.quit();
});

app.on('before-quit', () => {
  stopBackend();
});

// IPC handlers
ipcMain.handle('get-app-version', () => {
  return app.getVersion();
});

ipcMain.handle('show-save-dialog', async (event, options) => {
  const result = await dialog.showSaveDialog(mainWindow, options);
  return result;
});

ipcMain.handle('show-open-dialog', async (event, options) => {
  const result = await dialog.showOpenDialog(mainWindow, options);
  return result;
});

ipcMain.handle('minimize-window', () => {
  if (mainWindow) {
    mainWindow.minimize();
  }
});

ipcMain.handle('maximize-window', () => {
  if (mainWindow) {
    if (mainWindow.isMaximized()) {
      mainWindow.unmaximize();
    } else {
      mainWindow.maximize();
    }
  }
});

ipcMain.handle('close-window', () => {
  if (mainWindow) {
    mainWindow.close();
  }
});

// Security: Prevent new window creation
app.on('web-contents-created', (event, contents) => {
  contents.on('new-window', (event, navigationUrl) => {
    event.preventDefault();
  });
});
