// Expose only the two connection actions needed by the local server picker.
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('cybershadowDesktop', {
  getConnectionState: () => ipcRenderer.invoke('company-connect:get-state'),
  connectToCompanyServer: (value) => ipcRenderer.invoke('company-connect:connect', value),
  usePersonalWorkspace: () => ipcRenderer.invoke('company-connect:personal'),
});
