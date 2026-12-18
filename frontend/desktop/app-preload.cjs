// Narrow bridge for chat notification polling, notification click navigation, and local folder grants.
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('cybershadowDesktop', {
  setChatNotificationsEnabled: (enabled) => ipcRenderer.invoke('chat-notifications:set-enabled', enabled),
  focusChatRoom: (roomKey) => ipcRenderer.invoke('chat-notifications:focus-room', roomKey),
  pickLocalFolder: () => ipcRenderer.invoke('local-folders:pick'),
});
