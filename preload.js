'use strict';
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('arjoVault', {
  status: () => ipcRenderer.invoke('vault:status'),
  strength: password => ipcRenderer.invoke('vault:strength', { password }),
  generatePassword: () => ipcRenderer.invoke('vault:generate-password', {}),
  create: password => ipcRenderer.invoke('vault:create', { password }),
  open: password => ipcRenderer.invoke('vault:open', { password }),
  lock: () => ipcRenderer.invoke('vault:lock', {}),
  setAutoLock: minutes => ipcRenderer.invoke('vault:set-auto-lock', { minutes }),
  addFiles: () => ipcRenderer.invoke('vault:add-files', {}),
  search: query => ipcRenderer.invoke('vault:search', { query }),
  extract: (id, version) => ipcRenderer.invoke('vault:extract', { id, version }),
  deleteEntry: (id, name) => ipcRenderer.invoke('vault:delete', { id, name }),
  rename: (id, newName) => ipcRenderer.invoke('vault:rename', { id, newName }),
  integrity: () => ipcRenderer.invoke('vault:integrity', {}),
  changePassword: (oldPassword, newPassword) => ipcRenderer.invoke('vault:change-password', { oldPassword, newPassword }),
  exportBackup: () => ipcRenderer.invoke('vault:export-backup', {}),
  wipeFile: () => ipcRenderer.invoke('vault:wipe-file', {}),
  openExternal: url => ipcRenderer.invoke('vault:open-external', url),
  onAutoLocked: cb => ipcRenderer.on('vault:auto-locked', () => cb()),
});
