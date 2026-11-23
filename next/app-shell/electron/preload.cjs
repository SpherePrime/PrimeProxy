//! Мост безопасного контекста: что страница может звать у оболочки.
const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("electronAPI", {
  ping: () => "оболочка готова",
  // Своя полоса заголовка: кнопки окна живут в интерфейсе, а само окно
  // слушается главного процесса.
  window: {
    minimize: () => ipcRenderer.send("window:minimize"),
    toggleMaximize: () => ipcRenderer.send("window:toggle-maximize"),
    close: () => ipcRenderer.send("window:close"),
    onState: (callback) => {
      ipcRenderer.on("window:state", (_event, state) => callback(state));
    },
  },
  elevation: {
    request: (options) => ipcRenderer.invoke("app:elevate", options),
    takeAutostart: () => ipcRenderer.invoke("app:take-autostart"),
  },
  files: {
    pick: (options) => ipcRenderer.invoke("files:pick", options),
    open: (target) => ipcRenderer.invoke("files:open", target),
    reveal: (target) => ipcRenderer.invoke("files:reveal", target),
  },
  settings: {
    get: () => ipcRenderer.invoke("settings:get"),
    save: (patch) => ipcRenderer.invoke("settings:save", patch),
    checkUpdates: () => ipcRenderer.invoke("app:check-updates"),
  },
  warp: {
    status: (options) => ipcRenderer.invoke("warp:status", options),
    connect: () => ipcRenderer.invoke("warp:connect"),
    disconnect: () => ipcRenderer.invoke("warp:disconnect"),
    setMode: (mode) => ipcRenderer.invoke("warp:set-mode", mode),
    setEndpoint: (endpoint) => ipcRenderer.invoke("warp:set-endpoint", endpoint),
    setSplitTunnel: (options) => ipcRenderer.invoke("warp:set-split-tunnel", options),
    setProtocol: (protocol) => ipcRenderer.invoke("warp:set-protocol", protocol),
    install: () => ipcRenderer.invoke("warp:install"),
    onInstallProgress: (callback) => {
      const listener = (_e, state) => callback(state);
      ipcRenderer.on("warp:install-progress", listener);
      return () => ipcRenderer.removeListener("warp:install-progress", listener);
    },
    onStatusChanged: (callback) => {
      const listener = (_e, status) => callback(status);
      ipcRenderer.on("warp:status-changed", listener);
      return () => ipcRenderer.removeListener("warp:status-changed", listener);
    },
    register: () => ipcRenderer.invoke("warp:register"),
    openDownload: () => ipcRenderer.invoke("warp:open-download"),
  },
});
