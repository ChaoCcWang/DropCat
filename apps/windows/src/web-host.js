// Dynamic Web mode host adapter. Loaded ONLY in browser mode via dynamic `import()`.
// Desktop Tauri sessions never load this module.

import { mountImageViewer } from './image-viewer.js';

const WEB_NOTIF_ENABLED_KEY = 'dropcat.web.notifications.enabled';
const WEB_NOTIF_CHANNEL = 'dropcat-web-tabs';
const WEB_NOTIF_CLAIM_PREFIX = 'dropcat.web.notif.claim.';
const WS_PROTOCOL_VERSION = 1;
const PING_INTERVAL_MS = 15000;
const PONG_TIMEOUT_MS = 30000;
const RECONNECT_DELAYS_MS = [1000, 2000, 4000, 8000, 15000];

const WEB_UPLOAD_PREFIX = 'web-upload:';
const WEB_FILE_PREFIX = 'web-file:';
const WEB_STICKER_THUMB_PREFIX = 'web-sticker-thumb:';
const WEB_STICKER_ORIG_PREFIX = 'web-sticker-orig:';

export const DEFAULT_WEB_CAPABILITIES = Object.freeze({
  mode: 'web',
  native_file_picker: false,
  open_in_explorer: false,
  pick_directory: false,
  launch_at_login: false,
  window_layout: false,
  native_updater: false,
  browser_upload: true,
  browser_notifications: true,
});

function parseBootstrapToken(locationObj) {
  const hash = String(locationObj?.hash ?? '').replace(/^#/, '');
  if (!hash) return null;
  const params = new URLSearchParams(hash);
  const token = params.get('bootstrap');
  return token && token.trim() ? token.trim() : null;
}

function scrubBootstrapFragment(hostWindow) {
  try {
    const loc = hostWindow.location;
    if (!loc?.hash) return;
    const params = new URLSearchParams(loc.hash.replace(/^#/, ''));
    if (!params.has('bootstrap')) return;
    params.delete('bootstrap');
    const nextHash = params.toString();
    const nextUrl = `${loc.pathname || '/'}${loc.search || ''}${nextHash ? `#${nextHash}` : ''}`;
    hostWindow.history?.replaceState?.(null, '', nextUrl);
  } catch { /* ignore history restrictions */ }
}

function safeHttpUrl(raw) {
  try {
    const parsed = new URL(String(raw ?? '').trim());
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') return parsed.toString();
  } catch { /* invalid URL */ }
  return null;
}

function mediaUrlForFile(fileId, thumb = false) {
  return `/api/v1/media/file/${encodeURIComponent(fileId)}${thumb ? '?thumb=1' : ''}`;
}

function downloadUrlForFile(fileId) {
  return `/api/v1/files/${encodeURIComponent(fileId)}/download`;
}

function mediaUrlForSticker(hash, original = false) {
  return `/api/v1/media/sticker/${encodeURIComponent(hash)}?kind=${original ? 'original' : 'thumb'}`;
}

function extractPrefixedId(raw, prefix) {
  const s = String(raw ?? '');
  return s.startsWith(prefix) ? s.slice(prefix.length) : null;
}

export function createWebHost({
  window: hostWindow = globalThis.window,
  WebSocketCtor = hostWindow?.WebSocket,
  fetch: rawFetch = hostWindow?.fetch?.bind(hostWindow),
  BroadcastChannelCtor = hostWindow?.BroadcastChannel,
} = {}) {
  let closed = false;
  let socket = null;
  let reqSeq = 0;
  let wsGeneration = 0;
  let reconnectAttempt = 0;
  let reconnectTimer;
  let heartbeatTimer;
  let lastActivityAt = Date.now();
  let lastInstanceId = null;
  let lastAssetVersion = null;
  let hasConnectedOnce = false;
  let capabilities = { ...DEFAULT_WEB_CAPABILITIES };
  let connection = { state: 'connecting', detail: '正在连接本地抛猫服务…', retryInSeconds: 0 };
  let activeModalViewer = null;
  let pendingImageViewerSession = null;

  const pendingRequests = new Map();
  const listeners = new Map();
  const seenNotifKeys = new Set();
  const tabId = `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;

  let tabChannel = null;
  if (typeof BroadcastChannelCtor === 'function') {
    try {
      tabChannel = new BroadcastChannelCtor(WEB_NOTIF_CHANNEL);
      tabChannel.onmessage = (event) => {
        const msg = event?.data;
        if (msg?.type === 'notif_claimed' && msg.key) {
          seenNotifKeys.add(msg.key);
        }
      };
    } catch {
      tabChannel = null;
    }
  }

  function emitLocal(name, payload) {
    const handlers = listeners.get(name);
    if (!handlers) return;
    for (const handler of [...handlers]) {
      try {
        handler({ event: name, payload });
      } catch { /* isolate listener failure */ }
    }
  }

  function setConnectionState(next) {
    connection = { ...next };
    emitLocal('dropcat-web-connection', connection);
  }

  function rejectAllPending(message) {
    for (const [, entry] of pendingRequests) {
      hostWindow.clearTimeout?.(entry.timer);
      entry.reject(new Error(message));
    }
    pendingRequests.clear();
  }

  function clearTimers() {
    if (reconnectTimer !== undefined) {
      hostWindow.clearTimeout?.(reconnectTimer);
      reconnectTimer = undefined;
    }
    if (heartbeatTimer !== undefined) {
      hostWindow.clearInterval?.(heartbeatTimer);
      heartbeatTimer = undefined;
    }
  }

  function wsUrl() {
    const loc = hostWindow.location;
    const proto = loc?.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${proto}//${loc?.host || '127.0.0.1:47891'}/api/v1/ws`;
  }

  function scheduleReconnect(reason) {
    if (closed) return;
    clearTimers();
    const delay = RECONNECT_DELAYS_MS[Math.min(reconnectAttempt, RECONNECT_DELAYS_MS.length - 1)];
    reconnectAttempt += 1;
    setConnectionState({
      state: 'reconnecting',
      detail: reason || '与本地抛猫服务连接已断开，正在重连…',
      retryInSeconds: Math.ceil(delay / 1000),
    });
    reconnectTimer = hostWindow.setTimeout(() => {
      reconnectTimer = undefined;
      if (!closed) connectWebSocket();
    }, delay);
  }

  function connectWebSocket() {
    if (closed) return;
    const gen = ++wsGeneration;
    clearTimers();
    if (socket) {
      const stale = socket;
      socket = null;
      try { stale.close(); } catch { /* ignore */ }
    }
    setConnectionState({
      state: hasConnectedOnce ? 'reconnecting' : 'connecting',
      detail: hasConnectedOnce ? '正在重连本地抛猫服务…' : '正在连接本地抛猫服务…',
      retryInSeconds: 0,
    });

    let ws;
    try {
      ws = new WebSocketCtor(wsUrl());
    } catch {
      scheduleReconnect('无法创建到本地服务的 WebSocket 连接。');
      return;
    }
    socket = ws;

    ws.addEventListener('open', () => {
      if (closed || socket !== ws || gen !== wsGeneration) return;
      lastActivityAt = Date.now();
      heartbeatTimer = hostWindow.setInterval(() => {
        if (closed || socket !== ws || gen !== wsGeneration) return;
        if (Date.now() - lastActivityAt >= PONG_TIMEOUT_MS) {
          try { ws.close(); } catch { /* ignore */ }
          return;
        }
        if (ws.readyState === 1) {
          try {
            ws.send(JSON.stringify({ v: WS_PROTOCOL_VERSION, type: 'ping' }));
          } catch { /* close will follow */ }
        }
      }, PING_INTERVAL_MS);
    });

    ws.addEventListener('message', (event) => {
      if (closed || socket !== ws || gen !== wsGeneration) return;
      lastActivityAt = Date.now();
      let msg;
      try {
        msg = JSON.parse(String(event.data ?? ''));
      } catch {
        return;
      }
      if (msg.type === 'hello') {
        const reconnected = hasConnectedOnce;
        const instanceChanged = lastInstanceId !== null && lastInstanceId !== msg.instance_id;
        const nextAssetVersion = typeof msg.asset_version === 'string' && msg.asset_version
          ? msg.asset_version
          : null;
        const assetChanged = Boolean(
          hasConnectedOnce && lastAssetVersion && nextAssetVersion && nextAssetVersion !== lastAssetVersion,
        );
        lastInstanceId = msg.instance_id ?? lastInstanceId;
        if (nextAssetVersion) lastAssetVersion = nextAssetVersion;
        hasConnectedOnce = true;
        reconnectAttempt = 0;
        if (assetChanged) {
          setConnectionState({
            state: 'reconnecting',
            detail: '本地抛猫服务已更新，正在刷新页面…',
            retryInSeconds: 0,
            reconnected,
            instanceChanged,
            assetChanged: true,
          });
          hostWindow.location?.reload?.();
          return;
        }
        if (msg.capabilities && typeof msg.capabilities === 'object') {
          capabilities = { ...DEFAULT_WEB_CAPABILITIES, ...msg.capabilities };
        }
        setConnectionState({
          state: 'connected',
          detail: '已连接本地抛猫服务',
          retryInSeconds: 0,
          reconnected,
          instanceChanged,
          revision: msg.revision,
          instanceId: msg.instance_id,
        });
        // Trigger authoritative snapshot sync after subscribing on reconnect.
        emitLocal('dropcat-state-changed', {
          sequence: msg.revision ?? 0,
          reconnected,
          instanceChanged,
        });
        return;
      }
      if (msg.type === 'res') {
        const pending = pendingRequests.get(msg.id);
        if (!pending) return;
        pendingRequests.delete(msg.id);
        hostWindow.clearTimeout?.(pending.timer);
        if (msg.ok) pending.resolve(msg.result);
        else pending.reject(new Error(msg.error?.message || '操作失败，请重试。'));
        return;
      }
      if (msg.type === 'event' && msg.event === 'state_changed') {
        emitLocal('dropcat-state-changed', {
          sequence: msg.revision ?? 0,
          topics: msg.topics ?? [],
          instanceId: msg.instance_id,
        });
      }
    });

    ws.addEventListener('close', (event) => {
      if (gen !== wsGeneration) return;
      if (socket === ws) socket = null;
      clearTimers();
      // Never auto-replay in-flight requests across disconnects.
      rejectAllPending('与本地抛猫服务连接已断开，请等待重连后确认最新状态。');
      if (closed) return;
      if (event?.code === 4401) {
        setConnectionState({
          state: 'unavailable',
          detail: '当前 Web 会话已被撤销或失效，请从抛猫客户端或 CLI 重新打开。',
          retryInSeconds: 0,
        });
        return;
      }
      // Distinguish invalidated/revoked session from transient disconnect or service restart.
      void probeAuthAndRecover(gen);
    });

    ws.addEventListener('error', () => {
      // Close event handles transition and backoff cleanly.
    });
  }

  async function probeAuthAndRecover(gen) {
    if (closed || gen !== wsGeneration) return;
    if (typeof rawFetch !== 'function') {
      scheduleReconnect();
      return;
    }
    try {
      const resp = await rawFetch('/api/v1/health', { credentials: 'same-origin' });
      if (closed || gen !== wsGeneration) return;
      if (resp.ok) {
        const data = await resp.json().catch(() => null);
        if (closed || gen !== wsGeneration) return;
        if (data && data.authenticated === false) {
          setConnectionState({
            state: 'unavailable',
            detail: 'Web 会话未认证或已过期，请从抛猫客户端或 CLI 重新打开。',
            retryInSeconds: 0,
          });
          return;
        }
      }
    } catch { /* service unreachable */ }
    if (closed || gen !== wsGeneration) return;
    scheduleReconnect('本地抛猫服务暂不可达，正在重试连接…');
  }

  async function bootstrapAndConnect() {
    clearTimers();
    if (socket) {
      const stale = socket;
      socket = null;
      try { stale.close(); } catch { /* ignore */ }
    }
    const token = parseBootstrapToken(hostWindow.location);
    scrubBootstrapFragment(hostWindow);
    if (token && typeof rawFetch === 'function') {
      try {
        const resp = await rawFetch('/api/v1/auth/exchange', {
          method: 'POST',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ token }),
        });
        scrubBootstrapFragment(hostWindow);
        if (!resp.ok) {
          const payload = await resp.json().catch(() => null);
          setConnectionState({
            state: 'unavailable',
            detail: payload?.error?.message || '启动凭据无效或已过期，请从抛猫客户端或 CLI 重新打开。',
            retryInSeconds: 0,
          });
          return;
        }
      } catch {
        scrubBootstrapFragment(hostWindow);
        scheduleReconnect('无法连接本地抛猫服务进行会话认证，正在重试…');
        return;
      }
    }
    connectWebSocket();
  }

  function onHashChange() {
    if (closed) return;
    if (parseBootstrapToken(hostWindow.location)) {
      reconnectAttempt = 0;
      void bootstrapAndConnect();
    }
  }
  function onResumeHint() {
    if (closed) return;
    if (hostWindow.document?.visibilityState === 'hidden') return;
    if (connection.state === 'reconnecting' && reconnectTimer !== undefined) {
      reconnectNow();
    }
  }
  hostWindow.addEventListener?.('hashchange', onHashChange);
  hostWindow.addEventListener?.('online', onResumeHint);
  hostWindow.document?.addEventListener?.('visibilitychange', onResumeHint);

  function sendWsRpc(method, params = {}) {
    if (closed || !socket || socket.readyState !== 1 || connection.state !== 'connected') {
      return Promise.reject(new Error('当前未连接到本地抛猫服务。'));
    }
    const id = `r-${++reqSeq}`;
    return new Promise((resolve, reject) => {
      const timer = hostWindow.setTimeout(() => {
        pendingRequests.delete(id);
        reject(new Error('本地服务响应超时，请稍后重试。'));
      }, 30000);
      pendingRequests.set(id, { resolve, reject, timer });
      try {
        socket.send(JSON.stringify({
          v: WS_PROTOCOL_VERSION,
          type: 'req',
          id,
          method,
          params: params ?? {},
        }));
      } catch (error) {
        pendingRequests.delete(id);
        hostWindow.clearTimeout?.(timer);
        reject(error);
      }
    });
  }

  async function uploadBrowserFile(file, fallbackName = 'upload.bin') {
    if (typeof rawFetch !== 'function') throw new Error('当前浏览器环境不支持文件上传。');
    const name = file?.name || fallbackName;
    const resp = await rawFetch('/api/v1/uploads', {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'X-File-Name': encodeURIComponent(name),
        'Content-Type': file?.type || 'application/octet-stream',
      },
      body: file,
    });
    if (!resp.ok) {
      const err = await resp.json().catch(() => null);
      throw new Error(err?.error?.message || '上传文件到本机暂存区失败。');
    }
    return resp.json();
  }

  function pickBrowserFiles({ accept = '', multiple = true } = {}) {
    const doc = hostWindow.document;
    if (!doc) return Promise.resolve([]);
    return new Promise((resolve) => {
      const input = doc.createElement('input');
      input.type = 'file';
      input.multiple = multiple;
      if (accept) input.accept = accept;
      input.style.position = 'fixed';
      input.style.left = '-9999px';
      let settled = false;
      const done = (files) => {
        if (settled) return;
        settled = true;
        input.remove();
        resolve(files);
      };
      input.addEventListener('change', () => done(Array.from(input.files ?? [])));
      input.addEventListener('cancel', () => done([]));
      doc.body.appendChild(input);
      input.click();
    });
  }

  function triggerBrowserDownload(url, fileName) {
    const doc = hostWindow.document;
    if (!doc) return;
    const link = doc.createElement('a');
    link.href = url;
    if (fileName) link.download = fileName;
    link.rel = 'noopener noreferrer';
    link.style.display = 'none';
    doc.body.appendChild(link);
    link.click();
    link.remove();
  }

  function closeInPageImageViewer() {
    if (!activeModalViewer) return;
    const { overlay, controller, cleanup } = activeModalViewer;
    activeModalViewer = null;
    try { controller?.close?.(); } catch { /* ignore */ }
    try { cleanup?.(); } catch { /* ignore */ }
    overlay?.remove?.();
  }

  async function measureImageBlob(blob, srcUrl) {
    if (typeof hostWindow.createImageBitmap === 'function') {
      try {
        const bmp = await hostWindow.createImageBitmap(blob);
        const dims = { width: Number(bmp.width) || 0, height: Number(bmp.height) || 0 };
        try { bmp.close?.(); } catch { /* ignore */ }
        if (dims.width > 0 && dims.height > 0) return dims;
      } catch { /* fall through to Image */ }
    }
    if (typeof hostWindow.Image === 'function') {
      try {
        return await new Promise((resolve) => {
          const img = new hostWindow.Image();
          img.onload = () => resolve({
            width: Number(img.naturalWidth) || 0,
            height: Number(img.naturalHeight) || 0,
          });
          img.onerror = () => resolve({ width: 0, height: 0 });
          img.src = srcUrl;
        });
      } catch { /* ignore */ }
    }
    return { width: 0, height: 0 };
  }

  async function convertBlobToPng(blob, srcUrl) {
    if (String(blob?.type || '').toLowerCase() === 'image/png') return blob;
    const doc = hostWindow.document;
    const canvas = doc?.createElement?.('canvas');
    if (!canvas || typeof canvas.getContext !== 'function') {
      throw new Error('当前浏览器不支持转换图片剪贴板格式。');
    }
    if (typeof hostWindow.createImageBitmap === 'function') {
      const bmp = await hostWindow.createImageBitmap(blob);
      try {
        canvas.width = bmp.width;
        canvas.height = bmp.height;
        const ctx = canvas.getContext('2d');
        ctx.drawImage(bmp, 0, 0);
      } finally {
        try { bmp.close?.(); } catch { /* ignore */ }
      }
    } else if (typeof hostWindow.Image === 'function') {
      const img = await new Promise((resolve, reject) => {
        const el = new hostWindow.Image();
        el.onload = () => resolve(el);
        el.onerror = () => reject(new Error('无法解码图片。'));
        el.src = srcUrl;
      });
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      const ctx = canvas.getContext('2d');
      ctx.drawImage(img, 0, 0);
    } else {
      throw new Error('当前浏览器不支持复制该图片格式。');
    }
    const pngBlob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
    if (!pngBlob) throw new Error('图片转换失败。');
    return pngBlob;
  }

  function openInPageImageViewer(items, initialFileId) {
    const doc = hostWindow.document;
    if (!doc) return false;
    closeInPageImageViewer();
    const list = Array.isArray(items) ? items : [];
    const matchedIndex = initialFileId
      ? list.findIndex((item) => String(item?.file_id ?? '') === String(initialFileId))
      : -1;
    pendingImageViewerSession = {
      items: list,
      current_index: matchedIndex >= 0 ? matchedIndex : 0,
    };

    const objectUrls = new Set();
    const loadedCache = new Map();

    const overlay = doc.createElement('div');
    overlay.className = 'web-image-modal-backdrop';
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-modal', 'true');
    overlay.setAttribute('aria-label', '图片预览');
    const frame = doc.createElement('div');
    frame.className = 'web-image-modal-surface';
    overlay.appendChild(frame);
    doc.body.appendChild(overlay);

    const fetchViewerBlob = async (path) => {
      const cached = loadedCache.get(path);
      if (cached) return cached;
      const fileId = extractPrefixedId(path, WEB_FILE_PREFIX);
      if (!fileId) throw new Error('无效的图片标识。');
      const url = mediaUrlForFile(fileId, false);
      const resp = await rawFetch(url, { credentials: 'same-origin' });
      if (!resp.ok) throw new Error('图片加载失败。');
      const blob = await resp.blob();
      let srcUrl = '';
      if (typeof hostWindow.URL?.createObjectURL === 'function') {
        srcUrl = hostWindow.URL.createObjectURL(blob);
        objectUrls.add(srcUrl);
      } else {
        srcUrl = await new Promise((resolve, reject) => {
          const reader = new hostWindow.FileReader();
          reader.onload = () => resolve(String(reader.result));
          reader.onerror = () => reject(new Error('无法读取图片数据。'));
          reader.readAsDataURL(blob);
        });
      }
      const entry = { blob, srcUrl, fileId };
      loadedCache.set(path, entry);
      return entry;
    };

    const modalInvoke = async (cmd, args = {}) => {
      if (cmd === 'get_image_viewer_session') return pendingImageViewerSession;
      if (cmd === 'close_image_viewer') {
        closeInPageImageViewer();
        return true;
      }
      if (cmd === 'load_viewer_image') {
        const entry = await fetchViewerBlob(args.path);
        const dims = await measureImageBlob(entry.blob, entry.srcUrl);
        const matchedItem = list.find((item) => item?.local_path === args.path);
        return {
          data_url: entry.srcUrl,
          width: dims.width,
          height: dims.height,
          byte_size: entry.blob.size,
          mime: entry.blob.type || 'image/png',
          file_name: matchedItem?.file_name || '',
        };
      }
      if (cmd === 'open_in_explorer' || cmd === 'save_image_as') {
        const fileId = extractPrefixedId(args.path, WEB_FILE_PREFIX);
        if (!fileId) throw new Error('无效的图片标识。');
        const matchedItem = list.find((item) => item?.local_path === args.path);
        const suggested = args.fileName || args.suggestedName || matchedItem?.file_name || '';
        triggerBrowserDownload(downloadUrlForFile(fileId), suggested);
        return true;
      }
      if (cmd === 'copy_image_to_clipboard') {
        const clipboard = hostWindow.navigator?.clipboard;
        const ClipboardItemCtor = hostWindow.ClipboardItem;
        if (!clipboard || typeof clipboard.write !== 'function' || typeof ClipboardItemCtor !== 'function') {
          throw new Error('当前浏览器环境不支持一键复制，请右键图片复制或点击下载。');
        }
        const pngPromise = fetchViewerBlob(args.path).then((entry) => convertBlobToPng(entry.blob, entry.srcUrl));
        let item;
        try {
          // Pass Promise directly so Safari/Chromium preserve user activation during async PNG conversion.
          item = new ClipboardItemCtor({ 'image/png': pngPromise });
        } catch {
          const pngBlob = await pngPromise;
          item = new ClipboardItemCtor({ 'image/png': pngBlob });
        }
        await clipboard.write([item]);
        return true;
      }
      return invoke(cmd, args);
    };
    const modalListen = async () => () => {};
    const controller = mountImageViewer(frame, {
      invoke: modalInvoke,
      listen: modalListen,
      window: hostWindow,
      embedded: true,
    });
    activeModalViewer = {
      overlay,
      controller,
      cleanup() {
        for (const url of objectUrls) {
          try { hostWindow.URL?.revokeObjectURL?.(url); } catch { /* ignore */ }
        }
        objectUrls.clear();
        loadedCache.clear();
      },
    };
    overlay.addEventListener('click', (event) => {
      if (event.target === overlay) closeInPageImageViewer();
    });
    return true;
  }

  async function invoke(method, args = {}) {
    switch (method) {
      case 'set_window_layout_mode':
        return args?.mode === 'compact' ? 'compact' : 'desktop';
      case 'clipboard_file_paths':
        return [];
      case 'clipboard_image_path':
        return null;
      case 'image_thumbnail': {
        const fileId = extractPrefixedId(args?.path, WEB_FILE_PREFIX);
        if (fileId) return mediaUrlForFile(fileId, true);
        const hash = extractPrefixedId(args?.path, WEB_STICKER_THUMB_PREFIX)
          || extractPrefixedId(args?.path, WEB_STICKER_ORIG_PREFIX);
        if (hash) return mediaUrlForSticker(hash, false);
        throw new Error('无效的媒体标识。');
      }
      case 'sticker_thumb': {
        const hash = args?.hashHex || args?.hash_hex || args?.hash;
        if (!hash) throw new Error('缺少表情标识。');
        return mediaUrlForSticker(hash, false);
      }
      case 'sticker_preview': {
        const hash = extractPrefixedId(args?.path, WEB_STICKER_ORIG_PREFIX)
          || extractPrefixedId(args?.path, WEB_STICKER_THUMB_PREFIX);
        if (hash) return mediaUrlForSticker(hash, true);
        throw new Error('无效的表情预览标识。');
      }
      case 'open_chat_url':
      case 'open_release_url': {
        const url = safeHttpUrl(args?.url);
        if (!url) throw new Error('仅支持打开有效的 HTTP(S) 链接。');
        hostWindow.open?.(url, '_blank', 'noopener,noreferrer');
        return true;
      }
      case 'open_in_explorer': {
        const fileId = extractPrefixedId(args?.path, WEB_FILE_PREFIX);
        if (!fileId) throw new Error('Web 模式不支持打开本机文件夹。');
        triggerBrowserDownload(downloadUrlForFile(fileId));
        return true;
      }
      case 'open_image_viewer':
        return openInPageImageViewer(args?.items ?? [], args?.initialFileId);
      case 'pick_files': {
        const files = await pickBrowserFiles({ multiple: true });
        if (!files.length) return [];
        const tokens = [];
        for (const file of files) {
          const staged = await uploadBrowserFile(file);
          tokens.push(`${WEB_UPLOAD_PREFIX}${staged.upload_id}`);
        }
        return tokens;
      }
      case 'save_pasted_image': {
        const bytes = new Uint8Array(args?.data ?? []);
        const ext = String(args?.extension || 'png').replace(/[^a-z0-9]/gi, '') || 'png';
        const blob = new Blob([bytes], { type: `image/${ext === 'jpg' ? 'jpeg' : ext}` });
        const staged = await uploadBrowserFile(blob, `pasted.${ext}`);
        return `${WEB_UPLOAD_PREFIX}${staged.upload_id}`;
      }
      case 'send_files':
      case 'send_images': {
        const uploadIds = (args?.paths ?? [])
          .map((p) => extractPrefixedId(p, WEB_UPLOAD_PREFIX))
          .filter(Boolean);
        if (!uploadIds.length) throw new Error('请先在浏览器中选择或拖入文件。');
        return sendWsRpc(method === 'send_images' ? 'send_uploaded_images' : 'send_uploaded_files', {
          peerId: args.peerId ?? args.peer_id,
          uploadIds,
        });
      }
      case 'choose_device_avatar': {
        const files = await pickBrowserFiles({
          accept: 'image/png,image/jpeg,image/gif,image/webp',
          multiple: false,
        });
        if (!files.length) return false;
        const staged = await uploadBrowserFile(files[0], 'avatar.png');
        return sendWsRpc('upload_device_avatar', { uploadId: staged.upload_id });
      }
      case 'pick_sticker_zip': {
        const files = await pickBrowserFiles({ accept: '.zip,application/zip', multiple: false });
        if (!files.length) return null;
        const staged = await uploadBrowserFile(files[0], 'stickers.zip');
        return `${WEB_UPLOAD_PREFIX}${staged.upload_id}`;
      }
      case 'import_sticker_pack': {
        const uploadId = extractPrefixedId(args?.path, WEB_UPLOAD_PREFIX);
        if (!uploadId) throw new Error('请先选择表情包 ZIP 文件。');
        return sendWsRpc('import_uploaded_sticker_pack', { uploadId });
      }
      case 'group_request': {
        const req = args?.request ? { ...args.request } : { ...args };
        if (req.action === 'share' && req.path) {
          const uploadId = extractPrefixedId(req.path, WEB_UPLOAD_PREFIX);
          if (!uploadId) throw new Error('请先选择或拖入要分享的文件。');
          delete req.path;
          req.upload_id = uploadId;
        }
        return sendWsRpc('group_request', { request: req });
      }
      default:
        return sendWsRpc(method, args);
    }
  }

  async function listen(name, handler) {
    let set = listeners.get(name);
    if (!set) {
      set = new Set();
      listeners.set(name, set);
    }
    set.add(handler);
    if (name === 'dropcat-web-connection') {
      queueMicrotask(() => {
        if (!closed && set.has(handler)) handler({ event: name, payload: connection });
      });
    }
    return () => {
      set.delete(handler);
    };
  }

  function isBrowserNotificationsEnabled() {
    try {
      return hostWindow.localStorage?.getItem(WEB_NOTIF_ENABLED_KEY) === '1';
    } catch {
      return false;
    }
  }

  function notificationPermission() {
    const Notif = hostWindow.Notification;
    if (typeof Notif !== 'function') return 'unsupported';
    return Notif.permission || 'default';
  }

  async function setBrowserNotificationsEnabled(enabled) {
    if (!enabled) {
      try { hostWindow.localStorage?.setItem(WEB_NOTIF_ENABLED_KEY, '0'); } catch { /* ignore */ }
      return { enabled: false, permission: notificationPermission() };
    }
    const Notif = hostWindow.Notification;
    if (typeof Notif !== 'function') {
      return { enabled: false, permission: 'unsupported' };
    }
    let permission = Notif.permission;
    if (permission === 'default' && typeof Notif.requestPermission === 'function') {
      permission = await Notif.requestPermission();
    }
    const ok = permission === 'granted';
    try { hostWindow.localStorage?.setItem(WEB_NOTIF_ENABLED_KEY, ok ? '1' : '0'); } catch { /* ignore */ }
    return { enabled: ok, permission };
  }

  function claimNotificationKey(key) {
    if (!key) return true;
    if (seenNotifKeys.has(key)) return false;
    seenNotifKeys.add(key);
    const storageKey = `${WEB_NOTIF_CLAIM_PREFIX}${key}`;
    try {
      const existing = hostWindow.localStorage?.getItem(storageKey);
      if (existing && existing !== tabId) return false;
      hostWindow.localStorage?.setItem(storageKey, tabId);
      // Cleanup old claim after 15s so storage stays tiny.
      hostWindow.setTimeout?.(() => {
        try {
          if (hostWindow.localStorage?.getItem(storageKey) === tabId) {
            hostWindow.localStorage.removeItem(storageKey);
          }
        } catch { /* ignore */ }
      }, 15000);
    } catch { /* ignore */ }
    try {
      tabChannel?.postMessage({ type: 'notif_claimed', key, tabId });
    } catch { /* ignore */ }
    return true;
  }

  function sendBrowserNotification({ key, title, body, peerId, onClick }) {
    if (!isBrowserNotificationsEnabled()) return false;
    const Notif = hostWindow.Notification;
    if (typeof Notif !== 'function' || Notif.permission !== 'granted') return false;
    if (!claimNotificationKey(key)) return false;
    try {
      const notif = new Notif(title, { body, icon: '/icon.png', tag: key || undefined });
      notif.onclick = () => {
        try { hostWindow.focus?.(); } catch { /* ignore */ }
        if (typeof onClick === 'function') onClick(peerId);
      };
      return true;
    } catch {
      return false;
    }
  }

  async function uploadDroppedFiles(fileList) {
    const files = Array.from(fileList ?? []).filter(Boolean);
    if (!files.length) return [];
    const tokens = [];
    for (const file of files) {
      const staged = await uploadBrowserFile(file);
      tokens.push(`${WEB_UPLOAD_PREFIX}${staged.upload_id}`);
    }
    return tokens;
  }

  function reconnectNow() {
    if (closed) return;
    reconnectAttempt = 0;
    connectWebSocket();
  }

  function close() {
    if (closed) return;
    closed = true;
    wsGeneration += 1;
    clearTimers();
    closeInPageImageViewer();
    if (socket) {
      try { socket.close(); } catch { /* ignore */ }
      socket = null;
    }
    rejectAllPending('Web 会话已关闭。');
    hostWindow.removeEventListener?.('hashchange', onHashChange);
    hostWindow.removeEventListener?.('online', onResumeHint);
    hostWindow.document?.removeEventListener?.('visibilitychange', onResumeHint);
    try { tabChannel?.close?.(); } catch { /* ignore */ }
    listeners.clear();
  }

  const ready = bootstrapAndConnect();

  return {
    mode: 'web',
    ready,
    invoke,
    listen,
    close,
    reconnectNow,
    uploadDroppedFiles,
    get capabilities() { return capabilities; },
    get connection() { return connection; },
    isBrowserNotificationsEnabled,
    notificationPermission,
    setBrowserNotificationsEnabled,
    sendBrowserNotification,
  };
}
