import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

export const IMAGE_VIEWER_MIN_ZOOM = 0.1;
export const IMAGE_VIEWER_MAX_ZOOM = 8.0;
const ZOOM_PRESETS = [0.1, 0.25, 0.33, 0.5, 0.67, 0.75, 1.0, 1.25, 1.5, 2.0, 3.0, 4.0, 6.0, 8.0];

function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
  ));
}

function formatByteCount(bytes) {
  const value = Number(bytes);
  if (!Number.isFinite(value) || value < 0) return '0 B';
  if (value < 1024) return `${Math.round(value)} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let n = value / 1024;
  let idx = 0;
  while (n >= 1024 && idx < units.length - 1) { n /= 1024; idx += 1; }
  return `${n >= 10 || n === Math.trunc(n) ? n.toFixed(0) : n.toFixed(1)} ${units[idx]}`;
}

export function normalizeRotation(degrees) {
  const d = Number(degrees) || 0;
  return ((d % 360) + 360) % 360;
}

export function orientedDimensions(width, height, rotation) {
  const norm = normalizeRotation(rotation);
  if (norm === 90 || norm === 270) {
    return { width: height, height: width };
  }
  return { width, height };
}

export function clampZoom(scale) {
  const n = Number(scale);
  if (!Number.isFinite(n)) return 1.0;
  return Math.min(Math.max(n, IMAGE_VIEWER_MIN_ZOOM), IMAGE_VIEWER_MAX_ZOOM);
}

/**
 * Computes fit-to-window zoom scale. Small images stay at 100% (1.0) instead of upscaling.
 */
export function computeFitScale(imageWidth, imageHeight, rotation, viewportWidth, viewportHeight, padding = 32) {
  const oriented = orientedDimensions(imageWidth, imageHeight, rotation);
  if (!(oriented.width > 0) || !(oriented.height > 0)) return 1.0;
  const availW = Math.max(1, viewportWidth - padding * 2);
  const availH = Math.max(1, viewportHeight - padding * 2);
  return clampZoom(Math.min(1.0, availW / oriented.width, availH / oriented.height));
}

export function stepZoom(current, zoomIn) {
  const clamped = clampZoom(current);
  const epsilon = 0.015;
  if (zoomIn) {
    const next = ZOOM_PRESETS.find((v) => v > clamped + epsilon);
    return next ?? IMAGE_VIEWER_MAX_ZOOM;
  }
  for (let i = ZOOM_PRESETS.length - 1; i >= 0; i -= 1) {
    if (ZOOM_PRESETS[i] < clamped - epsilon) return ZOOM_PRESETS[i];
  }
  return IMAGE_VIEWER_MIN_ZOOM;
}

/**
 * Keeps the image pixel under (anchorX, anchorY) relative to viewport center fixed while zooming.
 */
export function computeAnchoredPan(pan, oldScale, newScale, anchorX, anchorY) {
  if (!(oldScale > 0) || !(newScale > 0)) return { x: pan.x, y: pan.y };
  const ratio = newScale / oldScale;
  return {
    x: anchorX - (anchorX - pan.x) * ratio,
    y: anchorY - (anchorY - pan.y) * ratio,
  };
}

export function clampPan(pan, imageWidth, imageHeight, rotation, scale, viewportWidth, viewportHeight) {
  const oriented = orientedDimensions(imageWidth, imageHeight, rotation);
  if (!(oriented.width > 0) || !(oriented.height > 0) || !(scale > 0)) {
    return { x: 0, y: 0 };
  }
  const scaledW = oriented.width * scale;
  const scaledH = oriented.height * scale;
  const maxX = Math.max(0, (scaledW - viewportWidth) / 2);
  const maxY = Math.max(0, (scaledH - viewportHeight) / 2);
  const px = Number.isFinite(pan?.x) ? pan.x : 0;
  const py = Number.isFinite(pan?.y) ? pan.y : 0;
  return {
    x: Math.min(Math.max(px, -maxX), maxX) + 0,
    y: Math.min(Math.max(py, -maxY), maxY) + 0,
  };
}

/**
 * Collects viewable image items from a conversation's files in chronological order.
 */
export function collectViewableImages(files) {
  if (!Array.isArray(files)) return [];
  return files
    .filter((file) => {
      if (!file || file.kind !== 'image' || !file.local_path || file.recalled_at_ms) return false;
      if (file.status === 'failed' || file.status === 'rejected') return false;
      const outgoing = file.direction === 'outgoing';
      return outgoing || file.status === 'completed';
    })
    .map((file) => ({
      file_id: String(file.file_id),
      file_name: String(file.name || '图片'),
      local_path: String(file.local_path),
      total_bytes: Number(file.total_bytes) || 0,
      created_at_ms: Number(file.created_at_ms) || 0,
    }))
    .sort((left, right) => (left.created_at_ms - right.created_at_ms) || left.file_id.localeCompare(right.file_id));
}

const viewerIcons = {
  prev: '<path d="M15 18l-6-6 6-6"/>',
  next: '<path d="M9 18l6-6-6-6"/>',
  zoomOut: '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3M8 11h6"/>',
  zoomIn: '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3M11 8v6M8 11h6"/>',
  fit: '<path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/>',
  rotateLeft: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/>',
  rotateRight: '<path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  save: '<path d="M12 3v12m0 0l-4-4m4 4l4-4M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/>',
  folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/>',
  broken: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 15l5-5 4 4 3-3 6 6M9 9h.01"/>',
  close: '<path d="M18 6L6 18M6 6l12 12"/>',
};

const viewerIcon = (name) => `<svg class="iv-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${viewerIcons[name] || ''}</svg>`;

export function mountImageViewer(root, {
  invoke: call = invoke,
  listen: subscribe = listen,
  window: hostWindow = globalThis.window,
  embedded = false,
} = {}) {
  let closing = false;
  let loadGeneration = 0;
  let toastTimer;
  let unlistenUpdated = null;
  let resizeObserver = null;

  const assetCache = new Map();
  const maxCachedAssets = 12;
  const thumbCache = new Map();

  const state = {
    items: [],
    currentIndex: 0,
    asset: null,
    loading: false,
    error: null,
    zoom: 1.0,
    fitMode: true,
    rotation: 0,
    pan: { x: 0, y: 0 },
    toast: null,
    viewport: { width: 800, height: 560 },
  };

  let dragState = null;

  if (root.className === 'boot-screen') root.className = '';
  root.innerHTML = `<div class="image-viewer-shell" role="application" aria-label="图片浏览器">
    <header class="iv-topbar"></header>
    <div class="iv-stage-wrap">
      <div class="iv-stage" tabindex="0" aria-label="图片画布"></div>
      <div class="iv-nav-overlay"></div>
      <div class="iv-toast-host" role="status" aria-live="polite"></div>
    </div>
    <div class="iv-thumbs"></div>
    <footer class="iv-toolbar"></footer>
  </div>`;

  const topbar = root.querySelector('.iv-topbar');
  const stage = root.querySelector('.iv-stage');
  const navOverlay = root.querySelector('.iv-nav-overlay');
  const toastHost = root.querySelector('.iv-toast-host');
  const thumbsHost = root.querySelector('.iv-thumbs');
  const toolbar = root.querySelector('.iv-toolbar');

  const currentItem = () => state.items[state.currentIndex] ?? null;
  const canPrev = () => state.currentIndex > 0;
  const canNext = () => state.currentIndex + 1 < state.items.length;

  function measureViewport() {
    const rect = stage?.getBoundingClientRect?.();
    if (rect && rect.width > 0 && rect.height > 0) {
      state.viewport = { width: rect.width, height: rect.height };
    }
  }

  function showToast(text, isError = false) {
    state.toast = { text, isError };
    if (toastTimer !== undefined) hostWindow?.clearTimeout?.(toastTimer);
    toastTimer = hostWindow?.setTimeout?.(() => {
      toastTimer = undefined;
      state.toast = null;
      if (!closing) renderToast();
    }, 1800);
    if (!closing) renderToast();
  }

  function renderToast() {
    toastHost.innerHTML = state.toast
      ? `<div class="iv-toast${state.toast.isError ? ' error' : ''}">${escapeHtml(state.toast.text)}</div>`
      : '';
  }

  function cacheSet(path, payload) {
    if (assetCache.has(path)) assetCache.delete(path);
    assetCache.set(path, payload);
    while (assetCache.size > maxCachedAssets) {
      const oldest = assetCache.keys().next().value;
      assetCache.delete(oldest);
    }
  }

  function canPan() {
    if (!state.asset) return false;
    const oriented = orientedDimensions(state.asset.width, state.asset.height, state.rotation);
    return oriented.width * state.zoom > state.viewport.width + 0.5
      || oriented.height * state.zoom > state.viewport.height + 0.5;
  }

  function updateStageTransform() {
    const imgWrap = stage.querySelector('.iv-canvas-item');
    if (!imgWrap || !state.asset) return;
    if (state.asset.width > 0 && state.asset.height > 0) {
      imgWrap.style.width = `${state.asset.width}px`;
      imgWrap.style.height = `${state.asset.height}px`;
    }
    const panX = Number.isFinite(state.pan?.x) ? state.pan.x : 0;
    const panY = Number.isFinite(state.pan?.y) ? state.pan.y : 0;
    imgWrap.style.transform = `translate(-50%, -50%) translate(${panX}px, ${panY}px) scale(${state.zoom}) rotate(${state.rotation}deg)`;
    stage.dataset.pannable = canPan() ? '1' : '0';
    stage.dataset.dragging = dragState ? '1' : '0';
  }

  function renderTopbar() {
    const item = currentItem();
    const title = item?.file_name || state.asset?.file_name || '图片浏览器';
    if (!embedded && hostWindow?.document) {
      hostWindow.document.title = item ? `${title} - 图片浏览器` : '图片浏览器';
    }
    const hasDims = Boolean(state.asset && state.asset.width > 0 && state.asset.height > 0);
    const resolution = hasDims ? `${state.asset.width} × ${state.asset.height}` : '';
    const byteSize = state.asset?.byte_size ?? item?.total_bytes ?? 0;
    const sizeText = byteSize > 0 ? formatByteCount(byteSize) : '';
    const counter = state.items.length > 0 ? `${state.currentIndex + 1} / ${state.items.length}` : '';
    topbar.innerHTML = `<div class="iv-title" title="${escapeHtml(title)}">${escapeHtml(title)}</div>
      <div class="iv-meta">
        ${resolution ? `<span class="iv-meta-item">${escapeHtml(resolution)}</span>` : ''}
        ${sizeText ? `<span class="iv-meta-item">${escapeHtml(sizeText)}</span>` : ''}
        ${counter ? `<span class="iv-counter">${escapeHtml(counter)}</span>` : ''}
        ${embedded ? `<button type="button" class="iv-close-btn" data-action="close" aria-label="关闭" title="关闭 (Esc)">${viewerIcon('close')}</button>` : ''}
      </div>`;
  }

  function renderNavOverlay() {
    if (state.items.length <= 1) {
      navOverlay.innerHTML = '';
      return;
    }
    navOverlay.innerHTML = `
      <button type="button" class="iv-nav-btn iv-nav-prev" data-action="prev" aria-label="上一张" title="上一张 (←)"${canPrev() ? '' : ' disabled'}>${viewerIcon('prev')}</button>
      <button type="button" class="iv-nav-btn iv-nav-next" data-action="next" aria-label="下一张" title="下一张 (→)"${canNext() ? '' : ' disabled'}>${viewerIcon('next')}</button>`;
  }

  function renderStage() {
    if (state.error) {
      const item = currentItem();
      stage.dataset.pannable = '0';
      stage.dataset.dragging = '0';
      stage.innerHTML = `<div class="iv-empty-state" role="alert">
        ${viewerIcon('broken')}
        <div class="iv-empty-title">${escapeHtml(state.error)}</div>
        ${!embedded && item?.local_path ? `<div class="iv-empty-path" title="${escapeHtml(item.local_path)}">${escapeHtml(item.local_path)}</div>` : ''}
        ${!embedded && item?.local_path ? '<button type="button" class="iv-empty-btn" data-action="open-folder">打开所在目录</button>' : ''}
      </div>`;
      return;
    }
    if (state.loading && !state.asset) {
      stage.dataset.pannable = '0';
      stage.innerHTML = '<div class="iv-loading" role="status">正在加载图片…</div>';
      return;
    }
    if (!state.asset) {
      stage.dataset.pannable = '0';
      stage.innerHTML = '<div class="iv-empty-state"><div class="iv-empty-title">暂无可显示的图片</div></div>';
      return;
    }
    const existing = stage.querySelector('img.iv-image');
    if (existing && existing.dataset.srcPath === state.asset._path) {
      updateStageTransform();
      return;
    }
    stage.innerHTML = `<div class="iv-canvas-item"><img class="iv-image" data-src-path="${escapeHtml(state.asset._path)}" src="${escapeHtml(state.asset.data_url)}" alt="${escapeHtml(state.asset.file_name || '图片')}" draggable="false"></div>`;
    const imgEl = stage.querySelector('img.iv-image');
    if (imgEl && (!(state.asset.width > 0) || !(state.asset.height > 0))) {
      const targetPath = state.asset._path;
      const syncNaturalSize = () => {
        if (closing || !state.asset || state.asset._path !== targetPath) return;
        const nw = Number(imgEl.naturalWidth) || 0;
        const nh = Number(imgEl.naturalHeight) || 0;
        if (nw > 0 && nh > 0) {
          state.asset.width = nw;
          state.asset.height = nh;
          renderTopbar();
          if (state.fitMode) applyFitToWindow();
          else updateStageTransform();
        }
      };
      if (imgEl.complete && imgEl.naturalWidth > 0) syncNaturalSize();
      else imgEl.addEventListener?.('load', syncNaturalSize, { once: true });
    }
    updateStageTransform();
  }

  function renderToolbar() {
    const hasAsset = Boolean(state.asset);
    const hasItem = Boolean(currentItem());
    const pct = `${Math.round(state.zoom * 100)}%`;
    const navButtons = state.items.length > 1
      ? `<button type="button" class="iv-tool-btn" data-action="prev" aria-label="上一张" title="上一张 (←)"${canPrev() ? '' : ' disabled'}>${viewerIcon('prev')}</button>
         <button type="button" class="iv-tool-btn" data-action="next" aria-label="下一张" title="下一张 (→)"${canNext() ? '' : ' disabled'}>${viewerIcon('next')}</button>
         <span class="iv-divider" aria-hidden="true"></span>`
      : '';
    toolbar.innerHTML = `${navButtons}
      <button type="button" class="iv-tool-btn" data-action="zoom-out" aria-label="缩小" title="缩小 (-)"${!hasAsset || state.zoom <= IMAGE_VIEWER_MIN_ZOOM + 0.001 ? ' disabled' : ''}>${viewerIcon('zoomOut')}</button>
      <button type="button" class="iv-zoom-pill" data-action="toggle-fit" aria-label="缩放比例 ${pct}" title="切换适应窗口 / 实际大小"${hasAsset ? '' : ' disabled'}>${pct}</button>
      <button type="button" class="iv-tool-btn" data-action="zoom-in" aria-label="放大" title="放大 (+)"${!hasAsset || state.zoom >= IMAGE_VIEWER_MAX_ZOOM - 0.001 ? ' disabled' : ''}>${viewerIcon('zoomIn')}</button>
      <button type="button" class="iv-tool-btn" data-action="fit" aria-label="适应窗口" title="适应窗口 (0)"${hasAsset ? '' : ' disabled'}>${viewerIcon('fit')}</button>
      <button type="button" class="iv-tool-btn iv-tool-text" data-action="actual" aria-label="实际大小" title="实际大小 (1)"${hasAsset ? '' : ' disabled'}>1:1</button>
      <span class="iv-divider" aria-hidden="true"></span>
      <button type="button" class="iv-tool-btn" data-action="rotate-left" aria-label="逆时针旋转 90°" title="逆时针旋转 90° (L)"${hasAsset ? '' : ' disabled'}>${viewerIcon('rotateLeft')}</button>
      <button type="button" class="iv-tool-btn" data-action="rotate-right" aria-label="顺时针旋转 90°" title="顺时针旋转 90° (R)"${hasAsset ? '' : ' disabled'}>${viewerIcon('rotateRight')}</button>
      <span class="iv-divider" aria-hidden="true"></span>
      <button type="button" class="iv-tool-btn" data-action="copy" aria-label="复制图片" title="复制图片 (Ctrl+C)"${hasAsset ? '' : ' disabled'}>${viewerIcon('copy')}</button>
      <button type="button" class="iv-tool-btn" data-action="save" aria-label="${embedded ? '下载图片' : '另存为'}" title="${embedded ? '下载图片 (Ctrl+S)' : '另存为… (Ctrl+S)'}"${hasAsset ? '' : ' disabled'}>${viewerIcon('save')}</button>
      ${embedded ? '' : `<button type="button" class="iv-tool-btn" data-action="open-folder" aria-label="打开所在目录" title="打开所在目录"${hasItem ? '' : ' disabled'}>${viewerIcon('folder')}</button>`}`;
  }

  function renderThumbs() {
    if (state.items.length <= 1) {
      thumbsHost.innerHTML = '';
      thumbsHost.hidden = true;
      return;
    }
    thumbsHost.hidden = false;
    thumbsHost.innerHTML = `<div class="iv-thumb-list">${state.items.map((item, idx) => {
      const active = idx === state.currentIndex;
      const src = thumbCache.get(item.local_path) || '';
      return `<button type="button" class="iv-thumb-btn${active ? ' active' : ''}" data-action="select-thumb" data-index="${idx}" title="${escapeHtml(item.file_name)}" aria-label="第 ${idx + 1} 张：${escapeHtml(item.file_name)}" aria-current="${active ? 'true' : 'false'}">
        ${src ? `<img class="iv-thumb-img" src="${escapeHtml(src)}" alt="" draggable="false">` : `<span class="iv-thumb-placeholder" data-thumb-path="${escapeHtml(item.local_path)}"></span>`}
      </button>`;
    }).join('')}</div>`;
    hydrateThumbnails();
    const activeEl = thumbsHost.querySelector('.iv-thumb-btn.active');
    activeEl?.scrollIntoView?.({ block: 'nearest', inline: 'center', behavior: 'smooth' });
  }

  function hydrateThumbnails() {
    if (closing) return;
    thumbsHost.querySelectorAll('[data-thumb-path]').forEach((placeholder) => {
      const path = placeholder.dataset?.thumbPath;
      if (!path || thumbCache.has(path)) return;
      thumbCache.set(path, '');
      void call('image_thumbnail', { path }).then((src) => {
        if (closing || typeof src !== 'string' || !src) return;
        thumbCache.set(path, src);
        renderThumbs();
      }).catch(() => {});
    });
  }

  function renderAll() {
    if (closing) return;
    renderTopbar();
    renderStage();
    renderNavOverlay();
    renderThumbs();
    renderToolbar();
    renderToast();
  }

  function applyFitToWindow() {
    measureViewport();
    if (!state.asset) return;
    state.fitMode = true;
    state.zoom = computeFitScale(
      state.asset.width,
      state.asset.height,
      state.rotation,
      state.viewport.width,
      state.viewport.height,
    );
    state.pan = { x: 0, y: 0 };
    updateStageTransform();
    renderToolbar();
  }

  function applyActualSize() {
    measureViewport();
    if (!state.asset) return;
    state.fitMode = false;
    state.zoom = 1.0;
    state.pan = clampPan(
      { x: 0, y: 0 },
      state.asset.width,
      state.asset.height,
      state.rotation,
      1.0,
      state.viewport.width,
      state.viewport.height,
    );
    updateStageTransform();
    renderToolbar();
  }

  function applyZoom(targetScale, anchorX = 0, anchorY = 0) {
    measureViewport();
    if (!state.asset) return;
    const oldScale = state.zoom;
    const nextScale = clampZoom(targetScale);
    state.fitMode = false;
    const shifted = computeAnchoredPan(state.pan, oldScale, nextScale, anchorX, anchorY);
    state.zoom = nextScale;
    state.pan = clampPan(
      shifted,
      state.asset.width,
      state.asset.height,
      state.rotation,
      nextScale,
      state.viewport.width,
      state.viewport.height,
    );
    updateStageTransform();
    renderToolbar();
  }

  function toggleFitOrActual(anchorX = 0, anchorY = 0) {
    measureViewport();
    if (!state.asset) return;
    const fitted = computeFitScale(
      state.asset.width,
      state.asset.height,
      state.rotation,
      state.viewport.width,
      state.viewport.height,
    );
    if (state.fitMode || Math.abs(state.zoom - fitted) < 0.02) {
      const target = Math.abs(fitted - 1.0) < 0.02 ? 2.0 : 1.0;
      applyZoom(target, anchorX, anchorY);
    } else {
      applyFitToWindow();
    }
  }

  function rotateBy(delta) {
    if (!state.asset) return;
    state.rotation = normalizeRotation(state.rotation + delta);
    if (state.fitMode) {
      applyFitToWindow();
    } else {
      measureViewport();
      state.pan = clampPan(
        state.pan,
        state.asset.width,
        state.asset.height,
        state.rotation,
        state.zoom,
        state.viewport.width,
        state.viewport.height,
      );
      updateStageTransform();
    }
  }

  function preloadAdjacent() {
    for (const idx of [state.currentIndex - 1, state.currentIndex + 1]) {
      const item = state.items[idx];
      if (!item || assetCache.has(item.local_path)) continue;
      const path = item.local_path;
      void call('load_viewer_image', { path }).then((payload) => {
        if (closing || !payload?.data_url) return;
        cacheSet(path, { ...payload, _path: path });
      }).catch(() => {});
    }
  }

  async function selectIndex(index, forceReload = false) {
    if (index < 0 || index >= state.items.length) {
      state.asset = null;
      state.error = '暂无可显示的图片';
      state.loading = false;
      renderAll();
      return;
    }
    if (!forceReload && index === state.currentIndex && (state.asset || state.loading)) return;

    state.currentIndex = index;
    state.rotation = 0;
    state.pan = { x: 0, y: 0 };
    state.fitMode = true;
    state.error = null;
    dragState = null;

    const item = state.items[index];
    const path = item.local_path;
    loadGeneration += 1;
    const gen = loadGeneration;

    const cached = assetCache.get(path);
    if (cached) {
      cacheSet(path, cached);
      state.asset = cached;
      state.loading = false;
      renderAll();
      applyFitToWindow();
      preloadAdjacent();
      return;
    }

    state.asset = null;
    state.loading = true;
    renderAll();

    try {
      const payload = await call('load_viewer_image', { path });
      if (closing || gen !== loadGeneration) return;
      const enriched = { ...payload, _path: path };
      cacheSet(path, enriched);
      state.asset = enriched;
      state.loading = false;
      state.error = null;
      renderAll();
      applyFitToWindow();
      preloadAdjacent();
    } catch (error) {
      if (closing || gen !== loadGeneration) return;
      state.asset = null;
      state.loading = false;
      state.error = typeof error === 'string' && error.trim() ? error : (error?.message || '无法读取该图片文件。');
      renderAll();
    }
  }

  async function applySession(session) {
    if (!session || !Array.isArray(session.items) || !session.items.length) {
      state.items = [];
      state.currentIndex = 0;
      state.asset = null;
      state.error = '暂无可显示的图片';
      renderAll();
      return;
    }
    state.items = session.items;
    const target = Math.min(Math.max(0, Number(session.current_index) || 0), state.items.length - 1);
    await selectIndex(target, true);
  }

  async function handleCopy() {
    const item = currentItem();
    if (!item || !state.asset) return;
    try {
      await call('copy_image_to_clipboard', { path: item.local_path });
      showToast('已复制图片');
    } catch (error) {
      showToast(typeof error === 'string' && error.trim() ? error : (error?.message || '复制图片失败'), true);
    }
  }

  async function handleSaveAs() {
    const item = currentItem();
    if (!item || !state.asset) return;
    try {
      const saved = await call('save_image_as', { path: item.local_path, fileName: item.file_name });
      if (saved) showToast(embedded ? '已开始下载图片' : '已保存图片');
    } catch (error) {
      showToast(typeof error === 'string' && error.trim() ? error : (error?.message || '保存图片失败'), true);
    }
  }

  async function handleOpenFolder() {
    const item = currentItem();
    if (!item) return;
    try {
      await call('open_in_explorer', { path: item.local_path });
    } catch (error) {
      showToast(typeof error === 'string' && error.trim() ? error : '无法打开文件目录', true);
    }
  }

  function handleAction(action, target) {
    switch (action) {
      case 'prev': if (canPrev()) void selectIndex(state.currentIndex - 1); break;
      case 'next': if (canNext()) void selectIndex(state.currentIndex + 1); break;
      case 'zoom-in': applyZoom(stepZoom(state.zoom, true)); break;
      case 'zoom-out': applyZoom(stepZoom(state.zoom, false)); break;
      case 'fit': applyFitToWindow(); break;
      case 'actual': applyActualSize(); break;
      case 'toggle-fit': toggleFitOrActual(); break;
      case 'rotate-left': rotateBy(-90); break;
      case 'rotate-right': rotateBy(90); break;
      case 'copy': void handleCopy(); break;
      case 'save': void handleSaveAs(); break;
      case 'open-folder': void handleOpenFolder(); break;
      case 'close': void call('close_image_viewer'); break;
      case 'select-thumb': {
        const idx = Number(target?.dataset?.index);
        if (Number.isInteger(idx)) void selectIndex(idx);
        break;
      }
      default: break;
    }
  }

  function onClick(event) {
    if (closing) return;
    const button = event.target?.closest?.('button[data-action]');
    if (!button || button.disabled) return;
    handleAction(button.dataset.action, button);
  }

  function onWheel(event) {
    if (closing || !state.asset) return;
    event.preventDefault?.();
    measureViewport();
    const rect = stage.getBoundingClientRect?.() || { left: 0, top: 0, width: state.viewport.width, height: state.viewport.height };
    const anchorX = (Number(event.clientX) || rect.left + rect.width / 2) - (rect.left + rect.width / 2);
    const anchorY = (Number(event.clientY) || rect.top + rect.height / 2) - (rect.top + rect.height / 2);
    const delta = Number(event.deltaY) || 0;
    if (Math.abs(delta) < 0.01) return;
    const factor = delta < 0 ? 1.12 : 1 / 1.12;
    applyZoom(state.zoom * factor, anchorX, anchorY);
  }

  function onDoubleClick(event) {
    if (closing || !state.asset) return;
    measureViewport();
    const rect = stage.getBoundingClientRect?.() || { left: 0, top: 0, width: state.viewport.width, height: state.viewport.height };
    const anchorX = (Number(event.clientX) || rect.left + rect.width / 2) - (rect.left + rect.width / 2);
    const anchorY = (Number(event.clientY) || rect.top + rect.height / 2) - (rect.top + rect.height / 2);
    toggleFitOrActual(anchorX, anchorY);
  }

  function onPointerDown(event) {
    if (closing || !state.asset || event.button !== 0) return;
    measureViewport();
    if (!canPan()) return;
    dragState = {
      pointerId: event.pointerId,
      startX: Number(event.clientX) || 0,
      startY: Number(event.clientY) || 0,
      originX: state.pan.x,
      originY: state.pan.y,
    };
    stage.setPointerCapture?.(event.pointerId);
    stage.dataset.dragging = '1';
  }

  function onPointerMove(event) {
    if (!dragState || closing || !state.asset) return;
    const dx = (Number(event.clientX) || 0) - dragState.startX;
    const dy = (Number(event.clientY) || 0) - dragState.startY;
    state.pan = clampPan(
      { x: dragState.originX + dx, y: dragState.originY + dy },
      state.asset.width,
      state.asset.height,
      state.rotation,
      state.zoom,
      state.viewport.width,
      state.viewport.height,
    );
    updateStageTransform();
  }

  function onPointerUp(event) {
    if (!dragState) return;
    stage.releasePointerCapture?.(event.pointerId);
    dragState = null;
    stage.dataset.dragging = '0';
  }

  function onKeyDown(event) {
    if (closing) return;
    const key = String(event.key || '');
    const lower = key.toLowerCase();
    const mod = Boolean(event.ctrlKey || event.metaKey);

    const stop = () => {
      event.preventDefault?.();
      if (embedded) event.stopPropagation?.();
    };
    if (mod) {
      if (lower === 'c') { stop(); void handleCopy(); return; }
      if (lower === 's') { stop(); void handleSaveAs(); return; }
      if (lower === 'w') { stop(); void call('close_image_viewer'); return; }
      if (key === '+' || key === '=') { stop(); applyZoom(stepZoom(state.zoom, true)); return; }
      if (key === '-') { stop(); applyZoom(stepZoom(state.zoom, false)); return; }
      if (key === '0') { stop(); applyFitToWindow(); return; }
      if (key === '1') { stop(); applyActualSize(); return; }
      return;
    }

    switch (key) {
      case 'Escape': stop(); void call('close_image_viewer'); break;
      case 'ArrowLeft': stop(); if (canPrev()) void selectIndex(state.currentIndex - 1); break;
      case 'ArrowRight': stop(); if (canNext()) void selectIndex(state.currentIndex + 1); break;
      case '+': case '=': stop(); applyZoom(stepZoom(state.zoom, true)); break;
      case '-': case '_': stop(); applyZoom(stepZoom(state.zoom, false)); break;
      case '0': case 'f': case 'F': stop(); applyFitToWindow(); break;
      case '1': stop(); applyActualSize(); break;
      case 'l': case 'L': case '[': stop(); rotateBy(-90); break;
      case 'r': case 'R': case ']': stop(); rotateBy(90); break;
      default: break;
    }
  }

  function onResize() {
    if (closing || !state.asset) return;
    measureViewport();
    if (state.fitMode) {
      applyFitToWindow();
    } else {
      state.pan = clampPan(
        state.pan,
        state.asset.width,
        state.asset.height,
        state.rotation,
        state.zoom,
        state.viewport.width,
        state.viewport.height,
      );
      updateStageTransform();
    }
  }

  function onContextMenu(event) {
    if (!embedded) event.preventDefault?.();
  }

  function close() {
    if (closing) return;
    closing = true;
    if (toastTimer !== undefined) hostWindow?.clearTimeout?.(toastTimer);
    if (typeof unlistenUpdated === 'function') unlistenUpdated();
    resizeObserver?.disconnect?.();
    root.removeEventListener('click', onClick);
    root.removeEventListener('contextmenu', onContextMenu);
    stage.removeEventListener('wheel', onWheel);
    stage.removeEventListener('dblclick', onDoubleClick);
    stage.removeEventListener('pointerdown', onPointerDown);
    stage.removeEventListener('pointermove', onPointerMove);
    stage.removeEventListener('pointerup', onPointerUp);
    stage.removeEventListener('pointercancel', onPointerUp);
    root.ownerDocument?.removeEventListener('keydown', onKeyDown, embedded);
    hostWindow?.removeEventListener?.('resize', onResize);
  }

  root.addEventListener('click', onClick);
  root.addEventListener('contextmenu', onContextMenu);
  stage.addEventListener('wheel', onWheel, { passive: false });
  stage.addEventListener('dblclick', onDoubleClick);
  stage.addEventListener('pointerdown', onPointerDown);
  stage.addEventListener('pointermove', onPointerMove);
  stage.addEventListener('pointerup', onPointerUp);
  stage.addEventListener('pointercancel', onPointerUp);
  root.ownerDocument?.addEventListener('keydown', onKeyDown, embedded);
  if (embedded) stage.focus?.();
  hostWindow?.addEventListener?.('resize', onResize);
  hostWindow?.addEventListener?.('beforeunload', close, { once: true });

  if (typeof hostWindow?.ResizeObserver === 'function') {
    resizeObserver = new hostWindow.ResizeObserver(() => onResize());
    resizeObserver.observe(stage);
  }

  const ready = Promise.resolve()
    .then(async () => {
      try {
        unlistenUpdated = await subscribe('dropcat-image-viewer-updated', (event) => {
          if (!closing && event?.payload) void applySession(event.payload);
        });
      } catch { /* ignore in test doubles without listen */ }
      if (closing) return;
      const session = await call('get_image_viewer_session');
      if (!closing) await applySession(session);
    });

  return { ready, close, state };
}
