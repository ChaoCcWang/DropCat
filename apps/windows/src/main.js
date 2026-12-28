import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { isPermissionGranted, requestPermission, sendNotification } from '@tauri-apps/plugin-notification';
import { collectViewableImages, mountImageViewer } from './image-viewer.js';

const htmlEntities = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (character) => htmlEntities[character]);
}
const e = escapeHtml;

export function formatDeviceTitle(device) {
  const note = device.note?.trim();
  return note ? `${note} (${device.name})` : device.name;
}

export function formatWebTabTitle(totalUnread) {
  const count = Number(totalUnread);
  if (!Number.isFinite(count) || count <= 0) return '抛猫';
  return count > 99 ? '(99+) 抛猫' : `(${Math.floor(count)}) 抛猫`;
}

const isWebDisconnected = (state) => Boolean(state.webMode && state.webConnection?.state !== 'connected');

function renderWebConnectionPill(connection) {
  if (!connection) return '';
  const map = {
    connecting: { cls: 'connecting', text: '正在连接本地服务…' },
    connected: { cls: 'connected', text: '本地服务已连接' },
    reconnecting: { cls: 'reconnecting', text: connection.retryInSeconds > 0 ? `本地服务重连中 (${connection.retryInSeconds}s)` : '本地服务重连中…' },
    unavailable: { cls: 'unavailable', text: '本地服务不可用' },
  };
  const info = map[connection.state] ?? map.connecting;
  return `<span class="web-conn-pill ${info.cls}" role="status" aria-live="polite" title="浏览器与本机抛猫进程的连接状态（独立于对端设备在线状态）"><span class="web-conn-dot" aria-hidden="true"></span><span>${e(info.text)}</span></span>`;
}

function renderWebConnectionBanner(state) {
  if (!isWebDisconnected(state)) return '';
  const conn = state.webConnection;
  const unavailable = conn?.state === 'unavailable';
  const detail = conn?.detail || (unavailable
    ? '本地抛猫服务不可用或会话已失效，请从客户端或 CLI 重新打开。'
    : '与本地抛猫服务的连接已断开，已保留当前聊天记录与草稿，发送与配对等写操作已暂时禁用。');
  return `<div class="web-conn-banner ${unavailable ? 'unavailable' : 'reconnecting'}" role="alert">
    <div class="web-conn-banner-text"><strong>${e(unavailable ? '本地服务不可用' : '正在重连本地服务')}</strong><span>${e(detail)}</span></div>
    ${unavailable ? '' : button('立即重连', 'web-reconnect', { css: small })}
  </div>`;
}

const byteUnits = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'];
const byteFormatter = new Intl.NumberFormat('zh-CN', { maximumFractionDigits: 1 });
export function formatBytes(bytes) {
  let size = Number(bytes);
  if (!Number.isFinite(size) || size < 0) size = 0;
  let unit = 0;
  while (size >= 1000 && unit < byteUnits.length - 1) {
    size /= 1000;
    unit += 1;
  }
  return `${byteFormatter.format(size)} ${byteUnits[unit]}`;
}

const isFileTransferring = (file) => file.status === 'accepted' || file.status === 'transferring';

export function updateFileTransferRates(previous, files, now) {
  const rates = new Map();
  for (const file of files) {
    if (file.recalled_at_ms || !isFileTransferring(file)) continue;
    const bytes = Math.min(Number(file.transferred_bytes), Number(file.total_bytes));
    if (!Number.isFinite(bytes) || bytes < 0) continue;
    const prior = previous.get(file.file_id);
    const sample = prior && bytes >= prior.lastBytes && now >= prior.at
      ? { ...prior } : { bytes, at: now, lastBytes: bytes, lastAdvance: now, bytesPerSecond: null };
    if (bytes > sample.lastBytes) {
      sample.lastBytes = bytes;
      sample.lastAdvance = now;
    } else if (now - sample.lastAdvance >= 2000) {
      sample.bytesPerSecond = 0;
      sample.bytes = bytes;
      sample.at = now;
    }
    const elapsed = now - sample.at;
    if (elapsed >= 500 && bytes > sample.bytes) {
      sample.bytesPerSecond = Math.floor((bytes - sample.bytes) * 1000 / elapsed);
      sample.bytes = bytes;
      sample.at = now;
    }
    rates.set(file.file_id, sample);
  }
  return rates;
}

export function mergeChatTimeline(messages, files) {
  return [
    ...messages.map((data) => ({ type: 'message', key: `msg:${data.sender_id}:${data.message_id}`, data })),
    ...files.map((data) => ({ type: 'file', key: `file:${data.file_id}`, data })),
  ].sort(compareTimelineItems);
}

const timelineKindRank = (item) => item.type === 'file' ? 0 : 1;
const timelineRawId = (item) => item.type === 'message' ? item.data.message_id : item.data.file_id;

export function compareTimelineItems(left, right) {
  const created = Number(left.data.created_at_ms) - Number(right.data.created_at_ms);
  if (created !== 0) return created;
  const kind = timelineKindRank(left) - timelineKindRank(right);
  if (kind !== 0) return kind;
  const leftId = timelineRawId(left);
  const rightId = timelineRawId(right);
  return leftId < rightId ? -1 : leftId > rightId ? 1 : 0;
}

export function timelineItemKey(item) {
  return item.type === 'message'
    ? `msg:${item.data.sender_id}:${item.data.message_id}`
    : `file:${item.data.file_id}`;
}

export function timelineItemCursor(item) {
  return item.type === 'message'
    ? { created_at_ms: Number(item.data.created_at_ms), kind: 'message', id: item.data.message_id }
    : { created_at_ms: Number(item.data.created_at_ms), kind: 'file', id: item.data.file_id };
}

export function applyTimelineItems(chat, items, replace = false) {
  const merged = new Map();
  for (const item of [...(replace ? [] : (chat.timeline ?? [])), ...items]) merged.set(timelineItemKey(item), item);
  chat.timeline = [...merged.values()].sort(compareTimelineItems);
  chat.messages = chat.timeline.filter((item) => item.type === 'message').map((item) => item.data);
  chat.files = chat.timeline.filter((item) => item.type === 'file').map((item) => item.data);
}

export const GITHUB_LATEST_RELEASE_URL = 'https://api.github.com/repos/ChaoCcWang/DropCat/releases/latest';
export const GITHUB_RELEASES_PAGE_URL = 'https://github.com/ChaoCcWang/DropCat/releases';
// 以下两个地址走 GitHub 网页/CDN，不消耗 api.github.com 的未认证配额（60 次/小时/IP）。
export const GITHUB_LATEST_MANIFEST_URL = 'https://github.com/ChaoCcWang/DropCat/releases/latest/download/latest.json';
export const GITHUB_LATEST_RELEASE_PAGE_URL = 'https://github.com/ChaoCcWang/DropCat/releases/latest';
export const GITHUB_EXPANDED_ASSETS_URL = 'https://github.com/ChaoCcWang/DropCat/releases/expanded_assets/';

export function parseSemver(raw) {
  const cleaned = String(raw ?? '').trim().replace(/^[vV]/, '');
  if (!cleaned) return null;
  const [withoutBuild] = cleaned.split('+', 1);
  const dashIndex = withoutBuild.indexOf('-');
  const corePart = dashIndex >= 0 ? withoutBuild.slice(0, dashIndex) : withoutBuild;
  const prePart = dashIndex >= 0 ? withoutBuild.slice(dashIndex + 1) : '';
  const parts = corePart.split('.');
  if (parts.length < 2 || parts.length > 3) return null;
  if (!parts.every((p) => /^\d+$/.test(p))) return null;
  const major = Number(parts[0]);
  const minor = Number(parts[1]);
  const patch = parts.length === 3 ? Number(parts[2]) : 0;
  let prerelease = [];
  if (dashIndex >= 0) {
    if (!prePart) return null;
    prerelease = prePart.split('.');
    if (prerelease.some((id) => !id)) return null;
  }
  const normalized = `${major}.${minor}.${patch}${prerelease.length ? `-${prerelease.join('.')}` : ''}`;
  return { major, minor, patch, prerelease, normalized };
}

export function compareSemver(left, right) {
  const a = typeof left === 'string' ? parseSemver(left) : left;
  const b = typeof right === 'string' ? parseSemver(right) : right;
  if (!a || !b) return null;
  for (const key of ['major', 'minor', 'patch']) {
    if (a[key] !== b[key]) return a[key] < b[key] ? -1 : 1;
  }
  if (!a.prerelease.length && !b.prerelease.length) return 0;
  if (!a.prerelease.length) return 1;
  if (!b.prerelease.length) return -1;
  const len = Math.min(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < len; i += 1) {
    const la = a.prerelease[i];
    const rb = b.prerelease[i];
    if (la === rb) continue;
    const aNum = /^\d+$/.test(la);
    const bNum = /^\d+$/.test(rb);
    if (aNum && bNum) return Number(la) < Number(rb) ? -1 : 1;
    if (aNum) return -1;
    if (bNum) return 1;
    return la < rb ? -1 : 1;
  }
  return a.prerelease.length === b.prerelease.length ? 0 : (a.prerelease.length < b.prerelease.length ? -1 : 1);
}

export function isAllowedGitHubUrl(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl ?? '').trim());
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    if (host === 'github.com') {
      return parsed.pathname.toLowerCase().startsWith('/chaoccwang/dropcat/');
    }
    return host === 'objects.githubusercontent.com' || host.endsWith('.githubusercontent.com');
  } catch {
    return false;
  }
}

function selectWindowsAssetUrl(assets) {
  if (!Array.isArray(assets)) return null;
  let best = null;
  for (const asset of assets) {
    const name = String(asset?.name ?? '');
    const url = String(asset?.browser_download_url ?? '');
    if (!name || !isAllowedGitHubUrl(url)) continue;
    const lower = name.toLowerCase();
    if (!(/\.(exe|msi|zip)$/.test(lower))) continue;
    if (lower.includes('macos') || lower.includes('darwin') || lower.includes('linux')) continue;
    let score = lower.endsWith('.exe') ? 25 : lower.endsWith('.msi') ? 20 : 10;
    if (lower.includes('windows') || lower.includes('win64') || lower.includes('x64') || lower.includes('setup')) score += 10;
    if (!best || score > best.score) best = { score, url };
  }
  return best?.url ?? null;
}

export function parseGitHubRelease(payload, currentVersion) {
  if (!payload || typeof payload !== 'object') {
    return { status: 'error', message: '无法解析 GitHub Release 响应数据' };
  }
  const current = parseSemver(currentVersion);
  if (!current) {
    return { status: 'error', message: `本机版本号格式无效（${currentVersion}）` };
  }
  if (payload.draft || payload.prerelease) {
    return { status: 'none', currentVersion: current.normalized };
  }
  const latest = parseSemver(payload.tag_name);
  if (!latest) {
    return { status: 'error', message: `远端版本号格式不受支持（${payload.tag_name ?? ''}）` };
  }
  if (!isAllowedGitHubUrl(payload.html_url)) {
    return { status: 'error', message: '远端发布链接校验未通过' };
  }
  if (compareSemver(latest, current) <= 0) {
    return { status: 'up-to-date', currentVersion: current.normalized };
  }
  const downloadUrl = selectWindowsAssetUrl(payload.assets);
  return {
    status: 'available',
    currentVersion: current.normalized,
    release: {
      tagName: String(payload.tag_name),
      version: latest.normalized,
      title: String(payload.name ?? '').trim() || String(payload.tag_name),
      notes: String(payload.body ?? '').trim(),
      releasePageUrl: String(payload.html_url),
      downloadUrl,
    },
  };
}

export function extractReleaseTagFromUrl(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl ?? '').trim());
    if (parsed.protocol !== 'https:' || parsed.hostname.toLowerCase() !== 'github.com') return null;
    const prefix = '/chaoccwang/dropcat/releases/tag/';
    if (!parsed.pathname.toLowerCase().startsWith(prefix)) return null;
    const tag = decodeURIComponent(parsed.pathname.slice(prefix.length)).replace(/^\/+|\/+$/g, '');
    return tag || null;
  } catch {
    return null;
  }
}

export function parseReleaseAssetsHtml(html) {
  const pattern = /\/ChaoCcWang\/DropCat\/releases\/download\/[^"'<>\s]+/gi;
  const seen = new Set();
  const assets = [];
  for (const match of String(html ?? '').matchAll(pattern)) {
    const path = match[0];
    if (seen.has(path)) continue;
    seen.add(path);
    const downloadUrl = `https://github.com${path}`;
    if (!isAllowedGitHubUrl(downloadUrl)) continue;
    let name = '';
    try {
      name = decodeURIComponent(new URL(downloadUrl).pathname.split('/').pop() ?? '');
    } catch {
      name = '';
    }
    if (name) assets.push({ name, browser_download_url: downloadUrl });
  }
  return assets;
}

// 整次更新检查的总时间预算，避免多条回退链路叠加导致“检查中”等待过久。
const UPDATE_CHECK_BUDGET_MS = 20000;

function remainingCheckBudget(deadline) {
  return Math.max(1000, deadline - Date.now());
}

function createInvokeFetcher(call) {
  return async (url, options = {}) => {
    const headers = options.headers ?? {};
    const accept = headers.Accept ?? headers.accept ?? null;
    const apiVersion = headers['X-GitHub-Api-Version'] ?? headers['x-github-api-version'] ?? null;
    const result = await call('fetch_update_resource', {
      url,
      accept,
      timeoutMs: options.timeoutMs ?? null,
      apiVersion,
    });
    const body = String(result?.body ?? '');
    return {
      status: Number(result?.status ?? 0),
      url: String(result?.url ?? url),
      rateLimitReset: result?.rate_limit_reset ?? null,
      text: async () => body,
      json: async () => JSON.parse(body),
    };
  };
}

async function fetchWindowsAssetUrl(fetcher, tagName, deadline) {
  try {
    const response = await fetcher(`${GITHUB_EXPANDED_ASSETS_URL}${encodeURIComponent(tagName)}`, {
      method: 'GET',
      headers: { Accept: 'text/html' },
      timeoutMs: remainingCheckBudget(deadline),
    });
    if (response?.status !== 200 || typeof response.text !== 'function') return null;
    return selectWindowsAssetUrl(parseReleaseAssetsHtml(await response.text()));
  } catch {
    return null;
  }
}

function rateLimitMessage(response) {
  const reset = Number(response?.rateLimitReset);
  if (Number.isFinite(reset) && reset > 0) {
    const minutes = Math.max(1, Math.ceil((reset * 1000 - Date.now()) / 60000));
    return `GitHub API 请求受限（当前出口 IP 配额已用完），约 ${minutes} 分钟后可重试；也可直接打开发布页手动下载。`;
  }
  return 'GitHub API 请求受限，请稍后再试或直接打开发布页。';
}

// 更新检查优先走不占 API 配额的路径：
// 1. Release 附件 latest.json（GitHub CDN）；
// 2. github.com/.../releases/latest 的 302 跳转读取 tag；
// 3. 最后才回退到 api.github.com。
async function fetchLatestRelease(fetcher, currentVersion) {
  const current = parseSemver(currentVersion);
  if (!current) {
    return { status: 'error', message: `本机版本号格式无效（${currentVersion}）` };
  }
  const deadline = Date.now() + UPDATE_CHECK_BUDGET_MS;
  const request = (url, headers) => fetcher(url, {
    method: 'GET',
    headers,
    timeoutMs: remainingCheckBudget(deadline),
  });

  try {
    const response = await request(GITHUB_LATEST_MANIFEST_URL, { Accept: 'application/json' });
    if (response?.status === 200) {
      const parsed = parseGitHubRelease(await response.json(), currentVersion);
      if (parsed.status !== 'error') {
        if (parsed.status === 'available' && parsed.release && !parsed.release.downloadUrl) {
          // latest.json 由 macOS 流程生成，可能没有 Windows 资产，按 tag 从网页补齐。
          parsed.release.downloadUrl = await fetchWindowsAssetUrl(fetcher, parsed.release.tagName, deadline);
        }
        return parsed;
      }
    }
  } catch {
    // 继续尝试网页重定向路径。
  }

  try {
    const response = await request(GITHUB_LATEST_RELEASE_PAGE_URL, { Accept: 'text/html' });
    const tag = extractReleaseTagFromUrl(response?.url);
    if (tag) {
      const latest = parseSemver(tag);
      if (!latest) {
        return { status: 'error', message: `远端版本号格式不受支持（${tag}）` };
      }
      if (compareSemver(latest, current) <= 0) {
        return { status: 'up-to-date', currentVersion: current.normalized };
      }
      return {
        status: 'available',
        currentVersion: current.normalized,
        release: {
          tagName: tag,
          version: latest.normalized,
          title: `抛猫 ${tag}`,
          notes: '',
          releasePageUrl: String(response.url),
          downloadUrl: await fetchWindowsAssetUrl(fetcher, tag, deadline),
        },
      };
    }
    if (response?.status === 404) {
      return { status: 'none', currentVersion: current.normalized };
    }
  } catch {
    // 继续尝试 API 兜底。
  }

  try {
    const response = await request(GITHUB_LATEST_RELEASE_URL, {
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
    });
    if (response?.status === 200) {
      return parseGitHubRelease(await response.json(), currentVersion);
    }
    if (response?.status === 404) {
      return { status: 'none', currentVersion: current.normalized };
    }
    if (response?.status === 403 || response?.status === 429) {
      return { status: 'error', message: rateLimitMessage(response) };
    }
    return { status: 'error', message: `检查更新失败（HTTP ${response?.status ?? '未知'}）。` };
  } catch {
    return { status: 'error', message: '无法连接 GitHub，请检查网络后重试。' };
  }
}

export function validateManualEndpoint(hostValue, portValue) {
  const rawHost = String(hostValue ?? '').trim();
  let host = rawHost;
  let validHost = /^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/.test(host)
    && host.split('.').every((part) => Number(part) <= 255);
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (host.includes(':') && /^[0-9a-f:.]+$/i.test(host)) {
    try {
      // Use the platform IPv6 parser without accepting DNS, URL paths or ports.
      new URL(`http://[${host}]/`);
      validHost = true;
    } catch { /* invalid IPv6 literal */ }
  }
  if (!validHost) return { error: '请输入有效的对端 IPv4 或 IPv6 地址。' };
  const portText = String(portValue ?? '').trim();
  const port = Number(portText);
  if (!/^[0-9]{1,5}$/.test(portText) || port < 1 || port > 65535) {
    return { error: '端口必须是 1–65535 之间的整数。' };
  }
  return { host, port };
}

const iconPaths = {
  back: '<path d="m14 5-7 7 7 7"/>',
  forward: '<path d="m9 5 7 7-7 7"/>',
  settings: '<path d="M10 3h4l.5 2.5 2 .9 2.2-1.2 2.1 2.1-1.2 2.2.9 2 2.5.5v3l-2.5.5-.9 2 1.2 2.2-2.1 2.1-2.2-1.2-2 .9-.5 2.5h-4l-.5-2.5-2-.9-2.2 1.2-2.1-2.1 1.2-2.2-.9-2L1 15v-3l2.5-.5.9-2-1.2-2.2 2.1-2.1 2.2 1.2 2-.9Z" transform="translate(1 0) scale(.92)"/><circle cx="12" cy="12.4" r="3"/>',
  pencil: '<path d="m4 16-1 5 5-1L21 7l-4-4L4 16zm10-10 4 4"/>',
  check: '<path d="m5 12 5 5L20 6"/>',
  more: '<circle cx="5" cy="12" r="1.4"/><circle cx="12" cy="12" r="1.4"/><circle cx="19" cy="12" r="1.4"/>',
  refresh: '<path d="M20 4v6h-6M20 10a8 8 0 1 0 0 5"/>',
  close: '<circle cx="12" cy="12" r="9"/><path d="m9 9 6 6m0-6-6 6"/>',
  lock: '<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 4v3"/>',
  incoming: '<path d="M13 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9Zm0 0v6h7m-8 2v6m-3-3 3 3 3-3"/>',
  outgoing: '<path d="M13 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9Zm0 0v6h7m-8 8v-6m-3 3 3-3 3 3"/>',
  folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/>',
  download: '<path d="M12 3v12m0 0 4-4m-4 4-4-4M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/>',
  clip: '<path d="m8 12 6-6a3 3 0 0 1 4 4l-8 8a4 4 0 0 1-6-6l8-8m-5 9 6-6"/>',
  image: '<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="m21 15-5-5L5 21"/>',
  radio: '<circle cx="12" cy="12" r="2"/><path d="M8 8a6 6 0 0 0 0 8m8-8a6 6 0 0 1 0 8M5 5a10 10 0 0 0 0 14M19 5a10 10 0 0 1 0 14"/>',
  trash: '<path d="M4 7h16M10 7V5a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1v2M6 7l1 13h10l1-13M10 11v5m4-5v5"/>',
  markdown: '<path d="M6 2h8l6 6v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2Zm8 0v6h6M8 18v-7l4 4 4-4v7"/>',
  sendUp: '<path d="M12 20V4m-7 7 7-7 7 7"/>',
  sticker: '<circle cx="12" cy="12" r="9"/><path d="M8.5 14.5c.9 1.2 2.1 1.8 3.5 1.8s2.6-.6 3.5-1.8M9 9.5h.01M15 9.5h.01"/>',
  heart: '<path d="M12 20s-7-4.4-7-10a4 4 0 0 1 7-2.6A4 4 0 0 1 19 10c0 5.6-7 10-7 10Z"/>',
  plus: '<circle cx="12" cy="12" r="9"/><path d="M12 8v8m-4-4h8"/>',
  link: '<path d="M10 13a4 4 0 0 0 6 0l4-4a4 4 0 0 0-6-6l-2 2m2 6a4 4 0 0 0-6 0l-4 4a4 4 0 0 0 6 6l2-2"/>',
  layoutDesktop: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9.5 4v16"/>',
  layoutCompact: '<rect x="5" y="4" width="14" height="16" rx="2"/>',
  pin: '<path d="M14.5 4.5 19.5 9.5l-2 2-1.5-.5L12.5 14.5l.5 2-1.5 1.5L8 14.5 4.5 18l3.5-3.5L4.5 11 6 9.5l2 .5L11.5 6.5 11 5l2-2Z"/>',
  wifi: '<path d="M2.5 9a13.5 13.5 0 0 1 19 0M5.8 12.6a8.8 8.8 0 0 1 12.4 0M9.2 16.2a4.2 4.2 0 0 1 5.6 0"/><circle cx="12" cy="19.3" r="1.35" fill="currentColor" stroke="none"/>',
  wifiOff: '<path d="M3 3 21 21M2.5 9a13.5 13.5 0 0 1 6.7-3.4M14.3 5.4a13.5 13.5 0 0 1 7.2 3.6M5.8 12.6a8.8 8.8 0 0 1 6.4-2.6M16.2 11.2a8.8 8.8 0 0 1 2 1.4M9.2 16.2a4.2 4.2 0 0 1 5.6 0"/><circle cx="12" cy="19.3" r="1.35" fill="currentColor" stroke="none"/>',
  globe: '<circle cx="12" cy="12" r="9.5"/><path d="M2.5 12h19M12 2.5a13.5 13.5 0 0 1 0 19M12 2.5a13.5 13.5 0 0 0 0 19"/>',
  cloud: '<path d="M6.5 18.5h11a4.5 4.5 0 0 0 .9-8.9A6 6 0 0 0 6.3 8.1 4.2 4.2 0 0 0 6.5 18.5Z"/>',
  deviceRelay: '<circle cx="5.5" cy="18" r="2.2"/><circle cx="18.5" cy="18" r="2.2"/><circle cx="12" cy="5.5" r="2.2"/><path d="M7 16 10.6 7.6M17 16 13.4 7.6M7.7 18h8.6"/>',
  alert: '<path d="M12 3.5 2.5 19.5h19L12 3.5Zm0 6v4.5m0 3.2h.01"/>',
  chatEmpty: '<path d="M5 6h14a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H9l-4 3v-3H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2Z"/>',
  crown: '<path d="M3 6l4.5 4L12 4l4.5 6L21 6l-2.5 11h-13ZM6 21h12"/>',
  groupNew: '<circle cx="9.5" cy="8" r="3.5"/><path d="M3 19a6.5 6.5 0 0 1 13 0M18.5 8v6m-3-3h6"/>',
  externalLink: '<path d="M14 5h5v5M10 14 19 5M19 13v5a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1h5"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  sliders: '<path d="M4 7h16M4 12h16M4 17h16"/><circle cx="9" cy="7" r="2" fill="currentColor"/><circle cx="15" cy="12" r="2" fill="currentColor"/><circle cx="11" cy="17" r="2" fill="currentColor"/>',
  chevronDown: '<path d="m5 9 7 7 7-7"/>',
};

const icon = (name) => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${iconPaths[name]}</svg>`;
const disabled = (condition) => condition ? ' disabled' : '';
const dataAction = (action, id) => `data-action="${e(action)}"${id == null ? '' : ` data-id="${e(id)}"`}`;
const button = (label, action, { id, css = '', blocked = false, glyph } = {}) => `<button type="button" class="${css === 'link' ? 'btn-link' : `btn ${e(css)}`}" ${dataAction(action, id)}${disabled(blocked)}>${glyph ? icon(glyph) : ''}${e(label)}</button>`;
const iconButton = (label, glyph, action, { id, css = '', blocked = false } = {}) => `<button type="button" class="icon-btn ${e(css)}" ${dataAction(action, id)} title="${e(label)}" aria-label="${e(label)}"${disabled(blocked)}>${icon(glyph)}</button>`;
const submitIcon = (label, blocked = false) => `<button type="submit" class="icon-btn" title="${e(label)}" aria-label="${e(label)}"${disabled(blocked)}>${icon('check')}</button>`;
const submit = (label, blocked = false, id = '') => `<button type="submit" class="btn btn-primary"${id ? ` id="${e(id)}"` : ''}${disabled(blocked)}>${e(label)}</button>`;
const pill = (label, tone = 'neutral') => `<span class="pill pill-${e(tone)}">${e(label)}</span>`;
const notice = (message) => {
  if (!message) return '';
  const extraClass = message.error ? ' error' : message.tone === 'success' ? ' success' : message.tone === 'warning' ? ' warning' : '';
  return `<div class="notice-banner${extraClass}" role="${message.error ? 'alert' : 'status'}">${e(message.text)}</div>`;
};
const primary = 'btn-primary';
const small = 'btn-sm';
const danger = 'btn-danger';
const cancellation = (action) => button('取消', action, { css: small });
const backButton = () => iconButton('返回设备列表', 'back', 'devices');
const timerText = (seconds) => `${String(Math.floor(seconds / 60)).padStart(2, '0')}:${String(seconds % 60).padStart(2, '0')}`;
const dateFormatter = new Intl.DateTimeFormat('zh-CN', { hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' });
function formatTime(ms) {
  const date = new Date(Number(ms));
  return Number.isFinite(date.getTime()) ? dateFormatter.format(date) : '—';
}

function formatSessionShortTime(ms, now = new Date()) {
  const date = new Date(Number(ms));
  if (!Number.isFinite(date.getTime()) || Number(ms) <= 0) return '';
  if (date.getFullYear() === now.getFullYear() && date.getMonth() === now.getMonth() && date.getDate() === now.getDate()) {
    return `${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
  }
  return `${date.getMonth() + 1}/${date.getDate()}`;
}

const pad2 = (n) => String(n).padStart(2, '0');
export function formatMessageTime(ms, now = new Date()) {
  const date = new Date(Number(ms));
  if (!Number.isFinite(date.getTime())) return '—';
  const time = `${pad2(date.getHours())}:${pad2(date.getMinutes())}:${pad2(date.getSeconds())}`;
  const isToday = date.getFullYear() === now.getFullYear()
    && date.getMonth() === now.getMonth()
    && date.getDate() === now.getDate();
  if (isToday) return time;
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${time}`;
}

const messageLabels = new Map([
  ['pending', '发送中…'], ['acknowledged', '已送达'], ['failed', '发送失败'], ['unknown', '结果未知'], ['received', '已接收'],
]);
const retryMessageStatus = (status) => status === 'failed' || status === 'unknown';
const isOutgoing = (item) => item.direction === 'outgoing';
const isReadableIncoming = ({ type, data }) => data.direction === 'incoming' && !data.recalled_at_ms
  && (type === 'message' || data.status === 'completed');
const canOpenFile = (file) => file.local_path && (isOutgoing(file) || file.status === 'completed');
const canResendFile = (file) => file.local_path && isOutgoing(file) && (file.status === 'failed' || file.status === 'rejected');

const bubbleMenuButton = (id, kind) => `<button type="button" class="bubble-menu-btn" data-action="bubble-menu" data-id="${e(id)}" data-kind="${kind}" aria-label="消息菜单" title="更多">${icon('more')}</button>`;
const bubbleLoadingSlot = '<span class="bubble-loading" role="status" aria-label="发送中" title="发送中"><span class="bubble-spinner"></span></span>';

const deliveredDotMarkup = '<span class="status-dot" role="img" aria-label="已送达" title="已送达"></span>';
const readDotsMarkup = '<span class="status-dots" role="img" aria-label="已读" title="已读"><i></i><i></i></span>';

function timelineHeader(createdAtMs, outgoing, peerName) {
  const time = `<span class="timeline-time"><time>${e(formatMessageTime(createdAtMs))}</time></span>`;
  if (outgoing) return `<div class="timeline-head outgoing-head">${time}</div>`;
  return `<div class="timeline-head incoming-head"><span class="timeline-sender">${e(peerName || '对方')}</span>${time}</div>`;
}

function outgoingStatusMeta(msg, online, busy) {
  if (!isOutgoing(msg)) return '';
  if (msg.status === 'pending') return '';
  if (msg.status === 'acknowledged') {
    return `<div class="timeline-meta">${msg.read_at_ms ? readDotsMarkup : deliveredDotMarkup}</div>`;
  }
  return `<div class="timeline-meta"><span class="meta-warn">${e(messageLabels.get(msg.status) ?? '状态未知')}</span>${online && retryMessageStatus(msg.status) ? button('重试', 'retry-message', { id: msg.message_id, css: 'link', blocked: busy }) : ''}</div>`;
}
const messageKey = (message) => JSON.stringify([message.sender_id, message.message_id]);
const canPreviewMarkdown = (message) => message.format === 'markdown'
  && Array.isArray(message.markdown) && message.markdown.length > 0;

function chatWebUrl(value) {
  if (typeof value !== 'string' || value.length > 2048
    || !/^https?:\/\/[^/]/i.test(value) || /[\s\p{Cc}\\]/u.test(value)) return null;
  try {
    const url = new URL(value);
    return url.hostname && !url.username && !url.password && url.href.length <= 2048 ? url.href : null;
  } catch { return null; }
}

function renderMarkdown(nodes) {
  const children = (items) => (items ?? []).map(node).join('');
  const alignClass = (align) => (align === 'left' || align === 'center' || align === 'right' ? ` class="md-align-${align}"` : '');
  function node(item) {
    switch (item.kind) {
      case 'text': return e(item.text);
      case 'code': return `<code>${e(item.text)}</code>`;
      case 'break': return '<br>';
      case 'group': return children(item.children);
      case 'paragraph': return `<p>${children(item.children)}</p>`;
      case 'heading': {
        const level = Number.isInteger(item.level) && item.level >= 1 && item.level <= 6 ? item.level : 1;
        return `<h${level}>${children(item.children)}</h${level}>`;
      }
      case 'quote': return `<blockquote>${children(item.children)}</blockquote>`;
      case 'code_block': return `<pre><code>${children(item.children)}</code></pre>`;
      case 'list': return Number.isSafeInteger(item.start) && item.start >= 0
        ? `<ol start="${item.start}">${children(item.children)}</ol>` : `<ul>${children(item.children)}</ul>`;
      case 'item': {
        if (typeof item.checked === 'boolean') {
          const box = `<input type="checkbox" class="markdown-task-box" disabled${item.checked ? ' checked' : ''}>`;
          return `<li class="markdown-task-item">${box}<div class="markdown-task-body">${children(item.children)}</div></li>`;
        }
        return `<li>${children(item.children)}</li>`;
      }
      case 'table': {
        const alignments = Array.isArray(item.alignments) ? item.alignments : [];
        const rows = Array.isArray(item.children) ? item.children : [];
        const colCount = Math.max(alignments.length, ...rows.map((row) => (row?.children?.length ?? 0)));
        if (!rows.length || !colCount) return '';
        const renderCells = (cells, tag) => {
          let html = '';
          for (let col = 0; col < colCount; col += 1) {
            const cell = cells?.[col];
            if (cell && cell.kind !== 'table_cell') throw new Error('Unsupported Markdown node');
            html += `<${tag}${alignClass(alignments[col])}>${cell ? children(cell.children) : ''}</${tag}>`;
          }
          return html;
        };
        let head = '';
        let body = '';
        for (const row of rows) {
          if (row?.kind === 'table_head') {
            head += `<tr>${renderCells(row.children, 'th')}</tr>`;
          } else if (row?.kind === 'table_row') {
            body += `<tr>${renderCells(row.children, 'td')}</tr>`;
          } else {
            throw new Error('Unsupported Markdown node');
          }
        }
        return `<div class="markdown-table-wrap"><table>${head ? `<thead>${head}</thead>` : ''}${body ? `<tbody>${body}</tbody>` : ''}</table></div>`;
      }
      case 'emphasis': return `<em>${children(item.children)}</em>`;
      case 'strong': return `<strong>${children(item.children)}</strong>`;
      case 'strikethrough': return `<del>${children(item.children)}</del>`;
      case 'link': {
        const label = children(item.children);
        const url = chatWebUrl(item.url);
        return url ? `<button type="button" class="markdown-link" role="link" data-action="open-chat-link" data-url="${e(url)}" title="${e(url)}">${label || e(url)}</button>` : label;
      }
      default: throw new Error('Unsupported Markdown node');
    }
  }
  try { return children(nodes); } catch { return ''; }
}

export function fitStickerDisplaySize(width, height, maxEdge = 100, maxAspect = 2) {
  const w = Number(width);
  const h = Number(height);
  if (!Number.isFinite(w) || !Number.isFinite(h) || w <= 0 || h <= 0) return { width: 32, height: 32 };
  let cropW = w;
  let cropH = h;
  if (w > h * maxAspect) cropW = h * maxAspect;
  else if (h > w * maxAspect) cropH = w * maxAspect;
  const scale = Math.min(1, maxEdge / Math.max(cropW, cropH));
  return {
    width: Math.max(1, Math.round(cropW * scale)),
    height: Math.max(1, Math.round(cropH * scale)),
  };
}

export function renderStickerBubble(msg, online, busy, peerName = '') {
  const outgoing = isOutgoing(msg);
  const sticker = msg.sticker;
  if (!sticker) {
    return `<article class="timeline-row ${outgoing ? 'outgoing' : 'incoming'}"><div class="msg-bubble">[表情]</div></article>`;
  }
  if (msg.recalled_at_ms) {
    return `<article class="timeline-row recalled"><div class="recalled-bubble"><span>${outgoing ? '你撤回了一条表情消息' : '对方撤回了一条表情消息'}</span></div></article>`;
  }
  const available = sticker.asset_state === 'available';
  const previewPath = available ? (sticker.original_path || sticker.thumb_path) : sticker.thumb_path;
  const placeholder = !previewPath
    ? `<div class="sticker-placeholder"><strong>${e(sticker.title || '表情')}</strong><span>${sticker.asset_state === 'missing' ? '原始文件未接收' : '正在获取表情…'}</span></div>`
    : '';
  const pending = sticker.asset_state === 'pending' && previewPath ? '<span class="sticker-state">正在接收原图…</span>' : '';
  const menuSlot = outgoing
    ? (msg.status === 'pending' ? bubbleLoadingSlot : bubbleMenuButton(messageKey(msg), 'message'))
    : '';
  const stickerKindClass = sticker.pack_kind === 'builtin' ? ' builtin' : ' custom';
  const showTooltip = !(outgoing === false && sticker.pack_kind !== 'builtin');
  const tooltip = showTooltip
    ? ` title="${e(sticker.pack_name ? `${sticker.pack_name} · ${sticker.title}` : sticker.title)}"`
    : '';
  return `<article class="timeline-row ${outgoing ? 'outgoing' : 'incoming'}">
    ${timelineHeader(msg.created_at_ms, outgoing, peerName)}
    <div class="bubble-line sticker-bubble-line">
      ${menuSlot}
      <div class="sticker-bubble${stickerKindClass}" data-sticker-hash="${e(sticker.hash)}"${tooltip}>
        ${previewPath ? `<img class="sticker-img" data-sticker-path="${e(previewPath)}" data-sticker-thumb="${e(sticker.thumb_path || '')}" alt="${e(sticker.title || '表情')}">` : ''}
        ${placeholder}${pending}
      </div>
      ${outgoing ? '' : bubbleMenuButton(messageKey(msg), 'message')}
    </div>
    ${outgoingStatusMeta(msg, online, busy)}
  </article>`;
}

function renderTextBubble(msg, online, busy, sourceMessageKeys, peerName = '') {
  const outgoing = isOutgoing(msg);
  if (msg.recalled_at_ms) {
    return `<article class="timeline-row recalled">
      <div class="recalled-bubble"><span>${outgoing ? '你撤回了一条消息' : '对方撤回了一条消息'}</span>
        ${outgoing ? button('重新编辑', 'reedit-message', { id: msg.message_id, css: 'link', blocked: busy }) : ''}
      </div>
    </article>`;
  }
  const key = messageKey(msg);
  const rich = !sourceMessageKeys.has(key) && canPreviewMarkdown(msg) ? renderMarkdown(msg.markdown) : '';
  const menuSlot = outgoing
    ? (msg.status === 'pending' ? bubbleLoadingSlot : bubbleMenuButton(key, 'message'))
    : '';
  return `<article class="timeline-row ${outgoing ? 'outgoing' : 'incoming'}">
    ${timelineHeader(msg.created_at_ms, outgoing, peerName)}
    <div class="bubble-line text-bubble-line">
      ${menuSlot}
      <div class="msg-bubble${rich ? ' markdown-bubble' : ''}" data-message-key="${e(key)}">${rich || e(msg.text)}</div>
      ${outgoing ? '' : bubbleMenuButton(key, 'message')}
    </div>
    ${outgoingStatusMeta(msg, online, busy)}
  </article>`;
}

const compoundFileExtensions = ['.tar.gz', '.tar.bz2', '.tar.xz', '.tar.zst', '.tar.lz4'];
const maxFileExtensionLength = 12;

export function splitDisplayFileName(fileName) {
  const name = String(fileName ?? '');
  if (!name) return { stem: '', ext: '' };
  const lower = name.toLowerCase();
  for (const suffix of compoundFileExtensions) {
    if (lower.endsWith(suffix) && name.length > suffix.length) {
      const stem = name.slice(0, name.length - suffix.length);
      if (stem && stem !== '.') {
        return { stem, ext: name.slice(name.length - suffix.length) };
      }
    }
  }
  const dotIndex = name.lastIndexOf('.');
  if (dotIndex <= 0 || dotIndex === name.length - 1) {
    return { stem: name, ext: '' };
  }
  const ext = name.slice(dotIndex);
  if (ext.length > maxFileExtensionLength || /\s/.test(ext)) {
    return { stem: name, ext: '' };
  }
  return { stem: name.slice(0, dotIndex), ext };
}

function renderImageBubble(file, busy, rateText, peerName = '') {
  const outgoing = isOutgoing(file);
  const unfinished = file.status === 'pending' || file.status === 'accepted' || file.status === 'transferring';
  const read = outgoing && file.read_at_ms;
  const statusLabel = unfinished ? '发送中…' : (read ? '已读' : (outgoing ? '已发送' : '收到图片'));
  const statusMarkup = outgoing && !unfinished && file.status === 'completed'
    ? (read ? readDotsMarkup : deliveredDotMarkup)
    : `<span class="${read ? 'meta-read' : ''}">${e(statusLabel)}</span>`;
  return `<article class="timeline-row ${outgoing ? 'outgoing' : 'incoming'}">
    ${timelineHeader(file.created_at_ms, outgoing, peerName)}
    <div class="bubble-line">
      ${outgoing ? bubbleMenuButton(file.file_id, 'file') : ''}
      <div class="chat-image-wrap">
        <button type="button" class="chat-image-button" data-action="open-image" data-id="${e(file.file_id)}"${disabled(busy)} aria-label="查看图片" title="查看图片">
          <img class="chat-image" data-image-path="${e(file.local_path)}" alt="图片">
        </button>
      </div>
      ${outgoing ? '' : bubbleMenuButton(file.file_id, 'file')}
    </div>
    <div class="timeline-meta">
      ${statusMarkup}${rateText ? ` <span class="file-rate" aria-label="传输速度 ${e(rateText)}">${e(rateText)}</span>` : ''}
    </div>
  </article>`;
}

function fileDocIcon(label) {
  return `<span class="file-doc-icon" aria-hidden="true">
    <svg class="file-doc-svg" viewBox="0 0 48 58">
      <path d="M8 2h22l10 10v42a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2Z" fill="#f8fafc" stroke="#dfe5ee" stroke-width="1.5"/>
      <path d="M30 2v10h10" fill="#eef2f8" stroke="#dfe5ee" stroke-width="1.5"/>
      <path d="M13 30h10M13 36h10M13 42h10" stroke="#dfe5ee" stroke-width="2" stroke-linecap="round"/>
    </svg>
    <span class="file-doc-badge">${e(label)}</span>
  </span>`;
}

export function renderFileBubble(file, online, busy = false, bytesPerSecond = null, peerName = '') {
  const outgoing = isOutgoing(file);
  const transferring = isFileTransferring(file);
  const rateText = transferring && Number.isFinite(bytesPerSecond) ? `${formatBytes(bytesPerSecond)}/s` : '';
  if (file.recalled_at_ms) {
    const kindLabel = file.kind === 'image' ? '图片' : '文件';
    return `<article class="timeline-row recalled">
      <div class="recalled-bubble"><span>${outgoing ? `你撤回了一条${kindLabel}消息` : `对方撤回了一条${kindLabel}消息`}</span></div>
    </article>`;
  }
  if (file.kind === 'image' && file.local_path && file.status !== 'failed' && file.status !== 'rejected' && (outgoing || file.status === 'completed')) {
    return renderImageBubble(file, busy, rateText, peerName);
  }
  const ratio = Number(file.transferred_bytes) / Number(file.total_bytes);
  const percentage = file.total_bytes > 0 && Number.isFinite(ratio) ? Math.round(Math.max(0, Math.min(1, ratio)) * 100) : 0;
  const statusText = ({
    pending: '等待确认',
    accepted: '准备传输',
    transferring: `传输中 ${percentage}%`,
    waiting_for_resume: `等待续传 ${percentage}%`,
    failed: '失败',
    rejected: '拒绝',
  })[file.status] ?? (file.status === 'completed' ? '' : '状态未知');
  const { ext } = splitDisplayFileName(file.name);
  const extText = ext ? ext.replace(/^\./, '').toUpperCase() : '';
  const badgeLabel = (extText || 'FILE').slice(0, 5);
  const metaParts = [formatBytes(file.total_bytes)];
  if (extText) metaParts.push(extText);
  if (statusText) metaParts.push(statusText);
  const openAction = canOpenFile(file)
    ? `<button type="button" class="file-action-btn" data-action="open-file" data-id="${e(file.file_id)}" title="打开目录" aria-label="打开目录"${disabled(busy)}>${icon('folder')}</button>`
    : '';
  const resendAction = online && canResendFile(file)
    ? `<button type="button" class="file-action-btn" data-action="resend-file" data-id="${e(file.file_id)}" title="重新发送" aria-label="重新发送"${disabled(busy)}>${icon('refresh')}</button>`
    : '';
  const actions = openAction + resendAction;
  return `<article class="timeline-row ${outgoing ? 'outgoing' : 'incoming'}">
    ${timelineHeader(file.created_at_ms, outgoing, peerName)}
    <div class="bubble-line file-bubble-line">
      ${outgoing ? bubbleMenuButton(file.file_id, 'file') : ''}
      <div class="file-bubble">
        ${fileDocIcon(badgeLabel)}
        <div class="file-main">
          <div class="file-name" title="${e(file.name)}">${e(file.name)}</div>
          <div class="file-subline">
            <span class="file-size">${e(metaParts.join(' · '))}${rateText ? ` · <span class="file-rate" aria-label="传输速度 ${e(rateText)}">${e(rateText)}</span>` : ''}</span>
            ${actions ? `<span class="file-actions">${actions}</span>` : ''}
          </div>
          ${file.error ? `<div class="file-error${file.status === 'rejected' ? ' warning' : ''}">${e(file.error)}</div>` : ''}
          ${transferring || file.status === 'waiting_for_resume' ? `<progress class="file-progress" max="100" value="${e(percentage)}" aria-label="文件传输进度"></progress>` : ''}
        </div>
      </div>
      ${outgoing ? '' : bubbleMenuButton(file.file_id, 'file')}
    </div>
    ${outgoing ? `<div class="timeline-meta">${file.status === 'completed'
      ? (file.read_at_ms ? readDotsMarkup : deliveredDotMarkup)
      : `<span class="${file.read_at_ms ? 'meta-read' : ''}">${e(file.read_at_ms ? '发出文件 · 已读' : '发出文件')}</span>`}</div>` : ''}
  </article>`;
}

const phase = { idle: 0, handshaking: 1, awaiting: 2, uncertain: 3, completed: 4, failed: 5 };
const pairingTitles = ['设备配对', '正在建立安全配对握手', '核对双方配对短码', '配对提交状态不确定', '设备配对成功', '设备配对失败'];
const panelHeader = (title, description, glyph) => `<header class="inline-panel-header"><span class="inline-panel-icon">${icon(glyph)}</span>
  <div><h2 class="inline-panel-title" id="inline-panel-title">${e(title)}</h2>${description ? `<p class="inline-panel-subtitle">${e(description)}</p>` : ''}</div></header>`;
const confirmationPill = (confirmed, label) => pill(confirmed ? `${label}已确认` : `等待${label}确认`, confirmed ? 'success' : 'warning');

function renderPairing(pairing, busy, message) {
  const { attempt_id: id, local_confirmed: local, peer_confirmed: peer } = pairing;
  const step = pairing.phase;
  const handshaking = step === phase.handshaking;
  const awaiting = step === phase.awaiting;
  const showConfirmation = awaiting || step === phase.uncertain || step === phase.completed;
  const tint = step === phase.uncertain ? 'warning' : step === phase.completed ? 'success' : step === phase.failed ? 'danger' : '';
  const code = String(pairing.sas_code ?? '').trim();
  return `<section class="inline-panel pairing-panel tone-${tint}" aria-labelledby="inline-panel-title">
    ${panelHeader(pairingTitles[step], pairing.detail, 'lock')}
    <div class="inline-panel-meta">
      <div class="meta-row"><span class="meta-label">对端设备</span><span class="meta-value">${e(pairing.peer_name || '正在识别…')}</span></div>
      ${pairing.peer_address ? `<div class="meta-row"><span class="meta-label">连接地址</span><span class="meta-value mono">${e(pairingAddressText(pairing.peer_address))}</span></div>` : ''}
      ${pairing.peer_id ? `<div class="fingerprint-block"><span class="meta-label">对端公钥 SHA-256 指纹</span><code class="fingerprint-value mono">${e(pairing.peer_id)}</code></div>` : ''}
    </div>
    ${handshaking ? '<p class="offer-summary">正在完成双向 TLS 1.3 证书验证与 Matrix SAS 短码派生…</p>' : ''}
    ${code && showConfirmation ? `<div class="sas-box"><div class="sas-label">安全核对短码（Matrix SAS）</div><div class="sas-code mono">${e(code)}</div><p class="sas-hint">请与对端设备屏幕核对以上 4 位短码，确认完全一致后再点击确认。</p></div>` : ''}
    ${showConfirmation ? `<div class="status-pills">${confirmationPill(local, '本机')}${confirmationPill(peer, '对方')}</div>` : ''}
    ${notice(message)}
    <div class="inline-panel-actions${awaiting ? '' : ' end'}">
      ${handshaking || awaiting ? button('拒绝并断开', 'reject-pairing', { id, css: danger, blocked: busy }) : button('关闭', 'clear-pairing', { id, css: primary, blocked: busy })}
      ${awaiting ? button('确认短码一致', 'confirm-pairing', { id, css: primary, blocked: busy || local || !code }) : ''}
    </div>
  </section>`;
}

function downloadDir(snapshot) {
  return snapshot?.effective_download_dir || snapshot?.default_download_dir || null;
}

function renderOffer(offer, directory, busy, message, allowPickDir = true) {
  const id = offer.request_id;
  return `<section class="inline-panel file-offer-panel" aria-labelledby="inline-panel-title">
    ${panelHeader('收到文件传输请求', `来自已认证设备：${offer.peer_name}`, 'incoming')}
    <p class="offer-summary">共 ${e(offer.files.length)} 个文件，合计 ${e(formatBytes(offer.total_bytes))}（确认前不会写入文件内容，同名文件将自动重命名保留原文件）：</p>
    <ul class="offer-file-list" aria-label="待接收文件">${offer.files.map((file) => `<li class="offer-file-row"><span class="offer-file-name" title="${e(file.name)}">${e(file.name)}</span><span class="offer-file-size">${e(formatBytes(file.size))}</span></li>`).join('')}</ul>
    <div class="offer-dir-row"><div class="offer-dir-info"><strong>保存位置</strong><span>${e(directory ?? '客户端默认下载目录')}</span></div>
      ${allowPickDir ? button('选择其他位置…', 'pick-offer-dir', { id, css: small, blocked: busy }) : ''}
    </div>
    ${notice(message)}
    <div class="inline-panel-actions">${button('拒绝', 'reject-offer', { id, css: danger, blocked: busy })}
      ${button('确认接收全部', 'accept-offer', { id, css: primary, blocked: busy || !directory })}
    </div>
  </section>`;
}

const pairingLabels = new Map([
  ['none', '未配对（仅本地记录）'], ['pending_confirmation', '配对未完成（待确认，未建立信任）'],
  ['commit_uncertain', '配对提交不确定，需显式恢复或重新配对'],
]);
const onlineInfo = (state, device) => device?.pairing_state === 'available'
  ? (state.snapshot?.online_devices ?? []).find((entry) => entry.device_id === device.id) : undefined;
const reconnectButton = (device, online, busy) => device?.pairing_state === 'available' && !online && device.last_known_address
  ? iconButton('重新连接', 'refresh', 'reconnect', { id: device.id, css: 'accent', blocked: busy }) : '';

function pairingAddressText(address) {
  const text = String(address || '').trim();
  if (!text) return '';
  const lower = text.toLowerCase();
  if (lower.startsWith('127.0.0.1:') || lower.startsWith('[::1]:') || lower.startsWith('::1:')) {
    return '中继配对';
  }
  return text;
}

function deviceRelayLabel(state, via) {
  const provider = state.devices?.find((device) => device.id === via && device.pairing_state === 'available');
  const name = provider?.note?.trim() || provider?.name || (via ? `设备 ${via.slice(0, 8)}…` : '已配对设备');
  return `经 ${name} 中继`;
}

function formatTransportPathTitle(state, path) {
  const kind = path.transport_kind || 'lan';
  if (kind === 'awdl') return 'AWDL 点对点';
  if (kind === 'ipv6_direct') return path.address ? `IPv6 直连 · ${path.address}` : 'IPv6 直连';
  if (kind === 'device_relay') return deviceRelayLabel(state, path.address);
  if (kind === 'relay') return '公网中继（小文件）';
  return path.address ? `局域网 · ${path.address}` : '局域网';
}

function formatTransportBadge(state, online) {
  const title = formatTransportPathTitle(state, online);
  if (!online.manual_override) return title;
  return online.transport_kind === 'relay' ? '公网中继（小文件·手动）' : `${title}（手动）`;
}

function relayCandidatesForDevice(state, deviceId) {
  return (state.snapshot?.relay_candidates ?? []).filter((item) => item.device_id === deviceId);
}

const isDevicePinned = (device) => Number(device?.pinned_at_ms ?? 0) > 0;

export function sortDevices(devices) {
  if (!Array.isArray(devices)) return [];
  return [...devices].sort((left, right) => {
    const leftPinned = isDevicePinned(left);
    const rightPinned = isDevicePinned(right);
    if (leftPinned !== rightPinned) return leftPinned ? -1 : 1;
    const leftTs = Number(left.latest_timestamp_ms ?? 0);
    const rightTs = Number(right.latest_timestamp_ms ?? 0);
    if (leftTs !== rightTs) return rightTs - leftTs;
    if (leftPinned && rightPinned) {
      const leftPin = Number(left.pinned_at_ms ?? 0);
      const rightPin = Number(right.pinned_at_ms ?? 0);
      if (leftPin !== rightPin) return rightPin - leftPin;
    }
    const leftTitle = formatDeviceTitle(left);
    const rightTitle = formatDeviceTitle(right);
    if (leftTitle !== rightTitle) return leftTitle.localeCompare(rightTitle);
    return String(left.id ?? '').localeCompare(String(right.id ?? ''));
  });
}

function transportBadgeSpec(state, device, online, relayCands) {
  if (device.pairing_state !== 'available') {
    const label = pairingLabels.get(device.pairing_state) ?? '未建立信任';
    return {
      glyph: 'alert',
      tone: 'warning',
      title: label,
      subtitle: '仅可只读浏览本地历史，可在右键菜单清理会话',
    };
  }
  if (online) {
    const kind = online.transport_kind || 'lan';
    const glyph = kind === 'awdl' ? 'radio'
      : kind === 'ipv6_direct' ? 'globe'
        : kind === 'device_relay' ? 'deviceRelay'
          : kind === 'relay' ? 'cloud' : 'wifi';
    const tone = kind === 'relay' || kind === 'device_relay' ? 'warning' : 'online';
    return {
      glyph,
      tone,
      title: `联通方式：${formatTransportBadge(state, online)}`,
      subtitle: '已认证在线 · 端到端加密',
    };
  }
  if (relayCands.length > 0) {
    return {
      glyph: 'globe',
      tone: 'accent',
      title: `离线 · 公网中继发现 ${relayCands.length} 个候选地址`,
      subtitle: '右键可尝试重新连接',
    };
  }
  const addr = device.last_known_address ? `最后已知地址：${device.last_known_address}` : '暂无已知地址';
  return {
    glyph: 'wifiOff',
    tone: 'offline',
    title: `离线 · ${addr}`,
    subtitle: device.last_known_address ? '右键可尝试重新连接' : '',
  };
}

function avatarSlot(id) {
  return `data-avatar-device="${e(id)}"`;
}

const defaultDirectAvatar = new URL('../../../assets/default-direct-avatar.png', import.meta.url).href;
const defaultGroupAvatar = new URL('../../../assets/default-group-avatar.png', import.meta.url).href;

function defaultAvatar(group = false) {
  return `<img class="default-avatar" src="${e(group ? defaultGroupAvatar : defaultDirectAvatar)}" alt="">`;
}

function sessionTypeIcon(group, id) {
  return `<span class="session-type-icon" role="img" aria-label="${group ? '群聊' : '单聊'}"${group ? '' : ` ${avatarSlot(id)}`}>${defaultAvatar(group)}</span>`;
}

function renderDevice(device, state, { activeId = null } = {}) {
  const { id, pairing_state: pairingState } = device;
  const online = onlineInfo(state, device);
  const relayCands = relayCandidatesForDevice(state, id);
  const pinned = isDevicePinned(device);
  const selected = activeId != null && activeId === id;
  const editable = state.note?.id === id;
  const removing = state.unpairId === id;
  const clearing = state.clearSessionId === id;
  const label = formatDeviceTitle(device);
  const unread = state.unreadCounts?.get(id) ?? 0;
  const preview = device.latest_preview ? String(device.latest_preview) : '';
  const previewTime = device.latest_timestamp_ms > 0 ? formatSessionShortTime(device.latest_timestamp_ms) : '';
  const previewSender = preview ? (Number(device.latest_is_incoming) ? '对方：' : '我：') : '';
  const badge = transportBadgeSpec(state, device, online, relayCands);
  const badgeTitleAttr = badge.subtitle ? `${badge.title} · ${badge.subtitle}` : badge.title;
  const classes = [
    'device-card',
    online ? 'online' : '',
    pinned ? 'pinned' : '',
    selected ? 'selected' : '',
  ].filter(Boolean).join(' ');
  const previewLine = preview
    ? `<span class="device-preview-sender${Number(device.latest_is_incoming) ? ' incoming' : ''}">${e(previewSender)}</span><span class="device-preview${unread > 0 ? ' unread' : ''}" title="${e(preview)}">${e(preview)}</span>`
    : pairingState !== 'available'
      ? `<span class="device-preview warning">${e(pairingLabels.get(pairingState) ?? '未建立信任')}</span>`
      : '<span class="device-preview muted">暂无消息</span>';
  return `<article class="${classes}" data-device="${e(id)}">
    ${sessionTypeIcon(false, id)}<div class="session-card-content">
    <div class="device-card-top">
      <div class="device-title-wrap">
        <span class="status-dot ${online ? 'online' : 'offline'}" role="img" aria-label="${online ? '在线' : '离线'}"></span>
        ${pinned ? `<span class="pin-indicator" aria-label="已置顶" title="已置顶">${icon('pin')}</span>` : ''}
        <button class="device-title" type="button" ${dataAction('chat', id)} title="${e(label)}">${e(label)}</button>
      </div>
      <div class="device-top-right">
        ${previewTime ? `<span class="device-preview-time">${e(previewTime)}</span>` : ''}
        <span class="session-transport-badge tone-${e(badge.tone)}" tabindex="0" role="img" aria-label="${e(badgeTitleAttr)}" title="${e(badgeTitleAttr)}">
          ${icon(badge.glyph)}
          <span class="session-transport-tooltip" role="tooltip">
            <strong>${e(badge.title)}</strong>
            ${badge.subtitle ? `<span>${e(badge.subtitle)}</span>` : ''}
          </span>
        </span>
      </div>
    </div>
    ${editable ? `<form class="inline-editor" data-form="note" data-id="${e(id)}">
      <input class="text-input" id="device-note" aria-label="备注" placeholder="输入备注（留空清除）" value="${e(state.note.text)}">${submitIcon('保存', state.busy.has('note'))}${iconButton('取消', 'close', 'cancel-note', { css: 'sm' })}
    </form>` : `<div class="device-preview-row">
      <div class="device-preview-main">${previewLine}</div>
      ${unread > 0 ? `<span class="unread-badge" aria-label="未读消息 ${unread} 条">${unread > 99 ? '99+' : unread}</span>` : ''}
    </div>`}</div>
    ${removing ? `<div class="inline-confirm" role="group" aria-label="确认解除配对"><p>解除与“${e(label)}”的配对授权后将立即断开连接，但会保留本地历史消息与已接收文件。</p><div class="inline-confirm-actions">
      ${cancellation('cancel-unpair')}${button('确认解除', 'unpair', { id, css: danger, blocked: state.busy.has('unpair') })}
    </div></div>` : ''}
    ${clearing ? `<div class="inline-confirm" role="group" aria-label="确认清理会话"><p>将删除与“${e(label)}”的全部聊天与文件记录（不会删除磁盘文件），并从设备列表移除。此操作不可撤销。</p><div class="inline-confirm-actions">
      ${cancellation('cancel-clear-session')}${button('确认清理', 'confirm-clear-session', { id, css: danger, blocked: state.busy.has('clear-session') })}
    </div></div>` : ''}
  </article>`;
}

function renderWindowTopBar(state, seconds) {
  const identity = state.snapshot?.identity;
  const tipLines = ['抛猫 · 局域网端到端加密文件与消息'];
  if (identity?.status === 'ready' && identity.device_id) {
    tipLines.push(`本机指纹：${identity.device_id.slice(0, 24)}…`);
  }
  const desktop = state.layoutMode === 'desktop';
  const groupCreateActive = state.page === 'groups' && !state.groups.selected;
  const discoveryActive = state.page === 'discovery';
  const settingsActive = state.page === 'settings';
  const disconnected = isWebDisconnected(state);
  return `<div class="window-topbar-left" title="${e(tipLines.join('\n'))}">
    <img class="window-brand-icon" src="/icon.png" alt="" aria-hidden="true">
    <span class="window-brand">抛猫</span>
    ${state.webMode ? renderWebConnectionPill(state.webConnection) : ''}
    ${state.pairingActive ? `<span class="window-pairing-pill">${icon('radio')}<span>配对中 <span data-countdown>${e(timerText(seconds))}</span></span></span>` : ''}
  </div>
  <div class="window-topbar-actions">
    ${iconButton('发现并配对新设备', 'link', 'discovery', { css: `sm${discoveryActive ? ' active' : ''}` })}
    ${iconButton('新建群聊', 'groupNew', 'group-new', { css: `sm${groupCreateActive ? ' active' : ''}`, blocked: state.busy.has('group-action') || disconnected })}
    <div class="layout-mode-switch" role="group" aria-label="界面模式切换">
      <button type="button" class="layout-mode-btn${desktop ? ' active' : ''}" ${dataAction('layout-desktop')} aria-pressed="${desktop ? 'true' : 'false'}" title="桌面模式（左右分栏）" aria-label="桌面模式（左右分栏）">${icon('layoutDesktop')}</button>
      <button type="button" class="layout-mode-btn${!desktop ? ' active' : ''}" ${dataAction('layout-compact')} aria-pressed="${!desktop ? 'true' : 'false'}" title="精简模式（单栏）" aria-label="精简模式（单栏）">${icon('layoutCompact')}</button>
    </div>
    ${iconButton('设置', 'settings', 'settings', { css: `sm${settingsActive ? ' active' : ''}` })}
  </div>`;
}

function renderDesktopEmpty() {
  return `<div class="desktop-empty-state">
    <div class="desktop-empty-icon">${icon('chatEmpty')}</div>
    <h2>选择一个会话开始聊天</h2>
    <p>在左侧选择单聊或群聊，或配对新设备建立安全连接。</p>
    ${button('配对新设备', 'discovery', { css: 'btn-primary', glyph: 'link' })}
  </div>`;
}

function renderGroupRow(group, state) {
  const { id, name, unread, latest_sender: sender, latest_preview: preview, latest_timestamp_ms: timestamp } = group;
  const selected = state.page === 'groups' && state.groups.selected === id;
  const pinned = isDevicePinned(group);
  return `<article class="device-card group-card${selected ? ' selected' : ''}${pinned ? ' pinned' : ''}" data-group-row="${e(id)}">
    ${sessionTypeIcon(true)}<div class="session-card-content">
    <div class="device-card-top"><div class="device-title-wrap">
      ${pinned ? `<span class="pin-indicator" aria-label="已置顶" title="已置顶">${icon('pin')}</span>` : ''}
      <button class="device-title" type="button" ${dataAction('group-open', id)} title="${e(name)}"${selected ? ' aria-current="true"' : ''}>${e(name)}</button>
    </div><div class="device-top-right">${timestamp > 0 ? `<span class="device-preview-time">${e(formatSessionShortTime(timestamp))}</span>` : ''}</div></div>
    <div class="device-preview-row"><div class="device-preview-main">
      ${sender && preview ? `<span class="device-preview-sender" title="${e(sender)}">${e(sender)}：</span>` : ''}
      <span class="device-preview ${unread > 0 ? 'unread' : 'muted'}" title="${e(preview || '')}">${e(preview || '暂无消息')}</span>
    </div>${unread > 0 ? `<span class="unread-badge" aria-label="未读消息 ${e(unread)} 条">${unread > 99 ? '99+' : e(unread)}</span>` : ''}</div>
    </div>
  </article>`;
}

function renderDevices(state, { isSidebar = false } = {}) {
  const { core, snapshot, devices } = state;
  const groups = state.groups.catalog?.groups ?? [];
  const groupRows = new Set(groups);
  const sessions = sortDevices(groups.length ? [...(devices ?? []), ...groups] : devices);
  const port = snapshot?.listen_port;
  const status = core ?? snapshot;
  const statusText = status ? `协议 ${status.protocol_major}.${status.protocol_minor} · ${port > 0 ? 'TLS 1.3 就绪' : status.available === false ? '安全运行时不可用' : '准备安全运行时'}`
    : state.coreError ? '核心状态：无法连接' : '核心状态：正在检查…';
  const unavailable = state.deviceError ? '无法读取本地设备记录，请重试。' : !devices ? '正在读取本地设备记录…' : '暂无已配对或历史设备。';
  const bannerRelease = state.update?.status === 'available' && state.dismissedUpdateVersion !== state.update.release.version
    ? state.update.release : null;
  const updateBanner = bannerRelease ? `<div class="update-banner compact" role="status">
    <div class="update-banner-text"><strong>发现新版本 v${e(bannerRelease.version)}</strong><span>来自 GitHub Release</span></div>
    <div class="update-banner-actions">
      ${button('安装更新', 'open-update-download', { css: 'btn-primary btn-sm', blocked: state.busy.has('update-install') })}
      ${button('详情', 'settings', { css: small })}
      ${iconButton('暂不提醒此版本', 'close', 'dismiss-update', { id: bannerRelease.version, css: 'sm' })}
    </div>
  </div>` : '';
  const activeId = isSidebar && state.page === 'chat' ? state.chat?.peerId ?? null : null;
  const listMarkup = sessions.length
    ? `<div class="session-list">${sessions.map((item, index) => `${index > 0 && isDevicePinned(sessions[index - 1]) && !isDevicePinned(item) ? '<div class="session-group-divider" role="separator"></div>' : ''}${groupRows.has(item) ? renderGroupRow(item, state) : renderDevice(item, state, { activeId })}`).join('')}</div>`
    : `<div class="empty-card"><strong>${e(unavailable)}</strong>${devices ? '<p>点击顶部配对按钮可发现并配对新设备。</p>' : ''}</div>`;
  const countBadge = sessions.length ? `<span class="session-count">${sessions.length}</span>` : '';
  const pairingBanner = state.pairingActive ? `<div class="pairing-strip compact"><div class="pairing-strip-info"><strong>配对模式已开启</strong>
    <span>剩余 <span data-countdown>${e(timerText(remainingSecondsPlaceholder(state)))}</span></span></div>
    ${button('退出', 'exit-mode', { css: small, blocked: state.busy.has('pairing-mode') })}</div>` : '';
  return `<div class="session-pane-inner">
    ${pairingBanner}
    <div class="session-pane-head">
      <div class="session-pane-title"><h2>会话</h2>${countBadge}</div>
      ${iconButton('刷新设备列表', 'refresh', 'refresh-devices', { css: 'sm' })}
    </div>
    <div class="session-pane-scroll">
      ${updateBanner}
      ${listMarkup}
      ${state.deviceError && sessions.length ? notice({ text: unavailable, error: true }) : ''}
    </div>
    <p class="core-footer" role="status">${e(statusText)}</p>
  </div>`;
}

function groupCanSend(details) {
  return details?.status === 'active' && Boolean(details.local_id);
}

function groupCanAdd(details) {
  return groupCanSend(details) && details.local_id === details.owner_id;
}

function validGroupName(name) {
  const trimmed = name.trim();
  return trimmed.length > 0 && new TextEncoder().encode(trimmed).length <= 128;
}

function groupMemberLimit(g) {
  return g.selected ? (groupCanAdd(g.details) ? g.details.member_slots_available ?? 0 : 0) : 11;
}

function groupCandidates(g) {
  const candidates = g.catalog?.candidates ?? [];
  if (!g.selected) return candidates;
  const roster = new Set(g.details.members.map(({ id }) => id));
  return candidates.filter(({ id }) => !roster.has(id));
}

function groupUnavailableReason(candidate, adding) {
  return candidate.unavailable_reason ?? (adding ? candidate.add_unavailable_reason : null);
}

function renderGroupPicker(g, busy) {
  const limit = groupMemberLimit(g);
  const legend = g.selected ? `选择要添加的设备（剩余 ${limit} 个名额）` : '选择设备（1–11 台）';
  return `<fieldset${disabled(busy)}><legend>${e(legend)}</legend>${groupCandidates(g).map((item) => {
    const reason = groupUnavailableReason(item, g.selected);
    const checked = g.members.has(item.id);
    return `<label><input type="checkbox" id="group-member-${e(item.id)}" data-group-member="${e(item.id)}"${checked ? ' checked' : ''}${disabled(reason != null || (!checked && g.members.size >= limit))}> ${e(item.name)}${reason != null ? ` <small class="group-candidate-reason">· ${e(reason)}</small>` : ''}</label>`;
  }).join('') || '<p>暂无候选设备。</p>'}</fieldset>`;
}

function renderGroupReceipt(event, open) {
  if (!event.read_members?.length) return '';
  const unread = event.read_members.reduce((count, member) => count + !member.read, 0);
  return `<div class="timeline-meta group-receipt"><button type="button" ${dataAction('group-toggle-receipt', event.id)} aria-haspopup="dialog" aria-expanded="${open}"${disabled(unread === 0)}>${unread ? `${unread}人未读` : '全部已读'}</button></div>`;
}

function renderGroupRosterAvatar(id, paired = false) {
  return `<span class="group-roster-avatar" ${avatarSlot(id)}>${defaultAvatar()}${paired ? `<span class="group-paired-badge" role="img" aria-label="已配对" title="已配对">${icon('link')}</span>` : ''}</span>`;
}

function renderGroupReceiptPopup(members, read) {
  const unread = members.reduce((count, member) => count + !member.read, 0);
  const tab = (label, value, count) => `<button type="button" role="tab" id="group-receipt-${value}" ${dataAction('group-receipt-tab', value)} aria-selected="${read === value}" aria-controls="group-receipt-roster" tabindex="${read === value ? 0 : -1}">${label}(${count})</button>`;
  const roster = members.filter((member) => Boolean(member.read) === read);
  return `<dialog class="group-receipt-popup" aria-label="群消息阅读详情">
    <header><div class="group-receipt-tabs" role="tablist" aria-label="阅读状态">${tab('未读', false, unread)}${tab('已读', true, members.length - unread)}</div>
      ${iconButton('关闭阅读详情', 'close', 'group-close-receipt', { css: 'sm' })}</header>
    <div id="group-receipt-roster" class="group-receipt-roster" role="tabpanel" aria-labelledby="group-receipt-${read}" tabindex="0">
      ${roster.length ? `<ul>${roster.map((member) => `<li class="group-roster-row" title="设备号：${e(member.id)}">${renderGroupRosterAvatar(member.id)}<span class="group-roster-name">${e(member.name)}</span></li>`).join('')}</ul>` : '<p>暂无成员</p>'}
    </div>
  </dialog>`;
}

const base64Pattern = /^[A-Za-z0-9+/]+={0,2}$/;

function groupAssetShortStatus(state) {
  return ({
    available: '',
    fetching: '正在下载',
    source_offline: '未下载',
    file_missing: '原件已删除',
    file_modified: '原件已修改',
    blocked_by_relay_limit: '超中继上限',
    lost: '已失效',
  })[state] ?? '不可用';
}

function groupAssetError(state) {
  return ({
    file_missing: { text: '原件已被移走或删除', warning: false },
    file_modified: { text: '原件已修改，无法下载', warning: false },
    blocked_by_relay_limit: { text: '超过中继上限，请在局域网下载', warning: true },
    lost: { text: '原件已失效', warning: false },
    unavailable: { text: '原件不可用或已停止共享', warning: false },
  })[state] ?? null;
}

function groupAssetFullStatus(state) {
  return ({
    available: '本机可用',
    fetching: '正在下载',
    source_offline: '未下载',
    file_missing: '原件已被移走或删除',
    file_modified: '原件已修改，无法下载',
    blocked_by_relay_limit: '超过中继上限，请在局域网下载',
    lost: '原件已失效',
  })[state] ?? '原件不可用或已停止共享';
}

function renderGroupEvent(event, { local, members, canSend, busy, g, webMode }) {
  const payload = event.payload;
  if (event.kind === 'group_created' || event.kind === 'group_members_added') {
    return `<p class="group-system-event" data-group-event="${e(event.id)}">${e(payload?.text ?? (event.kind === 'group_created' ? '群聊已创建' : '已添加群成员'))}</p>`;
  }
  if (event.kind === 'tombstone') {
    return `<article class="group-event timeline-row recalled" data-group-event="${e(event.id)}"><div class="recalled-bubble"><span>该消息已撤回</span></div></article>`;
  }
  const outgoing = local != null && event.sender_id === local;
  const senderName = members.get(event.sender_id)?.name ?? event.sender_id.slice(0, 12);
  const timeHtml = Number.isFinite(event.created_at)
    ? `<span class="timeline-time"><time>${e(formatMessageTime(event.created_at))}</time></span>` : '';
  const head = outgoing
    ? `<div class="timeline-head outgoing-head">${timeHtml}</div>`
    : `<div class="timeline-head incoming-head"><span class="timeline-sender">${e(senderName)}</span>${timeHtml}</div>`;
  const receipt = outgoing ? renderGroupReceipt(event, g.receipt?.id === event.id) : '';
  const thumb = payload?.thumb_base64;
  const validThumb = typeof thumb === 'string' && base64Pattern.test(thumb);
  const asset = event.asset;
  const localPath = asset?.state === 'available' ? asset.local_path : null;
  const downloadable = Boolean(asset && canSend && !['available', 'fetching'].includes(asset.state));

  if (payload && event.kind === 'file') {
    const fileName = payload.name || '文件';
    const { ext } = splitDisplayFileName(fileName);
    const extText = ext ? ext.replace(/^\./, '').toUpperCase() : '';
    const badgeLabel = (extText || 'FILE').slice(0, 5);
    const size = asset?.size ?? payload.size ?? 0;
    const statusText = asset ? groupAssetShortStatus(asset.state) : '';
    const metaParts = [formatBytes(size)];
    if (extText) metaParts.push(extText);
    if (statusText) metaParts.push(statusText);
    const openAction = localPath && !webMode
      ? `<button type="button" class="file-action-btn" data-action="group-open-file" data-id="${e(asset.id)}" title="打开目录" aria-label="打开目录"${disabled(busy)}>${icon('folder')}</button>`
      : '';
    const downloadAction = downloadable
      ? `<button type="button" class="file-action-btn" data-action="group-download" data-id="${e(asset.id)}" title="下载" aria-label="下载"${disabled(busy)}>${icon('download')}</button>`
      : '';
    const actions = openAction + downloadAction;
    const errorInfo = asset ? groupAssetError(asset.state) : null;
    const hasMenu = Boolean((localPath && !webMode) || downloadable);
    const menuBtn = hasMenu ? bubbleMenuButton(event.id, 'group-event') : '';
    return `<article class="group-event timeline-row ${outgoing ? 'outgoing' : 'incoming'}" data-group-event="${e(event.id)}">
      ${head}
      <div class="bubble-line file-bubble-line">
        ${outgoing ? menuBtn : ''}
        <div class="file-bubble">
          ${fileDocIcon(badgeLabel)}
          <div class="file-main">
            <div class="file-name" title="${e(fileName)}">${e(fileName)}</div>
            <div class="file-subline">
              <span class="file-size">${e(metaParts.join(' · '))}</span>
              ${actions ? `<span class="file-actions">${actions}</span>` : ''}
            </div>
            ${errorInfo ? `<div class="file-error${errorInfo.warning ? ' warning' : ''}">${e(errorInfo.text)}</div>` : ''}
          </div>
        </div>
        ${outgoing ? '' : menuBtn}
      </div>
      ${receipt}</article>`;
  }

  if (payload && event.kind === 'image') {
    const alt = payload.name || '图片';
    let imageControl;
    if (localPath && asset) {
      imageControl = `<button type="button" class="chat-image-button" data-action="group-open-image" data-id="${e(asset.id)}"${disabled(busy)} aria-label="查看图片" title="查看图片">
        <img class="chat-image" data-image-path="${e(localPath)}" alt="${e(alt)}">
      </button>`;
    } else if (validThumb) {
      if (downloadable && asset) {
        imageControl = `<button type="button" class="chat-image-button" data-action="group-download" data-id="${e(asset.id)}"${disabled(busy)} aria-label="下载原图" title="点击下载原图">
          <img class="chat-image" src="data:image/png;base64,${e(thumb)}" alt="${e(alt)}">
        </button>`;
      } else {
        imageControl = `<div class="chat-image-button"><img class="chat-image" src="data:image/png;base64,${e(thumb)}" alt="${e(alt)}"></div>`;
      }
    } else {
      imageControl = '<div class="chat-image-button"><span class="sticker-placeholder">图片</span></div>';
    }
    const hasMenu = Boolean((localPath && !webMode) || downloadable || localPath);
    const menuBtn = hasMenu ? bubbleMenuButton(event.id, 'group-event') : '';
    const statusMeta = asset && asset.state !== 'available'
      ? `<div class="timeline-meta">${formatBytes(asset.size)} · ${e(groupAssetFullStatus(asset.state))}${downloadable ? ` ${button('下载原图', 'group-download', { id: asset.id, css: 'link', blocked: busy })}` : ''}</div>`
      : '';
    return `<article class="group-event timeline-row ${outgoing ? 'outgoing' : 'incoming'}" data-group-event="${e(event.id)}">
      ${head}
      <div class="bubble-line">
        ${outgoing ? menuBtn : ''}
        <div class="chat-image-wrap">${imageControl}</div>
        ${outgoing ? '' : menuBtn}
      </div>
      ${statusMeta}${receipt}</article>`;
  }

  if (payload && event.kind === 'sticker') {
    const packKind = payload.pack_kind === 'builtin' ? 'builtin' : 'custom';
    const stickerKindClass = packKind === 'builtin' ? ' builtin' : ' custom';
    const showTooltip = !(outgoing === false && packKind !== 'builtin');
    const title = payload.title || '表情';
    const tooltipLabel = payload.pack_name ? `${payload.pack_name} · ${title}` : title;
    const tooltip = showTooltip && tooltipLabel ? ` title="${e(tooltipLabel)}"` : '';
    const localStickerPath = event.sticker?.original_path || event.sticker?.thumb_path;
    let contentMarkup;
    if (localStickerPath) {
      contentMarkup = `<img class="sticker-img" data-sticker-path="${e(localStickerPath)}" data-sticker-thumb="${e(event.sticker?.thumb_path || '')}" alt="${e(title)}">`;
    } else if (validThumb) {
      contentMarkup = `<img class="sticker-img" data-sticker-inline="1" src="data:image/png;base64,${e(thumb)}" alt="${e(title)}">`;
    } else {
      contentMarkup = `<div class="sticker-placeholder"><strong>${e(title)}</strong></div>`;
    }
    return `<article class="group-event timeline-row ${outgoing ? 'outgoing' : 'incoming'}" data-group-event="${e(event.id)}">
      ${head}
      <div class="bubble-line sticker-bubble-line">
        <div class="sticker-bubble${stickerKindClass}"${payload.hash ? ` data-sticker-hash="${e(payload.hash)}"` : ''}${tooltip}>
          ${contentMarkup}
        </div>
      </div>
      ${receipt}</article>`;
  }

  const text = event.kind === 'member_leave' ? '已退出群聊' : payload ? payload.text ?? payload.name ?? payload.title ?? '群消息' : '等待同步消息密钥';
  const canPreview = event.kind === 'markdown' && Array.isArray(event.markdown) && event.markdown.length > 0;
  const rich = canPreview && !g.markdownSourceKeys?.has(event.id) ? renderMarkdown(event.markdown) : '';
  const menuBtn = bubbleMenuButton(event.id, 'group-event');
  return `<article class="group-event timeline-row ${outgoing ? 'outgoing' : 'incoming'}" data-group-event="${e(event.id)}">
    ${head}
    <div class="bubble-line text-bubble-line">
      ${outgoing ? menuBtn : ''}
      <div class="msg-bubble${rich ? ' markdown-bubble' : ''}" data-group-event-key="${e(event.id)}">${rich || e(text)}</div>
      ${outgoing ? '' : menuBtn}
    </div>
    ${receipt}</article>`;
}

function renderGroups(state) {
  const g = state.groups;
  if (!g.catalog && !g.selected) return '<p role="status">正在读取会话设备…</p>';
  const details = g.details;
  const local = details?.local_id;
  const busy = state.busy.has('group-action');
  const disabledAction = disabled(busy);
  let content;
  if (g.selected && !details) {
    content = '<p role="status">正在读取群消息…</p>';
  } else if (!details) {
    content = `<form data-form="group-create" class="group-form">
      <label for="group-name">群名称</label><input id="group-name" value="${e(g.name)}" maxlength="128" required${disabledAction}>
      ${renderGroupPicker(g, busy)}
      <button type="submit" class="btn btn-primary btn-sm"${disabled(busy || !g.members.size)}>创建</button></form>`;
  } else {
    const members = new Map(details.members.map((m) => [m.id, m]));
    const canSend = groupCanSend(details);
    const events = details.events.map((event) => renderGroupEvent(event, {
      local, members, canSend, busy, g, webMode: state.webMode,
    })).join('');
    content = `<section class="group-conversation">
      ${details.control_pending ? '<p role="status">群聊变更已保存在本机，等待送达。</p>' : ''}
      ${g.backfilled > 0 ? button(`补收了 ${g.backfilled} 条分区消息 · 查看历史`, 'group-backfill', { css: small }) : ''}
      <div class="group-timeline" aria-label="群消息">${events || '<p>暂无消息</p>'}</div>
      ${canSend ? '' : `<p>${details.status === 'active' ? '安全运行时未启动。' : '已离开群聊，历史记录只读。'}</p>`}</section>`;
  }
  return content;
}

function renderGroupInfo(state) {
  const g = state.groups;
  const details = g.details;
  if (!g.infoOpen || !details) return '';
  const local = details.local_id;
  const busy = state.busy.has('group-action');
  const canSend = groupCanSend(details);
  const canAdd = groupCanAdd(details);
    const addForm = canAdd && g.adding ? `<form data-form="group-add" class="group-form">
      ${renderGroupPicker(g, busy)}
      <div class="section-actions">${button('取消', 'group-cancel-add', { css: small, blocked: busy })}<button type="submit" class="btn btn-primary btn-sm"${disabled(busy || !g.members.size || g.members.size > groupMemberLimit(g))}>添加</button></div>
    </form>` : '';
    const successors = details.members.filter((item) => item.state === 'active' && item.joined && item.id !== local)
      .sort((a, b) => Number(Boolean(b.online)) - Number(Boolean(a.online)) || Number(Boolean(b.paired)) - Number(Boolean(a.paired)));
    const confirmation = g.exit && canSend ? `<dialog class="group-exit" aria-label="确认退出群聊">
      ${local === details.owner_id ? `<p>群聊只能有一位群主。退出前请选择转移或解散。若对方离线，变更会留在本机，重连后再送达。</p>
        ${successors.length ? `<label for="group-successor">继任群主</label><select id="group-successor"><option value="">请选择成员</option>${successors.map((item) => `<option value="${e(item.id)}"${item.id === g.successor ? ' selected' : ''}>${e(item.name)} · ${e(item.id.slice(0, 12))}</option>`).join('')}</select>
        ${button('转移群主并退出', 'group-transfer', { css: 'btn-primary btn-sm', blocked: busy || !g.successor })}` : ''}
        <p>解散后无法恢复，群聊将从所有成员的会话列表移除，本地历史不会删除。</p>${button('解散群聊', 'group-dissolve', { css: 'btn-danger btn-sm', blocked: busy })}`
      : `<p>退出后将停止发送和接收消息。历史记录仍可查看。</p>${button('确认退出', 'group-leave', { css: 'btn-danger btn-sm', blocked: busy })}`}
      ${button('取消', 'group-cancel-exit', { css: small, blocked: busy })}</dialog>` : '';
    const memberList = details.members.map((member) => {
      const isLocal = member.id === local;
      const left = member.state !== 'active';
      const online = !left && (isLocal || member.online === true);
      const presence = left ? '已离开' : online ? '在线' : '离线';
      return `<li class="group-roster-row" title="设备号：${e(member.id)}">
        ${renderGroupRosterAvatar(isLocal ? '' : member.id, !isLocal && member.paired === true)}
        <span class="group-roster-name">${e(member.name)}${isLocal ? ' <small>（本机）</small>' : ''}</span>
        ${member.id === details.owner_id ? `<span class="group-owner-badge">${icon('crown')}群主</span>` : ''}
        <span class="group-member-presence${online ? ' online' : ''}">${presence}</span>
      </li>`;
    }).join('');
    return `<aside id="group-info" class="group-info-panel" aria-label="群聊信息">
      <header><h2>群信息</h2>${iconButton('关闭群信息', 'close', 'group-close-info', { css: 'sm' })}</header>
      <div class="group-info-content"><div class="group-info-name">${defaultAvatar(true)}<h3>${e(details.name)}</h3>${canAdd && g.renameDraft == null ? iconButton('编辑群名称', 'pencil', 'group-open-rename', { css: 'sm', blocked: busy }) : ''}</div>
        ${canAdd && g.renameDraft != null ? `<form data-form="group-rename" class="group-form">
          <label for="group-rename-name">群名称</label><input id="group-rename-name" value="${e(g.renameDraft)}" maxlength="128" required aria-describedby="group-rename-hint"${disabled(busy)}>
          <small id="group-rename-hint">群名称最多 128 字节。</small>
          ${state.view.notice?.error ? notice(state.view.notice) : ''}
          <div class="section-actions">${button('取消', 'group-cancel-rename', { css: small, blocked: busy })}<button type="submit" class="btn btn-primary btn-sm"${disabled(busy || !validGroupName(g.renameDraft))}>保存</button></div>
        </form>` : ''}
        <section class="group-members" aria-label="群成员"><div class="group-members-heading"><h4>群成员 <small>${details.members.length}</small></h4>
        ${canAdd ? iconButton('添加成员', 'plus', 'group-open-add', { css: 'sm', blocked: busy || g.adding }) : ''}</div>
        <ul>${memberList}</ul></section>
        ${addForm}
      </div>
      ${canSend ? `<footer>${button('退出群聊', 'group-confirm-exit', { css: 'btn-danger btn-sm', blocked: busy })}</footer>` : ''}
      ${confirmation}</aside>`;
}

function remainingSecondsPlaceholder(state) {
  return state._remainingSeconds ?? 0;
}

function renderHistoryRecovery(state) {
  const message = state.snapshot?.history_error || '本地历史记录无法读取。';
  const confirm = state.confirmHistoryReset
    ? `<div class="inline-confirm" role="group" aria-label="确认重置本地历史">
        <p>将删除无法解密的加密历史库与数据库密钥，并重新创建空的历史库。设备身份、配对记录与已接收文件不会改变。</p>
        <div class="inline-confirm-actions">${cancellation('cancel-reset-history')}${button('确认重置本地历史', 'reset-local-history', { css: 'btn-sm btn-danger', blocked: state.busy.has('reset-history') })}</div>
      </div>`
    : button('重置本地历史…', 'ask-reset-history', { css: 'btn-sm btn-danger' });
  return `<div class="empty-card" role="alert">
    <strong>本地历史无法读取</strong>
    <p>${e(message)}</p>
    <p>配对与设备记录保存在独立的明文库中，重置历史不会影响它们。</p>
    ${confirm}
  </div>`;
}

const firewallHint = '若无法发现或连接设备，请在 Windows Defender 防火墙中允许抛猫通过专用网络，勿关闭防火墙或对公网开放端口。';
const currentFirewallHint = (state) => state.snapshot?.firewall_hint || firewallHint;
function renderScanPlan(state) {
  const plan = state.scan;
  return `<div class="section-header"><h2>多网卡受限 IPv4 扫描范围</h2>${button('刷新范围', 'refresh-scan', { css: small, blocked: state.scanLoading })}</div>
    ${plan ? `<p class="muted-text">总目标上限：${e(plan.total_targets)}（并发 ≤ ${e(plan.max_concurrency)}，速率 ≤ ${e(plan.max_probes_per_second)}/秒）；已跳过 ${e(plan.skipped_interfaces)} 个回环/公网/IPv6 接口。</p>
    ${plan.interfaces.length ? `<div class="card-stack">${plan.interfaces.map((item) => `<div class="scan-iface-card">
      <strong>${e(item.interface_name)} · ${e(item.local_ip)}/${e(item.original_prefix)}</strong>
      <span>${item.subnet_restricted ? '大网段已收窄至' : '网段'} /${e(item.effective_prefix)}，计划探测 ${e(item.planned_count)} 个候选${item.dropped_by_budget > 0 ? `，按全局上限截断 ${e(item.dropped_by_budget)} 个地址` : ''}</span>
    </div>`).join('')}</div>` : '<p class="muted-text">未检测到可扫描的私网或链路本地 IPv4 接口。</p>'}`
    : `<p class="muted-text">${state.scanError ? '无法读取本机网络接口，请重试或使用手动连接。' : '正在计算受限局域网扫描范围…'}</p>`}`;
}

function endpointText({ address, port }) {
  return `${address.includes(':') && !address.startsWith('[') ? `[${address}]` : address}:${port}`;
}

function relayPeerEntry(peer) {
  return typeof peer === 'string' ? { did_prefix: peer, display_name: null } : (peer || {});
}

function renderRelayPairing(state, active) {
  if (!active) return '';
  const snapshot = state.snapshot;
  const peers = snapshot?.relay_pairing_peers ?? [];
  const supported = snapshot?.relay_pairing_available === true;
  const relay = snapshot?.relay_status;
  const relayEnabled = state.settings?.relay_enabled === true;
  const localPrefix = String(snapshot?.identity?.device_id ?? '').slice(0, 16);
  let body;
  if (!relayEnabled) {
    body = '<p class="muted-text">公网中继未启用：请在「设置 → 中继发现」开启并填写 wss:// 地址，即可跨网络发现并配对。</p>';
  } else if (!relay?.online) {
    body = `<p class="muted-text">${e(`中继未连接（${relay?.state_label ?? '连接中'}）。请检查地址、网络与证书，或先测试连接。`)}</p>`;
  } else if (!supported) {
    body = '<p class="muted-text">当前 Relay 服务端协议版本过旧，中继配对不可用；请升级 Relay 服务端。</p>';
  } else if (!peers.length) {
    body = '<p class="muted-text">正在等待同一 Relay 上的其他配对模式设备…</p>';
  } else {
    body = `<div class="card-stack">${peers.map((peer) => {
      const entry = relayPeerEntry(peer);
      const prefix = String(entry.did_prefix || '');
      const name = String(entry.display_name || '').trim();
      return `<button type="button" class="candidate-card" ${dataAction('relay-peer', prefix)}${disabled(state.busy.has('connect-pairing'))}>
        <span class="candidate-info"><span class="candidate-name">${e(name || `${prefix.slice(0, 8)}…`)}</span><span class="candidate-meta">${e(name ? `广播名称 · 设备 ID 前缀 ${prefix}（请与对端核对）` : `设备 ID 前缀 ${prefix}（请与对端核对）`)}</span></span>
        ${pill('经公网中继发起配对', 'warning')}
      </button>`;
    }).join('')}</div>`;
  }
  return `<div class="section-header"><h2>同一公网中继上的配对模式设备（未认证）</h2>${localPrefix ? `<span class="muted-text mono">本机前缀 ${e(`${localPrefix.slice(0, 8)}…`)}</span>` : ''}</div>${body}`;
}

const deviceRelayCandidateKey = ({ via, peer, window }) => `${via}:${peer}:${window}`;

function renderDeviceRelayPairing(state, active, connecting) {
  if (!active) return '';
  const candidates = state.snapshot?.device_relay_pairing_candidates ?? [];
  return `<div class="section-header"><h2>设备中继候选（未认证）</h2></div>
    ${candidates.length ? `<div class="card-stack">${candidates.map((candidate) => {
      const prefix = candidate.peer.slice(0, 16);
      const title = candidate.display_name || `设备 ${prefix.slice(0, 8)}…`;
      return `<button type="button" class="candidate-card" ${dataAction('device-relay-peer', deviceRelayCandidateKey(candidate))}${disabled(connecting)}>
        <span class="candidate-info"><span class="candidate-name" title="${e(title)}">${e(title)}</span><span class="candidate-meta">设备 ID 前缀 ${e(prefix)} · 未经身份认证 · 请核对短码</span></span>
        ${pill(deviceRelayLabel(state, candidate.via), 'warning')}
      </button>`;
    }).join('')}</div>` : '<p class="muted-text">正在等待经已配对设备发现其他配对模式设备…</p>'}`;
}

function renderDiscovery(state, seconds) {
  const active = state.pairingActive;
  const busy = state.busy.has('pairing-mode');
  const connecting = state.busy.has('connect-pairing');
  // 已在 Relay 配对候选中展示的同一设备不再重复出现在局域网候选列表。
  const relayPrefixes = new Set();
  const relayNames = new Set();
  for (const peer of state.snapshot?.relay_pairing_peers ?? []) {
    const entry = relayPeerEntry(peer);
    const prefix = String(entry.did_prefix || '').toLowerCase();
    if (prefix) relayPrefixes.add(prefix);
    const name = String(entry.display_name || '').trim();
    if (name) relayNames.add(name);
  }
  const lanCandidates = state.candidates.filter((candidate) => {
    const did = String(candidate.device_id_prefix || '').toLowerCase();
    if (did && relayPrefixes.has(did)) return false;
    if (!did && relayNames.has(candidate.display_name)) return false;
    return true;
  });
  return `<section class="card pairing-mode-card" aria-label="配对模式">
    <div class="pairing-mode-head"><span class="inline-panel-icon">${icon('radio')}</span><div>
      <strong>${active ? '配对模式已开启' : '配对模式未开启'}</strong>
      <p>${active ? `剩余有效时间 <span data-countdown>${e(timerText(seconds))}</span>，到期自动停止发现未知设备` : '仅在双方均开启配对模式时才允许发现未知设备与配对握手。'}</p>
    </div></div>
    ${active ? `<progress class="pairing-progress" max="180" value="${e(seconds)}" aria-label="配对模式剩余有效时间"></progress>
      <div class="pairing-mode-buttons">${button('关闭配对模式', 'exit-mode', { css: danger, blocked: busy })}${button('重新计时 3 分钟', 'enter-mode', { blocked: busy })}</div>`
      : button('开启配对模式（3 分钟）', 'enter-mode', { css: 'btn-primary btn-block', blocked: busy })}
  </section>
  <div class="section-header"><h2>局域网候选设备（未认证）</h2></div>
  ${active && lanCandidates.length ? `<div class="card-stack">${lanCandidates.map((candidate) => `<button type="button" class="candidate-card" ${dataAction('candidate', candidate.id)}${disabled(connecting)}>
    <span class="candidate-info"><span class="candidate-name">${e(candidate.display_name)}</span><span class="candidate-meta">${e([endpointText(candidate), candidate.interface_description, candidate.source, '未经身份认证'].filter(Boolean).join(' · '))}</span></span>
    ${pill('发起配对', 'warning')}
  </button>`).join('')}</div>` : `<p class="muted-text">${active ? state.candidateError ? '无法读取候选设备，请重试或使用手动连接。' : (lanCandidates.length === 0 && (state.snapshot?.relay_pairing_peers?.length ?? 0) > 0 ? '局域网未发现其他设备；已通过中继发现的设备见下方。' : '正在搜索同一局域网内处于配对模式的抛猫设备…') : '配对模式关闭时不会广播或发现未知设备。'}</p>`}
  ${renderDeviceRelayPairing(state, active, connecting)}
  ${renderRelayPairing(state, active)}
  ${renderScanPlan(state)}
  <div class="card manual-form-card">
    ${button(state.manual.open ? '收起手动 IP / 端口连接' : '手动 IP / 端口连接', 'toggle-manual')}
    ${state.manual.open ? `<p class="muted-text">手动地址仅作为未授信候选，不替代双方短码核对与公钥认证。</p>
      <form class="manual-form-card" data-form="manual">
        <label class="field-group"><span class="field-label">对端 IP 地址（IPv4 或 IPv6）</span><input class="text-input" id="manual-host" placeholder="例如 192.168.1.23 或 fd00::23" value="${e(state.manual.host)}" spellcheck="false" autocomplete="off"></label>
        <label class="field-group"><span class="field-label">端口</span><input class="text-input" id="manual-port" inputmode="numeric" value="${e(state.manual.port)}" autocomplete="off"></label>
        ${submit(connecting ? '正在发起安全握手…' : '发起安全配对连接', connecting)}
      </form>` : ''}
    ${notice(state.discoveryNotice)}
  </div>
  <aside class="firewall-card"><strong>Windows 防火墙</strong><p>${e(currentFirewallHint(state))}</p></aside>`;
}

function subpageHeader(title) {
  return `<div class="top-bar-left">${backButton()}<div class="page-title-group"><h1 tabindex="-1">${e(title)}</h1></div></div>`;
}

function chatDevice(state) {
  return state.devices?.find((item) => item.id === state.chat?.peerId);
}

function renderChatHeader(state, { showBack = true } = {}) {
  const device = chatDevice(state);
  const online = onlineInfo(state, device);
  const title = device ? formatDeviceTitle(device) : state.chat.title;
  return `<div class="top-bar-left">${showBack ? backButton() : ''}<div class="page-title-group">
    <h1 tabindex="-1" title="${e(title)}">${e(title)}</h1>
    <div class="page-title-sub">${online
      ? `<button class="transport-badge-btn" type="button" ${dataAction('toggle-transport-panel')} title="查看或切换联通方式（仅本次会话生效）">${pill(formatTransportBadge(state, online), 'success')} <span aria-hidden="true">▾</span></button>`
      : pill('离线 · 只读', 'neutral')}</div>
  </div></div><div class="top-bar-actions">${device?.pairing_state === 'available' ? iconButton('新建群聊', 'plus', 'group-new', { id: device.id, css: 'sm', blocked: state.busy.has('group-action') }) : ''}${reconnectButton(device, Boolean(online), state.busy.has('reconnect'))}
    ${device && device.pairing_state !== 'available'
      ? button('清理会话', 'ask-clear-session', { id: device.id, css: 'btn-sm btn-danger', blocked: state.busy.has('clear-session') })
      : iconButton('清空记录', 'trash', 'ask-clear', { css: 'sm danger', blocked: state.chat.busy })}
  </div>`;
}

function renderTransportStrip(state) {
  const chat = state.chat;
  const online = onlineInfo(state, chatDevice(state));
  if (!chat || !online || !chat.showTransportPanel) return '';
  const paths = Array.isArray(online.paths) ? online.paths : [];
  const pending = chat.pendingSwitchPath;
  const rows = paths.length
    ? paths.map((p) => {
      const key = `${p.transport_kind}|${p.address}`;
      const rtt = typeof p.rtt_ms === 'number' && p.rtt_ms >= 0 ? ` · ${p.rtt_ms} ms` : '';
      const statusText = p.verified ? `已验证可达${rtt}` : '缓存网口';
      return `<div class="transport-path-row">
        <div class="transport-path-info">
          <div class="transport-path-title">${e(formatTransportPathTitle(state, p))}</div>
          <div class="transport-path-meta">${e(statusText)}</div>
        </div>
        ${p.is_active ? pill('当前', 'success') : p.verified && p.transport_kind !== 'device_relay' ? button(chat.switchingTransportKey === key ? '切换中…' : '切换', 'request-switch-transport', { id: key, css: 'btn-sm', blocked: chat.busy || Boolean(chat.switchingTransportKey) }) : ''}
      </div>`;
    }).join('')
    : `<div class="transport-path-meta">当前活跃连接：${e(formatTransportBadge(state, online))}</div>`;
  const confirmBar = pending ? `<div class="inline-confirm" role="group" aria-label="确认切换通道">
    <p>当前有文件正在传输，立即切换联通方式可能会中断传输。是否继续切换？</p>
    <div class="inline-confirm-actions">
      ${cancellation('cancel-switch-transport')}
      ${button('继续切换', 'confirm-switch-transport', { css: 'btn-sm btn-danger', blocked: chat.busy })}
    </div>
  </div>` : '';
  return `<div class="transport-panel" role="region" aria-label="联通方式切换">
    <div class="transport-panel-header">
      <div><strong>联通方式（仅本次会话生效）</strong><div class="transport-path-meta">默认按 AWDL > 局域网 > IPv6 直连 > 设备中继 > 公网中继自动优选，断开重连后恢复。</div></div>
      ${button('收起', 'toggle-transport-panel', { css: 'btn-sm' })}
    </div>
    <div class="transport-path-list">${rows}</div>
    ${confirmBar}
  </div>`;
}

function renderChatTimeline(state) {
  const chat = state.chat;
  const online = Boolean(onlineInfo(state, chatDevice(state)));
  const device = chatDevice(state);
  const peerName = device ? formatDeviceTitle(device) : chat.title;
  const items = chat.timeline;
  const loadingOlder = chat.loadingOlder ? '<div class="chat-loading-older" role="status">正在加载更早消息…</div>' : '';
  const body = items.length ? items.map(({ type, data }) => type === 'file'
    ? renderFileBubble(data, online, chat.busy, chat.fileTransferRates.get(data.file_id)?.bytesPerSecond, peerName)
    : data.sticker
      ? renderStickerBubble(data, online, chat.busy, peerName)
      : renderTextBubble(data, online, chat.busy, chat.markdownSourceKeys, peerName)).join('')
    : `<p class="chat-empty">${chat.loading ? '正在读取聊天和文件记录…' : `暂无消息或文件记录。${online ? '可将普通文件拖入窗口发送。' : ''}`}</p>`;
  const newMessages = chat.hasNewMessages ? '<button type="button" class="new-messages-pill" data-action="scroll-latest">有新消息</button>' : '';
  return `${loadingOlder}${body}${newMessages}`;
}

export function renderStickerPanel(state) {
  if (!state.stickerPickerOpen) return '';
  const packs = state.stickerPacks;
  if (!packs) {
    return `<div class="sticker-picker" role="dialog" aria-label="表情选择器">
      <div class="sticker-picker-body"><p class="sticker-empty">正在读取表情包…</p></div>
    </div>`;
  }
  const busy = state.busy.has('sticker');
  const builtin = packs.find((pack) => pack.builtin) || { id: 'builtin', name: '默认表情', entries: [] };
  const customPacks = packs.filter((pack) => !pack.builtin);
  const favoritesPack = customPacks.find((pack) => pack.name === '收到的表情');
  const packTabs = customPacks.filter((pack) => pack !== favoritesPack);
  const requestedTab = state.stickerActiveTab || 'default';
  const activeCustom = packTabs.find((pack) => pack.id === requestedTab);
  const mode = requestedTab === 'favorites' ? 'favorites' : activeCustom ? 'pack' : 'default';
  const title = mode === 'default' ? '默认表情' : mode === 'favorites' ? '收藏表情' : activeCustom.name;
  const allEntries = new Map();
  for (const pack of [builtin, ...customPacks]) {
    for (const entry of pack.entries || []) {
      if (!allEntries.has(entry.hash)) allEntries.set(entry.hash, entry);
    }
  }
  const entryButton = (entry) => `<button type="button" class="sticker-pick-item" data-action="send-sticker" data-id="${e(entry.hash)}" title="${e(entry.title)}" aria-label="${e(entry.title)}"${disabled(busy)}>
    <img data-sticker-thumb-hash="${e(entry.hash)}"${entry.thumb_path ? ` data-sticker-thumb-fallback="${e(entry.thumb_path)}"` : ''} alt="${e(entry.title)}">
  </button>`;
  const grid = (entries, emptyText) => entries.length
    ? `<div class="sticker-grid">${entries.map(entryButton).join('')}</div>`
    : `<p class="sticker-empty">${e(emptyText)}</p>`;
  const recentEntries = (state.stickerRecent || []).map((hash) => allEntries.get(hash)).filter(Boolean).slice(0, 12);
  let body = '';
  if (mode === 'default') {
    if (recentEntries.length) {
      body += `<section class="sticker-section"><h4>最近使用</h4>${grid(recentEntries, '')}</section>`;
    }
    body += `<section class="sticker-section"><h4>${e(builtin.name || '默认表情')}</h4>${grid(builtin.entries || [], '暂无内置表情')}</section>`;
  } else if (mode === 'favorites') {
    body = grid(favoritesPack?.entries || [], '暂无收藏表情，收到贴纸后点「添加到表情」即可收藏。');
  } else {
    body = grid(activeCustom.entries || [], '这个表情包里还没有表情。');
  }
  const headerActions = mode === 'pack'
    ? button('删除表情包', 'delete-sticker-pack', { id: activeCustom.id, css: 'btn-link', blocked: busy })
    : '';
  const tabs = [
    `<button type="button" class="sticker-tab${mode === 'default' ? ' active' : ''}" data-action="select-sticker-tab" data-id="default" title="默认表情" aria-label="默认表情" aria-selected="${mode === 'default'}">${icon('sticker')}</button>`,
    `<button type="button" class="sticker-tab${mode === 'favorites' ? ' active' : ''}" data-action="select-sticker-tab" data-id="favorites" title="收藏表情" aria-label="收藏表情" aria-selected="${mode === 'favorites'}">${icon('heart')}</button>`,
    ...packTabs.map((pack) => {
      const coverHash = pack.cover_hash || pack.entries?.[0]?.hash || '';
      const active = mode === 'pack' && activeCustom?.id === pack.id;
      return `<button type="button" class="sticker-tab${active ? ' active' : ''}" data-action="select-sticker-tab" data-id="${e(pack.id)}" title="${e(pack.name)}" aria-label="${e(pack.name)}" aria-selected="${active}">
        ${coverHash ? `<img data-sticker-thumb-hash="${e(coverHash)}" alt="">` : `<span>${e(pack.name.slice(0, 1))}</span>`}
      </button>`;
    }),
    `<button type="button" class="sticker-tab sticker-tab-add" data-action="import-sticker-folder" title="导入表情包文件夹" aria-label="导入表情包文件夹"${disabled(busy)}>${icon('folder')}</button>`,
  ].join('');
  return `<div class="sticker-picker" role="dialog" aria-label="表情选择器">
    <div class="sticker-picker-head"><strong>${e(title)}</strong><div class="section-actions">${headerActions}</div></div>
    <div class="sticker-picker-body">${body}</div>
    <div class="sticker-tabbar" role="tablist" aria-label="表情分类">${tabs}</div>
  </div>`;
}

function activeComposer(state) {
  if (state.snapshot?.history_error) return null;
  if (state.page === 'groups' && groupCanSend(state.groups.details)) return state.groups;
  return state.chat;
}

function composerBusy(state, composer) {
  return composer === state.groups ? state.busy.has('group-action') : composer.busy;
}

function renderChatComposer(state, composer) {
  const group = composer === state.groups;
  const online = group ? null : onlineInfo(state, chatDevice(state));
  const relayRoute = online?.transport_kind === 'relay' ? '通过公网中继'
    : online?.transport_kind === 'device_relay' ? deviceRelayLabel(state, online.address) : '';
  const relayBanner = relayRoute
    ? `<div class="chat-relay-banner" role="status">当前${e(relayRoute)}（仅支持单文件小于 200 MiB；大文件请改用直连或有线）</div>`
    : '';
  const disconnected = isWebDisconnected(state);
  const busy = composerBusy(state, composer) || disconnected;
  const blocked = busy || !composer.draft.trim();
  const markdownFallback = !group && composer.draftFormat === 'markdown' && online?.markdown_supported !== true
    ? '<span class="chat-composer-hint" role="status">当前连接不支持 Markdown，对方将看到源文。</span>'
    : '';
  const replacement = composer.reedit ? `<div class="chat-clear-bar" role="status"><span>撤回消息与当前草稿格式不同。替换会丢弃当前草稿。</span><div class="section-actions">${cancellation('cancel-reedit')}${button('替换草稿', 'confirm-reedit', { css: 'btn-sm btn-danger' })}</div></div>` : '';
  return (group || online) ? `${relayBanner}${replacement}<div class="chat-composer-anchor">${renderStickerPanel(state)}<form class="chat-composer" data-form="message">
    <div class="chat-composer-box">
      <textarea id="chat-text" rows="2" aria-label="消息" placeholder="输入要加密发送的消息…" autocomplete="off">${e(composer.draft)}</textarea>
      <div class="chat-composer-actions">
        <span class="chat-composer-hint">Enter 发送 · Shift+Enter 换行 · 可拖入/粘贴文件</span>
        <div class="chat-composer-buttons">
          <button type="button" class="chat-format-btn" data-action="pick-composer-files" aria-label="选择文件" title="选择文件"${disabled(busy)}>${icon('clip')}</button>
          <button type="button" class="chat-format-btn" data-action="pick-composer-images" aria-label="选择图片" title="选择图片"${disabled(busy)}>${icon('image')}</button>
          <button type="button" class="chat-format-btn" data-action="toggle-sticker-picker" aria-pressed="${state.stickerPickerOpen}" aria-label="表情" title="选择表情">${icon('sticker')}</button>
          <button type="button" class="chat-format-btn" data-action="toggle-markdown" aria-pressed="${composer.draftFormat === 'markdown'}" aria-label="Markdown" title="仅将当前消息以 Markdown 发送">${icon('markdown')}</button>
          <button type="submit" class="chat-send-btn" id="send-message-button" aria-label="发送" title="发送"${disabled(blocked)}>${icon('sendUp')}</button>
        </div>
      </div>
      ${markdownFallback}
    </div>
  </form></div>` : '<div class="chat-offline-banner" role="status">设备当前离线，可浏览历史消息与文件；在线且通过双向身份认证后方可发送（不提供离线队列）。</div>';
}

const settingGroup = (title, content) => `<section class="settings-group"><h2>${e(title)}</h2><div class="settings-card">${content}</div></section>`;
const settingRow = (title, description, controls = '', className = '') => `<div class="setting-row"><div class="setting-main"><strong>${e(title)}</strong>${description}</div>${controls ? `<div class="setting-controls ${e(className)}">${controls}</div>` : ''}</div>`;
const settingText = (text, css = '') => `<div class="setting-desc ${e(css)}">${e(text)}</div>`;
const toggle = (label, key, value, blocked) => `<label class="toggle-label"><input type="checkbox" class="toggle-input" data-setting="${e(key)}" aria-label="${e(label)}"${value ? ' checked' : ''}${disabled(blocked)}></label>`;
const settingToggle = (label, key, value, blocked, description = '') => settingRow(label, description, toggle(label, key, value, blocked));
const toggleNames = new Map([
  ['background_on_close', '关闭窗口后后台驻留托盘'], ['pairing_notifications', '配对通知'],
  ['file_notifications', '文件通知'], ['message_notifications', '消息通知'],
  ['file_transfer_prompt', '接收文件前确认'], ['relay_enabled', '启用公网中继发现与配对'],
]);

function settingList(entries, format, empty, error) {
  if (!entries?.length) return settingText(entries ? empty : error || '正在读取…');
  return `<ul class="net-list">${entries.map((entry) => `<li>${e(format(entry))}</li>`).join('')}</ul>`;
}

function renderDeviceRelayIntro({ busy, error, disableFailed }) {
  return `<section class="device-relay-intro" aria-labelledby="device-relay-intro-title">
    <strong id="device-relay-intro-title">首次使用设备中继</strong>
    <p>设备中继默认开启，只为两台已配对且直连本机的设备转发密文。转发会占用本机带宽，但不会读取消息或文件内容。可在「设置 → 设备中继」随时修改。</p>
    ${error ? notice({ text: error, error: true }) : ''}
    <div class="section-actions">
      ${button(disableFailed ? '重试关闭设备中继' : '关闭设备中继', 'disable-device-relay-intro', { css: small, blocked: busy })}
      ${button('知道了', 'dismiss-device-relay-intro', { css: 'btn-primary btn-sm', blocked: busy || disableFailed })}
    </div>
  </section>`;
}

function renderSettings(state) {
  const { snapshot, network, settings } = state;
  const identity = snapshot?.identity;
  const canReset = identity?.status === 'key_unavailable';
  const login = state.loginOverride ?? snapshot?.login_item_status;
  const settingsBusy = state.busy.has('settings') || state.settingsLoading;
  const directory = downloadDir(snapshot);
  const logPath = snapshot?.log_file_path;
  const protection = identity?.protection_level;
  const protectionLabel = /^(windows[_ -]?)?dpapi/i.test(protection ?? '') && !protection.includes('用户') ? 'Windows DPAPI 用户级加密' : protection;
  const identityInfo = (identity?.device_id ? settingText(identity.device_id, 'mono') : '')
    + (protectionLabel ? settingText(`保护级别：${protectionLabel}`) : '')
    + (identity?.detail ? settingText(identity.detail, canReset ? 'warning' : identity.status === 'failed' ? 'danger' : '') : '')
    + (identity ? '' : settingText(state.deviceError ? '无法读取本机身份' : '正在检查本机身份…'));
  const identityControls = canReset && !state.resetIdentity ? button('重置身份', 'ask-reset', { css: 'btn-sm btn-danger' }) : '';
  const resetRow = canReset && state.resetIdentity ? `<div class="setting-row"><div class="inline-confirm"><p>重置将生成新的本机身份，原有设备将不再信任本机，需重新配对。</p><div class="inline-confirm-actions">${cancellation('cancel-reset')}${button('确认重置身份', 'reset-identity', { css: 'btn-sm btn-danger', blocked: state.busy.has('reset-identity') })}</div></div></div>` : '';
  const nameControl = state.nameEditing
    ? `<form class="setting-inline-form" data-form="name">
        <input class="text-input" id="device-name" aria-label="广播展示名称" value="${e(state.nameDraft ?? settings?.device_name ?? '')}" placeholder="留空使用系统名" autocomplete="off"${disabled(!settings)}>
        ${submitIcon('保存', !settings || settingsBusy)}${iconButton('取消', 'close', 'cancel-name', { css: 'sm' })}
      </form>`
    : `<div class="setting-readonly"><span>${e(settings?.device_name || '使用系统名')}</span>${iconButton('编辑', 'pencil', 'edit-name', { css: 'sm', blocked: !settings || settingsBusy })}</div>`;
  const networkControls = button('刷新', 'refresh-network', { css: small, blocked: state.networkLoading });
  const listenPort = snapshot?.listen_port;
  const avatarBusy = state.busy.has('device-avatar');
  const avatarGroup = `<div class="setting-avatar">${renderGroupRosterAvatar('')}
    <div>${settingText(state.hasLocalAvatar ? '自定义头像' : '默认头像')}
      <div class="setting-avatar-actions">${button('选择图片…', 'choose-device-avatar', { css: small, blocked: avatarBusy })}
        ${state.hasLocalAvatar ? button('恢复默认头像', 'reset-device-avatar', { css: small, blocked: avatarBusy }) : ''}
      </div>
    </div></div>`;
  const identityNeedsAttention = identity?.status === 'key_unavailable' || identity?.status === 'failed';
  const deviceDetailsOpen = Boolean(state.deviceDetailsExpanded || identityNeedsAttention);
  const deviceDetailsSummary = identityNeedsAttention
    ? settingText('本机身份异常，请检查', identity?.status === 'failed' ? 'danger' : 'warning')
    : settingText(`监听端口 ${listenPort > 0 ? listenPort : '未启动'} · 身份指纹与网络接口`);
  const deviceDetailsToggle = `<button type="button" class="setting-row setting-disclosure" data-action="toggle-device-details" aria-expanded="${deviceDetailsOpen ? 'true' : 'false'}"${disabled(identityNeedsAttention)}>
    <div class="setting-main"><strong>设备与网络详情</strong>${deviceDetailsSummary}</div>
    <div class="setting-controls"><span class="setting-disclosure-chevron" aria-hidden="true">${icon(deviceDetailsOpen ? 'chevronDown' : 'forward')}</span></div>
  </button>`;
  const deviceDetailsRows = settingRow('本机设备身份（SHA-256 指纹）', identityInfo, identityControls) + resetRow
    + settingRow('本机监听端口', settingText(listenPort > 0 ? String(listenPort) : '未启动', listenPort > 0 ? 'mono' : ''))
    + settingRow('系统主机名', settingText(network.hostname || (state.networkLoading ? '正在读取…' : '不可用')))
    + settingRow('网络接口与 IP', settingList(network.addresses, (item) => `${item.interface_name}: ${item.address}/${item.prefix_length}${item.is_loopback ? '（回环）' : ''}`, '未发现网络地址', network.addressError), networkControls);
  const deviceGroup = settingRow('本机头像', avatarGroup + '<div class="setting-desc" title="头像会同步给支持此功能的设备。支持静态图片和动态 GIF，文件最大 256 KiB；GIF 最大 512 × 512 像素、120 帧。">支持静态图与 GIF（≤ 256 KiB）</div>')
    + settingRow('广播展示名称（留空使用系统名）', nameControl)
    + deviceDetailsToggle
    + (deviceDetailsOpen ? `<div class="setting-disclosure-body">${deviceDetailsRows}</div>` : '');
  const caps = state.capabilities ?? {};
  const disconnected = isWebDisconnected(state);
  const fileGroup = settingRow('默认保存位置', settingText(directory ?? '不可用'),
    caps.pick_directory === false
      ? settingText('由本机客户端管理')
      : button('选择…', 'pick-download-dir', { css: small, blocked: !settings || settingsBusy })
        + (settings?.download_directory ? button('恢复默认', 'reset-download-dir', { css: small, blocked: settingsBusy }) : ''))
    + settingToggle('接收文件前确认', 'file_transfer_prompt', settings?.file_transfer_prompt !== false, !settings || settingsBusy || disconnected,
      settingText(settings?.file_transfer_prompt === false
        ? '自动接收并保存到默认保存位置；同名自动重命名不覆盖'
        : '每次接收前确认；同名自动重命名不覆盖'));
  const relayStatus = snapshot?.relay_status;
  const relayTesting = state.busy.has('relay-test');
  const relayUrlValue = state.relayUrlDraft ?? settings?.relay_url ?? '';
  const relayStatusDesc = settingText('默认关闭。开启后经 WSS 交换已配对设备的候选地址；本机处于配对模式时，同一 Relay 上其他配对模式设备也可互相发现并发起首次配对。优先局域网直连，不上报消息、文件名或备注。服务地址本身即为访问凭证，请勿公开。')
    + settingText(`连接状态：${relayStatus?.state_label ?? (settings?.relay_enabled ? '连接中…' : '已关闭')}${relayStatus?.online ? ` · 已匹配 ${relayStatus.matched_peers ?? 0} 台设备` : ''}`)
    + (relayStatus?.daily_budget_bytes > 0 ? settingText(`今日流量：${formatBytes(relayStatus.used_bytes_today ?? 0)} / ${formatBytes(relayStatus.daily_budget_bytes)}`) : '')
    + (relayStatus?.last_error && !relayStatus.online && settings?.relay_enabled ? settingText(relayStatus.last_error, 'warning') : '');
  const relayUrlControl = state.relayEditing
    ? `<form class="setting-inline-form" data-form="relay-url">
        <input class="text-input" id="relay-url" aria-label="中继服务地址" value="${e(relayUrlValue)}" placeholder="wss://relay.example.com/ws" spellcheck="false" autocomplete="off"${disabled(!settings)}>
        ${submitIcon('保存', !settings || settingsBusy)}${iconButton('取消', 'close', 'cancel-relay', { css: 'sm' })}
      </form>`
    : `<div class="setting-readonly"><span class="mono">${e(settings?.relay_url || '未设置')}</span>${iconButton('编辑', 'pencil', 'edit-relay', { css: 'sm', blocked: !settings || settingsBusy })}</div>`;
  const relayTestControl = `<div class="update-inline-actions">
    ${button(relayTesting ? '测试中…' : '测试连接', 'test-relay', { css: small, blocked: relayTesting })}
  </div>
  ${state.relayTest ? settingText(state.relayTest.message, state.relayTest.ok ? '' : 'warning') : ''}`;
  const relayGroup = settingToggle('启用公网中继发现与配对', 'relay_enabled', Boolean(settings?.relay_enabled), !settings || settingsBusy, relayStatusDesc)
    + settingRow('中继服务地址（WSS）', relayUrlControl)
    + settingRow('连接诊断', relayTestControl);

  const deviceRelay = state.deviceRelay;
  const deviceRelayGroup = settingToggle('允许本设备作为中继', 'device_relay_enabled',
    deviceRelay.settings?.enabled === true, !deviceRelay.settings || deviceRelay.busy || deviceRelay.loading,
    settingText('只控制本机是否为其他已配对设备转发密文，不影响本机使用设备中继或公网中继。')
    + (!deviceRelay.settings && !deviceRelay.error ? settingText('正在读取…') : '')
    + (deviceRelay.error ? settingText(deviceRelay.error, 'warning') : ''))
    + (!deviceRelay.settings && deviceRelay.error ? settingRow('设备中继设置', '',
      button('重试读取', 'refresh-device-relay', { css: small, blocked: deviceRelay.loading })) : '');
  const systemGroup = (caps.launch_at_login === false ? ''
    : settingToggle('登录时启动', 'launch_at_login', login?.state === 'enabled', !login || login.state === 'unavailable' || settingsBusy, settingText(`实际系统状态：${login?.label ?? '正在读取…'}`)))
    + Array.from(toggleNames, ([key, label]) => key === 'relay_enabled' || (state.webMode && key === 'background_on_close')
      ? ''
      : settingToggle(label, key, settings?.[key], !settings || settingsBusy || disconnected)).join('');

  let webSection = '';
  if (state.webMode) {
    const perm = state.webNotificationPermission;
    const permText = perm === 'granted' ? '浏览器通知权限：已授权'
      : perm === 'denied' ? '浏览器通知权限：已被拒绝，请在浏览器地址栏网站设置中手动允许（页内提醒与标签页未读数不受影响）'
      : perm === 'unsupported' ? '当前浏览器不支持系统通知 API（页内提醒与标签页未读数不受影响）'
      : '浏览器通知权限：未申请（开启下方开关时向浏览器请求授权）';
    const webNotifGroup = settingToggle(
      '启用浏览器系统通知',
      'web_browser_notifications',
      Boolean(state.webBrowserNotifications),
      perm === 'unsupported',
      settingText('独立于桌面客户端通知设置，仅对当前浏览器来源生效；多标签页打开时自动去重，不会重复弹窗。')
        + settingText(permText, perm === 'denied' || perm === 'unsupported' ? 'warning' : '')
    );
    webSection = settingGroup('浏览器通知', webNotifGroup);
  } else if (state.webServerStatus !== null || state.settings) {
    const ws = state.webServerStatus;
    const draft = state.webDraft ?? {
      enabled: Boolean(ws?.enabled ?? settings?.web_enabled),
      port: String(ws?.port ?? settings?.web_port ?? 47891),
      tls_mode: ws?.tls_mode ?? settings?.web_tls_mode ?? 'off',
      cert_path: settings?.web_tls_cert_path ?? '',
      key_path: settings?.web_tls_key_path ?? '',
    };
    const webBusy = state.busy.has('web-config');
    const statusText = ws?.running
      ? `运行中：${ws.url} · 活跃连接 ${ws.active_connections ?? 0} 个`
      : `仅绑定 127.0.0.1（端口 ${draft.port || 47891}）`;
    const webControls = iconButton('端口与协议设置', 'sliders', 'web-open-config', { css: 'sm', blocked: webBusy })
      + iconButton('复制浏览器链接', 'copy', 'web-copy-link', { css: 'sm', blocked: webBusy || !ws?.running })
      + iconButton('在浏览器中打开', 'externalLink', 'web-open-browser', { css: 'sm', blocked: webBusy || !ws?.running })
      + toggle('启用本地 Web 模式', 'web_mode_enabled', Boolean(draft.enabled), webBusy);
    const webRow = settingRow(
      '启用本地 Web 模式',
      settingText(statusText)
        + (state.webConfigError || ws?.last_error ? settingText(state.webConfigError || ws.last_error, 'warning') : ''),
      webControls,
      'web-setting-controls'
    );
    webSection = settingGroup('Web 模式', webRow);
  }

  const appVersion = state.core?.app_version || '0.1.23';
  const upd = state.update ?? { status: 'idle' };
  const checkingUpdate = upd.status === 'checking';
  let updateDesc = settingText('点击右侧按钮从 GitHub 检查最新正式版本。');
  if (checkingUpdate) updateDesc = settingText('正在连接 GitHub 检查最新版本…');
  else if (upd.status === 'up-to-date') updateDesc = settingText(`当前版本 v${upd.currentVersion || appVersion} 已是最新版本。`);
  else if (upd.status === 'none') updateDesc = settingText(`当前版本 v${upd.currentVersion || appVersion}，GitHub 尚未发布正式 Release。`);
  else if (upd.status === 'error') updateDesc = settingText(upd.message || '检查更新失败，请稍后重试。', 'warning');
  else if (upd.status === 'available' && upd.release) {
    updateDesc = settingText(`发现新版本 v${upd.release.version}（当前 v${upd.currentVersion || appVersion}）${caps.native_updater === false ? '' : '，可自动下载并打开安装包'}`)
      + (upd.release.notes ? `<div class="setting-desc update-notes">${e(upd.release.notes)}</div>` : '')
      + `<div class="update-inline-actions">${caps.native_updater === false ? '' : button('下载并安装', 'open-update-download', { css: 'btn-primary btn-sm', blocked: state.busy.has('update-install') })}${button('查看发布页', 'open-update-page', { css: small })}</div>`;
  }
  const updateControls = button(checkingUpdate ? '检查中…' : '检查更新', 'check-updates', { css: small, blocked: checkingUpdate })
    + (upd.status === 'error' ? button('打开发布页', 'open-update-page', { css: small }) : '');
  const aboutGroup = settingRow('抛猫（DropCat）', settingText(`版本 ${appVersion} · 局域网安全文件与消息工具`))
    + (caps.native_updater === false ? '' : settingRow('软件更新（GitHub Release）', updateDesc, updateControls));
  return `${state.settingsError ? notice({ text: '无法读取设置，请刷新后重试。', error: true }) : ''}
    ${state.settingsError ? button('刷新设置', 'refresh-settings', { blocked: state.settingsLoading }) : ''}
    ${settingGroup('设备', deviceGroup)}${settingGroup('设备中继', deviceRelayGroup)}${settingGroup('中继发现', relayGroup)}${settingGroup('文件', fileGroup)}${webSection}${settingGroup('系统', systemGroup)}
    ${settingGroup('日志与诊断', settingRow('运行日志文件', settingText(logPath ?? '不可用'), caps.open_in_explorer === false ? '' : button('打开日志目录', 'open-log', { css: small, blocked: !logPath || state.busy.has('open-log') })))}
    ${settingGroup('关于', aboutGroup)}`;
}

function renderWebConfigModal(state) {
  const ws = state.webServerStatus;
  const settings = state.settings;
  const draft = state.webDraft ?? {
    enabled: Boolean(ws?.enabled ?? settings?.web_enabled),
    port: String(ws?.port ?? settings?.web_port ?? 47891),
    tls_mode: ws?.tls_mode ?? settings?.web_tls_mode ?? 'off',
    cert_path: settings?.web_tls_cert_path ?? '',
    key_path: settings?.web_tls_key_path ?? '',
  };
  const webBusy = state.busy.has('web-config');
  return `<div class="web-config-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="web-config-modal-title">
    <div class="web-config-modal">
      <div class="web-config-modal-header">
        <h3 id="web-config-modal-title">Web 模式端口与协议设置</h3>
        ${iconButton('关闭', 'close', 'web-close-config', { css: 'sm' })}
      </div>
      ${settingText('仅绑定 127.0.0.1 本机回环；未启用或无网页连接时不订阅也不转发业务消息。修改端口会变更浏览器来源并需重新授予通知权限。')}
      <form class="web-config-form" data-form="web-config">
        <div class="web-config-grid">
          <label class="web-field"><span>回环端口（默认 47891）</span><input class="text-input mono" id="web-port-input" type="number" min="1024" max="65535" value="${e(draft.port)}"${disabled(webBusy)}></label>
          <label class="web-field"><span>传输协议</span><select class="text-input" id="web-tls-mode"${disabled(webBusy)}>
            <option value="off"${draft.tls_mode === 'off' ? ' selected' : ''}>HTTP / WS（默认）</option>
            <option value="self_signed"${draft.tls_mode === 'self_signed' ? ' selected' : ''}>HTTPS / WSS（本机自签证书）</option>
            <option value="custom_pem"${draft.tls_mode === 'custom_pem' ? ' selected' : ''}>HTTPS / WSS（自定义 PEM 证书）</option>
          </select></label>
        </div>
        ${draft.tls_mode === 'custom_pem' ? `<div class="web-config-grid">
          <label class="web-field"><span>PEM 证书路径</span><input class="text-input mono" id="web-cert-path" value="${e(draft.cert_path)}" placeholder="/path/to/cert.pem"${disabled(webBusy)}></label>
          <label class="web-field"><span>PEM 私钥路径</span><input class="text-input mono" id="web-key-path" value="${e(draft.key_path)}" placeholder="/path/to/key.pem"${disabled(webBusy)}></label>
        </div>` : ''}
        ${draft.tls_mode === 'self_signed' ? `<div class="update-inline-actions">${button('一键生成自签证书', 'web-generate-cert', { css: small, blocked: webBusy })}</div>` : ''}
        ${ws?.cert_fingerprint ? settingText(`TLS 证书指纹：${ws.cert_fingerprint}`, 'mono') : ''}
        ${state.webConfigError || ws?.last_error ? settingText(state.webConfigError || ws.last_error, 'warning') : ''}
        <div class="web-config-modal-footer">
          ${ws?.running ? button('撤销所有 Web 会话', 'web-revoke-sessions', { css: small, blocked: webBusy }) : ''}
          <div class="web-config-modal-footer-right">
            ${cancellation('web-close-config')}
            <button type="submit" class="btn btn-primary btn-sm"${disabled(webBusy)}>保存并应用</button>
          </div>
        </div>
      </form>
    </div>
  </div>`;
}

function firstOffer(state) {
  if (!state.snapshot || state.snapshot.active_pairing?.phase !== phase.idle) return undefined;
  return (state.snapshot.pending_file_offers ?? [])[0];
}

const errorText = (error, fallback) => typeof error === 'string' && error.trim() ? error : error?.message || fallback;

// The controller only requires a root element and injected platform services;
// the production entry point below supplies Tauri, and tests supply doubles.
export function mountApp(root, { invoke: call = invoke, listen: subscribe = listen, window: hostWindow = globalThis.window, fetch: fetcher = createInvokeFetcher(call), host = null } = {}) {
  let closing = false;
  let coreRevision = 0;
  let countdown;
  let refreshRequested = false;
  let refreshTask;
  let stateRefreshTimer;
  let fileRateTimer;
  let modeRevision = 0;
  let summariesInitialized = false;
  let suppressNotificationsAfterReconnect = false;
  let updateRevision = 0;
  let introFrame;
  const isWeb = host?.mode === 'web';
  const defaultCapabilities = {
    mode: isWeb ? 'web' : 'tauri',
    native_file_picker: !isWeb,
    open_in_explorer: !isWeb,
    pick_directory: !isWeb,
    launch_at_login: !isWeb,
    window_layout: !isWeb,
    native_updater: !isWeb,
    browser_upload: isWeb,
    browser_notifications: isWeb,
  };
  const readIncoming = new Map();
  const notifiedIncoming = new Map();
  const unlisteners = new Set();
  const dismissedStored = (() => {
    try { return hostWindow?.localStorage?.getItem('dropcat.updater.dismissedVersion') || null; } catch { return null; }
  })();
  const initialLayoutMode = (() => {
    try {
      const saved = hostWindow?.localStorage?.getItem('dropcat.ui.layoutMode');
      return saved === 'compact' ? 'compact' : 'desktop';
    } catch {
      return 'desktop';
    }
  })();
  function loadSavedWindowSize(mode) {
    try {
      const raw = hostWindow?.localStorage?.getItem(`dropcat.ui.windowSize.${mode}`);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      const width = Number(parsed?.width);
      const height = Number(parsed?.height);
      if (Number.isFinite(width) && Number.isFinite(height) && width > 0 && height > 0) return { width, height };
    } catch {}
    return null;
  }
  function saveCurrentWindowSize(mode) {
    try {
      const width = Number(hostWindow?.innerWidth ?? 0);
      const height = Number(hostWindow?.innerHeight ?? 0);
      if (width >= 320 && height >= 400) {
        hostWindow?.localStorage?.setItem(`dropcat.ui.windowSize.${mode}`, JSON.stringify({ width, height }));
      }
    } catch {}
  }
  const state = {
    webMode: isWeb,
    capabilities: host?.capabilities ? { ...defaultCapabilities, ...host.capabilities } : defaultCapabilities,
    webConnection: isWeb ? (host?.connection ?? { state: 'connecting', detail: '正在连接本地抛猫服务…' }) : null,
    webBrowserNotifications: isWeb ? Boolean(host?.isBrowserNotificationsEnabled?.()) : false,
    webNotificationPermission: isWeb ? (host?.notificationPermission?.() ?? 'default') : 'default',
    webServerStatus: null,
    webDraft: null,
    webConfigOpen: false,
    webConfigError: null,
    layoutMode: initialLayoutMode,
    page: 'devices', view: {}, core: null, snapshot: null, devices: null, candidates: [], scan: null, chat: null,
    pairingActive: false, deadline: 0, _remainingSeconds: 0, manual: { open: false, host: '', port: '47890' },
    clearSessionId: null,
    settings: null, hasLocalAvatar: false, deviceRelay: {}, network: {}, offerChoice: null, busy: new Set(),
    unreadCounts: new Map(),
    lastConfirmedTotalUnread: 0,
    nameEditing: false, relayEditing: false, deviceDetailsExpanded: false, toast: null,
    update: { status: 'idle' },
    dismissedUpdateVersion: dismissedStored,
    stickerPacks: null, stickerPickerOpen: false, stickerActiveTab: 'default', stickerRecent: [],
    groups: { catalog: null, selected: null, details: null, markdownSourceKeys: new Set() },
  };

  if (root.className === 'boot-screen') root.className = '';
  root.innerHTML = `<main class="shell" id="main-content" data-layout="${e(initialLayoutMode)}"><div class="inline-panel-host"></div><header class="window-topbar"></header><div class="web-conn-banner-host"></div><div class="device-relay-intro-host"></div><div class="workspace"><aside id="conversation-sidebar" class="sidebar-pane" aria-label="会话列表"></aside><div class="conversation-divider" role="separator" aria-label="调整会话列表宽度" aria-orientation="vertical" aria-controls="conversation-sidebar" tabindex="0" hidden></div><div class="page-host">
    <header class="top-bar"></header><div class="page-strip"></div><div class="page-notice"></div>
    <div class="page-scroll" tabindex="0" aria-label="页面内容"></div><div class="page-footer"></div><div class="group-info-host"></div><div class="group-receipt-host"></div>
  </div></div></main><div class="web-config-modal-host"></div><div class="toast-host" role="status" aria-live="polite"></div>`;
  const regions = Object.fromEntries(['shell', 'inline-panel-host', 'window-topbar', 'web-conn-banner-host', 'sidebar-pane', 'page-host', 'top-bar', 'device-relay-intro-host', 'page-strip', 'page-notice', 'page-scroll', 'page-footer', 'web-config-modal-host', 'toast-host']
    .map((key) => [key, root.querySelector(`.${key}`)]));
  const shellEl = regions['shell'];
  const panel = regions['inline-panel-host'];
  const windowTopBar = regions['window-topbar'];
  const webConnBannerHost = regions['web-conn-banner-host'];
  const sidebarPane = regions['sidebar-pane'];
  const workspace = root.querySelector('.workspace');
  const conversationDivider = root.querySelector('.conversation-divider');
  const header = regions['top-bar'];
  const introHost = regions['device-relay-intro-host'];
  const strip = regions['page-strip'];
  const feedback = regions['page-notice'];
  const body = regions['page-scroll'];
  const footer = regions['page-footer'];
  const groupInfo = root.querySelector('.group-info-host');
  const groupReceipt = root.querySelector('.group-receipt-host');
  const webConfigModalHost = regions['web-config-modal-host'];
  const toastHost = regions['toast-host'];
  let windowLayoutApplied = false;
  let windowLayoutRevision = 0;
  let windowLayoutTask = Promise.resolve();
  let saveWindowSizeTimer;
  let sidebarWidth = 272;
  let sidebarDrag;

  function sidebarBounds() {
    const max = Math.floor(workspace.getBoundingClientRect().width / 2);
    return { min: Math.min(200, max), max };
  }

  function clampSidebarWidth(value, { min, max }) {
    return Math.max(min, Math.min(max, value));
  }

  function updateConversationDivider(bounds = sidebarBounds()) {
    conversationDivider.setAttribute('aria-valuemin', bounds.min);
    conversationDivider.setAttribute('aria-valuemax', bounds.max);
    conversationDivider.setAttribute('aria-valuenow', Math.round(clampSidebarWidth(sidebarWidth, bounds)));
  }

  function resizeConversationSidebar(value, bounds = sidebarBounds()) {
    sidebarWidth = clampSidebarWidth(value, bounds);
    workspace.style.setProperty('--conversation-width', `${sidebarWidth}px`);
    updateConversationDivider(bounds);
    positionGroupReceipt();
  }

  function finishSidebarDrag() {
    if (!sidebarDrag) return;
    const { id } = sidebarDrag;
    sidebarDrag = undefined;
    delete workspace.dataset.resizing;
    if (conversationDivider.hasPointerCapture(id)) conversationDivider.releasePointerCapture(id);
  }

  function endSidebarPointer(event) {
    if (sidebarDrag?.id === event.pointerId) finishSidebarDrag();
  }

  const sidebarListeners = {
    pointerdown(event) {
      if (conversationDivider.hidden || sidebarDrag || event.button !== 0) return;
      const width = sidebarPane.getBoundingClientRect().width;
      sidebarDrag = { id: event.pointerId, offset: event.clientX - width };
      conversationDivider.setPointerCapture(event.pointerId);
      workspace.dataset.resizing = '1';
      event.preventDefault();
    },
    pointermove(event) {
      if (sidebarDrag && sidebarDrag.id === event.pointerId) {
        resizeConversationSidebar(event.clientX - sidebarDrag.offset);
      }
    },
    pointerup: endSidebarPointer,
    pointercancel: endSidebarPointer,
    lostpointercapture: endSidebarPointer,
    keydown(event) {
      if (conversationDivider.hidden || !['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
      event.preventDefault();
      const bounds = sidebarBounds();
      const width = clampSidebarWidth(sidebarWidth, bounds);
      resizeConversationSidebar(event.key === 'Home' ? bounds.min : event.key === 'End' ? bounds.max
        : width + (event.key === 'ArrowRight' ? 16 : -16), bounds);
    },
  };

  function windowResized() {
    if (!conversationDivider.hidden) updateConversationDivider();
    positionContextMenu();
    positionGroupReceipt();
    if (!windowLayoutApplied) return;
    hostWindow.clearTimeout(saveWindowSizeTimer);
    saveWindowSizeTimer = hostWindow.setTimeout(() => {
      if (!closing && windowLayoutApplied) saveCurrentWindowSize(state.layoutMode);
    }, 200);
  }
  function applyWindowLayout(mode, initialize = false) {
    const saved = loadSavedWindowSize(mode);
    const revision = ++windowLayoutRevision;
    windowLayoutApplied = false;
    hostWindow.clearTimeout(saveWindowSizeTimer);
    windowLayoutTask = windowLayoutTask.then(async () => {
      if (closing || (!initialize && revision !== windowLayoutRevision)) return;
      const applied = await call('set_window_layout_mode', {
        mode, width: saved?.width ?? null, height: saved?.height ?? null, initialize,
      });
      if (applied === true && revision === windowLayoutRevision) windowLayoutApplied = true;
    }).catch(() => {});
  }
  const rendered = new Map();
  let displayedView;
  let toastTimer;
  let layoutAnimTimer;
  let activeContextMenu = null;
  let bubbleMenuPress = null;

  let avatarRevision = null;
  let avatarsByDevice = new Map();
  const avatarRegions = new Set([sidebarPane, body, groupInfo, groupReceipt]);

  function syncAvatars(region, previous, oldSlots) {
    for (const slot of region.querySelectorAll('[data-avatar-device]')) {
      if (oldSlots?.has(slot)) continue;
      const id = slot.dataset.avatarDevice;
      const src = avatarsByDevice.get(id);
      const current = slot.querySelector('.peer-avatar-image');
      if (current && src && current.getAttribute('src') === src) continue;
      current?.remove();
      if (!src) continue;
      const retained = previous?.get(id);
      if (retained?.getAttribute('src') === src) {
        previous.delete(id);
        if (slot.moveBefore) slot.moveBefore(retained, null);
        else slot.appendChild(retained);
      } else {
        const img = root.ownerDocument.createElement('img');
        img.className = 'peer-avatar-image';
        img.setAttribute('alt', '');
        img.setAttribute('src', src);
        img.addEventListener('error', () => img.remove());
        slot.appendChild(img);
      }
    }
  }

  function replaceMarkup(region, markup) {
    if (!avatarRegions.has(region)) {
      region.innerHTML = markup;
      return;
    }
    if (!avatarsByDevice.size || !markup.includes('data-avatar-device=')) {
      region.innerHTML = markup;
      return;
    }
    const oldSlots = new Set(region.querySelectorAll('[data-avatar-device]'));
    const previous = new Map();
    for (const slot of oldSlots) {
      const img = slot.querySelector('.peer-avatar-image');
      if (img) previous.set(slot.dataset.avatarDevice, img);
    }
    if (previous.size) {
      // Keep unchanged images connected while replacing their surrounding rows.
      const oldNodes = Array.from(region.childNodes);
      region.insertAdjacentHTML('beforeend', markup);
      syncAvatars(region, previous, oldSlots);
      oldNodes.forEach((node) => node.remove());
    } else {
      region.innerHTML = markup;
      syncAvatars(region);
    }
  }

  function patch(region, markup, preserveFocus = true) {
    if (rendered.get(region) === markup) return;
    const active = root.ownerDocument.activeElement;
    const focused = preserveFocus && active && active !== region && region.contains(active);
    const id = focused ? active.id : '';
    const action = focused ? active.dataset?.action : undefined;
    const actionId = focused ? active.dataset?.id : undefined;
    const setting = focused ? active.dataset?.setting : undefined;
    const selection = focused && typeof active.selectionStart === 'number' ? [active.selectionStart, active.selectionEnd] : null;
    replaceMarkup(region, markup);
    rendered.set(region, markup);
    if (region === footer) {
      // Parsing textarea markup can strip the first newline and normalize line endings.
      const textarea = region.querySelector('#chat-text');
      if (textarea) textarea.value = activeComposer(state).draft;
    }
    if (!focused) return;
    const replacement = Array.from(region.querySelectorAll('input, textarea, button, select')).find((node) => id ? node.id === id
      : action ? node.dataset.action === action && node.dataset.id === actionId : setting && node.dataset.setting === setting);
    if (replacement && !replacement.disabled) {
      replacement.focus({ preventScroll: true });
      if (selection) replacement.setSelectionRange(...selection);
    }
  }

  function remainingSeconds() {
    return Math.min(180, Math.max(0, Math.ceil((state.deadline - hostWindow.performance.now()) / 1000)));
  }

  function renderToast() {
    if (!state.toast) return '';
    return `<div class="toast${state.toast.error ? ' error' : ''}">${e(state.toast.text)}</div>`;
  }

  function showToast(text, error = false) {
    state.toast = { text, error };
    if (toastTimer !== undefined) hostWindow.clearTimeout?.(toastTimer);
    toastTimer = hostWindow.setTimeout(() => {
      toastTimer = undefined;
      state.toast = null;
      if (!closing) render();
    }, 2000);
    if (!closing) render();
  }

  const atChatBottom = () => body.scrollHeight - body.clientHeight - body.scrollTop < 36;

  function keepChatAtBottom() {
    const chat = state.chat;
    if (closing || state.page !== 'chat' || !chat || !chat.stickToBottom) return;
    body.scrollTop = body.scrollHeight;
  }

  function render() {
    if (closing) return;
    // Read the old viewport before notices, banners or the composer change its height.
    const scrollTop = body.scrollTop;
    const atEnd = atChatBottom();
    const changed = displayedView !== state.view;
    const provideFocus = changed && displayedView !== undefined;
    displayedView = state.view;
    const seconds = remainingSeconds();
    state._remainingSeconds = seconds;
    const desktop = state.layoutMode === 'desktop';
    shellEl.dataset.layout = state.layoutMode;
    const historyError = state.snapshot?.history_error;
    const pairing = state.snapshot?.active_pairing;
    const offer = firstOffer(state);
    const chosenDir = offer && state.offerChoice?.id === offer.request_id ? state.offerChoice.path : downloadDir(state.snapshot);
    const panelBusy = state.busy.has('pairing') || isWebDisconnected(state);
    const offerBusy = state.busy.has('offer') || isWebDisconnected(state);
    patch(panel, historyError ? '' : pairing && pairing.phase !== phase.idle
      ? renderPairing(pairing, panelBusy, state.panelNotice)
      : offer ? renderOffer(offer, chosenDir, offerBusy, state.panelNotice, state.capabilities.pick_directory !== false) : '');
    patch(windowTopBar, renderWindowTopBar(state, seconds), !changed);
    patch(webConnBannerHost, renderWebConnectionBanner(state), !changed);
    syncWebTabTitle();
    const showSidebar = !historyError && desktop && state.page !== 'settings' && state.page !== 'discovery';
    sidebarPane.dataset.collapsed = showSidebar ? '0' : '1';
    patch(sidebarPane, showSidebar ? renderDevices(state, { isSidebar: true }) : '', !changed);
    if (conversationDivider.hidden === showSidebar) {
      conversationDivider.hidden = !showSidebar;
      if (showSidebar) updateConversationDivider();
      else finishSidebarDrag();
    }
    const chat = state.chat;
    const chatPage = state.page === 'chat';
    const devicesPage = state.page === 'devices';
    regions['page-host'].dataset.page = state.page;
    body.className = chatPage ? 'page-scroll chat-timeline' : (devicesPage && !desktop ? 'page-scroll session-page-scroll' : 'page-scroll');
    body.setAttribute('aria-label', chatPage ? '聊天与文件记录' : '页面内容');
    const showPageHeader = !historyError && !devicesPage;
    header.hidden = !showPageHeader;
    patch(header, !showPageHeader ? '' : chatPage ? renderChatHeader(state, { showBack: !desktop })
      : state.page === 'groups' && state.groups.details
        ? `${subpageHeader(state.groups.details.name)}<div class="top-bar-actions"><button type="button" class="btn btn-sm" ${dataAction('group-open-info')} aria-label="群聊信息" aria-controls="group-info" aria-expanded="${Boolean(state.groups.infoOpen)}">⋯</button></div>`
        : subpageHeader(state.page === 'settings' ? '设置' : state.page === 'groups' ? (state.groups.selected ? '群聊' : '新建群聊') : '发现并配对设备'), !changed);
    patch(strip, historyError ? '' : chatPage && chat && state.clearSessionId === chat.peerId
      ? `<div class="chat-clear-bar"><span>将删除该设备的全部聊天与文件记录，并从设备列表移除（不会删除磁盘文件）。</span><div class="section-actions">
        ${cancellation('cancel-clear-session')}${button('确认清理', 'confirm-clear-session', { id: chat.peerId, css: 'btn-sm btn-danger', blocked: state.busy.has('clear-session') })}</div></div>`
      : chatPage && chat.confirmClear ? `<div class="chat-clear-bar"><span>仅清除本机聊天与文件记录，不会删除已接收的磁盘文件。</span><div class="section-actions">
      ${cancellation('cancel-clear')}${button('确认清空', 'clear-history', { css: 'btn-sm btn-danger', blocked: chat.busy })}</div></div>`
      : chatPage && chat.showTransportPanel ? renderTransportStrip(state) : '', !changed);
    patch(feedback, state.page === 'groups' && state.groups.infoOpen && state.groups.renameDraft != null ? '' : notice(state.view.notice), !changed);
    patch(webConfigModalHost, !state.webMode && state.webConfigOpen ? renderWebConfigModal(state) : '', !changed);
    patch(toastHost, renderToast(), !changed);
    const jumpToLatest = changed || chat?.scrollToLatest;
    const preserve = jumpToLatest ? null : chat?.preserveScroll;
    const followLatest = jumpToLatest || (atEnd && !preserve);
    if (chatPage && chat && followLatest) chat.hasNewMessages = false;
    patch(body, historyError ? renderHistoryRecovery(state) : chatPage ? renderChatTimeline(state)
      : devicesPage ? (desktop ? renderDesktopEmpty() : renderDevices(state, { isSidebar: false }))
        : state.page === 'groups' ? renderGroups(state) : state.page === 'discovery' ? renderDiscovery(state, seconds) : renderSettings(state), !changed);
    const receipt = state.groups.receipt;
    const receiptMembers = !historyError && state.page === 'groups' && receipt
      ? state.groups.details?.events.find((event) => event.id === receipt.id)?.read_members : null;
    const receiptMarkup = receiptMembers?.length ? renderGroupReceiptPopup(receiptMembers, receipt.read) : '';
    if (rendered.get(groupReceipt) !== receiptMarkup) {
      const previousFocus = root.ownerDocument.activeElement;
      const keepCloseFocus = groupReceipt.contains(previousFocus) && previousFocus.dataset?.action === 'group-close-receipt';
      const previousPanel = groupReceipt.querySelector('.group-receipt-roster');
      const keepScroll = previousPanel?.getAttribute('aria-labelledby') === `group-receipt-${receipt?.read}`;
      const keepRosterFocus = keepScroll && previousFocus === previousPanel;
      const scrollTop = keepScroll ? previousPanel.scrollTop : 0;
      patch(groupReceipt, receiptMarkup, false);
      const dialog = groupReceipt.querySelector('.group-receipt-popup');
      if (dialog) {
        dialog.addEventListener('cancel', (event) => {
          event.preventDefault();
          closeGroupReceipt();
        });
        dialog.addEventListener('click', (event) => {
          if (event.target !== dialog) return;
          // Native dialogs retarget backdrop clicks to the dialog itself, as they do clicks on its padding.
          const { left, right, top, bottom } = dialog.getBoundingClientRect();
          if (event.clientX < left || event.clientX >= right || event.clientY < top || event.clientY >= bottom) {
            closeGroupReceipt();
          }
        });
        dialog.showModal?.();
        dialog.querySelector(keepCloseFocus ? '[data-action="group-close-receipt"]'
          : keepRosterFocus ? '.group-receipt-roster' : '[aria-selected="true"]')?.focus({ preventScroll: true });
        if (scrollTop) dialog.querySelector('.group-receipt-roster').scrollTop = scrollTop;
      }
    }
    syncDeviceRelayIntro();
    const infoMarkup = !historyError && state.page === 'groups' ? renderGroupInfo(state) : '';
    if (rendered.get(groupInfo) !== infoMarkup) {
      const infoScroll = !changed && groupInfo.querySelector('.group-info-content')?.scrollTop;
      patch(groupInfo, infoMarkup, !changed);
      const infoContent = groupInfo.querySelector('.group-info-content');
      if (infoScroll && infoContent) infoContent.scrollTop = infoScroll;
    }
    const exitDialog = groupInfo.querySelector('.group-exit');
    if (exitDialog && !exitDialog.open && typeof exitDialog.showModal === 'function') {
      exitDialog.addEventListener('cancel', (event) => {
        event.preventDefault();
        if (!state.busy.has('group-action')) cancelGroupExit();
      });
      exitDialog.showModal();
    }
    const composer = activeComposer(state);
    patch(footer, composer ? renderChatComposer(state, composer) : '', !changed);
    if (chatPage && chat) {
      if (preserve) {
        body.scrollTop = preserve.top + (body.scrollHeight - preserve.height);
        if (!chat.loadingOlder) chat.preserveScroll = null;
      } else if (followLatest) {
        body.scrollTop = body.scrollHeight;
        chat.scrollToLatest = false;
        chat.preserveScroll = null;
        chat.stickToBottom = true;
      } else {
        body.scrollTop = scrollTop;
        if (!preserve) chat.stickToBottom = false;
      }
    } else if (composer === state.groups && composer.scrollToLatest) {
      body.scrollTop = body.scrollHeight;
      composer.scrollToLatest = false;
    } else body.scrollTop = changed ? 0 : scrollTop;
    positionGroupReceipt();
    if (activeContextMenu) {
      const { isStillValid } = activeContextMenu;
      if (changed || historyError || !isStillValid()) closeContextMenu();
      else positionContextMenu();
    }
    if (provideFocus) header.querySelector('h1')?.focus({ preventScroll: true });
    if (chatPage || (state.page === 'groups' && state.groups.details)) { hydrateChatImages(); hydrateStickerImages(); }
    if (state.stickerPickerOpen) hydrateStickerThumbs();
  }

  const imageThumbnailCache = new Map();

  function hydrateChatImages() {
    if (closing) return;
    root.querySelectorAll('img[data-image-path]').forEach((img) => {
      const path = img.dataset.imagePath;
      if (!path || img.dataset.loaded) return;
      const cached = imageThumbnailCache.get(path);
      if (cached) {
        img.src = cached;
        img.dataset.loaded = '1';
        keepChatAtBottom();
        return;
      }
      img.onload = () => keepChatAtBottom();
      img.dataset.loaded = 'pending';
      void call('image_thumbnail', { path }).then((src) => {
        if (typeof src !== 'string' || !src) return;
        imageThumbnailCache.set(path, src);
        if (img.isConnected) {
          img.src = src;
          img.dataset.loaded = '1';
          keepChatAtBottom();
        }
      }).catch(() => {
        img.dataset.loaded = 'error';
      });
    });
  }

  const stickerPreviewCache = new Map();
  const stickerThumbCache = new Map();
  let stickerVisibilityObserver;

  function hydrateStickerThumbs() {
    if (closing) return;
    root.querySelectorAll('img[data-sticker-thumb-hash]').forEach((img) => {
      const hash = img.dataset.stickerThumbHash;
      if (!hash || img.dataset.thumbBound === hash) return;
      img.dataset.thumbBound = hash;
      const cached = stickerThumbCache.get(hash);
      if (cached) { img.src = cached; img.dataset.thumbLoaded = '1'; return; }
      void call('sticker_thumb', { hashHex: hash }).then((src) => {
        if (typeof src !== 'string' || !src) return;
        stickerThumbCache.set(hash, src);
        if (img.isConnected && img.dataset.thumbBound === hash) {
          img.src = src;
          img.dataset.thumbLoaded = '1';
        }
      }).catch(() => {
        const fallback = img.dataset.stickerThumbFallback;
        if (!fallback) return;
        void call('image_thumbnail', { path: fallback }).then((src) => {
          if (typeof src === 'string' && src && img.isConnected) { img.src = src; img.dataset.thumbLoaded = '1'; }
        }).catch(() => { img.dataset.thumbLoaded = 'error'; });
      });
    });
  }

  function stickerFallbackVisible(img, fallbackPath, fallbackData) {
    if (fallbackData) { img.src = fallbackData; return; }
    if (!fallbackPath) return;
    void call('image_thumbnail', { path: fallbackPath }).then((src) => {
      if (typeof src === 'string' && src) { img.src = src; }
    }).catch(() => {});
  }

  function applyStickerBubbleSizing(img) {
    const bubble = img?.closest?.('.sticker-bubble.custom');
    if (!bubble) return;
    const size = fitStickerDisplaySize(img.naturalWidth, img.naturalHeight);
    bubble.style.width = `${size.width}px`;
    bubble.style.height = `${size.height}px`;
    keepChatAtBottom();
  }

  function hydrateStickerImages() {
    if (closing) return;
    root.querySelectorAll('img[data-sticker-inline]').forEach((img) => {
      if (img.dataset.stickerInlineBound) return;
      img.dataset.stickerInlineBound = '1';
      img.onload = () => applyStickerBubbleSizing(img);
      if (img.complete && img.naturalWidth > 0) applyStickerBubbleSizing(img);
    });
    root.querySelectorAll('img[data-sticker-path]').forEach((img) => {
      const path = img.dataset.stickerPath;
      if (!path || img.dataset.stickerBound === path) return;
      img.dataset.stickerBound = path;
      img.onload = () => applyStickerBubbleSizing(img);
      if (!stickerVisibilityObserver && typeof hostWindow.IntersectionObserver === 'function') {
        stickerVisibilityObserver = new hostWindow.IntersectionObserver((entries) => {
          for (const entry of entries) {
            const node = entry.target;
            const target = node.dataset?.stickerPath;
            if (!target) continue;
            if (entry.isIntersecting && !hostWindow.document?.hidden) {
              const data = stickerPreviewCache.get(target);
              if (data) { node.src = data; node.dataset.stickerPlaying = '1'; }
            } else if (node.dataset.stickerPlaying === '1') {
              node.dataset.stickerPlaying = '0';
              stickerFallbackVisible(node, node.dataset.stickerThumb, imageThumbnailCache.get(node.dataset.stickerThumb || ''));
            }
          }
        });
      }
      stickerVisibilityObserver?.observe(img);
      const cached = stickerPreviewCache.get(path);
      if (cached) {
        img.src = cached;
        img.dataset.stickerPlaying = '1';
        img.dataset.loaded = '1';
        if (img.complete) applyStickerBubbleSizing(img);
        return;
      }
      const thumbCached = imageThumbnailCache.get(img.dataset.stickerThumb || '');
      if (thumbCached) {
        img.src = thumbCached;
        if (img.complete) applyStickerBubbleSizing(img);
      }
      img.dataset.loaded = 'pending';
      void call('sticker_preview', { path }).then((src) => {
        if (typeof src !== 'string' || !src) return;
        stickerPreviewCache.set(path, src);
        if (img.isConnected && img.dataset.stickerBound === path) {
          img.src = src;
          img.dataset.stickerPlaying = '1';
          img.dataset.loaded = '1';
          if (img.complete) applyStickerBubbleSizing(img);
        }
      }).catch(() => {
        void call('image_thumbnail', { path }).then((src) => {
          if (typeof src === 'string' && src && img.isConnected) {
            img.src = src;
            img.dataset.loaded = '1';
            if (img.complete) applyStickerBubbleSizing(img);
          }
        }).catch(() => { img.dataset.loaded = 'error'; });
      });
    });
  }

  function pauseStickersForVisibility() {
    const hidden = Boolean(hostWindow.document?.hidden);
    root.querySelectorAll('img[data-sticker-path]').forEach((img) => {
      if (hidden) {
        img.dataset.stickerPlaying = '0';
        stickerFallbackVisible(img, img.dataset.stickerThumb, imageThumbnailCache.get(img.dataset.stickerThumb || ''));
      } else {
        const data = stickerPreviewCache.get(img.dataset.stickerPath);
        if (data) { img.src = data; img.dataset.stickerPlaying = '1'; }
      }
    });
  }
  hostWindow.document?.addEventListener?.('visibilitychange', pauseStickersForVisibility);

  function tickCountdown() {
    if (closing || !state.pairingActive) return;
    const seconds = remainingSeconds();
    if (seconds <= 0) {
      setPairingMode(false, 0);
      render();
      void refreshState();
      return;
    }
    root.querySelectorAll('[data-countdown]').forEach((node) => { node.textContent = timerText(seconds); });
    const progress = root.querySelector('.pairing-progress');
    if (progress) progress.value = seconds;
  }

  function setPairingMode(active, seconds) {
    state.pairingActive = Boolean(active) && Number(seconds) > 0;
    state.deadline = state.pairingActive ? hostWindow.performance.now() + Number(seconds) * 1000 : 0;
    if (state.pairingActive) {
      countdown ??= hostWindow.setInterval(tickCountdown, 1000);
    } else {
      clearCountdown();
      state.candidates = [];
      if (state.snapshot) state.snapshot.device_relay_pairing_candidates = [];
    }
  }

  function sendLegacyNotification(title, body, peerId) {
    const Notif = hostWindow.Notification;
    if (!Notif) return;
    const emit = () => {
      try {
        const n = new Notif(title, { body, tag: peerId ? `dropcat-${peerId}` : 'dropcat' });
        n.onclick = () => {
          try { hostWindow.focus?.(); } catch {}
          if (peerId) {
            const dev = state.devices?.find((item) => item.id === peerId);
            if (dev) navigate('chat', dev);
          }
        };
      } catch {}
    };
    if (Notif.permission === 'granted') emit();
    else if (Notif.permission === 'default' && typeof Notif.requestPermission === 'function') {
      Promise.resolve(Notif.requestPermission()).then((perm) => {
        if (perm === 'granted') emit();
      }).catch(() => {});
    }
  }

  function computeTotalUnread() {
    let total = 0;
    for (const count of state.unreadCounts.values()) {
      total += Math.max(0, Number(count) || 0);
    }
    for (const group of state.groups.catalog?.groups ?? []) {
      total += Math.max(0, Number(group.unread) || 0);
    }
    return total;
  }

  function syncWebTabTitle() {
    if (!state.webMode || !root.ownerDocument) return;
    // Preserve last confirmed unread count while disconnected; never flash zero.
    if (state.webConnection?.state === 'connected') {
      state.lastConfirmedTotalUnread = computeTotalUnread();
    }
    const nextTitle = formatWebTabTitle(state.lastConfirmedTotalUnread);
    if (root.ownerDocument.title !== nextTitle) {
      root.ownerDocument.title = nextTitle;
    }
  }

  async function sendSystemNotification(title, body, peerId, notifKey = null) {
    if (state.webMode && host?.sendBrowserNotification) {
      host.sendBrowserNotification({
        key: notifKey,
        title,
        body,
        peerId,
        onClick: (targetPeerId) => {
          if (!targetPeerId || closing) return;
          const dev = state.devices?.find((item) => item.id === targetPeerId);
          if (dev) navigate('chat', dev);
        },
      });
      return;
    }
    // Browser test doubles do not expose Tauri internals; keep the legacy path
    // there so the shell tests can observe notifications.
    if (!hostWindow.__TAURI_INTERNALS__) {
      sendLegacyNotification(title, body, peerId);
      return;
    }
    try {
      let granted = await isPermissionGranted();
      if (!granted) {
        granted = (await requestPermission()) === 'granted';
      }
      if (!granted) return;
      // The Windows Toast backend treats an omitted sound as silent.
      const options = { title, body, sound: 'Default' };
      if (peerId) options.extra = { peerId };
      sendNotification(options);
    } catch {
      // Notifications are best-effort; never block chat updates on them.
    }
  }

  function isMainWindowActive() {
    const doc = root.ownerDocument;
    return !doc.hidden && doc.hasFocus();
  }

  function canShowDeviceRelayIntro() {
    return Boolean(state.snapshot && !state.snapshot.history_error && !panel.childElementCount && isMainWindowActive());
  }

  function cancelIntroPaintCheck() {
    if (introFrame === undefined) return;
    hostWindow.cancelAnimationFrame(introFrame);
    introFrame = undefined;
  }

  function syncDeviceRelayIntro() {
    const relay = state.deviceRelay;
    const foreground = canShowDeviceRelayIntro();
    if (!isMainWindowActive() && relay.settings?.intro_seen && !relay.error) relay.presented = false;
    const show = foreground && (relay.presented || relay.settings?.intro_seen === false);
    patch(introHost, show ? renderDeviceRelayIntro(relay) : '');
    if (!show || relay.settings?.intro_seen !== false || relay.busy || relay.error) {
      cancelIntroPaintCheck();
      return;
    }
    if (introFrame !== undefined) return;
    // Leave a rendering opportunity before the second frame; insertion alone is not presentation.
    introFrame = hostWindow.requestAnimationFrame(() => {
      introFrame = hostWindow.requestAnimationFrame(() => {
        introFrame = undefined;
        if (closing || !canShowDeviceRelayIntro() || !introHost.querySelector('.device-relay-intro')?.getClientRects().length) return;
        relay.presented = true;
        void updateDeviceRelay(undefined, true);
      });
    });
  }

  function mainWindowActivityChanged() {
    markActiveChatRead();
    if (!closing && state.page === 'groups' && state.groups.selected && isMainWindowActive()) void refreshGroups();
    render();
  }

  function markActiveChatRead() {
    const chat = state.chat;
    if (closing || isWebDisconnected(state) || state.page !== 'chat' || !chat?.hasLoadedTimeline || !isMainWindowActive()) return;
    const peerId = chat.peerId;
    const dev = state.devices?.find((item) => item.id === peerId);
    const count = Number(dev?.incoming_count ?? 0);
    readIncoming.set(peerId, count);
    const latestIncoming = [...(chat.timeline ?? [])]
      .reverse()
      .find((item) => item.data?.direction === 'incoming' && !item.data?.recalled_at_ms);
    const cursor = latestIncoming ? timelineItemCursor(latestIncoming) : undefined;
    const hadUnread = state.unreadCounts.has(peerId);
    if (chat.needsReadReceipt || (hadUnread && cursor)) {
      chat.needsReadReceipt = false;
      const args = cursor ? { peerId, cursor } : { peerId };
      void call('mark_conversation_read', args).catch(() => {});
    }
    if (hadUnread) {
      state.unreadCounts.delete(peerId);
      syncWebTabTitle();
      if (state.layoutMode === 'desktop') render();
    }
  }

  function syncUnreadFromDevices(devices) {
    if (!Array.isArray(devices)) return;
    const activePeer = state.page === 'chat' && state.chat?.hasLoadedTimeline && isMainWindowActive()
      ? state.chat.peerId : null;
    const hasAuthoritative = devices.some((dev) => typeof dev.unread_count === 'number');

    if (hasAuthoritative) {
      const nextUnread = new Map();
      const suppressPopup = !summariesInitialized || suppressNotificationsAfterReconnect;
      for (const dev of devices) {
        const count = Number(dev.incoming_count ?? 0);
        const authoritative = Math.max(0, Number(dev.unread_count ?? 0));
        const prevNotified = notifiedIncoming.get(dev.id) ?? count;
        if (authoritative > 0) {
          if (activePeer === dev.id) {
            markActiveChatRead();
          } else {
            nextUnread.set(dev.id, authoritative);
          }
        }
        if (count > prevNotified && !suppressPopup && activePeer !== dev.id) {
          const peerName = formatDeviceTitle(dev);
          const preview = dev.latest_preview || '收到新消息';
          const shouldNotify = state.webMode
            ? state.webBrowserNotifications
            : state.settings?.message_notifications !== false;
          if (shouldNotify) {
            void sendSystemNotification(
              `来自 ${peerName} 的新消息`,
              preview,
              dev.id,
              `msg:${dev.id}:${count}:${dev.latest_timestamp_ms ?? 0}`
            );
          }
        }
        notifiedIncoming.set(dev.id, count);
        readIncoming.set(dev.id, Math.max(0, count - authoritative));
      }
      state.unreadCounts = nextUnread;
      summariesInitialized = true;
      suppressNotificationsAfterReconnect = false;
      syncWebTabTitle();
      return;
    }

    // Fallback for legacy test doubles that do not include `unread_count`.
    if (!summariesInitialized) {
      for (const dev of devices) {
        const count = Number(dev.incoming_count ?? 0);
        readIncoming.set(dev.id, count);
        notifiedIncoming.set(dev.id, count);
      }
      summariesInitialized = true;
      suppressNotificationsAfterReconnect = false;
      return;
    }
    for (const dev of devices) {
      const count = Number(dev.incoming_count ?? 0);
      const prevNotified = notifiedIncoming.get(dev.id) ?? 0;
      if (count < prevNotified) {
        const decrease = prevNotified - count;
        const currentBase = readIncoming.get(dev.id) ?? 0;
        const readBase = Math.max(0, currentBase - decrease);
        readIncoming.set(dev.id, readBase);
        notifiedIncoming.set(dev.id, count);
        if (count === 0 && Number(dev.latest_timestamp_ms ?? 0) === 0) {
          state.unreadCounts.delete(dev.id);
        } else {
          const delta = Math.max(0, count - readBase);
          if (delta > 0) state.unreadCounts.set(dev.id, delta);
          else state.unreadCounts.delete(dev.id);
        }
        continue;
      }
      if (activePeer === dev.id) {
        readIncoming.set(dev.id, count);
        state.unreadCounts.delete(dev.id);
      } else {
        const readBase = readIncoming.get(dev.id) ?? 0;
        const delta = Math.max(0, count - readBase);
        if (delta > 0) state.unreadCounts.set(dev.id, delta);
        else state.unreadCounts.delete(dev.id);
      }
      if (count > prevNotified && !suppressNotificationsAfterReconnect && activePeer !== dev.id) {
        notifiedIncoming.set(dev.id, count);
        const peerName = formatDeviceTitle(dev);
        const preview = dev.latest_preview || '收到新消息';
        const shouldNotify = state.webMode
          ? state.webBrowserNotifications
          : state.settings?.message_notifications !== false;
        if (shouldNotify) {
          void sendSystemNotification(`来自 ${peerName} 的新消息`, preview, dev.id);
        }
      } else if (count > prevNotified) {
        notifiedIncoming.set(dev.id, count);
      }
    }
    suppressNotificationsAfterReconnect = false;
    syncWebTabTitle();
  }

  function clearCountdown() {
    if (countdown !== undefined) hostWindow.clearInterval(countdown);
    countdown = undefined;
  }

  function panelKey() {
    const pairing = state.snapshot?.active_pairing;
    if (pairing && pairing.phase !== phase.idle) return `pairing:${pairing.attempt_id}`;
    const offer = firstOffer(state);
    return offer ? `offer:${offer.request_id}` : '';
  }

  function updateChatFileRates(chat) {
    const now = hostWindow.performance.now();
    const previous = chat.fileTransferRates;
    const next = updateFileTransferRates(previous, chat.files, now);
    chat.fileTransferRates = next;
    if (next.size > 0 && fileRateTimer === undefined) {
      fileRateTimer = hostWindow.setInterval(() => {
        if (!closing && state.chat === chat && updateChatFileRates(chat)) render();
      }, 500);
    } else if (next.size === 0) {
      clearFileRateTimer();
    }
    return next.size !== previous.size || [...next].some(([id, sample]) =>
      sample.bytesPerSecond !== previous.get(id)?.bytesPerSecond);
  }

  function clearFileRateTimer() {
    if (fileRateTimer !== undefined) hostWindow.clearInterval(fileRateTimer);
    fileRateTimer = undefined;
  }

  async function refreshChat(chat = state.chat) {
    if (closing || !chat) return;
    const revision = ++chat.revision;
    const peerId = chat.peerId;
    const oldest = chat.timeline?.[0];
    const mode = oldest ? 'from' : 'latest';
    const limit = oldest ? Math.max(20, chat.timeline.length + 20) : 20;
    const page = await call('timeline_page', {
      peerId,
      mode,
      before: oldest ? timelineItemCursor(oldest) : null,
      limit,
    }).catch(() => null);
    const latest = oldest
      ? await call('timeline_page', { peerId, mode: 'latest', before: null, limit: 20 }).catch(() => null)
      : null;
    if (closing || state.chat !== chat || chat.revision !== revision) return;
    if (page && Array.isArray(page.items)) {
      const items = [...page.items, ...(latest && Array.isArray(latest.items) ? latest.items : [])];
      const previousKeys = oldest && !chat.hasNewMessages && !atChatBottom()
        ? new Set(chat.timeline.map(timelineItemKey)) : null;
      const previousReadableKeys = new Set(chat.timeline.filter(isReadableIncoming).map(timelineItemKey));
      applyTimelineItems(chat, items, true);
      updateChatFileRates(chat);
      if (chat.timeline.some((item) => isReadableIncoming(item) && !previousReadableKeys.has(timelineItemKey(item)))) {
        chat.needsReadReceipt = true;
      }
      if (previousKeys) {
        chat.hasNewMessages = chat.timeline.some((item) => item.data.direction === 'incoming'
          && !item.data.recalled_at_ms && !previousKeys.has(timelineItemKey(item)));
      }
      chat.hasLoadedTimeline = true;
      if (!oldest) chat.hasMoreOlder = Boolean(page.has_more);
    } else if (!state.view.notice) {
      state.view.notice = { text: '无法读取聊天记录，请返回后重试。', error: true };
    }
    chat.loading = false;
    render();
    if (page && Array.isArray(page.items)) markActiveChatRead();
  }

  async function loadOlderChat(chat = state.chat) {
    if (closing || !chat || !chat.hasMoreOlder || chat.loadingOlder) return;
    const oldest = chat.timeline?.[0];
    if (!oldest) return;
    chat.loadingOlder = true;
    chat.preserveScroll = { height: body.scrollHeight, top: body.scrollTop };
    render();
    const page = await call('timeline_page', {
      peerId: chat.peerId,
      mode: 'before',
      before: timelineItemCursor(oldest),
      limit: 20,
    }).catch(() => null);
    if (closing || state.chat !== chat) return;
    if (page && Array.isArray(page.items)) {
      applyTimelineItems(chat, page.items);
      updateChatFileRates(chat);
      chat.hasMoreOlder = Boolean(page.has_more);
    }
    chat.loadingOlder = false;
    render();
  }

  let pairingAutoCleared = false;

  /// 双方确认配对完成后自动关闭确认面板并回到设备列表。
  async function autoCloseCompletedPairing() {
    if (closing || pairingAutoCleared) return;
    pairingAutoCleared = true;
    try {
      await call('clear_pairing');
    } catch {
      pairingAutoCleared = false;
      return;
    }
    if (closing) return;
    if (state.page !== 'devices') navigate('devices');
    else render();
    void refreshState();
  }

  const autoAcceptedOffers = new Set();

  /// 关闭“接收文件前确认”后，自动把新文件请求接收到默认保存目录。
  function autoAcceptPendingOffers() {
    if (state.settings?.file_transfer_prompt !== false) return;
    const offer = state.snapshot?.pending_file_offers?.[0];
    if (!offer || autoAcceptedOffers.has(offer.request_id)) return;
    const saveDir = downloadDir(state.snapshot);
    if (!saveDir) return;
    autoAcceptedOffers.add(offer.request_id);
    void call('accept_file_offer', { requestId: offer.request_id, saveDir })
      .then(() => refreshState())
      .catch(() => { autoAcceptedOffers.delete(offer.request_id); });
  }

  function scheduleStateRefresh() {
    if (closing || stateRefreshTimer !== undefined) return;
    const fire = () => {
      stateRefreshTimer = undefined;
      if (!closing) void refreshState();
    };
    if (typeof hostWindow.setTimeout === 'function') {
      stateRefreshTimer = hostWindow.setTimeout(fire, 120);
    } else {
      stateRefreshTimer = -1;
      queueMicrotask(fire);
    }
  }

  async function refreshState() {
    if (closing) return;
    refreshRequested = true;
    if (refreshTask) return refreshTask;
    state.refreshing = true;
    refreshTask = (async () => {
      while (refreshRequested && !closing) {
        refreshRequested = false;
        const revision = modeRevision;
        const previousOnline = Array.isArray(state.snapshot?.online_devices) ? state.snapshot.online_devices : null;
        const [snapshot, devices, avatars] = await Promise.allSettled([
          call('app_snapshot'), call('devices_snapshot'), call('device_avatars', { knownRevision: avatarRevision }),
        ]);
        if (closing) return;
        if (avatars.status === 'fulfilled' && avatars.value) {
          avatarRevision = avatars.value.revision;
          avatarsByDevice = new Map(avatars.value.peers);
          state.hasLocalAvatar = Boolean(avatars.value.local);
          if (state.hasLocalAvatar) avatarsByDevice.set('', avatars.value.local);
          for (const region of avatarRegions) syncAvatars(region);
        }
        const previousPanel = panelKey();
        if (snapshot.status === 'fulfilled') {
          state.snapshot = snapshot.value;
          state.loginOverride = null;
          if (modeRevision === revision) setPairingMode(snapshot.value.pairing_mode_active, snapshot.value.pairing_remaining_seconds);
          else state.snapshot.device_relay_pairing_candidates = [];
          const offer = (state.snapshot.pending_file_offers ?? [])[0];
          if (state.offerChoice && state.offerChoice.id !== offer?.request_id) state.offerChoice = null;
          // Report automatic changes between either relay type and direct paths.
          if (previousOnline && state.chat) {
            const previous = previousOnline.find((d) => d.device_id === state.chat.peerId);
            const current = (state.snapshot.online_devices ?? []).find((d) => d.device_id === state.chat.peerId);
            if (previous && current && previous.transport_kind !== current.transport_kind && !state.chat.switchingTransportKey) {
              const rank = ['relay', 'device_relay', 'lan', 'awdl'];
              const improved = rank.indexOf(current.transport_kind || 'lan') > rank.indexOf(previous.transport_kind || 'lan');
              const title = formatTransportBadge(state, current);
              state.view.notice = improved
                ? { tone: 'success', text: `已自动切换至「${title}」` }
                : { tone: 'warning', text: `网络变化，已回退至「${title}」` };
            }
          }
        } else {
          // Failed snapshots cannot establish an authenticated session or a live pairing candidate.
          if (state.snapshot) state.snapshot = { ...state.snapshot, online_devices: [], device_relay_pairing_candidates: [] };
        }
        if (previousPanel !== panelKey()) state.panelNotice = null;
        const pairingSnapshot = state.snapshot?.active_pairing;
        if (pairingSnapshot && pairingSnapshot.phase === phase.completed) {
          void autoCloseCompletedPairing();
        } else {
          pairingAutoCleared = false;
        }
        autoAcceptPendingOffers();
        state.deviceError = devices.status === 'rejected' || snapshot.status === 'rejected';
        if (devices.status === 'fulfilled') {
          state.devices = devices.value;
          syncUnreadFromDevices(devices.value);
        } else if (state.snapshot) state.snapshot = { ...state.snapshot, online_devices: [] };
        render();
        const mode = modeRevision;
        if (state.pairingActive) {
          try {
            const candidates = await call('discovered_candidates');
            if (!closing && mode === modeRevision && state.pairingActive) {
              state.candidates = candidates;
              state.candidateError = false;
            }
          } catch {
            if (!closing && mode === modeRevision) state.candidateError = true;
          }
        }
        if (!closing) {
          await Promise.all([refreshGroups(), refreshChat()]);
        }
      }
    })();
    try {
      await refreshTask;
    } finally {
      refreshTask = undefined;
      if (!closing) {
        state.refreshing = false;
        render();
      }
    }
  }

  let groupRefreshRevision = 0;

  function hideDissolvedGroup(id) {
    const g = state.groups;
    if (g.catalog?.groups.some((group) => group.id === id)) {
      g.catalog = { ...g.catalog, groups: g.catalog.groups.filter((group) => group.id !== id) };
    }
    if (g.selected === id) {
      g.selected = null;
      g.details = null;
      if (state.page === 'groups') { navigate('devices'); return; }
    }
    render();
  }

  function updateGroupSelection(g) {
    const eligible = new Set(groupCandidates(g).filter((item) => groupUnavailableReason(item, g.selected) == null)
      .map(({ id }) => id));
    for (const member of g.members) if (!eligible.has(member)) g.members.delete(member);
    if (g.preselect && eligible.has(g.preselect)) g.members.add(g.preselect);
    g.preselect = undefined;
  }

  async function refreshGroups() {
    const revision = ++groupRefreshRevision;
    const view = state.view;
    const g = state.groups;
    const id = state.page === 'groups' ? g.selected : null;
    try {
      const [listed, timeline] = await Promise.allSettled([
        requestGroup({ action: 'list' }),
        id ? requestGroup({ action: 'timeline', group_id: id }) : null,
      ]);
      if (closing || revision !== groupRefreshRevision) return;
      if (listed.status === 'fulfilled') g.catalog = listed.value;
      const details = timeline.value;
      if (details?.status === 'dissolved') { hideDissolvedGroup(id); return; }
      if (state.view !== view) { render(); return; }
      if (timeline.status === 'rejected') { render(); throw timeline.reason; }
      if (!id && listed.status === 'rejected') throw listed.reason;
      const catalog = g.catalog;
      g.details = details;
      if (state.page === 'groups') {
        if (g.exit && !groupCanSend(details)) {
          g.exit = false;
          g.successor = '';
        }
        if (g.receipt && !details?.events.some((event) => event.id === g.receipt.id && event.sender_id === details.local_id && event.read_members?.length)) g.receipt = null;
        if (g.adding && !groupCanAdd(details)) {
          g.adding = false;
          g.members.clear();
        }
        if (!groupCanAdd(details)) g.renameDraft = null;
        if (!id || g.adding) updateGroupSelection(g);
      }
      if (details?.backfilled > 0) {
        g.backfilled = details.backfilled;
        g.backfillTarget = details.backfill_target;
      }
      render();
      if (id && details?.latest != null && !g.infoOpen && isMainWindowActive() && (g.readThrough !== details.latest
        || details.read_pending || details.backfilled > 0 || catalog?.groups.some((item) => item.id === id && item.unread > 0))) {
        await requestGroup({ action: 'read', group_id: id, through: details.latest, seen: details.read_pending_ids ?? [] });
        if (!closing && revision === groupRefreshRevision && state.view === view) {
          g.readThrough = details.latest;
          const group = catalog?.groups.find((item) => item.id === id);
          if (group?.unread > 0) {
            g.catalog = { ...catalog, groups: catalog.groups.map((item) => item === group ? { ...item, unread: 0 } : item) };
            render();
          }
        }
      }
    } catch (error) {
      if (!closing && revision === groupRefreshRevision && state.view === view && state.page === 'groups' && (id ? !g.details : !g.catalog)) {
        displayError(errorText(error, '无法读取群聊。'), true, 'page');
        render();
      }
    }
  }

  function selectGroup(id, peerId) {
    if (id && state.page === 'groups' && state.groups.selected === id && state.groups.details) return;
    const g = state.groups;
    Object.assign(g, { selected: id, details: null, name: '', members: new Set(), preselect: peerId,
      draft: '', draftFormat: 'plain', draftRevision: 0, adding: false, exit: false, successor: '', infoOpen: false, receipt: null, readThrough: null,
      backfilled: 0, scrollToLatest: false, renameDraft: null, markdownSourceKeys: new Set() });
    if (!id && g.catalog) updateGroupSelection(g);
    navigate('groups', undefined, true);
  }

  const requestGroup = (request) => call('group_request', { request });

  function groupAction(request) {
    void perform('group-action', '群聊操作失败。', async (stillHere) => {
      const result = await requestGroup(request);
      if (closing) return;
      if (request.action === 'dissolve') {
        hideDissolvedGroup(request.group_id);
        void refreshGroups();
        return;
      }
      if (!stillHere()) return;
      const g = state.groups;
      if (request.action === 'create') { selectGroup(result.id); return; }
      if (request.action === 'add_members') {
        g.adding = false;
        g.members.clear();
      }
      if (request.action === 'rename') g.renameDraft = null;
      g.exit = false;
      g.successor = '';
      await refreshGroups();
    });
  }

  async function refreshScan() {
    if (closing || state.scanLoading) return;
    state.scanLoading = true;
    render();
    try {
      const plan = await call('discovery_scan_plan');
      if (!closing) { state.scan = plan; state.scanError = false; }
    } catch {
      if (!closing) state.scanError = true;
    } finally {
      if (!closing) { state.scanLoading = false; render(); }
    }
  }

  async function refreshNetwork() {
    if (closing || state.networkLoading) return;
    state.networkLoading = true;
    render();
    const [addresses, hostname] = await Promise.allSettled([call('network_addresses'), call('system_hostname')]);
    if (closing) return;
    state.network = {
      addresses: addresses.value, hostname: hostname.value,
      addressError: addresses.status === 'rejected' ? '无法读取网络接口，请重试' : null,
    };
    state.networkLoading = false;
    render();
  }

  async function refreshWebServerStatus() {
    if (closing || state.webMode) return;
    try {
      const status = await call('get_web_status');
      if (!closing && status && typeof status === 'object') {
        state.webServerStatus = status;
        state.webConfigError = status.last_error || null;
      }
    } catch { /* host may not expose get_web_status in unit tests */ }
  }

  async function refreshSettings() {
    if (closing || state.settingsLoading || state.busy.has('settings')) return;
    state.settingsLoading = true;
    render();
    try {
      const settings = await call('get_settings');
      if (!closing) {
        state.settings = settings;
        state.settingsError = false;
        if (!state.webMode && !state.webDraft && settings) {
          state.webDraft = {
            enabled: Boolean(settings.web_enabled),
            port: String(settings.web_port || 47891),
            tls_mode: settings.web_tls_mode || 'off',
            cert_path: settings.web_tls_cert_path || '',
            key_path: settings.web_tls_key_path || '',
          };
        }
      }
      if (!closing) await refreshWebServerStatus();
      if (!closing) autoAcceptPendingOffers();
    } catch {
      if (!closing) state.settingsError = true;
    } finally {
      if (!closing) { state.settingsLoading = false; render(); }
    }
  }

  async function readDeviceRelaySettings() {
    const relay = state.deviceRelay;
    if (closing || relay.loading || relay.busy) return;
    relay.loading = true;
    relay.error = null;
    render();
    try {
      relay.settings = await requireSuccess('get_device_relay_settings', undefined, '无法读取设备中继设置，请重试。');
    } catch (error) {
      relay.error = errorText(error, '无法读取设备中继设置，请重试。');
    } finally {
      relay.loading = false;
      render();
    }
  }

  async function updateDeviceRelay(enabled, markIntroSeen, dismiss = false) {
    const relay = state.deviceRelay;
    if (closing || relay.busy || relay.loading || !relay.settings) return;
    relay.busy = true;
    relay.error = null;
    render();
    try {
      relay.settings = await requireSuccess('update_device_relay_settings', { enabled: enabled ?? null, markIntroSeen }, '无法保存设备中继设置，请重试。');
      if (dismiss) relay.presented = false;
      relay.disableFailed = false;
    } catch (error) {
      relay.disableFailed = dismiss && enabled === false;
      relay.error = errorText(error, '无法保存设备中继设置，请重试。');
    } finally {
      relay.busy = false;
      render();
    }
  }

  function finishDeviceRelayIntro(disable) {
    const relay = state.deviceRelay;
    if (!relay.settings || relay.busy || (!disable && relay.disableFailed)
        || !canShowDeviceRelayIntro() || !introHost.childElementCount) return;
    relay.presented = true;
    if (!disable && relay.settings.intro_seen && !relay.error) {
      relay.presented = false;
      render();
    } else {
      void updateDeviceRelay(disable ? false : undefined, !relay.settings.intro_seen, true);
    }
  }

  function navigate(page, device, force = false) {
    if (closing || (!force && page === state.page && (!device || state.chat?.peerId === device.id))) return;
    clearFileRateTimer();
    state.page = page;
    state.view = {};
    state.stickerPickerOpen = false;
    state.chat = device ? {
      peerId: device.id,
      title: formatDeviceTitle(device),
      draft: '',
      draftFormat: 'plain',
      draftRevision: 0,
      markdownSourceKeys: new Set(),
      messages: [],
      files: [],
      fileTransferRates: new Map(),
      timeline: [],
      hasMoreOlder: false,
      loadingOlder: false,
      hasNewMessages: false,
      scrollToLatest: false,
      preserveScroll: null,
      revision: 0,
      loading: true,
      hasLoadedTimeline: false,
      needsReadReceipt: true,
      stickToBottom: true,
    } : null;
    state.note = null;
    state.unpairId = null;
    state.clearSessionId = null;
    state.resetIdentity = false;
    state.discoveryNotice = null;
    state.nameDraft = null;
    render();
    if (page === 'chat') void refreshChat();
    if (page === 'groups') void refreshGroups();
    if (page === 'discovery') void refreshScan();
    if (page === 'settings') {
      void refreshSettings();
      void refreshNetwork();
      void refreshState();
      if (!state.deviceRelay.settings && !state.deviceRelay.loading) void readDeviceRelaySettings();
    }
  }

  function displayError(text, error, target) {    if (closing) return;
    const message = { text, error };
    if (target === 'panel') state.panelNotice = message;
    else if (target === 'discovery') state.discoveryNotice = message;
    else state.view.notice = message;
  }

  async function perform(key, fallback, work, target = 'page') {
    if (closing || state.busy.has(key)) return;
    const view = state.view;
    const panelId = panelKey();
    const stillHere = () => target === 'panel' ? panelId === panelKey() : view === state.view;
    if (target === 'panel') state.panelNotice = null;
    else if (target === 'discovery') state.discoveryNotice = null;
    else state.view.notice = null;
    state.busy.add(key);
    render();
    try {
      await work(stillHere);
    } catch (error) {
      if (stillHere()) displayError(errorText(error, fallback), true, target);
    } finally {
      if (!closing) { state.busy.delete(key); render(); }
    }
  }

  async function requireSuccess(command, args, failure) {
    const result = await call(command, args);
    if (result === false || result == null || result === '') throw new Error(failure);
    return result;
  }

  function chatAvailable(chat) {
    return !closing && chat && state.chat === chat && Boolean(onlineInfo(state, chatDevice(state)));
  }

  async function addStickerToFavorites(chat, sticker) {
    await runChat('无法添加到收藏表情。', async (activeChat) => {
      await requireSuccess('add_sticker_to_pack', {
        hashHex: sticker.hash, packId: null, packName: '收到的表情', title: sticker.title ?? null,
      }, '无法添加到收藏表情。');
      const packs = await call('sticker_packs').catch(() => null);
      if (!closing && Array.isArray(packs)) state.stickerPacks = packs;
      showToast('已收藏表情');
    }, false);
    void chat;
  }

  async function runChat(failure, work, requiresOnline = true) {
    const chat = state.chat;
    if (closing || !chat || chat.busy || (requiresOnline && !chatAvailable(chat))) return;
    const view = state.view;
    chat.busy = true;
    view.notice = null;
    render();
    try {
      await work(chat);
      if (!closing && state.chat === chat) await refreshChat(chat);
    } catch (error) {
      if (!closing && state.chat === chat) view.notice = { text: errorText(error, failure), error: true };
    } finally {
      if (!closing && state.chat === chat) { chat.busy = false; render(); }
    }
  }

  async function executeTransportSwitch(target, key) {
    const title = formatTransportPathTitle(state, target);
    await runChat(`切换至「${title}」失败。`, async (chat) => {
      chat.switchingTransportKey = key;
      state.view.notice = { text: `正在切换至「${title}」…` };
      render();
      try {
        await requireSuccess('switch_peer_transport', {
          deviceId: chat.peerId,
          transportKind: target.transport_kind,
          ipPort: target.address,
        }, `切换至「${title}」失败（已保持当前连接）。`);
        if (!closing && state.chat === chat) {
          chat.pendingSwitchPath = null;
          chat.showTransportPanel = false;
          await refreshState();
          if (!closing && state.chat === chat) {
            state.view.notice = { tone: 'success', text: `已切换至「${title}」（仅本次会话生效）` };
          }
        }
      } catch (err) {
        if (!closing && state.chat === chat) {
          chat.pendingSwitchPath = null;
          await refreshState();
        }
        throw err;
      } finally {
        if (!closing && state.chat === chat) {
          chat.switchingTransportKey = null;
        }
      }
    }, false);
  }

  async function sendToChat(chat, command, args, failure) {
    await requireSuccess(command, { peerId: chat.peerId, ...args }, failure);
    chat.scrollToLatest = true;
  }

  function sendPaths(chat, paths) {
    return sendToChat(chat, 'send_files', { paths }, '无法发送文件，请检查设备连接与文件路径。');
  }

  function runComposer(failure, work) {
    const composer = activeComposer(state);
    if (!composer) return;
    const view = state.view;
    const stillHere = () => !closing && state.view === view;
    if (composer !== state.groups) return runChat(failure, (chat) => work(chat, null, stillHere));
    const groupId = composer.selected;
    return perform('group-action', failure, async () => {
      try {
        await work(composer, groupId, stillHere);
        if (stillHere()) composer.scrollToLatest = true;
      } finally {
        if (stillHere()) await refreshGroups();
      }
    });
  }

  function sendComposerPaths(paths, failure, image = false) {
    if (!Array.isArray(paths)) return;
    const valid = paths.filter((path) => typeof path === 'string' && path.length > 0);
    if (!valid.length) return;
    return runComposer(failure, async (composer, groupId, stillHere) => {
      if (groupId) {
        for (const path of valid) {
          if (!stillHere() || !groupCanSend(composer.details)) break;
          await requestGroup({ action: 'share', group_id: groupId, path, image });
        }
      } else if (image) {
        await sendToChat(composer, 'send_images', { paths: valid }, failure);
      } else {
        await sendPaths(composer, valid);
      }
    });
  }

  async function pickComposerPaths(image) {
    const view = state.view;
    try {
      const paths = await call('pick_files');
      if (closing || state.view !== view) return;
      const failure = image ? '无法发送图片。' : '无法发送文件。';
      await sendComposerPaths(paths, failure, image);
    } catch (error) {
      if (!closing && state.view === view) { displayError(errorText(error, '无法选择文件。'), true, 'page'); render(); }
    }
  }

  const imageExtensions = new Set(['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'tif', 'tiff', 'heic', 'heif', 'avif']);
  function isImagePath(path) {
    const ext = String(path ?? '').split('.').pop()?.toLowerCase();
    return imageExtensions.has(ext);
  }

  function connectPairing(host, port) {
    if (!state.pairingActive || remainingSeconds() <= 0) {
      displayError('本机未开启配对模式。首次配对需要双方均处于有效配对模式。', true, 'discovery');
      render();
      return;
    }
    void perform('connect-pairing', '无法发起配对，请检查对端地址、端口及配对模式。', async (stillHere) => {
      await requireSuccess('connect_pairing', { host, port }, '无法发起配对，请检查对端地址、端口及配对模式。');
      if (!closing && stillHere()) displayError('已发起配对连接，请在页面上方核对双方短码。', false, 'discovery');
      await refreshState();
    }, 'discovery');
  }

  function connectRelayPairing(prefix) {
    if (!state.pairingActive || remainingSeconds() <= 0) {
      displayError('本机未开启配对模式。首次配对需要双方均处于有效配对模式。', true, 'discovery');
      render();
      return;
    }
    void perform('connect-pairing', '无法经中继发起配对，请确认双方均处于配对模式且中继已连接。', async (stillHere) => {
      await requireSuccess('connect_pairing_via_relay', { didPrefix: prefix }, '无法经中继发起配对，请确认双方均处于配对模式且中继已连接。');
      if (!closing && stillHere()) displayError('已通过中继发起配对连接，请在页面上方核对双方短码。', false, 'discovery');
      await refreshState();
    }, 'discovery');
  }

  function connectDeviceRelayPairing(candidate) {
    if (!state.pairingActive || remainingSeconds() <= 0) return;
    const failure = '无法经设备中继发起配对，请确认双方仍处于配对模式。';
    const { via, peer, window: windowHandle } = candidate;
    void perform('connect-pairing', failure, async (stillHere) => {
      try {
        await requireSuccess('connect_pairing_via_device_relay', { via, peer, windowHandle }, failure);
        if (!closing && stillHere()) displayError('已发起设备中继配对，请核对双方短码。', false, 'discovery');
      } finally {
        await refreshState();
      }
    }, 'discovery');
  }

  async function saveSettings(changes) {
    if (closing || !state.settings) return;
    const failure = '无法保存设置，请重试。';
    const settings = { ...state.settings, ...changes };
    await requireSuccess('save_settings', { settings }, failure);
    if (closing) return;
    try {
      const saved = await call('get_settings');
      if (!closing) state.settings = saved;
    } catch {
      if (!closing) state.settings = settings;
    }
    await refreshState();
  }

  async function applyDesktopWebConfig(override = {}) {
    if (closing || state.webMode) return;
    const base = state.webDraft ?? {
      enabled: Boolean(state.webServerStatus?.enabled ?? state.settings?.web_enabled),
      port: String(state.webServerStatus?.port ?? state.settings?.web_port ?? 47891),
      tls_mode: state.webServerStatus?.tls_mode ?? state.settings?.web_tls_mode ?? 'off',
      cert_path: state.settings?.web_tls_cert_path ?? '',
      key_path: state.settings?.web_tls_key_path ?? '',
    };
    const next = { ...base, ...override };
    state.webDraft = next;
    const portNum = Number(next.port);
    if (!Number.isInteger(portNum) || portNum < 1024 || portNum > 65535) {
      state.webConfigError = 'Web 服务端口需为 1024–65535 之间的整数。';
      render();
      return;
    }
    state.webConfigError = null;
    await perform('web-config', '无法更新 Web 模式配置。', async () => {
      try {
        const status = await call('update_web_config', {
          enabled: Boolean(next.enabled),
          port: portNum,
          tlsMode: next.tls_mode || 'off',
          certPath: next.cert_path?.trim() || null,
          keyPath: next.key_path?.trim() || null,
        });
        if (!closing) {
          state.webServerStatus = status;
          state.webConfigError = null;
          if (state.settings) {
            state.settings = {
              ...state.settings,
              web_enabled: Boolean(next.enabled),
              web_port: portNum,
              web_tls_mode: next.tls_mode || 'off',
              web_tls_cert_path: next.cert_path?.trim() || null,
              web_tls_key_path: next.key_path?.trim() || null,
            };
          }
          if (override?.closeOnSuccess) state.webConfigOpen = false;
          showToast(next.enabled ? `Web 服务已运行在 ${status.url}` : 'Web 模式已关闭');
        }
      } catch (error) {
        if (!closing) {
          state.webConfigError = errorText(error, '无法更新 Web 模式配置。');
          await refreshWebServerStatus();
        }
        throw error;
      }
    });
  }

  function changeSetting(key, value) {
    if (key === 'web_browser_notifications' && state.webMode && host?.setBrowserNotificationsEnabled) {
      void host.setBrowserNotificationsEnabled(Boolean(value)).then((result) => {
        if (closing) return;
        state.webBrowserNotifications = Boolean(result?.enabled);
        state.webNotificationPermission = result?.permission ?? host.notificationPermission?.() ?? 'default';
        if (value && !state.webBrowserNotifications) {
          showToast('未获得浏览器通知权限，可在地址栏网站设置中允许', true);
        }
        render();
      });
      return;
    }
    if (key === 'web_mode_enabled' && !state.webMode) {
      void applyDesktopWebConfig({ enabled: Boolean(value) });
      return;
    }
    if (isWebDisconnected(state)) return;
    if (key === 'device_relay_enabled') {
      void updateDeviceRelay(value, false);
    } else if (key === 'launch_at_login') {
      const login = state.loginOverride ?? state.snapshot?.login_item_status;
      if (!login || login.state === 'unavailable') return;
      void perform('settings', '无法设置登录时启动。', async () => {
        const status = await call('set_launch_at_login', { enabled: value });
        if (closing) return;
        state.loginOverride = status;
        if (state.settings) state.settings = { ...state.settings, launch_at_login: status.state === 'enabled' };
        if (status.state !== (value ? 'enabled' : 'disabled')) throw new Error(status.label || '无法设置登录时启动。');
      });
    } else if (toggleNames.has(key) && state.settings && !state.settingsLoading) {
      void perform('settings', '无法保存设置，请重试。', () => saveSettings({ [key]: value }));
    }
  }

  function pairingAction(action, id) {
    const pairing = state.snapshot?.active_pairing;
    if (!pairing || pairing.phase === phase.idle || String(pairing.attempt_id) !== id) return;
    const commands = { 'confirm-pairing': 'confirm_pairing', 'reject-pairing': 'reject_pairing', 'clear-pairing': 'clear_pairing' };
    const pending = pairing.phase === phase.awaiting || pairing.phase === phase.handshaking;
    if (action === 'confirm-pairing' && (pairing.phase !== phase.awaiting || pairing.local_confirmed || !pairing.sas_code?.trim())) return;
    if (action === 'reject-pairing' && !pending || action === 'clear-pairing' && pending) return;
    const failure = '配对状态已变化或操作未完成，请重试。';
    void perform('pairing', failure, async () => {
      try {
        await requireSuccess(commands[action], action === 'clear-pairing' ? undefined : { attemptId: pairing.attempt_id }, failure);
      } finally {
        await refreshState();
      }
    }, 'panel');
  }

  function offerAction(action, id) {
    const offer = firstOffer(state);
    if (!offer || String(offer.request_id) !== id) return;
    const saveDir = state.offerChoice?.id === offer.request_id ? state.offerChoice.path : downloadDir(state.snapshot);
    const failure = '无法处理文件传输请求，请重试。';
    void perform('offer', failure, async (stillHere) => {
      if (action === 'pick-offer-dir') {
        const path = await call('pick_directory', { initialDir: saveDir });
        if (!closing && stillHere() && path) state.offerChoice = { id: offer.request_id, path };
      } else {
        const requestId = offer.request_id;
        try {
          if (action === 'reject-offer') await requireSuccess('reject_file_offer', { requestId }, failure);
          else if (saveDir) await requireSuccess('accept_file_offer', { requestId, saveDir }, failure);
        } finally {
          await refreshState();
        }
      }
    }, 'panel');
  }

  function modeAction(start) {
    const failure = start ? '无法开启配对模式，请检查本机安全运行时。' : '无法关闭配对模式，请重试。';
    void perform('pairing-mode', failure, async () => {
      if (start) {
        const status = await call('enter_pairing_mode', { durationSeconds: 180 });
        if (closing) return;
        modeRevision += 1;
        setPairingMode(status.active, status.remaining_seconds);
        if (!status.active) throw new Error(failure);
      } else {
        await requireSuccess('exit_pairing_mode', undefined, failure);
        if (closing) return;
        modeRevision += 1;
        setPairingMode(false, 0);
      }
      render();
      await refreshState();
    });
  }

  async function checkUpdates(manual = false) {
    if (closing) return;
    const revision = ++updateRevision;
    const currentVersion = state.core?.app_version || '0.1.23';
    if (manual) {
      state.update = { status: 'checking' };
      render();
    }
    let result;
    try {
      result = await fetchLatestRelease(fetcher, currentVersion);
    } catch {
      result = { status: 'error', message: '无法连接 GitHub，请检查网络后重试。' };
    }
    if (closing || revision !== updateRevision) return;
    if (manual || result.status === 'available') {
      state.update = result;
      render();
    }
  }

  function scheduleAutoUpdateCheck() {
    if (closing) return;
    const now = Date.now();
    try {
      const last = Number(hostWindow?.localStorage?.getItem('dropcat.updater.lastAutoCheckAt') ?? 0);
      if (Number.isFinite(last) && last > 0 && (now - last) < 12 * 3600 * 1000) return;
      hostWindow?.localStorage?.setItem('dropcat.updater.lastAutoCheckAt', String(now));
    } catch {
      // 忽略受限存储
    }
    void checkUpdates(false);
  }

  function openReleaseLink(url) {
    const target = isAllowedGitHubUrl(url) ? url : GITHUB_RELEASES_PAGE_URL;
    void perform('open-release', '无法打开更新链接，请手动访问 GitHub Releases 页面。', () => requireSuccess('open_release_url', { url: target }, '无法打开更新链接。'));
  }

  function click(event) {
    if (closing) return;
    if (event.target?.classList?.contains('web-config-modal-backdrop')) {
      state.webConfigOpen = false;
      render();
      return;
    }
    const control = event.target.closest('button[data-action]');
    const action = control?.dataset.action;
    if (action) closeContextMenu();
    const id = control?.dataset.id;
    if (control?.disabled) return;
    if (!action) {
      if (event.target.closest('button, form, .inline-confirm')) return;
      const group = event.target.closest('[data-group-row]');
      if (group) { selectGroup(group.dataset.groupRow); return; }
      const card = event.target.closest('[data-device]');
      const device = state.devices?.find((item) => item.id === card?.dataset.device);
      if (device && state.note?.id !== device.id && state.unpairId !== device.id && state.clearSessionId !== device.id) navigate('chat', device);
      return;
    }
    if (event.target.closest('[data-device]') && action !== 'chat') event.stopPropagation();
    const device = id && state.devices?.find((item) => item.id === id);
    switch (action) {
      case 'layout-desktop':
      case 'layout-compact': {
        const nextMode = action === 'layout-desktop' ? 'desktop' : 'compact';
        if (state.layoutMode !== nextMode) {
          if (windowLayoutApplied) saveCurrentWindowSize(state.layoutMode);
          state.layoutMode = nextMode;
          shellEl.dataset.switching = '1';
          if (layoutAnimTimer !== undefined) hostWindow.clearTimeout?.(layoutAnimTimer);
          layoutAnimTimer = hostWindow.setTimeout?.(() => {
            layoutAnimTimer = undefined;
            if (!closing) shellEl.dataset.switching = '0';
          }, 260);
          try { hostWindow?.localStorage?.setItem('dropcat.ui.layoutMode', nextMode); } catch {}
          applyWindowLayout(nextMode);
          render();
        }
        break;
      }
      case 'group-new': selectGroup(null, id); break;
      case 'group-open': selectGroup(id); break;
      case 'group-backfill': {
        state.groups.backfilled = 0;
        render();
        const target = Array.from(body.querySelectorAll('[data-group-event]'))
          .find((node) => node.dataset.groupEvent === state.groups.backfillTarget);
        (target ?? body.querySelector('.group-timeline'))?.scrollIntoView?.({ block: 'start' });
        break;
      }
      case 'group-download':
        groupAction({ action: 'download', group_id: state.groups.selected, file_id: id, destination: downloadDir(state.snapshot) });
        break;
      case 'group-open-file': {
        const ev = state.groups.details?.events.find((item) => item.asset?.id === id && item.asset?.state === 'available' && item.asset?.local_path);
        if (ev?.asset?.local_path && !state.webMode) {
          void perform('group-open-file', '无法打开文件目录。', () => requireSuccess('open_in_explorer', { path: ev.asset.local_path }, '无法打开文件目录。'));
        }
        break;
      }
      case 'group-open-image': {
        openGroupImage(id);
        break;
      }
      case 'group-open-info':
        if (state.groups.infoOpen) closeGroupInfo();
        else if (state.groups.details) {
          state.groups.infoOpen = true;
          state.groups.receipt = null;
          render();
          groupInfo.querySelector('[data-action="group-close-info"]')?.focus();
        }
        break;
      case 'group-close-info': closeGroupInfo(); break;
      case 'group-open-rename':
        if (state.groups.infoOpen && groupCanAdd(state.groups.details)) {
          state.view.notice = null;
          state.groups.renameDraft = state.groups.details.name;
          render();
          groupInfo.querySelector('#group-rename-name')?.focus();
        }
        break;
      case 'group-cancel-rename': cancelGroupRename(); break;
      case 'group-toggle-receipt': {
        const g = state.groups;
        if (g.receipt?.id === id) closeGroupReceipt();
        else {
          const members = g.details?.events.find((event) => event.id === id)?.read_members;
          if (members?.some((member) => !member.read)) { g.receipt = { id, read: false }; render(); }
        }
        break;
      }
      case 'group-receipt-tab': selectGroupReceiptTab(id === 'true'); break;
      case 'group-close-receipt': closeGroupReceipt(); break;
      case 'group-open-add':
        if (state.groups.infoOpen && groupCanAdd(state.groups.details)) {
          state.groups.adding = true;
          render();
          const first = Array.from(groupInfo.querySelectorAll('input[data-group-member]')).find((input) => !input.disabled);
          (first ?? groupInfo.querySelector('button[data-action="group-cancel-add"]'))?.focus();
        }
        break;
      case 'group-cancel-add':
        state.groups.adding = false;
        state.groups.members.clear();
        render();
        groupInfo.querySelector('button[data-action="group-open-add"]')?.focus();
        break;
      case 'group-confirm-exit':
        if (!state.groups.infoOpen || !groupCanSend(state.groups.details)) break;
        state.groups.exit = true;
        state.groups.successor = '';
        render();
        break;
      case 'group-cancel-exit': cancelGroupExit(); break;
      case 'group-transfer': case 'group-dissolve': case 'group-leave':
        if (state.groups.exit && state.groups.selected) {
          groupAction({ action: action.slice(6), group_id: state.groups.selected, successor_id: state.groups.successor });
        }
        break;
      case 'devices': case 'discovery': case 'settings':
        if (state.layoutMode === 'desktop' && action === state.page && (action === 'discovery' || action === 'settings')) {
          navigate('devices');
        } else {
          navigate(action);
        }
        break;
      case 'chat': if (device) navigate('chat', device); break;
      case 'toggle-pin':
        if (device) {
          const nextPinned = !isDevicePinned(device);
          void perform('pin', '无法更新置顶状态，请重试。', async () => {
            await requireSuccess('set_device_pinned', { deviceId: id, pinned: nextPinned }, '无法更新置顶状态，请重试。');
            await refreshState();
          });
        }
        break;
      case 'refresh-devices': void refreshState(); break;
      case 'refresh-scan': void refreshScan(); break;
      case 'refresh-network': void refreshNetwork(); break;
      case 'toggle-device-details':
        state.deviceDetailsExpanded = !state.deviceDetailsExpanded;
        render();
        break;
      case 'refresh-settings': void refreshSettings(); break;
      case 'refresh-device-relay': void readDeviceRelaySettings(); break;
      case 'disable-device-relay-intro': finishDeviceRelayIntro(true); break;
      case 'dismiss-device-relay-intro': finishDeviceRelayIntro(false); break;
      case 'edit-name':
        state.nameEditing = true;
        state.nameDraft = state.settings?.device_name ?? '';
        render();
        root.querySelector('#device-name')?.focus();
        break;
      case 'cancel-name':
        state.nameEditing = false;
        state.nameDraft = null;
        render();
        break;
      case 'edit-relay':
        state.relayEditing = true;
        state.relayUrlDraft = state.settings?.relay_url ?? '';
        render();
        root.querySelector('#relay-url')?.focus();
        break;
      case 'cancel-relay':
        state.relayEditing = false;
        state.relayUrlDraft = null;
        render();
        break;
      case 'edit-note':
        if (device) {
          state.note = state.note?.id === id ? null : { id, text: device.note ?? '' };
          render();
          if (state.note) root.querySelector('#device-note')?.focus();
        }
        break;
      case 'cancel-note': state.note = null; render(); break;
      case 'reconnect':
        if (device?.pairing_state === 'available' && (device.last_known_address || relayCandidatesForDevice(state, id).length > 0) && !onlineInfo(state, device)) {
          const failure = '重新连接失败，请确认对端在线且地址可达。';
          void perform('reconnect', failure, async () => {
            await requireSuccess('connect_paired', { deviceId: id, ipPort: null }, failure);
            await refreshState();
          });
        }
        break;
      case 'ask-unpair': if (device?.pairing_state === 'available') { state.unpairId = id; state.clearSessionId = null; render(); } break;
      case 'cancel-unpair': state.unpairId = null; render(); break;
      case 'ask-clear-session':
        if (device && device.pairing_state !== 'available') { state.clearSessionId = id; state.unpairId = null; render(); }
        break;
      case 'cancel-clear-session': state.clearSessionId = null; render(); break;
      case 'confirm-clear-session':
        if (device && device.pairing_state !== 'available' && state.clearSessionId === id) {
          const failure = '清除会话失败，请重试。';
          void perform('clear-session', failure, async () => {
            await requireSuccess('clear_session', { peerId: id }, failure);
            if (closing) return;
            state.clearSessionId = null;
            if (state.chat?.peerId === id) {
              navigate('devices');
            } else {
              render();
              await refreshState();
            }
          });
        }
        break;
      case 'unpair':
        if (device?.pairing_state === 'available' && state.unpairId === id) {
          const failure = '解除配对失败，请重试。';
          void perform('unpair', failure, async () => {
            await requireSuccess('unpair_device', { deviceId: id }, failure);
            if (!closing && state.unpairId === id) state.unpairId = null;
            await refreshState();
          });
        }
        break;
      case 'enter-mode': case 'exit-mode': modeAction(action === 'enter-mode'); break;
      case 'toggle-manual':
        state.manual.open = !state.manual.open;
        render();
        if (state.manual.open) root.querySelector('#manual-host')?.focus();
        break;
      case 'candidate': {
        const candidate = state.candidates.find((item) => String(item.id) === id);
        if (candidate) connectPairing(candidate.address, candidate.port);
        break;
      }
      case 'relay-peer': {
        const available = state.snapshot?.relay_pairing_peers ?? [];
        if (available.some((peer) => relayPeerEntry(peer).did_prefix === id)) connectRelayPairing(id);
        break;
      }
      case 'device-relay-peer': {
        const candidate = state.snapshot?.device_relay_pairing_candidates?.find((item) => deviceRelayCandidateKey(item) === id);
        if (candidate) connectDeviceRelayPairing(candidate);
        break;
      }
      case 'confirm-pairing': case 'reject-pairing': case 'clear-pairing': pairingAction(action, id); break;
      case 'pick-offer-dir': case 'accept-offer': case 'reject-offer': offerAction(action, id); break;
      case 'pick-composer-files': case 'pick-composer-images':
        void pickComposerPaths(action === 'pick-composer-images');
        break;
      case 'toggle-sticker-picker': {
        const opening = !state.stickerPickerOpen;
        state.stickerPickerOpen = opening;
        if (opening) {
          if (!state.stickerActiveTab) state.stickerActiveTab = 'default';
          void call('sticker_packs').then((packs) => {
            if (!closing && Array.isArray(packs)) { state.stickerPacks = packs; render(); }
          }).catch(() => { if (!closing) showToast('无法读取表情包。', true); });
        }
        render();
        break;
      }
      case 'select-sticker-tab': {
        if (!id) break;
        state.stickerActiveTab = id;
        render();
        break;
      }
      case 'send-sticker': {
        if (!id) break;
        state.stickerPickerOpen = false;
        state.stickerRecent = [id, ...(state.stickerRecent || []).filter((item) => item !== id)].slice(0, 24);
        render();
        const failure = '表情发送失败，请重试。';
        void runComposer(failure, (composer, groupId) => groupId
          ? requestGroup({ action: 'sticker', group_id: groupId, hash: id })
          : requireSuccess('send_sticker', { peerId: composer.peerId, hashHex: id }, failure));
        break;
      }
      case 'import-sticker-folder': {
        void (async () => {
          try {
            const picked = await call('pick_sticker_folder');
            if (!picked || closing) return;
            const previousIds = new Set((state.stickerPacks || []).map((pack) => pack.id));
            state.busy.add('sticker'); render();
            const packs = await call('import_sticker_pack', { path: picked, isZip: false });
            if (!closing) {
              state.stickerPacks = Array.isArray(packs) ? packs : state.stickerPacks;
              const added = (state.stickerPacks || []).find((pack) => !pack.builtin && !previousIds.has(pack.id));
              if (added) state.stickerActiveTab = added.id;
              showToast('表情包已导入');
            }
          } catch (error) {
            if (!closing) showToast(errorText(error, '表情包导入失败。'), true);
          } finally {
            if (!closing) { state.busy.delete('sticker'); render(); }
          }
        })();
        break;
      }
      case 'delete-sticker-pack': {
        if (!id) break;
        void (async () => {
          try {
            const packs = await call('delete_sticker_pack', { packId: id });
            if (!closing) {
              state.stickerPacks = Array.isArray(packs) ? packs : state.stickerPacks;
              if (state.stickerActiveTab === id) state.stickerActiveTab = 'default';
              render();
            }
          } catch (error) {
            if (!closing) showToast(errorText(error, '删除表情包失败。'), true);
          }
        })();
        break;
      }
      case 'add-sticker': {
        if (!id) break;
        const sticker = state.chat?.messages.find((item) => item.sticker?.hash === id)?.sticker;
        if (sticker && sticker.pack_kind !== 'builtin') void addStickerToFavorites(state.chat, sticker);
        break;
      }
      case 'retry-message': {
        const message = state.chat?.messages.find((item) => String(item.message_id) === id && isOutgoing(item) && retryMessageStatus(item.status));
        if (message) void runChat('重试发送失败。', (chat) => requireSuccess('retry_message', { peerId: chat.peerId, messageId: message.message_id }, '重试发送失败。'));
        break;
      }
      case 'bubble-menu':
        openBubbleMenu(control.getBoundingClientRect(), id, control.dataset.kind);
        break;
      case 'recall-message': {
        const message = state.chat?.messages.find((item) => String(item.message_id) === id && isOutgoing(item) && item.status === 'acknowledged' && !item.recalled_at_ms);
        if (message) void runChat('撤回消息失败。', (chat) => requireSuccess('recall_message', { peerId: chat.peerId, messageId: message.message_id }, '撤回消息失败。'));
        break;
      }
      case 'recall-file': {
        const file = state.chat?.files.find((item) => String(item.file_id) === id && isOutgoing(item) && !item.recalled_at_ms);
        if (file) void runChat('撤回文件失败。', (chat) => requireSuccess('recall_file', { peerId: chat.peerId, fileId: file.file_id }, '撤回文件失败。'));
        break;
      }
      case 'open-chat-link': {
        const url = chatWebUrl(control?.dataset.url);
        if (url) void (async () => {
          try { await requireSuccess('open_chat_url', { url }, '无法打开聊天链接。'); }
          catch (error) { if (!closing) showToast(errorText(error, '无法打开聊天链接。'), true); }
        })();
        break;
      }
      case 'toggle-markdown': {
        const composer = activeComposer(state);
        if (composer) {
          updateChatDraft(composer, composer.draft, composer.draftFormat === 'markdown' ? 'plain' : 'markdown');
          render();
        }
        break;
      }
      case 'reedit-message': {
        const chat = state.chat;
        const message = chat?.messages.find((item) => String(item.message_id) === id && isOutgoing(item) && item.recalled_at_ms);
        if (message) {
          const format = message.format === 'markdown' ? 'markdown' : 'plain';
          if (chat.draft && chat.draftFormat !== format) {
            chat.reedit = { text: message.text, format, revision: chat.draftRevision };
            render();
            root.querySelector('button[data-action="cancel-reedit"]')?.focus();
          } else {
            chat.reedit = null;
            updateChatDraft(chat, chat.draft ? `${chat.draft}\n${message.text}` : message.text, format);
            render();
            root.querySelector('#chat-text')?.focus();
          }
        }
        break;
      }
      case 'cancel-reedit': case 'confirm-reedit': {
        const chat = state.chat;
        const pending = chat?.reedit;
        if (pending) {
          if (action === 'confirm-reedit' && pending.revision === chat.draftRevision) {
            updateChatDraft(chat, pending.text, pending.format);
          }
          chat.reedit = null;
          render();
          root.querySelector('#chat-text')?.focus();
        }
        break;
      }
      case 'scroll-latest': {
        if (state.chat) state.chat.scrollToLatest = true;
        render();
        break;
      }
      case 'open-image': {
        const file = state.chat?.files.find((item) => String(item.file_id) === id);
        if (file && file.local_path) openChatImage(file);
        break;
      }
      case 'open-file': case 'resend-file': {
        const file = state.chat?.files.find((item) => String(item.file_id) === id);
        if (file && action === 'resend-file' && canResendFile(file)) void runChat('无法重新发送文件。', (chat) => sendPaths(chat, [file.local_path]));
        if (file && action === 'open-file' && canOpenFile(file)) {
          void runChat('无法打开文件目录。', () => requireSuccess('open_in_explorer', { path: file.local_path }, '无法打开文件目录。'), false);
        }
        break;
      }
      case 'toggle-transport-panel':
        if (state.chat) {
          state.chat.showTransportPanel = !state.chat.showTransportPanel;
          if (!state.chat.showTransportPanel) state.chat.pendingSwitchPath = null;
          render();
        }
        break;
      case 'request-switch-transport': {
        if (!state.chat || !id) break;
        const sep = id.indexOf('|');
        if (sep <= 0) break;
        const target = { transport_kind: id.slice(0, sep), address: id.slice(sep + 1) };
        const online = onlineInfo(state, chatDevice(state));
        if (online?.has_active_file_transfer) {
          state.chat.pendingSwitchPath = target;
          render();
        } else {
          void executeTransportSwitch(target, id);
        }
        break;
      }
      case 'cancel-switch-transport':
        if (state.chat) { state.chat.pendingSwitchPath = null; render(); }
        break;
      case 'confirm-switch-transport': {
        const target = state.chat?.pendingSwitchPath;
        if (target) {
          const key = `${target.transport_kind}|${target.address}`;
          void executeTransportSwitch(target, key);
        }
        break;
      }
      case 'ask-clear': case 'cancel-clear':
        if (state.chat) { state.chat.confirmClear = action === 'ask-clear'; render(); }
        break;
      case 'clear-history':
        if (state.chat?.confirmClear) void runChat('无法清空聊天记录。', async (chat) => {
          await requireSuccess('clear_history', { peerId: chat.peerId }, '无法清空聊天记录。');
          if (!closing && state.chat === chat) chat.confirmClear = false;
        }, false);
        break;
      case 'choose-device-avatar': case 'reset-device-avatar':
        void perform('device-avatar', '无法更新本机头像。', async () => {
          if (action === 'choose-device-avatar') {
            if (!await call('choose_device_avatar')) return;
          } else {
            await call('reset_device_avatar');
          }
          await refreshState();
        });
        break;
      case 'pick-download-dir': case 'reset-download-dir':
        if (state.settings && !state.settingsLoading) void perform('settings', '无法更改默认保存位置。', async (stillHere) => {
          const path = action === 'reset-download-dir' ? null : await call('pick_directory', { initialDir: downloadDir(state.snapshot) });
          if (stillHere() && (path || action === 'reset-download-dir')) await saveSettings({ download_directory: path });
        });
        break;
      case 'ask-reset': case 'cancel-reset':
        state.resetIdentity = action === 'ask-reset' && state.snapshot?.identity?.status === 'key_unavailable';
        render();
        break;
      case 'reset-identity':
        if (state.resetIdentity && state.snapshot?.identity?.status === 'key_unavailable') {
          void perform('reset-identity', '无法重置本机身份。', async () => {
            const identity = await call('reset_identity');
            if (closing) return;
            state.resetIdentity = false;
            if (identity.status !== 'ready') throw new Error(identity.detail || '无法重置本机身份。');
            await refreshState();
          });
        }
        break;
      case 'ask-reset-history': case 'cancel-reset-history':
        state.confirmHistoryReset = action === 'ask-reset-history';
        render();
        break;
      case 'reset-local-history':
        if (state.confirmHistoryReset && state.snapshot?.history_error) {
          void perform('reset-history', '无法重置本地历史。', async () => {
            await call('reset_local_history');
          });
        }
        break;
      case 'open-log': {
        const path = state.snapshot?.log_file_path;
        if (path) void perform('open-log', '无法打开日志目录。', () => requireSuccess('open_in_explorer', { path }, '无法打开日志目录。'));
        break;
      }
      case 'test-relay': {
        const url = (state.relayUrlDraft ?? state.settings?.relay_url ?? '').trim();
        void perform('relay-test', '无法测试中继连接。', async () => {
          state.relayTest = null;
          const res = await call('test_relay_connection', { relayUrl: url });
          if (!closing) state.relayTest = res;
        });
        break;
      }
      case 'check-updates':
        void checkUpdates(true);
        break;
      case 'open-update-download': {
        const release = state.update?.status === 'available' ? state.update.release : null;
        const url = release?.downloadUrl;
        if (!url || !/\.(exe|msi)(?:$|[?#])/i.test(url)) {
          openReleaseLink(url || release?.releasePageUrl || GITHUB_RELEASES_PAGE_URL);
          break;
        }
        if (state.busy.has('update-install')) break;
        void perform('update-install', '下载更新失败，请重试或在发布页手动下载。', async () => {
          state.view.notice = { text: '正在下载更新安装包…' };
          render();
          await call('download_and_open_update', { url, version: release.version });
          if (!closing) {
            state.view.notice = { text: '安装包已打开，请按提示完成安装。', tone: 'success' };
            render();
          }
        });
        break;
      }
      case 'open-update-page': {
        const release = state.update?.status === 'available' ? state.update.release : null;
        openReleaseLink(release?.releasePageUrl || GITHUB_RELEASES_PAGE_URL);
        break;
      }
      case 'web-reconnect':
        if (state.webMode) host?.reconnectNow?.();
        break;
      case 'web-open-config':
        if (!state.webMode) {
          const ws = state.webServerStatus;
          const s = state.settings;
          state.webDraft = {
            enabled: Boolean(ws?.enabled ?? s?.web_enabled),
            port: String(ws?.port ?? s?.web_port ?? 47891),
            tls_mode: ws?.tls_mode ?? s?.web_tls_mode ?? 'off',
            cert_path: s?.web_tls_cert_path ?? '',
            key_path: s?.web_tls_key_path ?? '',
          };
          state.webConfigError = null;
          state.webConfigOpen = true;
          render();
          webConfigModalHost.querySelector('#web-port-input')?.focus();
        }
        break;
      case 'web-close-config':
        if (state.webConfigOpen) {
          state.webConfigOpen = false;
          render();
        }
        break;
      case 'web-copy-link':
        if (!state.webMode) {
          void perform('web-config', '无法生成或复制浏览器链接。', async () => {
            const url = await call('create_web_bootstrap_url');
            if (closing) return;
            const copied = await copyText(url);
            if (!copied) throw new Error('无法写入系统剪贴板。');
            showToast('已复制浏览器链接（30 秒内有效，一次性）');
          });
        }
        break;
      case 'web-open-browser':
        if (!state.webMode) {
          void perform('web-config', '无法在浏览器中打开抛猫。', async () => {
            await call('open_web_in_browser');
          });
        }
        break;
      case 'web-revoke-sessions':
        if (!state.webMode) {
          void perform('web-config', '无法撤销 Web 会话。', async () => {
            await call('revoke_web_sessions');
            await refreshWebServerStatus();
            if (!closing) showToast('已撤销所有 Web 会话');
          });
        }
        break;
      case 'web-generate-cert':
        if (!state.webMode) {
          void perform('web-config', '无法生成自签 TLS 证书。', async () => {
            const info = await call('generate_web_self_signed_cert');
            if (!closing && info) {
              state.webDraft = {
                ...(state.webDraft ?? { enabled: true, port: String(state.settings?.web_port ?? 47891), cert_path: '', key_path: '' }),
                tls_mode: 'self_signed',
              };
              if (state.webServerStatus) {
                state.webServerStatus = { ...state.webServerStatus, cert_fingerprint: info.fingerprint_sha256 };
              }
              showToast('已生成本地自签证书');
            }
          });
        }
        break;
      case 'dismiss-update':
        if (id) {
          state.dismissedUpdateVersion = id;
          try { hostWindow?.localStorage?.setItem('dropcat.updater.dismissedVersion', id); } catch {}
          render();
        }
        break;
    }
  }

  function updateChatDraft(chat, text, format = chat.draftFormat) {
    if (text === chat.draft && format === chat.draftFormat) return;
    chat.draft = text;
    chat.draftFormat = format;
    chat.draftRevision += 1;
  }

  function input(event) {
    if (closing) return;
    const { id, value } = event.target;
    if (id === 'device-note' && state.note) state.note.text = value;
    if (id === 'device-name') state.nameDraft = value;
    if (id === 'relay-url') state.relayUrlDraft = value;
    if (id === 'manual-host') state.manual.host = value;
    if (id === 'manual-port') state.manual.port = value;
    if ((id === 'web-port-input' || id === 'web-cert-path' || id === 'web-key-path') && !state.webMode) {
      const base = state.webDraft ?? {
        enabled: Boolean(state.webServerStatus?.enabled ?? state.settings?.web_enabled),
        port: String(state.webServerStatus?.port ?? state.settings?.web_port ?? 47891),
        tls_mode: state.webServerStatus?.tls_mode ?? state.settings?.web_tls_mode ?? 'off',
        cert_path: state.settings?.web_tls_cert_path ?? '',
        key_path: state.settings?.web_tls_key_path ?? '',
      };
      state.webDraft = {
        ...base,
        ...(id === 'web-port-input' ? { port: value } : {}),
        ...(id === 'web-cert-path' ? { cert_path: value } : {}),
        ...(id === 'web-key-path' ? { key_path: value } : {}),
      };
    }
    if (id === 'group-name') state.groups.name = value;
    if (id === 'group-rename-name' && state.groups.renameDraft != null) {
      state.groups.renameDraft = value;
      const save = event.target.closest('form').querySelector('button[type="submit"]');
      save.disabled = state.busy.has('group-action') || !validGroupName(value);
    }
    if (id === 'chat-text') updateComposerInput(value);
  }

  function updateComposerInput(value) {
    const composer = activeComposer(state);
    if (!composer) return;
    updateChatDraft(composer, value);
    const send = footer.querySelector('#send-message-button');
    if (send) send.disabled = composerBusy(state, composer) || !value.trim();
  }

  function change(event) {
    if (closing) return;
    const { id, dataset, value, checked } = event.target;
    if (dataset.setting) changeSetting(dataset.setting, checked);
    if (dataset.groupMember && !event.target.disabled && !state.busy.has('group-action')) {
      const g = state.groups;
      if (checked) {
        if (g.members.size < groupMemberLimit(g)) g.members.add(dataset.groupMember);
      } else {
        g.members.delete(dataset.groupMember);
      }
      render();
    }
    if (id === 'group-successor') { state.groups.successor = value; render(); }
    if (id === 'web-tls-mode' && !state.webMode) {
      state.webDraft = {
        ...(state.webDraft ?? { enabled: Boolean(state.settings?.web_enabled), port: String(state.settings?.web_port ?? 47891), cert_path: state.settings?.web_tls_cert_path ?? '', key_path: state.settings?.web_tls_key_path ?? '' }),
        tls_mode: value,
      };
      render();
    }
  }

  function submitForm(event) {
    const form = event.target.dataset.form;
    if (!form) return;
    event.preventDefault();
    if (closing) return;
    if (form === 'web-config' && !state.webMode) {
      const portEl = event.target.querySelector('#web-port-input');
      const tlsEl = event.target.querySelector('#web-tls-mode');
      const certEl = event.target.querySelector('#web-cert-path');
      const keyEl = event.target.querySelector('#web-key-path');
      void applyDesktopWebConfig({
        port: portEl ? portEl.value : state.webDraft?.port,
        tls_mode: tlsEl ? tlsEl.value : state.webDraft?.tls_mode,
        cert_path: certEl ? certEl.value : (state.webDraft?.cert_path ?? ''),
        key_path: keyEl ? keyEl.value : (state.webDraft?.key_path ?? ''),
        closeOnSuccess: true,
      });
      return;
    }
    if (isWebDisconnected(state)) return;
    if (form === 'group-create') {
      const g = state.groups;
      if (g.name.trim() && g.members.size >= 1 && g.members.size <= 11) groupAction({ action: 'create', name: g.name.trim(), members: [...g.members] });
      else { displayError('请输入群名称，并选择 1–11 台可用设备。', true, 'page'); render(); }
    } else if (form === 'group-rename') {
      const g = state.groups;
      if (g.infoOpen && groupCanAdd(g.details) && g.renameDraft != null && validGroupName(g.renameDraft)) {
        groupAction({ action: 'rename', group_id: g.selected, name: g.renameDraft.trim() });
      }
    } else if (form === 'group-add') {
      const g = state.groups;
      if (g.infoOpen && g.adding && groupCanAdd(g.details) && g.members.size && g.members.size <= groupMemberLimit(g)) {
        groupAction({ action: 'add_members', group_id: g.selected, members: [...g.members] });
      }
    } else if (form === 'note') {
      const draft = state.note;
      if (!draft || draft.id !== event.target.dataset.id) return;
      const failure = '无法保存备注，请重试。';
      void (async () => {
        try {
          await requireSuccess('update_device_note', { deviceId: draft.id, note: draft.text.trim() || null }, failure);
          if (!closing && state.note === draft) state.note = null;
          await refreshState();
          showToast('备注已保存');
        } catch (error) {
          showToast(errorText(error, failure), true);
        }
        if (!closing) render();
      })();
    } else if (form === 'manual') {
      const endpoint = validateManualEndpoint(state.manual.host, state.manual.port);
      if (endpoint.error) {
        displayError(endpoint.error, true, 'discovery');
        render();
      } else connectPairing(endpoint.host, endpoint.port);
    } else if (form === 'message') {
      if (state.stickerPickerOpen) {
        state.stickerPickerOpen = false;
        render();
      }
      const failure = '消息发送失败，请重试。';
      if (activeComposer(state)?.draft.trim()) void runComposer(failure, async (composer, groupId, stillHere) => {
        const { draft, draftFormat: format, draftRevision } = composer;
        const text = format === 'markdown' ? draft : draft.trim();
        if (groupId) await requestGroup({ action: 'send', group_id: groupId, text, markdown: format === 'markdown' });
        else await sendToChat(composer, 'send_message', { text, format }, failure);
        if (stillHere() && composer.draftRevision === draftRevision) updateChatDraft(composer, '', 'plain');
      });
    } else if (form === 'name' && state.settings && !state.settingsLoading) {
      const draft = state.nameDraft ?? state.settings.device_name ?? '';
      void (async () => {
        try {
          await saveSettings({ device_name: draft.trim() || null });
          if (!closing && state.nameDraft === draft) {
            state.nameDraft = null;
            state.nameEditing = false;
          }
          showToast('已保存');
        } catch (error) {
          showToast(errorText(error, '无法保存广播展示名称。'), true);
        }
        if (!closing) render();
      })();
    } else if (form === 'relay-url' && state.settings && !state.settingsLoading) {
      const draft = state.relayUrlDraft ?? state.settings.relay_url ?? '';
      void (async () => {
        try {
          await saveSettings({ relay_url: draft.trim() || null });
          if (!closing && state.relayUrlDraft === draft) {
            state.relayUrlDraft = null;
            state.relayEditing = false;
          }
          showToast('已保存');
        } catch (error) {
          showToast(errorText(error, '无法保存中继服务地址。'), true);
        }
        if (!closing) render();
      })();
    }
  }

  function release(unlisten) {
    try { Promise.resolve(unlisten()).catch(() => {}); } catch { /* release the remaining listeners even if one fails */ }
  }

  function close() {
    if (closing) return;
    if (windowLayoutApplied) saveCurrentWindowSize(state.layoutMode);
    hostWindow.clearTimeout(saveWindowSizeTimer);
    closing = true;
    finishSidebarDrag();
    for (const [type, handler] of Object.entries(sidebarListeners)) conversationDivider.removeEventListener(type, handler);
    closeContextMenu();
    clearCountdown();
    clearFileRateTimer();
    if (layoutAnimTimer !== undefined) {
      hostWindow.clearTimeout?.(layoutAnimTimer);
      layoutAnimTimer = undefined;
    }
    if (toastTimer !== undefined) {
      hostWindow.clearTimeout?.(toastTimer);
      toastTimer = undefined;
    }
    if (stateRefreshTimer !== undefined && stateRefreshTimer >= 0) {
      hostWindow.clearTimeout?.(stateRefreshTimer);
    }
    stateRefreshTimer = undefined;
    for (const unlisten of unlisteners) release(unlisten);
    unlisteners.clear();
    root.removeEventListener('click', click);
    root.removeEventListener('input', input);
    root.removeEventListener('change', change);
    root.removeEventListener('submit', submitForm);
    root.removeEventListener('paste', paste);
    root.removeEventListener('contextmenu', contextMenu);
    root.ownerDocument.removeEventListener('keydown', keydown);
    bubbleMenuPress = null;
    root.ownerDocument.removeEventListener('pointerdown', beginBubbleMenuPress);
    root.ownerDocument.removeEventListener('pointerup', finishBubbleMenuPress);
    root.ownerDocument.removeEventListener('pointercancel', finishBubbleMenuPress);
    hostWindow.removeEventListener('resize', windowResized);
    hostWindow.removeEventListener('beforeunload', close);
    cancelIntroPaintCheck();
    hostWindow.removeEventListener('focus', mainWindowActivityChanged);
    hostWindow.removeEventListener('blur', mainWindowActivityChanged);
    root.ownerDocument.removeEventListener('visibilitychange', mainWindowActivityChanged);
  }

  async function register(name, handler) {
    try {
      const unlisten = await subscribe(name, (event) => { if (!closing) handler(event.payload); });
      if (closing) release(unlisten);
      else unlisteners.add(unlisten);
    } catch {
      if (!closing) {
        state.view.notice = { text: '无法订阅实时更新，请使用刷新按钮重试。', error: true };
        render();
      }
    }
  }

  function closeContextMenu() {
    activeContextMenu?.element.remove();
    activeContextMenu = null;
  }

  function dismissContextMenuOutside(event) {
    if (activeContextMenu && !activeContextMenu.element.contains(event.target)) closeContextMenu();
  }

  function beginBubbleMenuPress(event) {
    dismissContextMenuOutside(event);
    const control = event.target.closest?.('.bubble-menu-btn');
    if (event.button === 0) {
      bubbleMenuPress = control && root.contains(control) ? {
        pointerId: event.pointerId, chat: state.chat, control,
        id: control.dataset.id, kind: control.dataset.kind,
      } : null;
    }
  }

  function finishBubbleMenuPress(event) {
    const press = bubbleMenuPress;
    if (!press || event.pointerId !== press.pointerId) return;
    bubbleMenuPress = null;
    // A timeline redraw can replace the button between pointer down and up,
    // suppressing its native click. Accept the release only on its replacement.
    if (event.type !== 'pointerup' || state.chat !== press.chat || root.contains(press.control)) return;
    const control = event.target.closest?.('.bubble-menu-btn');
    if (control?.dataset.id === press.id && control.dataset.kind === press.kind) {
      openBubbleMenu(control.getBoundingClientRect(), press.id, press.kind);
    }
  }

  function positionContextMenu() {
    if (!activeContextMenu) return;
    const { element, anchor } = activeContextMenu;
    const width = hostWindow.innerWidth;
    const height = hostWindow.innerHeight;
    const inset = 8;
    const gap = 6;
    const { width: menuWidth, height: menuHeight } = element.getBoundingClientRect();
    const right = anchor.right + (anchor.button ? gap : 0);
    const left = right + menuWidth <= width - inset ? right : anchor.left - menuWidth - (anchor.button ? gap : 0);
    const top = anchor.top + menuHeight <= height - inset ? anchor.top : anchor.top - menuHeight;
    const clamp = (value, extent, size) => Math.max(inset, Math.min(value, extent - size - inset));
    element.style.left = `${clamp(left, width, menuWidth)}px`;
    element.style.top = `${clamp(top, height, menuHeight)}px`;
  }

  function showContextMenu(element, anchor, isStillValid) {
    if (!element.childElementCount) return;
    root.ownerDocument.body.appendChild(element);
    activeContextMenu = { element, anchor, isStillValid };
    positionContextMenu();
  }

  function contextMessage(chat, key) {
    return chat?.messages.find((item) => messageKey(item) === key && !item.recalled_at_ms);
  }

  function contextFile(chat, id) {
    return chat?.files.find((item) => String(item.file_id) === id && !item.recalled_at_ms);
  }

  function copyTextFallback(text) {
    const doc = root.ownerDocument;
    const area = doc?.createElement?.('textarea');
    if (!area) return false;
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    doc.body?.appendChild(area);
    area.select?.();
    let ok = false;
    try { ok = doc.execCommand?.('copy') !== false; } catch { ok = false; }
    area.remove();
    return ok;
  }

  function copyText(value) {
    const text = String(value ?? '');
    if (!text) return Promise.resolve(false);
    const clipboard = hostWindow?.navigator?.clipboard;
    if (clipboard?.writeText) {
      return Promise.resolve(clipboard.writeText(text))
        .then(() => true)
        .catch(() => copyTextFallback(text));
    }
    return Promise.resolve(copyTextFallback(text));
  }

  function selectBubbleText(bubble) {
    const doc = root.ownerDocument;
    const selection = hostWindow?.getSelection?.() ?? doc?.getSelection?.();
    if (!selection || typeof doc?.createRange !== 'function') return;
    const range = doc.createRange();
    range.selectNodeContents(bubble);
    selection.removeAllRanges();
    selection.addRange(range);
  }

  function markdownDisplayAction(message) {
    if (!message || message.recalled_at_ms || !canPreviewMarkdown(message)) return null;
    const chat = state.chat;
    const key = messageKey(message);
    const showingSource = chat.markdownSourceKeys.has(key);
    return {
      title: showingSource ? '展示预览' : '展示原文',
      run() {
        if (state.chat !== chat) return;
        if (showingSource) chat.markdownSourceKeys.delete(key);
        else chat.markdownSourceKeys.add(key);
        render();
      },
    };
  }

  function groupMarkdownDisplayAction(event) {
    const g = state.groups;
    if (!event || event.kind !== 'markdown' || !Array.isArray(event.markdown) || !event.markdown.length) return null;
    const showingSource = g.markdownSourceKeys?.has(event.id);
    return {
      title: showingSource ? '查看渲染' : '查看源码',
      run: () => {
        if (!g.markdownSourceKeys) g.markdownSourceKeys = new Set();
        if (showingSource) g.markdownSourceKeys.delete(event.id);
        else g.markdownSourceKeys.add(event.id);
        render();
      },
    };
  }

  function openGroupImage(assetId) {
    const events = state.groups.details?.events ?? [];
    const gallery = events
      .filter((ev) => ev.kind === 'image' && ev.asset?.state === 'available' && ev.asset?.local_path)
      .map((ev) => ({
        file_id: String(ev.asset.id),
        file_name: String(ev.payload?.name || '图片'),
        local_path: String(ev.asset.local_path),
        total_bytes: Number(ev.asset.size) || 0,
        created_at_ms: Number(ev.created_at) || 0,
      }));
    const id = String(assetId);
    if (!gallery.some((item) => item.file_id === id)) return;
    void perform('group-open-image', '无法打开图片浏览器。',
      () => requireSuccess('open_image_viewer', { items: gallery, initialFileId: id }, '无法打开图片浏览器。'));
  }

  function openContextMenu(event, bubble) {
    closeContextMenu();
    const doc = root.ownerDocument;
    const groupEventKey = bubble.dataset.groupEventKey;
    const chat = state.chat;
    const key = bubble.dataset.messageKey;
    const menu = doc.createElement('div');
    menu.className = 'context-menu';
    menu.setAttribute('role', 'menu');
    const selection = hostWindow?.getSelection?.() ?? doc.getSelection?.();
    const selectionText = selection?.rangeCount > 0 && !selection.isCollapsed
      && bubble.contains(selection.anchorNode) && bubble.contains(selection.focusNode) ? selection.toString() : '';
    const groupEv = groupEventKey ? state.groups.details?.events.find((item) => item.id === groupEventKey) : null;
    const message = groupEventKey ? null : contextMessage(chat, key);
    const visibleText = bubble.innerText || bubble.textContent || '';
    const display = groupEv ? groupMarkdownDisplayAction(groupEv) : markdownDisplayAction(message);
    const sourceText = groupEv ? groupEv.payload?.text : message?.text;
    const isMarkdown = groupEv ? groupEv.kind === 'markdown' : message?.format === 'markdown';
    const addItem = (label, action) => {
      const item = doc.createElement('button');
      item.setAttribute('type', 'button');
      item.className = 'context-menu-item';
      item.dataset.menuAction = action;
      item.textContent = label;
      item.addEventListener('click', (menuEvent) => {
        menuEvent.preventDefault?.();
        menuEvent.stopPropagation?.();
        closeContextMenu();
        if (action === 'select-all') {
          const currentBubble = Array.from(body.querySelectorAll('.msg-bubble'))
            .find((item) => groupEventKey ? item.dataset.groupEventKey === groupEventKey : item.dataset.messageKey === key);
          if (currentBubble) selectBubbleText(currentBubble);
        } else if (action === 'copy-source') copyText(sourceText);
        else if (action === 'toggle-display') display?.run();
        else copyText(selectionText || visibleText);
      });
      menu.appendChild(item);
    };
    addItem('全选', 'select-all');
    addItem('复制', 'copy');
    if (isMarkdown) addItem('复制 Markdown 源文', 'copy-source');
    if (display) addItem(display.title, 'toggle-display');
    const x = Number(event.clientX) || 0;
    const y = Number(event.clientY) || 0;
    showContextMenu(menu, { left: x, right: x, top: y },
      () => groupEventKey
        ? Boolean(state.groups.details?.events.find((item) => item.id === groupEventKey))
        : (state.chat === chat && Boolean(contextMessage(chat, key))));
  }

  function openBubbleMenu(rect, id, kind) {
    closeContextMenu();
    const doc = root.ownerDocument;
    if (kind === 'group-event') {
      const details = state.groups.details;
      const ev = details?.events.find((item) => item.id === id);
      if (!ev) return;
      const menu = doc.createElement('div');
      menu.className = 'context-menu';
      menu.setAttribute('role', 'menu');
      const addItem = (label, handler) => {
        const item = doc.createElement('button');
        item.setAttribute('type', 'button');
        item.className = 'context-menu-item';
        item.textContent = label;
        item.addEventListener('click', (menuEvent) => {
          menuEvent.preventDefault?.();
          menuEvent.stopPropagation?.();
          closeContextMenu();
          handler();
        });
        menu.appendChild(item);
      };
      const asset = ev.asset;
      const localPath = asset?.state === 'available' ? asset.local_path : null;
      const downloadable = Boolean(asset && groupCanSend(details) && !['available', 'fetching'].includes(asset.state));
      if (ev.payload && (ev.kind === 'file' || ev.kind === 'image')) {
        if (ev.kind === 'image' && localPath && asset) {
          addItem('查看图片', () => openGroupImage(asset.id));
        }
        if (localPath && !state.webMode) {
          addItem('打开目录', () => {
            void perform('group-open-file', '无法打开文件目录。', () => requireSuccess('open_in_explorer', { path: localPath }, '无法打开文件目录。'));
          });
          addItem('复制路径', () => copyText(localPath));
        }
        if (ev.kind === 'image' && localPath && !state.webMode) {
          addItem('复制图片', () => {
            void call('copy_image_to_clipboard', { path: localPath })
              .then(() => showToast('已复制图片'))
              .catch(() => showToast('复制图片失败', true));
          });
        }
        if (downloadable && asset) {
          addItem(ev.kind === 'image' ? '下载原图' : '下载', () => {
            groupAction({ action: 'download', group_id: state.groups.selected, file_id: asset.id, destination: downloadDir(state.snapshot) });
          });
        }
      } else {
        const display = groupMarkdownDisplayAction(ev);
        if (display) addItem(display.title, display.run);
        const text = ev.kind === 'member_leave' ? '已退出群聊' : ev.payload ? ev.payload.text ?? ev.payload.name ?? ev.payload.title ?? '群消息' : '等待同步消息密钥';
        addItem(ev.kind === 'markdown' ? '复制 Markdown 源文' : '复制', () => copyText(text));
      }
      if (!menu.childElementCount) return;
      showContextMenu(menu, { left: rect.left, right: rect.right, top: rect.top, button: true },
        () => Boolean(state.groups.details?.events.find((item) => item.id === id)));
      return;
    }
    const chat = state.chat;
    const message = kind === 'message' ? contextMessage(chat, id) : null;
    const file = kind === 'file' ? contextFile(chat, id) : null;
    if (!message && !file) return;
    const isCompletedOutgoingFile = (item) => item?.status === 'completed' && item.kind !== 'image' && isOutgoing(item);
    const recallBlocked = isCompletedOutgoingFile(file);
    const menu = doc.createElement('div');
    menu.className = 'context-menu';
    menu.setAttribute('role', 'menu');
    const addItem = (label, handler, danger = false) => {
      const item = doc.createElement('button');
      item.setAttribute('type', 'button');
      item.className = `context-menu-item${danger ? ' danger' : ''}`;
      item.textContent = label;
      item.disabled = !handler;
      if (handler) item.addEventListener('click', (menuEvent) => {
        menuEvent.preventDefault?.();
        menuEvent.stopPropagation?.();
        closeContextMenu();
        handler();
      });
      menu.appendChild(item);
    };
    if (message) {
      const display = markdownDisplayAction(message);
      if (display) addItem(display.title, display.run);
      addItem(message.format === 'markdown' ? '复制 Markdown 源文' : '复制', () => copyText(message.text));
      if (message.sticker && !isOutgoing(message)
          && message.sticker.pack_kind === 'custom'
          && message.sticker.asset_state === 'available') {
        addItem('收藏表情', () => {
          const current = contextMessage(chat, id);
          if (!current?.sticker || current.sticker.pack_kind === 'builtin') return;
          void addStickerToFavorites(chat, current.sticker);
        });
      }
      if (isOutgoing(message) && message.status === 'acknowledged' && chatAvailable(chat)) {
        addItem('撤回', () => {
          if (contextMessage(chat, id)?.status !== 'acknowledged') return;
          void runChat('撤回消息失败。', (chat) => requireSuccess('recall_message', { peerId: chat.peerId, messageId: message.message_id }, '撤回消息失败。'));
        }, true);
      }
    } else if (file) {
      if (file.kind === 'image' && file.local_path && !file.recalled_at_ms
          && file.status !== 'failed' && file.status !== 'rejected'
          && (isOutgoing(file) || file.status === 'completed')) {
        addItem('查看图片', () => openChatImage(file));
      }
      if (file.local_path) {
        addItem(state.webMode ? '下载文件' : '打开目录', () => {
          void runChat(state.webMode ? '无法下载文件。' : '无法打开文件目录。',
            () => requireSuccess('open_in_explorer', { path: file.local_path }, state.webMode ? '无法下载文件。' : '无法打开文件目录。'), false);
        });
        if (!state.webMode) addItem('复制路径', () => copyText(file.local_path));
      }
      if (!state.webMode && file.kind === 'image' && file.local_path) {
        addItem('复制图片', () => {
          void call('copy_image_to_clipboard', { path: file.local_path })
            .then(() => showToast('已复制图片'))
            .catch(() => showToast('复制图片失败', true));
        });
      }
      if (recallBlocked) {
        addItem('撤回', null);
      } else if (isOutgoing(file) && chatAvailable(chat)) {
        const canRecall = (item) => item && (['pending', 'accepted', 'transferring', 'waiting_for_resume'].includes(item.status)
          || (item.status === 'completed' && item.kind === 'image'));
        if (canRecall(file)) {
          const unfinished = file.status !== 'completed';
          addItem(unfinished ? '取消发送' : '撤回', () => {
            const current = contextFile(chat, id);
            if (!canRecall(current) || (current.status !== 'completed') !== unfinished) return;
            void runChat('撤回文件失败。', (chat) => requireSuccess('recall_file', { peerId: chat.peerId, fileId: file.file_id }, '撤回文件失败。'));
          }, true);
        } else if (canResendFile(file)) {
          addItem('重新发送', () => {
            const current = contextFile(chat, id);
            if (!current || !canResendFile(current)) return;
            void runChat('无法重新发送文件。', (chat) => sendPaths(chat, [current.local_path]));
          });
        }
      }
    }
    showContextMenu(menu, { left: rect.left, right: rect.right, top: rect.top, button: true }, () => {
      if (state.chat !== chat) return false;
      if (kind === 'message') return Boolean(contextMessage(chat, id));
      const current = contextFile(chat, id);
      return Boolean(current) && isCompletedOutgoingFile(current) === recallBlocked;
    });
  }

  function openSessionContextMenu(event, card) {
    closeContextMenu();
    const group = card.dataset.groupRow !== undefined;
    const id = group ? card.dataset.groupRow : card.dataset.device;
    const findSession = () => (group ? state.groups.catalog?.groups : state.devices)?.find((item) => item.id === id);
    const session = findSession();
    if (!session) return;
    const doc = root.ownerDocument;
    const pinned = isDevicePinned(session);
    const menu = doc.createElement('div');
    menu.className = 'context-menu';
    menu.setAttribute('role', 'menu');
    const addItem = (label, menuAction, handler, danger = false) => {
      const item = doc.createElement('button');
      item.setAttribute('type', 'button');
      item.className = `context-menu-item${danger ? ' danger' : ''}`;
      item.setAttribute('data-menu-action', menuAction);
      item.textContent = label;
      item.addEventListener('click', (menuEvent) => {
        menuEvent.preventDefault?.();
        menuEvent.stopPropagation?.();
        closeContextMenu();
        handler();
      });
      menu.appendChild(item);
    };
    const addDivider = () => {
      const divider = doc.createElement('div');
      divider.className = 'context-menu-divider';
      divider.setAttribute('role', 'separator');
      menu.appendChild(divider);
    };
    addItem(pinned ? '取消置顶' : '置顶会话', 'toggle-pin', () => {
      const failure = '无法更新置顶状态，请重试。';
      void perform('pin', failure, async () => {
        if (group) {
          await requestGroup({ action: 'set_pinned', group_id: id, pinned: !pinned });
          await refreshGroups();
        } else {
          await requireSuccess('set_device_pinned', { deviceId: id, pinned: !pinned }, failure);
          await refreshState();
        }
      });
    });
    const x = Number(event.clientX) || 0;
    const y = Number(event.clientY) || 0;
    if (group) { showContextMenu(menu, { left: x, right: x, top: y }, findSession); return; }
    const device = session;
    addItem('修改备注', 'edit-note', () => {
      const current = state.devices?.find((item) => item.id === id);
      if (!current) return;
      state.note = { id, text: current.note ?? '' };
      render();
      root.querySelector('#device-note')?.focus();
    });
    addDivider();
    if (device.pairing_state === 'available') {
      if (!onlineInfo(state, device) && (device.last_known_address || relayCandidatesForDevice(state, id).length > 0)) {
        addItem('重新连接', 'reconnect', () => {
          const failure = '重新连接失败，请确认对端在线且地址可达。';
          void perform('reconnect', failure, async () => {
            await requireSuccess('connect_paired', { deviceId: id, ipPort: null }, failure);
            await refreshState();
          });
        });
      }
      addItem('解除配对', 'ask-unpair', () => {
        state.unpairId = id;
        state.clearSessionId = null;
        render();
      }, true);
    } else {
      addItem('清理会话', 'ask-clear-session', () => {
        state.clearSessionId = id;
        state.unpairId = null;
        render();
      }, true);
    }
    showContextMenu(menu, { left: x, right: x, top: y }, findSession);
  }

  function contextMenu(event) {
    if (closing) return;
    const bubble = event.target?.closest?.('.msg-bubble');
    if (bubble) {
      event.preventDefault?.();
      openContextMenu(event, bubble);
      return;
    }
    const sessionCard = event.target?.closest?.('[data-group-row]') ?? event.target?.closest?.('[data-device]');
    if (sessionCard) {
      event.preventDefault?.();
      openSessionContextMenu(event, sessionCard);
      return;
    }
    closeContextMenu();
    event.preventDefault?.();
  }

  function openChatImage(file) {
    const gallery = collectViewableImages(state.chat?.files ?? []);
    const fileId = String(file.file_id);
    const items = gallery.some((item) => item.file_id === fileId)
      ? gallery
      : [{
          file_id: fileId,
          file_name: String(file.name || '图片'),
          local_path: String(file.local_path),
          total_bytes: Number(file.total_bytes) || 0,
          created_at_ms: Number(file.created_at_ms) || 0,
        }];
    void runChat('无法打开图片浏览器。', () => requireSuccess('open_image_viewer', { items, initialFileId: fileId }, '无法打开图片浏览器。'), false);
  }

  function insertChatText(text) {
    if (!text) return;
    const target = footer.querySelector('#chat-text');
    if (!target) return;
    const value = target.value ?? '';
    const start = typeof target.selectionStart === 'number' ? target.selectionStart : value.length;
    const end = typeof target.selectionEnd === 'number' ? target.selectionEnd : start;
    const next = `${value.slice(0, start)}${text}${value.slice(end)}`;
    target.value = next;
    updateComposerInput(next);
    try { target.setSelectionRange?.(start + text.length, start + text.length); } catch { /* ignore */ }
  }

  function paste(event) {
    if (closing || event.target?.id !== 'chat-text' || !activeComposer(state)) return;
    const view = state.view;
    const stillHere = () => !closing && state.view === view && activeComposer(state);
    // 顺序：资源管理器复制的文件 -> 浏览器/WebView 剪贴板图片 -> Win32 原生剪贴板图片 -> 普通文本。
    event.preventDefault?.();
    const text = event.clipboardData?.getData?.('text') ?? '';
    const itemImages = Array.from(event.clipboardData?.items ?? [])
      .filter((item) => item.kind === 'file' && String(item.type || '').startsWith('image/'))
      .map((item) => item.getAsFile?.())
      .filter(Boolean);
    const fileImages = itemImages.length
      ? itemImages
      : Array.from(event.clipboardData?.files ?? []).filter((file) => String(file?.type || '').startsWith('image/'));
    void (async () => {
      let paths = [];
      try { paths = await call('clipboard_file_paths'); } catch { paths = []; }
      if (!stillHere()) return;
      if (Array.isArray(paths) && paths.length) {
        void sendComposerPaths(paths, '无法发送粘贴的文件。', paths.every(isImagePath));
        return;
      }
      if (fileImages.length) {
        const staged = [];
        for (const file of fileImages) {
          try {
            const bytes = new Uint8Array(await file.arrayBuffer());
            if (!stillHere()) return;
            const ext = (String(file.type || '').split('/')[1] || 'png').replace('jpeg', 'jpg');
            const path = await call('save_pasted_image', { data: Array.from(bytes), extension: ext });
            if (typeof path === 'string' && path) staged.push(path);
          } catch { /* ignore this image and continue */ }
        }
        if (!stillHere()) return;
        if (staged.length) {
          void sendComposerPaths(staged, '无法发送粘贴的图片。', true);
          return;
        }
      }
      let nativeImage = null;
      try { nativeImage = await call('clipboard_image_path'); } catch { nativeImage = null; }
      if (!stillHere()) return;
      if (typeof nativeImage === 'string' && nativeImage) {
        void sendComposerPaths([nativeImage], '无法发送粘贴的图片。', true);
        return;
      }
      insertChatText(text);
    })();
  }

  function cancelGroupExit() {
    state.groups.exit = false;
    state.groups.successor = '';
    render();
    groupInfo.querySelector('[data-action="group-confirm-exit"]')?.focus();
  }

  function cancelGroupRename() {
    state.groups.renameDraft = null;
    state.view.notice = null;
    render();
    groupInfo.querySelector('[data-action="group-open-rename"]')?.focus();
  }

  function closeGroupInfo() {
    const g = state.groups;
    g.infoOpen = false;
    if (g.renameDraft != null) state.view.notice = null;
    g.renameDraft = null;
    g.exit = false;
    g.successor = '';
    g.adding = false;
    g.members.clear();
    render();
    header.querySelector('[data-action="group-open-info"]')?.focus();
    if (isMainWindowActive()) void refreshGroups();
  }

  function selectGroupReceiptTab(read) {
    const receipt = state.groups.receipt;
    if (!receipt || receipt.read === read) return;
    receipt.read = read;
    render();
  }

  function groupReceiptTrigger(id) {
    return Array.from(body.querySelectorAll('[data-action="group-toggle-receipt"]'))
      .find((button) => button.dataset.id === id);
  }

  function positionGroupReceipt() {
    const receipt = state.groups.receipt;
    if (!receipt) return;
    const dialog = groupReceipt.querySelector('.group-receipt-popup');
    const trigger = groupReceiptTrigger(receipt.id);
    if (!dialog || !trigger) return;
    const anchor = trigger.getBoundingClientRect();
    const inset = 8;
    const gap = 6;
    const edge = hostWindow.innerHeight - inset;
    const inViewport = (y) => Math.max(inset, Math.min(y, edge));
    const below = inViewport(anchor.bottom + gap);
    const above = inViewport(anchor.top - gap);
    const roomBelow = hostWindow.innerHeight - inset - below;
    const roomAbove = above - inset;
    dialog.style.maxHeight = '';
    const { width, height } = dialog.getBoundingClientRect();
    const opensAbove = height > roomBelow && roomAbove > roomBelow;
    const availableHeight = opensAbove ? roomAbove : roomBelow;
    dialog.style.maxHeight = `${availableHeight}px`;
    dialog.style.left = `${Math.max(inset, Math.min(anchor.right - width, hostWindow.innerWidth - width - inset))}px`;
    dialog.style.top = `${opensAbove ? above - Math.min(height, availableHeight) : below}px`;
  }

  function closeGroupReceipt() {
    const id = state.groups.receipt?.id;
    state.groups.receipt = null;
    render();
    const trigger = groupReceiptTrigger(id);
    (trigger && !trigger.disabled ? trigger : body).focus({ preventScroll: true });
  }

  function keydown(event) {
    if (closing) return;
    if (event.key === 'Escape') {
      closeContextMenu();
      if (state.webConfigOpen) {
        event.preventDefault();
        state.webConfigOpen = false;
        render();
        return;
      }
      if (state.page === 'groups') {
        const g = state.groups;
        if (g.exit) {
          event.preventDefault();
          if (!state.busy.has('group-action')) cancelGroupExit();
          return;
        }
        if (g.receipt != null) { event.preventDefault(); closeGroupReceipt(); return; }
        if (g.infoOpen) {
          if (g.renameDraft != null) {
            event.preventDefault();
            if (!state.busy.has('group-action')) cancelGroupRename();
          } else closeGroupInfo();
          return;
        }
      }
      if (state.stickerPickerOpen) {
        state.stickerPickerOpen = false;
        render();
      }
      return;
    }
    if (event.target?.dataset?.action === 'group-receipt-tab') {
      if (['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) {
        event.preventDefault();
        selectGroupReceiptTab(event.key === 'End' || (event.key !== 'Home' && event.target.dataset.id === 'false'));
        return;
      }
    }
    if (event.key !== 'Enter' || event.shiftKey || event.isComposing || event.keyCode === 229) return;
    if (event.target?.id !== 'chat-text') return;
    const form = event.target.closest?.('form[data-form="message"]');
    if (!form) return;
    event.preventDefault?.();
    submitForm({ target: form, preventDefault() {} });
  }

  root.addEventListener('click', click);
  root.ownerDocument.addEventListener('click', (event) => {
    if (closing) return;
    if (!state.stickerPickerOpen) return;
    if (event.target.closest?.('.sticker-picker') || event.target.closest?.('button[data-action="toggle-sticker-picker"]')) return;
    state.stickerPickerOpen = false;
    render();
  });
  root.addEventListener('input', input);
  root.addEventListener('change', change);
  root.addEventListener('submit', submitForm);
  root.addEventListener('paste', paste);
  body.addEventListener('scroll', () => {
    positionGroupReceipt();
    const chat = state.chat;
    if (state.page !== 'chat' || !chat) return;
    if (atChatBottom()) {
      chat.stickToBottom = true;
      if (chat.hasNewMessages) render();
    } else {
      chat.stickToBottom = false;
      if (body.scrollTop <= 48) void loadOlderChat(chat);
    }
  }, { passive: true });
  for (const [type, handler] of Object.entries(sidebarListeners)) conversationDivider.addEventListener(type, handler);
  root.ownerDocument.addEventListener('keydown', keydown);
  root.ownerDocument.addEventListener('pointerdown', beginBubbleMenuPress);
  root.ownerDocument.addEventListener('pointerup', finishBubbleMenuPress);
  root.ownerDocument.addEventListener('pointercancel', finishBubbleMenuPress);
  hostWindow.addEventListener('resize', windowResized);
  // 默认右键菜单已移除；文本消息气泡使用自定义菜单。
  root.addEventListener('contextmenu', contextMenu);
  hostWindow.addEventListener('beforeunload', close, { once: true });
  hostWindow.addEventListener('focus', mainWindowActivityChanged);
  hostWindow.addEventListener('blur', mainWindowActivityChanged);
  root.ownerDocument.addEventListener('visibilitychange', mainWindowActivityChanged);
  render();

  applyWindowLayout(initialLayoutMode, true);

  async function checkCore() {
    const revision = coreRevision;
    try {
      const core = await call('core_status');
      if (!closing && coreRevision === revision) { state.core = core; render(); }
    } catch {
      if (!closing && coreRevision === revision) { state.coreError = true; render(); }
    }
  }

  function onWebDragOver(event) {
    if (!state.webMode || isWebDisconnected(state) || !activeComposer(state)) return;
    event.preventDefault();
  }
  function onWebDrop(event) {
    if (!state.webMode || isWebDisconnected(state) || !activeComposer(state)) return;
    const files = event.dataTransfer?.files;
    if (!files?.length || !host?.uploadDroppedFiles) return;
    event.preventDefault();
    void host.uploadDroppedFiles(files)
      .then((tokens) => {
        if (!closing && tokens.length) return sendComposerPaths(tokens, '无法发送拖入的文件。');
      })
      .catch((error) => {
        if (!closing) showToast(errorText(error, '上传拖入文件失败。'), true);
      });
  }
  if (state.webMode) {
    root.addEventListener('dragover', onWebDragOver);
    root.addEventListener('drop', onWebDrop);
  }

  const registrations = [
    register('core-status', (status) => { coreRevision += 1; state.core = status; render(); }),
    register('dropcat-state-changed', () => { scheduleStateRefresh(); }),
    register('dropcat-file-drop', (payload) => { void sendComposerPaths(payload?.paths, '无法发送拖入的文件。'); }),
    register('dropcat-open-chat', (payload) => {
      const peerId = payload?.peer_id;
      if (!peerId) return;
      const dev = state.devices?.find((item) => item.id === peerId);
      if (dev) navigate('chat', dev);
    }),
  ];
  if (state.webMode) {
    registrations.push(register('dropcat-web-connection', (conn) => {
      if (!conn) return;
      const prev = state.webConnection?.state;
      state.webConnection = conn;
      if (host?.capabilities) state.capabilities = { ...defaultCapabilities, ...host.capabilities };
      if (conn.state === 'connected' && prev !== 'connected') {
        if (conn.reconnected || prev === 'reconnecting') {
          // Reconnect: suppress historical notification burst and sync authoritative snapshots.
          suppressNotificationsAfterReconnect = true;
        }
        void Promise.all([checkCore(), refreshState(), refreshSettings(), readDeviceRelaySettings()]);
      }
      render();
    }));
  }
  const ready = Promise.all(registrations).then(async () => {
    if (state.webMode && host?.ready) {
      await host.ready.catch(() => {});
    }
    if (!closing && (!state.webMode || state.webConnection?.state === 'connected')) {
      await Promise.all([windowLayoutTask, checkCore(), refreshState(), refreshSettings(), readDeviceRelaySettings()]);
    }
    if (!closing && state.capabilities.native_updater !== false) scheduleAutoUpdateCheck();
  });
  return {
    ready,
    close() {
      if (state.webMode) {
        root.removeEventListener('dragover', onWebDragOver);
        root.removeEventListener('drop', onWebDrop);
        try { host?.close?.(); } catch { /* ignore */ }
      }
      close();
    },
  };
}

const app = globalThis.document?.querySelector('#app');
if (app) {
  const isViewer = new URLSearchParams(globalThis.location?.search ?? '').get('viewer') === '1';
  if (isViewer) {
    mountImageViewer(app);
    globalThis.__dropcatMounted = true;
  } else if (globalThis.window?.__TAURI_INTERNALS__) {
    mountApp(app);
    globalThis.__dropcatMounted = true;
  } else {
    void import('./web-host.js').then(({ createWebHost }) => {
      const host = createWebHost({ window: globalThis.window });
      mountApp(app, { invoke: host.invoke, listen: host.listen, window: globalThis.window, host });
      globalThis.__dropcatMounted = true;
    });
  }
}
