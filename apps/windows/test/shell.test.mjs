import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import {
  compareSemver,
  escapeHtml,
  extractReleaseTagFromUrl,
  formatBytes,
  formatDeviceTitle,
  formatMessageTime,
  formatWebTabTitle,
  GITHUB_EXPANDED_ASSETS_URL,
  GITHUB_LATEST_MANIFEST_URL,
  GITHUB_LATEST_RELEASE_PAGE_URL,
  GITHUB_LATEST_RELEASE_URL,
  isAllowedGitHubUrl,
  mergeChatTimeline,
  mountApp,
  parseGitHubRelease,
  parseReleaseAssetsHtml,
  parseSemver,
  renderFileBubble,
  fitStickerDisplaySize,
  renderStickerBubble,
  renderStickerPanel,
  sortDevices,
  splitDisplayFileName,
  updateFileTransferRates,
  validateManualEndpoint,
} from '../src/main.js';
import {
  clampPan,
  collectViewableImages,
  computeAnchoredPan,
  computeFitScale,
  mountImageViewer,
  orientedDimensions,
  stepZoom,
} from '../src/image-viewer.js';
import { createWebHost } from '../src/web-host.js';

const flush = async () => {
  await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setImmediate(resolve));
};

// Minimal HTML tree double sufficient for testing mountApp's delegated events,
// focus preservation, and rendered markup without browser dependencies.
const voidTags = new Set(['input', 'br', 'hr', 'img', 'meta', 'link', 'path', 'circle', 'rect']);

function decodeHtml(str) {
  return String(str)
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

class FakeNode {
  constructor(tag, ownerDocument) {
    this.tagName = tag.toUpperCase();
    this.ownerDocument = ownerDocument;
    this.parentNode = null;
    this.children = [];
    this.attrs = new Map();
    this.dataset = {};
    this._text = '';
    this._html = '';
    this.listeners = new Map();
    this.scrollTop = 0;
    this.scrollHeight = 200;
    this.clientHeight = 200;
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
    this.style = {};
  }

  get id() { return this.attrs.get('id') || ''; }
  set id(v) { this.setAttribute('id', v); }

  get className() { return this.attrs.get('class') || ''; }
  set className(v) { this.setAttribute('class', v); }

  get textContent() {
    if (!this.children.length) return this._text;
    return this.children.map((c) => c.textContent).join('');
  }
  set textContent(v) {
    this.children = [];
    this._text = String(v);
  }

  get innerHTML() {
    if (this._html || !this.children.length) return this._html;
    const serialize = (node) => {
      if (node.tagName === '#TEXT') return escapeHtml(node._text);
      const tag = node.tagName.toLowerCase();
      const attrs = [...node.attrs.entries()].map(([k, v]) => (v === '' ? ` ${k}` : ` ${k}="${escapeHtml(v)}"`)).join('');
      if (voidTags.has(tag)) return `<${tag}${attrs}>`;
      return `<${tag}${attrs}>${node.children.map(serialize).join('')}</${tag}>`;
    };
    return this.children.map(serialize).join('');
  }
  set innerHTML(html) {
    this._html = String(html);
    this._text = '';
    for (const child of this.children) child.parentNode = null;
    this.children = parseHtml(this._html, this, this.ownerDocument);
  }

  setAttribute(name, value) {
    const str = String(value);
    this.attrs.set(name, str);
    if (name.startsWith('data-')) {
      const camel = name.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
      this.dataset[camel] = str;
    }
    if (name === 'value') this.value = str;
    if (name === 'disabled') this.disabled = true;
    if (name === 'checked') this.checked = true;
    if (name === 'hidden') this.hidden = true;
  }

  getAttribute(name) { return this.attrs.get(name) ?? null; }
  get childElementCount() { return this.children.filter((child) => child.tagName !== '#TEXT').length; }

  getBoundingClientRect() {
    if (this.className === 'group-receipt-popup') {
      const left = parseFloat(this.style.left) || 0;
      const top = parseFloat(this.style.top) || 0;
      const width = 280;
      const height = Math.min(320, parseFloat(this.style.maxHeight || '320'));
      return { left, top, width, height, right: left + width, bottom: top + height };
    }
    const bounds = this.ownerDocument?.getElementBounds?.(this);
    if (bounds) return bounds;
    return this.className === 'context-menu'
      ? { width: 132, height: 10 + 29 * this.childElementCount }
      : { left: 50, right: 72, top: 60, bottom: 82 };
  }

  addEventListener(type, fn) {
    if (!this.listeners.has(type)) this.listeners.set(type, new Set());
    this.listeners.get(type).add(fn);
  }

  removeEventListener(type, fn) {
    this.listeners.get(type)?.delete(fn);
  }

  getClientRects() {
    return this.hidden || !this.parentNode ? [] : [this.getBoundingClientRect()];
  }

  get childNodes() { return this.children; }

  insertAdjacentHTML(position, markup) {
    assert.equal(position, 'beforeend');
    this._html = '';
    this.children.push(...parseHtml(markup, this, this.ownerDocument));
  }

  appendChild(child) {
    child.remove();
    child.parentNode = this;
    this.children.push(child);
    return child;
  }

  remove() {
    if (!this.parentNode) return;
    this.parentNode.children = this.parentNode.children.filter((c) => c !== this);
    this.parentNode = null;
  }

  dispatch(type, extra = {}) {
    let stopped = false;
    let prevented = false;
    const event = {
      type,
      target: this,
      stopPropagation() { stopped = true; },
      preventDefault() { prevented = true; },
      get defaultPrevented() { return prevented; },
      ...extra,
    };
    let cur = this;
    while (cur && !stopped) {
      for (const fn of [...(cur.listeners.get(type) ?? [])]) fn(event);
      cur = cur.parentNode;
    }
    return event;
  }

  focus() {
    this.ownerDocument.activeElement = this;
  }

  setSelectionRange() {}

  contains(other) {
    let cur = other;
    while (cur) {
      if (cur === this) return true;
      cur = cur.parentNode;
    }
    return false;
  }

  matches(selector) {
    return selector.split(',').some((part) => matchSimple(this, part.trim()));
  }

  closest(selector) {
    let cur = this;
    while (cur) {
      if (cur.matches(selector)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }

  querySelectorAll(selector) {
    const out = [];
    const walk = (node) => {
      for (const child of node.children) {
        if (child.matches(selector)) out.push(child);
        walk(child);
      }
    };
    walk(this);
    return out;
  }

  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null;
  }
}

function matchSimple(node, sel) {
  if (!sel || node.tagName === '#TEXT') return false;
  let rest = sel;
  const tagMatch = rest.match(/^[a-zA-Z0-9]+/);
  if (tagMatch) {
    if (node.tagName !== tagMatch[0].toUpperCase()) return false;
    rest = rest.slice(tagMatch[0].length);
  }
  while (rest.length) {
    const idM = rest.match(/^#([a-zA-Z0-9_-]+)/);
    if (idM) {
      if (node.id !== idM[1]) return false;
      rest = rest.slice(idM[0].length);
      continue;
    }
    const clsM = rest.match(/^\.([a-zA-Z0-9_-]+)/);
    if (clsM) {
      const classes = node.className.split(/\s+/).filter(Boolean);
      if (!classes.includes(clsM[1])) return false;
      rest = rest.slice(clsM[0].length);
      continue;
    }
    const attrM = rest.match(/^\[([a-zA-Z0-9_-]+)(?:="([^"]*)")?\]/);
    if (attrM) {
      if (!node.attrs.has(attrM[1])) return false;
      if (attrM[2] !== undefined && node.attrs.get(attrM[1]) !== attrM[2]) return false;
      rest = rest.slice(attrM[0].length);
      continue;
    }
    return false;
  }
  return true;
}

function parseHtml(html, parent, doc) {
  const stack = [parent];
  const rootChildren = [];
  const tokenRe = /<\/([a-zA-Z0-9-]+)\s*>|<([a-zA-Z0-9-]+)((?:\s+[a-zA-Z0-9_-]+(?:="[^"]*")?)*)\s*(\/?)>|([^<]+)/g;
  let m;
  while ((m = tokenRe.exec(html))) {
    const top = stack[stack.length - 1];
    if (m[1]) {
      const closingTag = m[1].toUpperCase();
      for (let i = stack.length - 1; i > 0; i -= 1) {
        if (stack[i].tagName === closingTag) {
          stack.length = i;
          break;
        }
      }
    } else if (m[2]) {
      const tag = m[2].toLowerCase();
      const node = new FakeNode(tag, doc);
      node.parentNode = top;
      const attrRe = /([a-zA-Z0-9_-]+)(?:="([^"]*)")?/g;
      let a;
      while ((a = attrRe.exec(m[3] || ''))) {
        node.setAttribute(a[1], a[2] === undefined ? '' : decodeHtml(a[2]));
      }
      if (top === parent) rootChildren.push(node);
      else top.children.push(node);
      if (!m[4] && !voidTags.has(tag)) stack.push(node);
    } else if (m[5]) {
      const textNode = new FakeNode('#text', doc);
      textNode._text = decodeHtml(m[5]);
      textNode.parentNode = top;
      if (top === parent) rootChildren.push(textNode);
      else top.children.push(textNode);
    }
  }
  return rootChildren;
}

function createHarness(overrides = {}) {
  let windowFocused = overrides.focused ?? true;
  const doc = new FakeNode('#document', null);
  Object.assign(doc, {
    activeElement: null,
    hidden: overrides.hidden ?? false,
    hasFocus: () => windowFocused,
    getElementBounds: overrides.getElementBounds,
    createElement(tag) { return new FakeNode(tag, doc); },
  });
  doc.body = new FakeNode('body', doc);
  doc.appendChild(doc.body);
  const root = new FakeNode('div', doc);
  root.id = 'app';
  doc.body.appendChild(root);

  const windowListeners = new Map();
  let nowMs = 1000;
  let nextTimerId = 1;
  const timers = new Map();
  const timeouts = new Map();
  const frames = new Map();
  const clipboardWrites = [];
  const win = {
    innerWidth: 440,
    innerHeight: 680,
    localStorage: overrides.localStorage,
    navigator: {
      clipboard: {
        writeText: async (text) => { clipboardWrites.push(text); },
        readText: async () => 'pasted-text',
      },
    },
    clipboardWrites,
    performance: { now: () => nowMs },
    advanceTime(ms) { nowMs += ms; },
    addEventListener(type, fn) {
      if (!windowListeners.has(type)) windowListeners.set(type, new Set());
      windowListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) { windowListeners.get(type)?.delete(fn); },
    resize(width, height) {
      this.innerWidth = width;
      this.innerHeight = height;
      for (const fn of [...(windowListeners.get('resize') ?? [])]) fn();
    },
    setFocused(focused) {
      windowFocused = focused;
      for (const fn of [...(windowListeners.get(focused ? 'focus' : 'blur') ?? [])]) fn();
    },
    setHidden(hidden) {
      doc.hidden = hidden;
      doc.dispatch('visibilitychange');
    },
    triggerBeforeUnload() {
      for (const fn of [...(windowListeners.get('beforeunload') ?? [])]) fn();
    },
    triggerKeydown(key) {
      for (const fn of [...(windowListeners.get('keydown') ?? [])]) fn({ key });
    },
    requestAnimationFrame(fn) {
      const id = nextTimerId++;
      frames.set(id, fn);
      return id;
    },
    cancelAnimationFrame(id) { frames.delete(id); },
    paintFrame() {
      const callbacks = [...frames.values()];
      frames.clear();
      for (const fn of callbacks) fn(nowMs);
    },
    setInterval(fn, ms) {
      const id = nextTimerId++;
      timers.set(id, { fn, ms });
      return id;
    },
    clearInterval(id) { timers.delete(id); },
    setTimeout(fn, ms) {
      const id = nextTimerId++;
      const handle = setImmediate(() => {
        timeouts.delete(id);
        fn();
      });
      timeouts.set(id, handle);
      return id;
    },
    clearTimeout(id) {
      const handle = timeouts.get(id);
      if (handle) clearImmediate(handle);
      timeouts.delete(id);
    },
    get activeTimerCount() { return timers.size; },
    tickTimers() { for (const { fn } of [...timers.values()]) fn(); },
  };
  win.notifications = [];
  win.Notification = class {
    constructor(title, { body, sound, extra }) { win.notifications.push({ title, body, sound, extra }); }
  };
  win.Notification.permission = 'granted';

  const eventHandlers = new Map();
  const unlistened = [];
  const listen = overrides.listen ?? (async (name, handler) => {
    eventHandlers.set(name, handler);
    return () => { unlistened.push(name); };
  });

  const calls = [];
  const state = {
    core: { protocol_major: 1, protocol_minor: 0, available: true },
    snapshot: {
      protocol_major: 1,
      protocol_minor: 0,
      listen_port: 47890,
      identity: {
        status: 'ready',
        device_id: 'a1b2c3d4e5f60718293a4b5c6d7e8f901234567890abcdef1234567890abcdef',
        protection_level: 'Windows DPAPI 用户级加密',
        detail: '',
      },
      pairing_mode_active: false,
      pairing_remaining_seconds: 0,
      active_pairing: {
        phase: 0, attempt_id: 0, peer_id: '', peer_name: '', peer_address: '',
        sas_code: '', local_confirmed: false, peer_confirmed: false, detail: '',
      },
      online_devices: [{ device_id: 'dev-online', display_name: 'MacBook', address: '192.168.1.20:47890' }],
      pending_file_offers: [],
      log_file_path: 'C:\\Users\\Alice\\AppData\\Local\\DropCat\\logs\\dropcat.log',
      default_download_dir: 'C:\\Users\\Alice\\Downloads',
      effective_download_dir: 'C:\\Users\\Alice\\Downloads',
      login_item_status: { state: 'disabled', label: '未启用（注册表 Run）' },
      firewall_hint: '请在 Windows Defender 防火墙中允许抛猫使用专用网络。',
    },
    devices: [
      { id: 'dev-online', name: 'MacBook', note: '客厅笔记本', last_known_address: '192.168.1.20:47890', pairing_state: 'available' },
      { id: 'dev-offline', name: 'OfficePC', note: null, last_known_address: '192.168.1.30:47890', pairing_state: 'available' },
      { id: 'dev-unauth', name: 'Unknown<script>', note: null, last_known_address: '192.168.1.99:47890', pairing_state: 'pending_confirmation' },
    ],
    candidates: [
      { id: 'cand-1', display_name: 'StudioMac', interface_description: 'Wi-Fi', address: '192.168.1.44', port: 47890, source: 'mDNS' },
    ],
    scanPlan: {
      interfaces: [{
        interface_name: 'Wi-Fi', local_ip: '192.168.1.10', original_prefix: 24, effective_prefix: 24,
        subnet_restricted: false, planned_count: 253, dropped_by_budget: 0,
      }],
      total_targets: 253, skipped_interfaces: 2, max_concurrency: 32, max_probes_per_second: 120,
    },
    messages: {
      'dev-online': [
        { sender_id: 'dev-online', message_id: 'm1', direction: 'incoming', text: 'Hello <b>XSS</b>', status: 'received', created_at_ms: 1000 },
        { sender_id: 'self', message_id: 'm2', direction: 'outgoing', text: 'Reply', status: 'failed', created_at_ms: 3000 },
      ],
      'dev-offline': [
        { sender_id: 'dev-offline', message_id: 'm3', direction: 'incoming', text: 'History msg', status: 'received', created_at_ms: 1500 },
      ],
    },
    files: {
      'dev-online': [
        {
          file_id: 'f1', request_id: 'r1', direction: 'incoming', name: 'report<img onerror=1>.pdf',
          total_bytes: 2048, transferred_bytes: 1024, status: 'transferring',
          local_path: 'C:\\Users\\Alice\\Downloads\\report.pdf', digest: '', error: null, created_at_ms: 2000,
        },
        {
          file_id: 'f2', request_id: 'r2', direction: 'outgoing', name: 'photo.png',
          total_bytes: 4000, transferred_bytes: 4000, status: 'completed',
          local_path: 'C:\\Users\\Alice\\Pictures\\photo.png', digest: 'abc', error: null, created_at_ms: 4000,
        },
      ],
      'dev-offline': [],
    },
    settings: {
      device_name: '我的台式机',
      download_directory: null,
      pairing_notifications: true,
      file_notifications: true,
      message_notifications: false,
      launch_at_login: false,
      background_on_close: true,
    },
    networkAddresses: [{ interface_name: 'Wi-Fi', address: '192.168.1.10', prefix_length: 24, is_loopback: false }],
    networkMacs: [{ interface_name: 'Wi-Fi', mac: 'AA:BB:CC:DD:EE:FF' }],
    hostname: 'DESKTOP-TEST',
    deviceRelay: overrides.deviceRelay ?? { enabled: true, intro_seen: true },
  };

  const invoke = overrides.invoke ?? (async (cmd, args) => {
    calls.push({ cmd, args });
    if (overrides.handlers?.[cmd]) return overrides.handlers[cmd](args, state);
    switch (cmd) {
      case 'core_status': return structuredClone(state.core);
      case 'app_snapshot': return structuredClone(state.snapshot);
      case 'devices_snapshot': return structuredClone(state.devices);
      case 'device_avatars': return null;
      case 'group_request':
        if (args.request.action === 'list') return { groups: [], candidates: state.devices.map(({ id, name, pairing_state }) => ({
          id, name, unavailable_reason: pairing_state === 'available' ? null : '未配对',
        })) };
        throw new Error(`Unexpected group action: ${args.request.action}`);
      case 'discovery_scan_plan': return structuredClone(state.scanPlan);
      case 'discovered_candidates': return structuredClone(state.candidates);
      case 'messages_list': return structuredClone(state.messages[args.peerId] ?? []);
      case 'files_list': return structuredClone(state.files[args.peerId] ?? []);
      case 'timeline_page': {
        const items = [
          ...(state.messages[args.peerId] ?? []).map((data) => ({ type: 'message', data })),
          ...(state.files[args.peerId] ?? []).map((data) => ({ type: 'file', data })),
        ].sort((left, right) => Number(left.data.created_at_ms) - Number(right.data.created_at_ms)
          || (left.type === 'file' ? 0 : 1) - (right.type === 'file' ? 0 : 1));
        return { items: structuredClone(items), has_more: false, sequence: 1 };
      }
      case 'mark_conversation_read': return true;
      case 'get_settings': return structuredClone(state.settings);
      case 'get_device_relay_settings': return structuredClone(state.deviceRelay);
      case 'update_device_relay_settings':
        if (args.enabled != null) state.deviceRelay.enabled = args.enabled;
        if (args.markIntroSeen) state.deviceRelay.intro_seen = true;
        return structuredClone(state.deviceRelay);
      case 'save_settings': state.settings = structuredClone(args.settings); return true;
      case 'set_launch_at_login':
        state.snapshot.login_item_status = { state: args.enabled ? 'enabled' : 'disabled', label: args.enabled ? '已启用' : '未启用' };
        return structuredClone(state.snapshot.login_item_status);
      case 'network_addresses': return structuredClone(state.networkAddresses);
      case 'network_macs': return structuredClone(state.networkMacs);
      case 'system_hostname': return state.hostname;
      case 'enter_pairing_mode':
        state.snapshot.pairing_mode_active = true;
        state.snapshot.pairing_remaining_seconds = args.durationSeconds;
        return { active: true, remaining_seconds: args.durationSeconds };
      case 'exit_pairing_mode':
        state.snapshot.pairing_mode_active = false;
        state.snapshot.pairing_remaining_seconds = 0;
        return true;
      case 'update_device_note': {
        const dev = state.devices.find((d) => d.id === args.deviceId);
        if (dev) dev.note = args.note;
        return true;
      }
      case 'unpair_device':
        state.devices = state.devices.filter((d) => d.id !== args.deviceId);
        return true;
      case 'connect_paired':
      case 'connect_pairing':
      case 'connect_pairing_via_device_relay':
      case 'confirm_pairing':
      case 'reject_pairing':
      case 'clear_pairing':
      case 'retry_message':
      case 'clear_history':
      case 'accept_file_offer':
      case 'reject_file_offer':
      case 'open_in_explorer':
      case 'open_image_viewer':
      case 'copy_image_to_clipboard':
      case 'save_image_as':
      case 'close_image_viewer':
      case 'open_release_url':
      case 'set_window_layout_mode':
        return true;
      case 'set_device_pinned': {
        const target = state.devices.find((d) => d.id === args.deviceId);
        if (target) target.pinned_at_ms = args.pinned ? Date.now() : null;
        return Boolean(target);
      }
      case 'fetch_update_resource':
        return { status: 404, url: args.url, body: '', rate_limit_reset: null };
      case 'download_and_open_update':
        return 'C:\\Temp\\DropCat-update-0.2.0.exe';
      case 'send_message':
        return 'msg-new-1';
      case 'send_files':
        return 'req-new-1';
      case 'pick_files':
        return ['C:\\temp\\hello.txt'];
      case 'pick_directory':
        return 'D:\\DropCatInbox';
      case 'reset_identity':
        state.snapshot.identity = { status: 'ready', device_id: 'ff'.repeat(32), protection_level: 'Windows DPAPI 用户级加密', detail: '' };
        return structuredClone(state.snapshot.identity);
      case 'get_web_status':
        return {
          enabled: false,
          running: false,
          scheme: 'http',
          port: 47891,
          url: null,
          tls_mode: 'off',
          cert_fingerprint: null,
          active_connections: 0,
          last_error: null,
        };
      default:
        throw new Error(`Unexpected command: ${cmd}`);
    }
  });

  const emit = (name, payload) => eventHandlers.get(name)?.({ payload });
  const app = mountApp(root, { invoke, listen, window: win, fetch: overrides.fetch, host: overrides.host });
  return { root, win, doc, state, calls, unlistened, emit, app };
}

test('pure helpers: formatDeviceTitle, formatBytes, escapeHtml, validateManualEndpoint, mergeChatTimeline', () => {
  assert.equal(formatDeviceTitle({ name: 'MacBook', note: '书房' }), '书房 (MacBook)');
  assert.equal(formatDeviceTitle({ name: 'MacBook', note: '  ' }), 'MacBook');
  assert.equal(formatDeviceTitle({ name: 'MacBook', note: null }), 'MacBook');

  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(-5), '0 B');
  assert.equal(formatBytes(1500), '1.5 KB');
  assert.equal(formatBytes(2_500_000), '2.5 MB');

  assert.equal(escapeHtml(`<img src="x" onerror='alert(&)'>`), '&lt;img src=&quot;x&quot; onerror=&#39;alert(&amp;)&#39;&gt;');

  assert.deepEqual(validateManualEndpoint('192.168.1.23', '47890'), { host: '192.168.1.23', port: 47890 });
  assert.deepEqual(validateManualEndpoint('[fd00::1]', '8080'), { host: 'fd00::1', port: 8080 });
  assert.ok(validateManualEndpoint('999.1.1.1', '47890').error);
  assert.ok(validateManualEndpoint('example.com', '47890').error);
  assert.ok(validateManualEndpoint('192.168.1.1', '0').error);
  assert.ok(validateManualEndpoint('192.168.1.1', '70000').error);

  const merged = mergeChatTimeline(
    [{ sender_id: 'a', message_id: '2', created_at_ms: 300 }, { sender_id: 'a', message_id: '1', created_at_ms: 100 }],
    [{ file_id: 'f1', created_at_ms: 200 }],
  );
  assert.deepEqual(merged.map((x) => x.key), ['msg:a:1', 'file:f1', 'msg:a:2']);
});

test('file transfer rates use per-file progress, expire on stalls, and clear at terminal states', () => {
  const pending = (id, bytes, status = 'transferring') => ({ file_id: id, transferred_bytes: bytes, total_bytes: 20_000, status });
  let rates = updateFileTransferRates(new Map(), [pending('a', 1000), pending('b', 3000)], 0);
  assert.equal(rates.get('a').bytesPerSecond, null);
  rates = updateFileTransferRates(rates, [pending('a', 2000), pending('b', 3500)], 250);
  assert.equal(rates.get('a').bytesPerSecond, null);
  rates = updateFileTransferRates(rates, [pending('a', 4000), pending('b', 4000)], 500);
  assert.equal(rates.get('a').bytesPerSecond, 6000);
  assert.equal(rates.get('b').bytesPerSecond, 2000);
  rates = updateFileTransferRates(rates, [pending('a', 4000), pending('b', 4000, 'failed')], 2500);
  assert.equal(rates.get('a').bytesPerSecond, 0);
  assert.ok(!rates.has('b'));
  rates = updateFileTransferRates(rates, [pending('a', 5000)], 3000);
  assert.equal(rates.get('a').bytesPerSecond, 2000);
  rates = updateFileTransferRates(rates, [pending('a', 4000)], 3500);
  assert.equal(rates.get('a').bytesPerSecond, null);
  rates = updateFileTransferRates(rates, [pending('a', 20_000, 'completed')], 4000);
  assert.equal(rates.size, 0);
});

test('renderFileBubble renders progress bar, statuses, actions, and escapes XSS', () => {
  const transferringHtml = renderFileBubble({
    file_id: 'f1', direction: 'incoming', name: '<script>x</script>.zip',
    total_bytes: 2000, transferred_bytes: 1000, status: 'transferring',
    local_path: null, error: null, created_at_ms: 1000,
  }, true, false, 1_500_000);
  assert.match(transferringHtml, /<progress class="file-progress" max="100" value="50"/);
  assert.match(transferringHtml, /传输中 50%/);
  assert.match(transferringHtml, /aria-label="传输速度 1\.5 MB\/s">1\.5 MB\/s</);
  assert.doesNotMatch(transferringHtml, /<script>/);
  assert.match(transferringHtml, /&lt;script&gt;x&lt;\/script&gt;\.zip/);

  const waitingHtml = renderFileBubble({
    file_id: 'paused', direction: 'outgoing', name: 'large.bin',
    total_bytes: 40 * 1024 ** 2, transferred_bytes: 10 * 1024 ** 2,
    status: 'waiting_for_resume', local_path: null, error: null, created_at_ms: 1000,
  }, false, false, 1_500_000);
  assert.match(waitingHtml, /等待续传 25%/);
  assert.match(waitingHtml, /<progress class="file-progress" max="100" value="25"/);
  assert.doesNotMatch(waitingHtml, /class="file-rate"|重新发送/);

  const completedHtml = renderFileBubble({
    file_id: 'f2', direction: 'incoming', name: 'ok.pdf',
    total_bytes: 1000, transferred_bytes: 1000, status: 'completed',
    local_path: 'C:\\Downloads\\ok.pdf', error: null, created_at_ms: 2000,
  }, false, false, 1_500_000);
  assert.match(completedHtml, /1 KB · PDF/);
  assert.match(completedHtml, />PDF<\/span>/);
  assert.match(completedHtml, /data-action="open-file"[^>]*title="打开目录" aria-label="打开目录"><svg\b/);
  assert.doesNotMatch(completedHtml, />打开目录<\/button>|<progress|class="file-rate"/);

  const rejectedOnline = renderFileBubble({
    file_id: 'f3', direction: 'outgoing', name: 'a.bin',
    total_bytes: 500, transferred_bytes: 0, status: 'rejected',
    local_path: 'C:\\a.bin', error: '对方拒绝接收', created_at_ms: 3000,
  }, true);
  assert.match(rejectedOnline, /拒绝/);
  assert.match(rejectedOnline, /重新发送/);

  const failedOffline = renderFileBubble({
    file_id: 'f4', direction: 'outgoing', name: 'b.bin',
    total_bytes: 500, transferred_bytes: 0, status: 'failed',
    local_path: 'C:\\b.bin', error: '连接中断', created_at_ms: 4000,
  }, false);
  assert.match(failedOffline, /失败/);
  assert.doesNotMatch(failedOffline, /重新发送/);

  assert.deepEqual(splitDisplayFileName('2026年度架构设计文档最终版.pdf'), { stem: '2026年度架构设计文档最终版', ext: '.pdf' });
  assert.deepEqual(splitDisplayFileName('backup-full.tar.gz'), { stem: 'backup-full', ext: '.tar.gz' });
  assert.deepEqual(splitDisplayFileName('.gitignore'), { stem: '.gitignore', ext: '' });
  assert.deepEqual(splitDisplayFileName('.config.json'), { stem: '.config', ext: '.json' });
  assert.deepEqual(splitDisplayFileName('README'), { stem: 'README', ext: '' });
  assert.deepEqual(splitDisplayFileName('v1.20260401_very_long_release_notes'), { stem: 'v1.20260401_very_long_release_notes', ext: '' });
  assert.match(completedHtml, /<div class="file-name" title="ok\.pdf">ok\.pdf<\/div>/);
});

test('navigation flow (devices -> discovery -> chat -> settings), unauthenticated guard, and XSS escaping', async () => {
  const h = createHarness();
  // Even if an unauthenticated device appears in online_devices, UI must NOT treat it as online.
  h.state.snapshot.online_devices.push({ device_id: 'dev-unauth', display_name: 'Unknown<script>', address: '192.168.1.99:47890' });
  await h.app.ready;
  await flush();

  const sidebar = h.root.querySelector('.sidebar-pane');
  assert.ok(h.root.querySelector('button[data-action="discovery"]'));
  assert.match(sidebar.innerHTML, /客厅笔记本 \(MacBook\)/);
  assert.doesNotMatch(sidebar.innerHTML, /Unknown<script>/);
  assert.match(sidebar.innerHTML, /Unknown&lt;script&gt;/);

  const unauthCard = h.root.querySelector('[data-device="dev-unauth"]');
  assert.equal(unauthCard.className.includes('online'), false);
  assert.doesNotMatch(unauthCard.innerHTML, /已认证在线/);

  // Navigate devices -> discovery via "+ 配对"
  h.root.querySelector('button[data-action="discovery"]').dispatch('click');
  await flush();
  assert.equal(h.root.querySelector('.page-host').dataset.page, 'discovery');
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /多网卡受限 IPv4 扫描范围/);

  // Enter pairing mode & trigger candidate connect
  h.root.querySelector('button[data-action="enter-mode"]').dispatch('click');
  await flush();
  assert.equal(h.win.activeTimerCount, 1);
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /StudioMac/);
  h.root.querySelector('button[data-action="candidate"]').dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'connect_pairing' && c.args.host === '192.168.1.44' && c.args.port === 47890));

  // Back to devices -> open online chat by clicking device card
  h.root.querySelector('button[data-action="devices"]').dispatch('click');
  await flush();
  h.root.querySelector('[data-device="dev-online"]').dispatch('click');
  await flush();
  assert.equal(h.root.querySelector('.page-host').dataset.page, 'chat');
  const chatHtml = h.root.querySelector('.page-scroll').innerHTML;
  // Timeline is sorted: m1 (1000) -> f1 (2000) -> m2 (3000) -> f2 (4000)
  assert.ok(chatHtml.indexOf('Hello &lt;b&gt;XSS&lt;/b&gt;') < chatHtml.indexOf('report&lt;img onerror=1&gt;.pdf'));
  assert.ok(chatHtml.indexOf('report&lt;img onerror=1&gt;.pdf') < chatHtml.indexOf('Reply'));
  assert.ok(chatHtml.indexOf('Reply') < chatHtml.indexOf('photo.png'));
  assert.match(chatHtml, /<progress class="file-progress" max="100" value="50"/);

  // Open file folder calls open_in_explorer
  h.root.querySelector('button[data-action="open-file"]').dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'open_in_explorer' && c.args.path === 'C:\\Users\\Alice\\Pictures\\photo.png'));

  // File drop while online invokes send_files
  h.emit('dropcat-file-drop', { paths: ['C:\\dropped\\demo.txt'] });
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'send_files' && c.args.peerId === 'dev-online' && c.args.paths[0] === 'C:\\dropped\\demo.txt'));

  // Switch directly to offline chat from desktop sidebar -> read-only enforced
  h.root.querySelector('[data-device="dev-offline"]').dispatch('click');
  await flush();
  const offlineFooter = h.root.querySelector('.page-footer').innerHTML;
  assert.match(offlineFooter, /设备当前离线，可浏览历史消息与文件/);
  assert.equal(h.root.querySelector('#chat-text'), null);
  const sendFilesCountBefore = h.calls.filter((c) => c.cmd === 'send_files').length;
  h.emit('dropcat-file-drop', { paths: ['C:\\dropped\\blocked.txt'] });
  await flush();
  assert.equal(h.calls.filter((c) => c.cmd === 'send_files').length, sendFilesCountBefore);

  // Open settings directly from top bar
  h.root.querySelector('button[data-action="settings"]').dispatch('click');
  await flush();
  assert.equal(h.root.querySelector('.page-host').dataset.page, 'settings');
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /抛猫（DropCat）/);
  h.root.querySelector('button[data-action="toggle-device-details"]').dispatch('click');
  await flush();
  const settingsHtml = h.root.querySelector('.page-scroll').innerHTML;
  assert.match(settingsHtml, /Windows DPAPI 用户级加密/);
  assert.match(settingsHtml, /DESKTOP-TEST/);
  // Reset identity button must NOT be shown when identity.status === 'ready'
  assert.doesNotMatch(settingsHtml, /重置身份/);

  h.win.triggerBeforeUnload();
});

test('sending a message returns to the bottom from history without showing a new-message pill', async (t) => {
  const h = createHarness({ handlers: {
    send_message: ({ peerId, text }, state) => {
      state.messages[peerId].push({ sender_id: 'self', message_id: 'sent', direction: 'outgoing', text, status: 'pending', created_at_ms: 5000 });
      return 'sent';
    },
  } });
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  const body = h.root.querySelector('.page-scroll');
  body.scrollHeight = 600;
  body.scrollTop = 100;

  const input = h.root.querySelector('#chat-text');
  input.value = '从历史记录发送';
  input.dispatch('input');
  input.dispatch('keydown', { key: 'Enter' });
  await flush();

  assert.match(body.innerHTML, /从历史记录发送/);
  assert.ok(body.scrollTop >= body.scrollHeight - body.clientHeight, 'sending should scroll to the bottom');
  assert.doesNotMatch(body.innerHTML, /有新消息/);
});

test('群聊与单聊共用会话列表，支持从全局或单聊创建并显示建群通知', async (t) => {
  const candidates = [{ id: 'dev-online', name: 'MacBook', unavailable_reason: null }, { id: 'dev-offline', name: 'OfficePC' },
    ...Array.from({ length: 10 }, (_, i) => ({ id: `extra-${i}`, name: `设备 ${i}` })),
    { id: 'dev-unauth', name: '历史设备', unavailable_reason: '未配对' }];
  const groups = [{ id: 'pinned', name: '置顶群', pinned_at_ms: 1 },
    { id: 'recent', name: '最近群', latest_timestamp_ms: 3000, unread: 2, latest_preview: '群消息预览', latest_sender: '<群成员>' }];
  const h = createHarness({ handlers: {
    group_request: ({ request }) => {
      if (request.action === 'list') return { groups: structuredClone(groups), candidates };
      if (request.action === 'set_pinned') {
        groups.find((group) => group.id === request.group_id).pinned_at_ms = request.pinned ? 10 : null;
        return {};
      }
      if (request.action === 'create') {
        groups.push({ id: 'created', name: request.name, latest_timestamp_ms: 5000 });
        return { id: 'created' };
      }
      if (request.action === 'timeline' && request.group_id === 'created') return {
        name: '项目讨论', status: 'active', owner_id: 'self', local_id: 'self', members: [], control_pending: true,
        events: [{ id: 'event', sender_id: 'self', kind: 'group_created', payload: { text: '我邀请 OfficePC，MacBook 加入群聊' }, delivered: 0, recipients: 0 }],
      };
      throw new Error(`Unexpected group action: ${request.action}`);
    },
  } });
  t.after(() => h.win.triggerBeforeUnload());
  h.state.devices[0].latest_timestamp_ms = 4000;
  await h.app.ready;
  const click = (action, scope = h.root) => scope.querySelector(`button[data-action="${action}"]`).dispatch('click');
  const page = h.root.querySelector('.page-scroll');
  const member = (id) => page.querySelector(`input[data-group-member="${id}"]`);
  const check = (node) => { node.checked = true; node.dispatch('change'); };
  const rows = (scope) => scope.querySelector('.session-list').querySelectorAll('.device-card')
    .map((row) => row.dataset.device ?? row.dataset.groupRow);
  const sidebar = h.root.querySelector('.sidebar-pane');
  assert.deepEqual(rows(sidebar).slice(0, 3), ['pinned', 'dev-online', 'recent']);
  const direct = sidebar.querySelector('[data-device="dev-online"]');
  const recent = sidebar.querySelector('[data-group-row="recent"]');
  const firstElement = (row) => row.children.find((child) => child.tagName !== '#TEXT');
  assert.equal(firstElement(direct).getAttribute('aria-label'), '单聊');
  assert.equal(firstElement(recent).getAttribute('aria-label'), '群聊');
  assert.match(direct.querySelector('.device-top-right').querySelector('.session-transport-badge').getAttribute('aria-label'), /联通方式/);
  assert.doesNotMatch(recent.querySelector('.device-top-right').textContent, /群聊/);
  assert.equal(recent.querySelector('.device-preview-sender').getAttribute('title'), '<群成员>');
  assert.match(recent.innerHTML, /&lt;群成员&gt;/);
  assert.match(recent.innerHTML, /群消息预览/);
  assert.equal(sidebar.querySelector('[data-group-row="pinned"]').querySelector('.device-preview-sender'), null);
  assert.equal(recent.querySelector('.unread-badge').textContent, '2');

  click('group-new', h.root.querySelector('.window-topbar'));
  await flush();
  assert.equal(member('dev-offline').checked, false);
  assert.equal(member('dev-unauth').disabled, true);
  assert.match(member('dev-unauth').parentNode.textContent, /历史设备.*未配对/);
  assert.equal(page.querySelector('button[type="submit"]').disabled, true);
  for (const candidate of candidates.slice(0, 11)) check(member(candidate.id));
  assert.equal(member(candidates[11].id).disabled, true);
  const first = member('dev-online');
  first.checked = false;
  first.dispatch('change');
  assert.equal(member(candidates[11].id).disabled, false);

  click('devices');
  click('layout-compact');
  assert.deepEqual(rows(page).slice(0, 3), ['pinned', 'dev-online', 'recent']);
  const groupPinMenu = () => {
    page.querySelector('[data-group-row="recent"]').dispatch('contextmenu', { clientX: 60, clientY: 140 });
    const items = h.doc.body.querySelectorAll('.context-menu-item');
    assert.deepEqual(items.map((item) => item.dataset.menuAction), ['toggle-pin']);
    return items[0];
  };
  assert.equal(groupPinMenu().textContent, '置顶会话');
  h.doc.body.querySelector('.context-menu-item').dispatch('click');
  await flush();
  assert.deepEqual(rows(page).slice(0, 3), ['recent', 'pinned', 'dev-online']);
  assert.ok(page.querySelector('[data-group-row="recent"]').querySelector('.pin-indicator'));
  const unpin = groupPinMenu();
  assert.equal(unpin.textContent, '取消置顶');
  unpin.dispatch('click');
  await flush();
  assert.deepEqual(rows(page).slice(0, 3), ['pinned', 'dev-online', 'recent']);
  assert.equal(page.querySelector('[data-group-row="recent"]').querySelector('.pin-indicator'), null);
  page.querySelector('button[data-action="chat"][data-id="dev-offline"]').dispatch('click');
  await flush();
  click('group-new', h.root.querySelector('.top-bar'));
  await flush();
  assert.equal(member('dev-offline').checked, true);
  assert.equal(member('dev-online').checked, false);
  candidates[1].unavailable_reason = '当前连接不支持群聊';
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(member('dev-offline').checked, false);
  assert.equal(member('dev-offline').disabled, true);
  click('devices');
  page.querySelector('button[data-action="chat"][data-id="dev-offline"]').dispatch('click');
  await flush();
  click('group-new', h.root.querySelector('.top-bar'));
  assert.equal(member('dev-offline').checked, false, 'unavailable device is not preselected');
  candidates[1].unavailable_reason = null;
  await flush();
  check(member('dev-offline'));
  check(member('dev-online'));
  assert.equal(page.querySelector('input[data-group-hub]'), null);
  const name = page.querySelector('#group-name');
  name.value = '项目讨论';
  name.dispatch('input');
  page.querySelector('form[data-form="group-create"]').dispatch('submit');
  await flush();
  assert.deepEqual(h.calls.find((call) => call.args?.request?.action === 'create')?.args.request,
    { action: 'create', name: '项目讨论', members: ['dev-offline', 'dev-online'] });
  assert.match(page.innerHTML, /群聊变更已保存在本机/);
  const system = page.querySelector('.group-system-event');
  assert.equal(system.textContent, '我邀请 OfficePC，MacBook 加入群聊');
  assert.equal(page.querySelector('.group-event'), null);
  click('devices');
  assert.deepEqual(rows(page).slice(0, 4), ['pinned', 'created', 'dev-online', 'recent']);
  page.querySelector('button[data-action="group-open"][data-id="created"]').dispatch('click');
  await flush();
  assert.equal(page.querySelector('.group-system-event').textContent, system.textContent);
});

test('群聊气泡按本机设备 ID 区分方向，入群通知不作为气泡', async (t) => {
  const readers = [{ id: 'owner', name: '办公室 <PC>', read: true }, { id: 'other', name: '笔记本', read: false }];
  const historicalTimestamp = new Date(2020, 3, 2, 15, 16, 17).getTime();
  const events = [
    { id: 'notice', kind: 'group_members_added', sender_id: 'owner', payload: { text: '入群通知' } },
    { id: 'own', kind: 'text', sender_id: 'self', payload: { text: '本机消息' }, read_members: readers, created_at: historicalTimestamp },
    { id: 'legacy', kind: 'text', sender_id: 'self', payload: { text: '历史消息' }, recipients: 2, delivered: 2 },
    { id: 'empty', kind: 'text', sender_id: 'self', payload: { text: '空回执' }, read_members: [] },
    { id: 'peer', kind: 'markdown', sender_id: 'owner', payload: { text: '**群消息**' }, read_members: readers, created_at: historicalTimestamp + 1000 },
    { id: 'asset', kind: 'image', sender_id: 'self', payload: { name: '照片.png', thumb_base64: 'AA==' }, asset: { id: 'asset', state: 'available', size: 1 } },
  ];
  let receiptBounds = { left: 358, right: 430, top: 60, bottom: 82 };
  const h = createHarness({
    getElementBounds: ({ dataset }) => dataset.action === 'group-toggle-receipt' && dataset.id === 'own' ? receiptBounds : null,
    handlers: {
      group_request: ({ request }) => request.action === 'list'
        ? { groups: [{ id: 'group', name: '项目群' }], candidates: [] }
        : { name: '项目群', status: 'active', local_id: 'self', owner_id: 'owner',
            members: [{ id: 'self', name: '本机备注 (<PC>)' }, { id: 'owner', name: '本机备注 (<PC>)' }], events },
    },
  });
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  h.root.querySelector('button[data-action="group-open"]').dispatch('click');
  await flush();
  const own = h.root.querySelector('[data-group-event="own"].timeline-row.outgoing');
  const asset = h.root.querySelector('[data-group-event="asset"].timeline-row.outgoing');
  const peer = h.root.querySelector('[data-group-event="peer"].timeline-row.incoming');
  assert.equal(own?.querySelector('.msg-bubble')?.textContent, '本机消息');
  assert.equal(asset?.querySelector('.msg-bubble'), null);
  assert.equal(asset?.querySelector('.chat-image-wrap')?.querySelector('.chat-image')?.getAttribute('alt'), '照片.png');
  assert.equal(peer?.querySelector('.msg-bubble')?.textContent, '**群消息**');
  assert.equal(own.querySelector('.timeline-sender'), null);
  assert.equal(asset.querySelector('.timeline-sender'), null);
  assert.equal(peer.querySelector('.timeline-sender')?.textContent, '本机备注 (<PC>)');
  assert.equal(own?.querySelector('time')?.textContent, '2020-04-02 15:16:17');
  assert.equal(peer?.querySelector('time')?.textContent, '2020-04-02 15:16:18');
  assert.equal(h.root.querySelector('[data-group-event="legacy"]').querySelector('time'), null);
  const receipt = () => h.root.querySelector('button[data-action="group-toggle-receipt"][data-id="own"]');
  const popup = () => h.root.querySelector('.group-receipt-popup');
  assert.equal(receipt().textContent, '1人未读');
  assert.equal(popup(), null);
  for (const row of [peer, asset, h.root.querySelector('[data-group-event="legacy"]'), h.root.querySelector('[data-group-event="empty"]')]) {
    assert.equal(row.querySelector('.group-receipt'), null);
  }
  assert.equal(h.root.querySelector('[data-group-event="notice"].group-system-event').textContent, '入群通知');
  receipt().dispatch('click');
  assert.equal(popup().style.left, '150px');
  assert.equal(popup().style.top, '88px');
  receiptBounds = { left: 265, right: 338, top: 350, bottom: 372 };
  h.win.resize(340, 420);
  assert.equal(popup().style.left, '52px');
  assert.equal(popup().getBoundingClientRect().bottom, 344);
  receiptBounds = { left: 260, right: 332, top: 190, bottom: 212 };
  h.root.querySelector('.page-scroll').dispatch('scroll');
  assert.equal(popup().getBoundingClientRect().top, 218);
  assert.equal(popup().getBoundingClientRect().bottom, 412);
  popup().dispatch('click', { clientX: 56, clientY: 222 });
  assert.ok(popup(), 'clicking dialog padding is not an outside click');
  popup().dispatch('click', { clientX: 20, clientY: 222 });
  assert.equal(popup(), null);
  assert.equal(h.root.ownerDocument.activeElement, receipt());
  receipt().dispatch('click');
  const tab = (read) => popup().querySelector(`[data-action="group-receipt-tab"][data-id="${read}"]`);
  const roster = () => popup().querySelector('.group-receipt-roster');
  const names = () => Array.from(roster().querySelectorAll('li'), (node) => node.textContent);
  assert.equal(tab(false).textContent, '未读(1)');
  assert.equal(tab(true).textContent, '已读(1)');
  assert.equal(tab(false).getAttribute('aria-selected'), 'true');
  assert.deepEqual(names(), ['笔记本']);
  tab(true).dispatch('click');
  assert.equal(tab(true).getAttribute('aria-selected'), 'true');
  assert.deepEqual(names(), ['办公室 <PC>']);
  readers[1].read = true;
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(receipt().textContent, '全部已读');
  assert.equal(receipt().disabled, true);
  assert.equal(tab(true).textContent, '已读(2)');
  assert.equal(tab(true).getAttribute('aria-selected'), 'true');
  assert.deepEqual(names(), ['办公室 <PC>', '笔记本']);
  tab(true).dispatch('keydown', { key: 'Home' });
  assert.equal(tab(false).getAttribute('aria-selected'), 'true');
  assert.equal(tab(false).textContent, '未读(0)');
  assert.equal(roster().querySelector('p').textContent, '暂无成员');
  popup().querySelector('[data-action="group-close-receipt"]').dispatch('click');
  assert.equal(popup(), null);
  assert.equal(h.root.ownerDocument.activeElement, h.root.querySelector('.page-scroll'));
  receipt().dispatch('click');
  assert.equal(popup(), null);
});

test('群聊文件、图片、表情、撤回与未解密气泡与单聊样式一致', async (t) => {
  const events = [
    {
      id: 'file-avail', kind: 'file', sender_id: 'self', created_at: 1_700_000_001_000,
      payload: { name: '季度报告.pdf', size: 2048 },
      asset: { id: 'a-file-1', size: 2048, state: 'available', local_path: 'C:\\Users\\Alice\\季度报告.pdf' },
    },
    {
      id: 'file-dl', kind: 'file', sender_id: 'peer', created_at: 1_700_000_002_000,
      payload: { name: '归档.tar.gz', size: 4096 },
      asset: { id: 'a-file-2', size: 4096, state: 'source_offline' },
    },
    {
      id: 'file-err', kind: 'file', sender_id: 'peer', created_at: 1_700_000_003_000,
      payload: { name: '大文件.bin', size: 8192 },
      asset: { id: 'a-file-3', size: 8192, state: 'blocked_by_relay_limit' },
    },
    {
      id: 'img-local', kind: 'image', sender_id: 'self', created_at: 1_700_000_004_000,
      payload: { name: '合影.png', thumb_base64: 'AA==' },
      asset: { id: 'a-img-1', size: 1024, state: 'available', local_path: 'C:\\Users\\Alice\\合影.png' },
    },
    {
      id: 'img-remote', kind: 'image', sender_id: 'peer', created_at: 1_700_000_005_000,
      payload: { name: '远端图.png', thumb_base64: 'AA==' },
      asset: { id: 'a-img-2', size: 1024, state: 'source_offline' },
    },
    {
      id: 'stk-builtin', kind: 'sticker', sender_id: 'self', created_at: 1_700_000_006_000,
      payload: { hash: 'h1', pack_kind: 'builtin', pack_name: '默认表情', title: '微笑', thumb_base64: 'AA==' },
      sticker: { original_path: 'C:\\stickers\\h1.png', thumb_path: 'C:\\stickers\\h1_t.png' },
    },
    {
      id: 'stk-custom', kind: 'sticker', sender_id: 'peer', created_at: 1_700_000_007_000,
      payload: { hash: 'h2', pack_kind: 'custom', pack_name: '猫猫包', title: '趴着', thumb_base64: 'AA==' },
    },
    {
      id: 'recalled', kind: 'tombstone', sender_id: 'peer', created_at: 1_700_000_008_000,
      payload: null,
    },
    {
      id: 'undecrypted', kind: 'file', sender_id: 'peer', created_at: 1_700_000_009_000,
      payload: null,
    },
  ];
  const h = createHarness({
    handlers: {
      group_request: ({ request }) => request.action === 'list'
        ? { groups: [{ id: 'g1', name: '设计群' }], candidates: [] }
        : {
            id: 'g1', name: '设计群', status: 'active', local_id: 'self', owner_id: 'self',
            members: [{ id: 'self', name: '我' }, { id: 'peer', name: '同事' }], events,
          },
    },
  });
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  h.root.querySelector('button[data-action="group-open"]').dispatch('click');
  await flush();

  // File bubbles use .file-bubble card (same as direct chat), never .msg-bubble.
  const fileAvail = h.root.querySelector('[data-group-event="file-avail"]');
  assert.equal(fileAvail.querySelector('.msg-bubble'), null);
  assert.equal(fileAvail.querySelector('.file-doc-badge')?.textContent, 'PDF');
  assert.equal(fileAvail.querySelector('.file-name')?.textContent, '季度报告.pdf');
  assert.equal(fileAvail.querySelector('.file-size')?.textContent, '2 KB · PDF');
  const openBtn = fileAvail.querySelector('button[data-action="group-open-file"][data-id="a-file-1"]');
  assert.ok(openBtn);
  openBtn.dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'open_in_explorer' && c.args.path === 'C:\\Users\\Alice\\季度报告.pdf'));

  const fileDl = h.root.querySelector('[data-group-event="file-dl"]');
  assert.equal(fileDl.querySelector('.msg-bubble'), null);
  assert.equal(fileDl.querySelector('.file-doc-badge')?.textContent, 'TAR.G');
  assert.match(fileDl.querySelector('.file-size')?.textContent ?? '', /TAR\.GZ · 未下载/);
  const dlBtn = fileDl.querySelector('button[data-action="group-download"][data-id="a-file-2"]');
  assert.ok(dlBtn);
  dlBtn.dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'group_request' && c.args?.request?.action === 'download' && c.args?.request?.file_id === 'a-file-2'));

  const fileErr = h.root.querySelector('[data-group-event="file-err"]');
  assert.equal(fileErr.querySelector('.file-error.warning')?.textContent, '超过中继上限，请在局域网下载');

  // Image bubbles use .chat-image-wrap (same as direct chat), no .msg-bubble or redundant available status.
  const imgLocal = h.root.querySelector('[data-group-event="img-local"]');
  assert.equal(imgLocal.querySelector('.msg-bubble'), null);
  assert.equal(imgLocal.querySelector('.timeline-meta'), null);
  const imgBtn = imgLocal.querySelector('button[data-action="group-open-image"][data-id="a-img-1"]');
  assert.ok(imgBtn);
  imgBtn.dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'open_image_viewer' && c.args?.initialFileId === 'a-img-1'));

  const imgRemote = h.root.querySelector('[data-group-event="img-remote"]');
  assert.equal(imgRemote.querySelector('.msg-bubble'), null);
  assert.ok(imgRemote.querySelector('button[data-action="group-download"][data-id="a-img-2"]'));

  // Sticker bubbles use .sticker-bubble (builtin / custom), never .msg-bubble or visible title text.
  const stkBuiltin = h.root.querySelector('[data-group-event="stk-builtin"]');
  assert.equal(stkBuiltin.querySelector('.msg-bubble'), null);
  assert.equal(stkBuiltin.querySelector('.sticker-bubble.builtin')?.querySelector('img.sticker-img')?.getAttribute('data-sticker-path'), 'C:\\stickers\\h1.png');
  assert.equal(stkBuiltin.querySelector('.sticker-bubble')?.textContent?.trim(), '');

  const stkCustom = h.root.querySelector('[data-group-event="stk-custom"]');
  assert.equal(stkCustom.querySelector('.msg-bubble'), null);
  assert.equal(stkCustom.querySelector('.sticker-bubble.custom')?.querySelector('img.sticker-img')?.getAttribute('data-sticker-inline'), '1');
  assert.equal(stkCustom.querySelector('.sticker-bubble')?.getAttribute('title'), null);
  assert.equal(stkCustom.querySelector('.sticker-bubble')?.textContent?.trim(), '');

  // Tombstone & undecrypted fallback.
  assert.equal(h.root.querySelector('[data-group-event="recalled"].recalled')?.querySelector('.recalled-bubble')?.textContent, '该消息已撤回');
  assert.equal(h.root.querySelector('[data-group-event="undecrypted"]')?.querySelector('.msg-bubble')?.textContent, '等待同步消息密钥');
});

test('群聊只在前台确认已读，同一水位的新回执也会上报', async (t) => {
  let pending = false;
  const h = createHarness({ focused: false, handlers: {
    group_request: ({ request }) => {
      if (request.action === 'list') return { groups: [{ id: 'g', name: '项目群' }], candidates: [] };
      if (request.action === 'timeline') return { name: '项目群', status: 'active', local_id: 'self', owner_id: 'owner',
        members: [], events: [], latest: 4, read_pending: pending, read_pending_ids: pending ? ['owner:backfill'] : [] };
      if (request.action === 'read') { pending = false; return {}; }
      throw new Error(`Unexpected group action: ${request.action}`);
    },
  } });
  t.after(() => h.win.triggerBeforeUnload());
  const reads = () => h.calls.filter(({ args }) => args?.request?.action === 'read').map(({ args }) => args.request);
  const expected = { action: 'read', group_id: 'g', through: 4, seen: [] };
  await h.app.ready;
  h.root.querySelector('[data-action="group-open"]').dispatch('click');
  await flush();
  assert.deepEqual(reads(), []);
  h.win.setFocused(true);
  await flush();
  assert.deepEqual(reads(), [expected]);
  h.win.setHidden(true);
  pending = true;
  h.emit('dropcat-state-changed');
  await flush();
  assert.deepEqual(reads(), [expected]);
  h.win.setHidden(false);
  await flush();
  assert.deepEqual(reads(), [expected, { ...expected, seen: ['owner:backfill'] }]);
});

test('Windows 本机头像设置支持取消、导入 GIF、校验失败后保留和恢复默认', async (t) => {
  const gif = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7';
  let revision = 0;
  let local = null;
  let selection = 'cancel';
  const h = createHarness({ handlers: {
    device_avatars: ({ knownRevision }) => knownRevision === String(revision) ? null : { revision: String(revision), local, peers: [] },
    choose_device_avatar: () => {
      if (selection === 'cancel') return false;
      if (selection === 'invalid') throw new Error('头像文件不能超过 256 KiB。');
      local = gif;
      revision++;
      return true;
    },
    reset_device_avatar: () => { local = null; revision++; },
  } });
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  const action = (name) => h.root.querySelector(`button[data-action="${name}"]`);
  const preview = () => h.root.querySelector('.setting-avatar');
  const image = () => preview().querySelector('.peer-avatar-image');
  action('settings').dispatch('click');
  await flush();
  assert.match(preview().textContent, /默认头像/);
  assert.match(preview().querySelector('.default-avatar').getAttribute('src'), /\/default-direct-avatar\.png$/);
  assert.equal(action('reset-device-avatar'), null);
  action('choose-device-avatar').dispatch('click');
  await flush();
  assert.equal(image(), null);
  selection = 'gif';
  action('choose-device-avatar').dispatch('click');
  await flush();
  assert.match(preview().textContent, /自定义头像/);
  assert.equal(image().getAttribute('src'), gif);
  selection = 'invalid';
  action('choose-device-avatar').dispatch('click');
  await flush();
  assert.match(h.root.textContent, /头像文件不能超过 256 KiB/);
  assert.equal(image().getAttribute('src'), gif);
  action('reset-device-avatar').dispatch('click');
  await flush();
  assert.match(preview().textContent, /默认头像/);
  assert.equal(image(), null);
});

test('接收的头像覆盖会话、群成员和阅读详情的占位图，刷新不重建图片', async (t) => {
  const gif = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7';
  let revision = '0';
  const peer = { id: 'dev-online', name: 'MacBook', state: 'active', joined: true, paired: true, online: true, read: false };
  const other = { id: 'dev-offline', name: 'OfficePC', state: 'active', joined: true, read: false };
  const local = { id: 'local', name: '本机', state: 'active', joined: true };
  const h = createHarness({ handlers: {
    device_avatars: ({ knownRevision }) => knownRevision === revision ? null : {
      revision, peers: revision === '1' ? [[peer.id, gif]] : [],
    },
    group_request: ({ request }) => request.action === 'list'
      ? { groups: [{ id: 'g', name: '项目群' }], candidates: [] }
      : { id: 'g', name: '项目群', status: 'active', local_id: local.id, owner_id: local.id,
          members: [local, peer, other], events: [{ id: 'm', kind: 'text', sender_id: local.id, payload: { text: '群消息' }, read_members: [peer, other] }] },
  } });
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  const session = (id) => h.root.querySelector(`[data-device="${id}"]`).querySelector('.session-type-icon');
  const image = (slot) => slot.querySelector('.peer-avatar-image');
  const fallback = (slot) => slot.querySelector('.default-avatar').getAttribute('src');
  assert.match(fallback(session(peer.id)), /\/default-direct-avatar\.png$/);
  revision = '1';
  h.emit('dropcat-state-changed');
  await flush();
  const playing = image(session(peer.id));
  assert.equal(playing.getAttribute('src'), gif);
  assert.equal(playing.getAttribute('alt'), '');
  assert.equal(session(peer.id).getAttribute('aria-label'), '单聊');
  assert.equal(image(session(other.id)), null);
  assert.match(fallback(session(other.id)), /\/default-direct-avatar\.png$/);
  const groupArt = fallback(h.root.querySelector('.group-card'));
  assert.match(groupArt, /\/default-group-avatar\.png$/);
  h.state.devices.find((device) => device.id === peer.id).note = '修改备注';
  h.emit('dropcat-state-changed');
  await flush();
  assert.match(h.root.querySelector(`[data-device="${peer.id}"]`).textContent, /修改备注/);
  assert.equal(image(session(peer.id)), playing);

  const click = (action) => h.root.querySelector(`button[data-action="${action}"]`).dispatch('click');
  click('group-open');
  await flush();
  click('group-open-info');
  assert.equal(fallback(h.root.querySelector('.group-info-name')), groupArt);
  const slot = (region, id) => h.root.querySelector(region).querySelector(`[data-avatar-device="${id}"]`);
  assert.equal(image(slot('#group-info', peer.id)).getAttribute('src'), gif);
  assert.equal(slot('#group-info', peer.id).querySelector('.group-paired-badge').getAttribute('aria-label'), '已配对');
  assert.equal(image(slot('#group-info', other.id)), null);
  click('group-toggle-receipt');
  assert.equal(image(slot('.group-receipt-popup', peer.id)).getAttribute('src'), gif);
  assert.match(fallback(slot('.group-receipt-popup', other.id)), /\/default-direct-avatar\.png$/);
  revision = '2';
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(image(session(peer.id)), null);
  assert.equal(image(slot('.group-receipt-popup', peer.id)), null);
  assert.match(fallback(slot('.group-receipt-popup', peer.id)), /\/default-direct-avatar\.png$/);
});

test('群主退出必须确认，只有已入群成员可以继任', async (t) => {
  let online = true;
  const h = createHarness({ handlers: {
    group_request: ({ request }) => {
      if (request.action === 'list') return { groups: [{ id: 'g', name: '项目群' }], candidates: [] };
      if (request.action === 'timeline') return { id: 'g', name: '项目群', status: 'active', local_id: 'owner', owner_id: 'owner',
        members: [{ id: 'owner', name: '负责人', state: 'active', joined: true },
          { id: 'ready', name: '同事的本机备注 (办公电脑)', state: 'active', joined: true, paired: true, online },
          { id: 'invited', name: '未接受', state: 'active', joined: false },
          { id: 'former', name: '旧成员', state: 'removed', joined: true, online: true }], events: [] };
      return {};
    },
  } });
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  const click = (action) => h.root.querySelector(`button[data-action="${action}"]`).dispatch('click');
  click('group-open');
  await flush();
  const drawer = () => h.root.querySelector('#group-info');
  assert.equal(drawer(), null);
  assert.equal(h.root.querySelector('[data-action="group-confirm-exit"]'), null);
  assert.ok(h.root.querySelector('.top-bar').querySelector('[data-action="group-open-info"]'));
  const draft = h.root.querySelector('#chat-text');
  draft.value = '保留草稿';
  draft.dispatch('input');
  click('group-open-info');
  const roster = () => drawer().querySelector('.group-members').querySelectorAll('.group-roster-row');
  const [owner, paired, invited, former] = roster();
  assert.equal(owner.querySelector('.group-owner-badge').textContent, '群主');
  assert.equal(owner.querySelector('.group-member-presence').textContent, '在线');
  assert.equal(paired.querySelector('.group-owner-badge'), null);
  assert.equal(paired.querySelector('.group-member-presence').textContent, '在线');
  assert.equal(paired.querySelector('.group-paired-badge').getAttribute('aria-label'), '已配对');
  assert.equal(paired.getAttribute('title'), '设备号：ready');
  assert.equal(paired.querySelector('.group-roster-name').textContent, '同事的本机备注 (办公电脑)');
  assert.doesNotMatch(paired.textContent, /ready|已配对/);
  assert.ok(roster().every((row) => row.querySelector('.group-roster-avatar').querySelector('.default-avatar')));
  assert.equal(invited.querySelector('.group-paired-badge'), null);
  assert.equal(invited.querySelector('.group-member-presence').textContent, '离线');
  assert.equal(former.querySelector('.group-member-presence').textContent, '已离开');
  online = false;
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(roster()[1].querySelector('.group-member-presence').textContent, '离线');
  assert.ok(drawer().querySelector('footer').querySelector('[data-action="group-confirm-exit"]'));
  assert.equal(h.root.querySelector('.page-scroll').querySelector('[data-action="group-confirm-exit"]'), null);
  click('group-close-info');
  assert.equal(drawer(), null);
  assert.equal(h.root.querySelector('#chat-text').value, '保留草稿');
  click('group-open-info');
  click('group-confirm-exit');
  const dialog = drawer().querySelector('.group-exit');
  assert.match(dialog.innerHTML, /解散群聊/);
  assert.match(dialog.innerHTML, /value="ready"/);
  assert.doesNotMatch(dialog.innerHTML, /value="(?:invited|former)"/);
  click('group-cancel-exit');
  assert.equal(h.root.querySelector('.group-exit'), null);
  assert.equal(h.calls.some((c) => ['transfer', 'dissolve'].includes(c.args?.request?.action)), false);
  click('group-confirm-exit');
  const successor = h.root.querySelector('#group-successor');
  successor.value = 'ready';
  successor.dispatch('change');
  click('group-transfer');
  await flush();
  assert.deepEqual(h.calls.find((c) => c.args?.request?.action === 'transfer')?.args.request,
    { action: 'transfer', group_id: 'g', successor_id: 'ready' });
});

test('普通成员从群聊信息退出，Esc 只取消确认且不会退出', async (t) => {
  let left = false;
  const h = createHarness({ handlers: {
    group_request: ({ request }) => {
      if (request.action === 'list') return { groups: [{ id: 'g', name: '项目群' }], candidates: [] };
      if (request.action === 'timeline') return { name: '项目群', status: left ? 'left' : 'active', local_id: 'member',
        owner_id: 'owner', members: [], events: [] };
      if (request.action === 'leave') { left = true; return {}; }
      throw new Error(`Unexpected group action: ${request.action}`);
    },
  } });
  t.after(() => h.win.triggerBeforeUnload());
  const action = (name) => h.root.querySelector(`[data-action="${name}"]`);
  await h.app.ready;
  action('group-open').dispatch('click');
  await flush();
  action('group-open-info').dispatch('click');
  action('group-confirm-exit').dispatch('click');
  assert.equal(action('group-dissolve'), null);
  action('group-leave').dispatch('keydown', { key: 'Escape' });
  assert.equal(left, false);
  assert.ok(h.root.querySelector('#group-info'));
  assert.equal(action('group-leave'), null);
  action('group-confirm-exit').dispatch('click');
  action('group-leave').dispatch('click');
  await flush();
  assert.equal(left, true);
  assert.equal(action('group-confirm-exit'), null);
  assert.equal(h.root.querySelector('#chat-text'), null);
});

test('群聊解散后移除会话；本机不等待刷新，远端接受仅含状态的时间线', async (t) => {
  for (const local of [true, false]) {
    await t.test(local ? '本机群主' : '远端群主', async (t) => {
      let dissolved = false;
      let finishList;
      const h = createHarness({ handlers: {
        group_request: ({ request }) => {
          if (request.action === 'list') {
            if (local && dissolved) return new Promise((resolve) => { finishList = resolve; });
            return { groups: dissolved ? [] : [{ id: 'g', name: '项目群' }], candidates: [] };
          }
          if (request.action === 'timeline') return dissolved ? { status: 'dissolved' } : {
            name: '项目群', status: 'active', local_id: local ? 'owner' : 'member', owner_id: 'owner', members: [], events: [],
          };
          if (request.action === 'dissolve') { dissolved = true; return { id: null }; }
          throw new Error(`Unexpected group action: ${request.action}`);
        },
      } });
      t.after(() => h.win.triggerBeforeUnload());
      await h.app.ready;
      const click = (action) => h.root.querySelector(`button[data-action="${action}"]`).dispatch('click');
      if (!local) click('layout-compact');
      click('group-open');
      await flush();
      assert.ok(h.root.querySelector('#chat-text'));
      const callsBefore = h.calls.length;
      if (local) {
        click('group-open-info');
        click('group-confirm-exit');
        click('group-dissolve');
      } else {
        dissolved = true;
        h.emit('dropcat-state-changed');
      }
      await flush();
      assert.equal(h.root.querySelector('.page-host').dataset.page, 'devices');
      assert.equal(h.root.querySelector('[data-group-row="g"]'), null);
      assert.equal(h.root.querySelector('#chat-text'), null);
      assert.equal(h.calls.slice(callsBefore).some(({ args }) => args?.request?.action === 'read'), false);
      if (local) {
        assert.equal(typeof finishList, 'function');
        finishList({ groups: [], candidates: [] });
        await flush();
      }
    });
  }
});

test('群名称从群信息编辑，成员不可编辑，失败后可重试', async (t) => {
  let owner = false;
  let name = '原群名';
  let reject = true;
  const h = createHarness({ handlers: {
    group_request: ({ request }) => {
      if (request.action === 'list') return { groups: [{ id: 'g', name }], candidates: [] };
      if (request.action === 'timeline') return { name, status: 'active', local_id: owner ? 'owner' : 'member', owner_id: 'owner', members: [], events: [] };
      if (request.action === 'rename') {
        if (reject) throw new Error('暂时无法保存');
        name = request.name;
        return { id: null };
      }
      throw new Error(`Unexpected group action: ${request.action}`);
    },
  } });
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  const action = (value) => h.root.querySelector(`button[data-action="${value}"]`);
  const form = () => h.root.querySelector('form[data-form="group-rename"]');
  const input = () => form().querySelector('#group-rename-name');
  const changeName = (value) => { input().value = value; input().dispatch('input'); };
  const renames = () => h.calls.filter(({ args }) => args?.request?.action === 'rename').map(({ args }) => args.request);
  action('group-open').dispatch('click');
  await flush();
  action('group-open-info').dispatch('click');
  assert.equal(action('group-open-rename'), null);
  owner = true;
  h.emit('dropcat-state-changed');
  await flush();
  action('group-open-rename').dispatch('click');
  assert.equal(input().value, '原群名');
  for (const invalid of ['  ', '群'.repeat(43)]) {
    changeName(invalid);
    assert.equal(form().querySelector('button[type="submit"]').disabled, true);
    form().dispatch('submit');
    assert.deepEqual(renames(), []);
  }
  changeName('  新群名  ');
  form().dispatch('submit');
  await flush();
  assert.match(form().textContent, /暂时无法保存/);
  assert.equal(input().value.trim(), '新群名');
  assert.equal(h.root.querySelector('.top-bar').querySelector('h1').textContent, '原群名');
  reject = false;
  form().dispatch('submit');
  await flush();
  assert.equal(form(), null);
  assert.equal(h.root.querySelector('.top-bar').querySelector('h1').textContent, '新群名');
  assert.equal(h.root.querySelector('[data-group-row="g"]').querySelector('.device-title').textContent, '新群名');
  assert.deepEqual(renames(), Array(2).fill({ action: 'rename', group_id: 'g', name: '新群名' }));
});

test('仅群主可添加成员，遵守名额和历史成员限制并显示入群通知', async (t) => {
  let isOwner = false;
  let slots = 1;
  let added = false;
  const h = createHarness({ handlers: {
    group_request: ({ request }) => {
      if (request.action === 'list') return { groups: [{ id: 'g', name: '项目群' }], candidates: [
        { id: 'member', name: '现有成员' }, { id: 'former', name: '已退出' },
        { id: 'old-app', name: '旧客户端', add_unavailable_reason: '对方需升级后才能加入已有群聊' },
        { id: 'old-offline', name: '旧版离线设备', unavailable_reason: '对方版本不支持群聊，请升级' },
        { id: 'unknown', name: '未验证的设备', unavailable_reason: '协议版本未知，请让对方上线验证' },
        { id: 'unpaired', name: '未配对的设备', unavailable_reason: '未配对' },
        { id: 'offline', name: '离线设备', unavailable_reason: null }, { id: 'new', name: '其他设备' },
      ] };
      if (request.action === 'timeline') return {
        name: '项目群', status: 'active', local_id: isOwner ? 'owner' : 'member', owner_id: 'owner',
        member_slots_available: isOwner ? slots : undefined, members: [
          { id: 'member', name: '现有成员', state: 'active' }, { id: 'former', name: '已退出', state: 'left' },
          ...(added ? [{ id: 'offline', name: '离线设备', state: 'active' }] : []),
        ], events: added ? [{ id: 'added', kind: 'group_members_added', payload: { text: '群主添加了离线设备' } }] : [],
      };
      if (request.action === 'add_members') { added = true; slots = 0; return { id: null }; }
      throw new Error(`Unexpected group action: ${request.action}`);
    },
  } });
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  const action = (name) => h.root.querySelector(`button[data-action="${name}"]`);
  const form = () => h.root.querySelector('form[data-form="group-add"]');
  const member = (id) => form().querySelector(`input[data-group-member="${id}"]`);
  action('group-open').dispatch('click');
  await flush();
  action('layout-compact').dispatch('click');
  action('group-open-info').dispatch('click');
  assert.equal(action('group-open-add'), null);
  isOwner = true;
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(h.root.querySelector('.page-scroll').querySelector('[data-action="group-open-add"]'), null);
  action('group-open-add').dispatch('click');
  assert.equal(form(), h.root.querySelector('#group-info').querySelector('form[data-form="group-add"]'));
  member('offline').checked = true;
  member('offline').dispatch('change');
  action('group-close-info').dispatch('click');
  assert.equal(form(), null);
  assert.equal(h.calls.some(({ args }) => args?.request?.action === 'add_members'), false);
  action('group-open-info').dispatch('click');
  action('group-open-add').dispatch('click');
  assert.equal(member('offline').checked, false);
  assert.equal(member('member'), null);
  assert.equal(member('former'), null);
  assert.equal(member('old-app').disabled, true);
  assert.match(member('old-app').parentNode.textContent, /需升级后才能加入已有群聊/);
  assert.equal(member('old-offline').disabled, true);
  assert.match(member('old-offline').parentNode.textContent, /版本不支持群聊/);
  assert.equal(member('unknown').disabled, true);
  assert.match(member('unknown').parentNode.textContent, /上线验证/);
  assert.equal(member('unpaired').disabled, true);
  assert.match(member('unpaired').parentNode.textContent, /未配对/);
  assert.equal(member('offline').disabled, false);
  member('offline').checked = true;
  member('offline').dispatch('change');
  assert.equal(member('new').disabled, true);
  form().dispatch('submit');
  await flush();
  assert.deepEqual(h.calls.find(({ args }) => args?.request?.action === 'add_members')?.args.request,
    { action: 'add_members', group_id: 'g', members: ['offline'] });
  assert.equal(form(), null);
  assert.match(h.root.querySelector('.group-members').textContent, /离线设备/);
  assert.equal(h.root.querySelector('.group-system-event').textContent, '群主添加了离线设备');
  action('group-open-add').dispatch('click');
  assert.match(form().textContent, /剩余 0 个名额/);
  assert.equal(member('offline'), null);
  assert.equal(member('new').disabled, true);
  assert.equal(form().querySelector('button[type="submit"]').disabled, true);
});

test('群聊输入区沿用单聊键盘、粘贴、文件与表情交互，但只调用群聊发送', async (t) => {
  let clipboardPaths = [];
  let nativeImage = null;
  let picked = [];
  let resolveSend;
  const h = createHarness({ handlers: {
    group_request: ({ request }) => {
      if (request.action === 'list') return { groups: [{ id: 'g', name: '项目群' }], candidates: [] };
      if (request.action === 'timeline') return { name: '项目群', status: 'active', local_id: 'member', owner_id: 'owner', members: [], events: [] };
      if (request.action === 'send') return new Promise((resolve) => { resolveSend = resolve; });
      if (request.action === 'share' || request.action === 'sticker') return { id: 'sent' };
      throw new Error(`Unexpected group action: ${request.action}`);
    },
    clipboard_file_paths: () => clipboardPaths,
    clipboard_image_path: () => nativeImage,
    save_pasted_image: () => 'C:\\temp\\paste.png',
    pick_files: () => picked,
    sticker_packs: () => [{ builtin: true, name: '默认表情', entries: [{ hash: 'face', title: '笑脸' }] }],
    sticker_thumb: () => 'data:image/png;base64,AA==',
  } });
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  const action = (name) => h.root.querySelector(`button[data-action="${name}"]`);
  const textarea = () => h.root.querySelector('#chat-text');
  const sent = (action) => h.calls.flatMap(({ args }) => args?.request?.action === action ? [args.request] : []);
  action('group-open').dispatch('click');
  await flush();
  assert.ok(h.root.querySelector('.page-footer').contains(textarea()));
  action('toggle-markdown').dispatch('click');
  textarea().dispatch('paste', { clipboardData: { getData: () => '\n**群消息**  \n' } });
  await flush();
  assert.equal(textarea().value, '\n**群消息**  \n');
  assert.equal(textarea().dispatch('keydown', { key: 'Enter', shiftKey: true }).defaultPrevented, false);
  assert.equal(textarea().dispatch('keydown', { key: 'Enter', isComposing: true }).defaultPrevented, false);
  assert.equal(sent('send').length, 0);
  textarea().dispatch('keydown', { key: 'Enter' });
  assert.deepEqual(sent('send'), [{ action: 'send', group_id: 'g', text: '\n**群消息**  \n', markdown: true }]);
  textarea().value = '正在输入的新内容';
  textarea().dispatch('input');
  resolveSend({ id: 'sent' });
  await flush();
  assert.equal(textarea().value, '正在输入的新内容');
  assert.equal(action('toggle-markdown').getAttribute('aria-pressed'), 'true');

  picked = ['C:\\picked\\a.txt', 'C:\\picked\\b.txt'];
  action('pick-composer-files').dispatch('click');
  await flush();
  picked = ['C:\\picked\\c.png'];
  action('pick-composer-images').dispatch('click');
  await flush();
  h.emit('dropcat-file-drop', { paths: ['C:\\dropped\\d.txt'] });
  await flush();
  clipboardPaths = ['C:\\clipboard\\e.txt'];
  textarea().dispatch('paste', { clipboardData: { getData: () => '' } });
  await flush();
  clipboardPaths = [];
  const image = { type: 'image/png', arrayBuffer: async () => new Uint8Array([1, 2]).buffer };
  textarea().dispatch('paste', { clipboardData: { files: [image], getData: () => '' } });
  await flush();
  assert.deepEqual(h.calls.find(({ cmd }) => cmd === 'save_pasted_image')?.args, { data: [1, 2], extension: 'png' });
  nativeImage = 'C:\\temp\\native.png';
  textarea().dispatch('paste', { clipboardData: { getData: () => '' } });
  await flush();
  assert.deepEqual(sent('share').map(({ group_id, path, image }) => [group_id, path, image]), [
    ['g', 'C:\\picked\\a.txt', false], ['g', 'C:\\picked\\b.txt', false], ['g', 'C:\\picked\\c.png', true],
    ['g', 'C:\\dropped\\d.txt', false], ['g', 'C:\\clipboard\\e.txt', false], ['g', 'C:\\temp\\paste.png', true],
    ['g', 'C:\\temp\\native.png', true],
  ]);
  action('toggle-sticker-picker').dispatch('click');
  await flush();
  const sticker = action('send-sticker');
  assert.equal(sticker.getAttribute('aria-label'), '笑脸');
  sticker.dispatch('click');
  await flush();
  assert.deepEqual(sent('sticker'), [{ action: 'sticker', group_id: 'g', hash: 'face' }]);
  assert.equal(h.calls.some(({ cmd }) => ['send_message', 'send_files', 'send_images', 'send_sticker'].includes(cmd)), false);
});

test('异步剪贴板内容不会误发到切换后的会话', async (t) => {
  let resolveClipboard;
  const h = createHarness({ handlers: {
    group_request: ({ request }) => request.action === 'list'
      ? { groups: [{ id: 'g', name: '项目群' }], candidates: [] }
      : { name: '项目群', status: 'active', local_id: 'member', owner_id: 'owner', members: [], events: [] },
    clipboard_file_paths: () => new Promise((resolve) => { resolveClipboard = resolve; }),
  } });
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  h.root.querySelector('button[data-action="group-open"]').dispatch('click');
  await flush();
  h.root.querySelector('#chat-text').dispatch('paste', { clipboardData: { getData: () => '' } });
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  assert.equal(h.root.querySelector('.page-host').dataset.page, 'chat');
  resolveClipboard(['C:\\temp\\group-only.txt']);
  await flush();
  assert.equal(h.calls.some(({ cmd, args }) => cmd === 'send_files' || args?.request?.action === 'share'), false);
});

test('Markdown draft sends raw text and resets only after an unchanged successful send', async (t) => {
  let finish;
  const h = createHarness({ handlers: {
    send_message: () => new Promise((resolve, reject) => { finish = { resolve, reject }; }),
  } });
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  const toggle = () => h.root.querySelector('button[data-action="toggle-markdown"]');
  const input = () => h.root.querySelector('#chat-text');
  const edit = (value) => { input().value = value; input().dispatch('input'); };
  const submit = () => h.root.querySelector('form[data-form="message"]').dispatch('submit');
  const sent = () => h.calls.filter(({ cmd }) => cmd === 'send_message').at(-1).args;
  const raw = '\n    code\n\n**bold**  \n';
  assert.equal(toggle().getAttribute('aria-pressed'), 'false');
  assert.equal(toggle().getAttribute('aria-label'), 'Markdown');
  assert.ok(toggle().querySelector('svg'));
  assert.equal(toggle().textContent, '');
  toggle().dispatch('click');
  assert.match(h.root.querySelector('.page-footer').innerHTML, /对方将看到源文/);
  edit(raw);
  submit();
  await flush();
  assert.deepEqual(sent(), { peerId: 'dev-online', text: raw, format: 'markdown' });
  finish.reject(new Error('发送失败'));
  await flush();
  assert.equal(toggle().getAttribute('aria-pressed'), 'true');
  assert.equal(input().value, raw);
  assert.match(h.root.querySelector('.page-footer').innerHTML, /    code\n\n\*\*bold\*\*  \n/);
  submit();
  await flush();
  edit('new draft');
  toggle().dispatch('click');
  finish.resolve('ok');
  await flush();
  assert.equal(toggle().getAttribute('aria-pressed'), 'false');
  assert.match(h.root.querySelector('.page-footer').innerHTML, />new draft<\/textarea>/);
  toggle().dispatch('click');
  submit();
  await flush();
  finish.resolve('ok');
  await flush();
  assert.equal(toggle().getAttribute('aria-pressed'), 'false');
  assert.match(h.root.querySelector('.page-footer').innerHTML, /autocomplete="off"><\/textarea>/);
});

test('Markdown composer only warns when the active peer cannot render Markdown', async (t) => {
  const h = createHarness();
  t.after(() => h.win.triggerBeforeUnload());
  h.state.snapshot.online_devices[0].markdown_supported = true;
  await h.app.ready;
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  h.root.querySelector('button[data-action="toggle-markdown"]').dispatch('click');
  assert.doesNotMatch(h.root.querySelector('.page-footer').innerHTML, /对方将看到源文/);
});

test('re-editing recalled Markdown requires confirmation to replace a plain draft', async (t) => {
  const h = createHarness();
  t.after(() => h.win.triggerBeforeUnload());
  h.state.messages['dev-online'].push({ sender_id: 'self', message_id: 'recalled-md', direction: 'outgoing', status: 'acknowledged', text: '**original**', format: 'markdown', recalled_at_ms: 8000, created_at_ms: 7000 });
  await h.app.ready;
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  const input = h.root.querySelector('#chat-text');
  input.value = 'existing';
  input.dispatch('input');
  const action = (name) => h.root.querySelector(`button[data-action="${name}"]`);
  action('reedit-message').dispatch('click');
  action('cancel-reedit').dispatch('click');
  assert.match(h.root.querySelector('.page-footer').innerHTML, />existing<\/textarea>/);
  action('reedit-message').dispatch('click');
  action('confirm-reedit').dispatch('click');
  assert.match(h.root.querySelector('.page-footer').innerHTML, />\*\*original\*\*<\/textarea>/);
  assert.equal(action('toggle-markdown').getAttribute('aria-pressed'), 'true');
  assert.ok(!h.calls.some(({ cmd }) => cmd === 'send_message'));
});

test('timeline refresh follows layout changes at the bottom and only flags new incoming items in history', async (t) => {
  const h = createHarness();
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  const body = h.root.querySelector('.page-scroll');
  const files = h.state.files['dev-online'];
  const messages = h.state.messages['dev-online'];
  // Model the layout growing when a file status adds a progress bar.
  Object.defineProperty(body, 'scrollHeight', {
    get: () => body.innerHTML.includes('准备传输') ? 680 : 600,
  });
  body.scrollTop = body.scrollHeight - body.clientHeight;
  files[0].status = 'accepted';
  h.emit('dropcat-state-changed');
  await flush();
  assert.match(body.innerHTML, /准备传输/);
  assert.ok(body.scrollTop >= body.scrollHeight - body.clientHeight, 'a height change must not unpin the bottom');
  assert.doesNotMatch(body.innerHTML, /有新消息/);

  body.scrollTop = 100;
  messages.push({ sender_id: 'self', message_id: 'sent', direction: 'outgoing', text: '已发送', status: 'acknowledged', created_at_ms: 6000 });
  h.emit('dropcat-state-changed');
  await flush();
  assert.match(body.innerHTML, /已发送/);
  assert.equal(body.scrollTop, 100);
  assert.doesNotMatch(body.innerHTML, /有新消息/);

  // The peer's timestamp can put a new incoming item before the latest sent one.
  messages.push({ sender_id: 'dev-online', message_id: 'received', direction: 'incoming', text: '新来的消息', status: 'received', created_at_ms: 5000 });
  h.emit('dropcat-state-changed');
  await flush();
  assert.match(body.innerHTML, /新来的消息/);
  assert.equal(body.scrollTop, 100);
  const pill = body.querySelector('button[data-action="scroll-latest"]');
  assert.ok(pill);
  pill.dispatch('click');
  assert.ok(body.scrollTop >= body.scrollHeight - body.clientHeight);
  assert.doesNotMatch(body.innerHTML, /有新消息/);
});

test('loading older incoming items preserves the viewport without marking them as new', async (t) => {
  const current = { sender_id: 'self', message_id: 'current', direction: 'outgoing', text: '最近的消息', status: 'acknowledged', created_at_ms: 5000 };
  const older = { sender_id: 'dev-online', message_id: 'older', direction: 'incoming', text: '更早的消息', status: 'received', created_at_ms: 1000 };
  const h = createHarness({ handlers: {
    timeline_page: ({ mode }) => mode === 'before'
      ? { items: [{ type: 'message', data: older }], has_more: false }
      : { items: [{ type: 'message', data: current }], has_more: true },
  } });
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  const body = h.root.querySelector('.page-scroll');
  Object.defineProperty(body, 'scrollHeight', { get: () => body.innerHTML.includes('更早的消息') ? 700 : 600 });
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  assert.ok(body.scrollTop >= body.scrollHeight - body.clientHeight);

  body.scrollTop = 20;
  body.dispatch('scroll');
  await flush();
  assert.match(body.innerHTML, /更早的消息/);
  assert.equal(body.scrollTop, 120);
  assert.doesNotMatch(body.innerHTML, /有新消息/);
});

test('inline device note edit & inline unpair via context menu do not navigate into chat', async () => {
  const h = createHarness();
  await h.app.ready;
  await flush();

  h.root.querySelector('[data-device="dev-online"]').dispatch('contextmenu', { clientX: 60, clientY: 90 });
  h.doc.body.querySelector('button[data-menu-action="edit-note"]').dispatch('click');
  assert.equal(h.root.querySelector('.page-host').dataset.page, 'devices');
  const noteInput = h.root.querySelector('#device-note');
  noteInput.value = '新备注';
  noteInput.dispatch('input');
  h.root.querySelector('form[data-form="note"]').dispatch('submit');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'update_device_note' && c.args.deviceId === 'dev-online' && c.args.note === '新备注'));
  assert.match(h.root.querySelector('.sidebar-pane').innerHTML, /新备注 \(MacBook\)/);

  h.root.querySelector('[data-device="dev-offline"]').dispatch('contextmenu', { clientX: 60, clientY: 140 });
  h.doc.body.querySelector('button[data-menu-action="ask-unpair"]').dispatch('click');
  assert.equal(h.root.querySelector('.page-host').dataset.page, 'devices');
  h.root.querySelector('button[data-action="unpair"][data-id="dev-offline"]').dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'unpair_device' && c.args.deviceId === 'dev-offline'));

  h.win.triggerBeforeUnload();
});

test('inline pairing panel and inline file offer panel render at top of main container without modals', async () => {
  const h = createHarness();
  h.state.snapshot.active_pairing = {
    phase: 2,
    attempt_id: 42,
    peer_id: 'deadbeef'.repeat(8),
    peer_name: 'Peer<Mac>',
    peer_address: '192.168.1.50:47890',
    sas_code: '4821',
    local_confirmed: false,
    peer_confirmed: true,
    detail: '请核对短码',
  };
  await h.app.ready;
  await flush();

  const panelHost = h.root.querySelector('.inline-panel-host');
  assert.match(panelHost.innerHTML, /核对双方配对短码/);
  assert.match(panelHost.innerHTML, /4821/);
  assert.match(panelHost.innerHTML, new RegExp('deadbeef'.repeat(8)));
  assert.match(panelHost.innerHTML, /Peer&lt;Mac&gt;/);
  assert.match(panelHost.innerHTML, /等待本机确认/);
  assert.match(panelHost.innerHTML, /对方已确认/);

  h.root.querySelector('button[data-action="confirm-pairing"]').dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'confirm_pairing' && c.args.attemptId === 42));

  // Switch to idle pairing with a pending file offer -> inline file offer renders
  h.state.snapshot.active_pairing.phase = 0;
  h.state.snapshot.pending_file_offers = [{
    request_id: 'offer-7',
    peer_id: 'dev-online',
    peer_name: 'MacBook',
    total_bytes: 4096,
    files: [{ file_id: 'of-1', name: 'notes.txt', size: 4096 }],
  }];
  h.emit('dropcat-state-changed', { sequence: 2 });
  await flush();

  assert.match(panelHost.innerHTML, /收到文件传输请求/);
  assert.match(panelHost.innerHTML, /notes\.txt/);
  h.root.querySelector('button[data-action="pick-offer-dir"]').dispatch('click');
  await flush();
  assert.match(panelHost.innerHTML, /D:\\DropCatInbox/);
  h.root.querySelector('button[data-action="accept-offer"]').dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'accept_file_offer' && c.args.requestId === 'offer-7' && c.args.saveDir === 'D:\\DropCatInbox'));

  h.win.triggerBeforeUnload();
});

test('disabling file transfer prompt auto-accepts incoming offers into the default directory', async () => {
  const h = createHarness();
  h.state.settings.file_transfer_prompt = false;
  h.state.snapshot.pending_file_offers = [{
    request_id: 'offer-auto-1',
    peer_id: 'dev-online',
    peer_name: 'MacBook',
    total_bytes: 2048,
    files: [{ file_id: 'of-a', name: 'auto.txt', size: 2048 }],
  }];
  await h.app.ready;
  await flush();
  await flush();

  assert.ok(h.calls.some((c) => c.cmd === 'accept_file_offer'
    && c.args.requestId === 'offer-auto-1'
    && c.args.saveDir === h.state.snapshot.default_download_dir));

  h.win.triggerBeforeUnload();
});

test('settings shows reset_identity button only when key_unavailable and handles manual self-endpoint error', async () => {
  const h = createHarness({
    handlers: {
      connect_pairing: () => { throw '不能连接本机地址进行自我配对。'; },
    },
  });
  h.state.snapshot.identity = {
    status: 'key_unavailable',
    device_id: '11'.repeat(32),
    protection_level: 'Windows DPAPI 用户级加密',
    detail: '无法解密本机私钥，需显式重置。',
  };
  await h.app.ready;
  await flush();

  // Check reset_identity flow in settings
  h.root.querySelector('button[data-action="settings"]').dispatch('click');
  await flush();
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /重置身份/);
  h.root.querySelector('button[data-action="ask-reset"]').dispatch('click');
  h.root.querySelector('button[data-action="reset-identity"]').dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'reset_identity'));

  // Check manual connect backend Chinese error message
  h.root.querySelector('button[data-action="devices"]').dispatch('click');
  await flush();
  h.root.querySelector('button[data-action="discovery"]').dispatch('click');
  await flush();
  h.root.querySelector('button[data-action="enter-mode"]').dispatch('click');
  await flush();
  h.root.querySelector('button[data-action="toggle-manual"]').dispatch('click');
  const hostInput = h.root.querySelector('#manual-host');
  hostInput.value = '127.0.0.1';
  hostInput.dispatch('input');
  h.root.querySelector('form[data-form="manual"]').dispatch('submit');
  await flush();
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /不能连接本机地址进行自我配对/);

  h.win.triggerBeforeUnload();
});

test('beforeunload releases all listeners, stops timers, and ignores late async responses', async () => {
  let resolveListen;
  let resolveSnapshot;
  let unlistenCalls = 0;

  const h = createHarness({
    listen: (name) => {
      if (name === 'core-status') {
        return new Promise((resolve) => {
          resolveListen = () => resolve(() => { unlistenCalls += 1; });
        });
      }
      return Promise.resolve(() => { unlistenCalls += 1; });
    },
    invoke: (cmd) => {
      if (cmd === 'app_snapshot') {
        return new Promise((resolve) => { resolveSnapshot = resolve; });
      }
      if (cmd === 'core_status') return Promise.resolve({ protocol_major: 1, protocol_minor: 0, available: true });
      if (cmd === 'devices_snapshot') return Promise.resolve([]);
      return Promise.resolve(true);
    },
  });

  await flush();
  // Close while one listener registration is still pending
  h.win.triggerBeforeUnload();
  resolveListen();
  await flush();

  assert.equal(unlistenCalls, 4);
  assert.equal(h.win.activeTimerCount, 0);
  // Snapshot should not even have been applied after close
  if (resolveSnapshot) {
    resolveSnapshot({ protocol_major: 9, protocol_minor: 9, listen_port: 9999, online_devices: [], pending_file_offers: [] });
    await flush();
  }
  assert.doesNotMatch(h.root.querySelector('.page-scroll').innerHTML, /9999/);
});

test('device list displays latest preview, unread red dot, system notification, and clears unread on open', async () => {
  const h = createHarness();
  h.state.settings.message_notifications = true;
  h.state.devices[0].latest_preview = '早安，抛猫';
  h.state.devices[0].latest_timestamp_ms = 1_700_000_000_000;
  h.state.devices[0].incoming_count = 1;
  await h.app.ready;
  await flush();

  let listHtml = h.root.querySelector('.sidebar-pane').innerHTML;
  assert.match(listHtml, /早安，抛猫/);
  // Initial baseline should not show unread badge
  assert.doesNotMatch(listHtml, /unread-badge/);

  // New incoming message arrives while on devices list
  h.state.devices[0].latest_preview = '收到一条未读新消息';
  h.state.devices[0].latest_timestamp_ms = 1_700_000_060_000;
  h.state.devices[0].incoming_count = 2;
  h.emit('dropcat-state-changed', { sequence: 10 });
  await flush();

  listHtml = h.root.querySelector('.sidebar-pane').innerHTML;
  assert.match(listHtml, /unread-badge[^>]*>1</);
  assert.match(listHtml, /收到一条未读新消息/);
  // 新消息应发送系统通知，而不是页内横幅
  assert.equal(h.root.querySelector('.inline-panel-host').innerHTML, '');
  assert.equal(h.win.notifications.length, 1);
  assert.match(h.win.notifications[0].title, /新消息/);
  assert.match(h.win.notifications[0].body, /收到一条未读新消息/);

  // Opening chat clears the unread badge
  h.root.querySelector('[data-device="dev-online"]').dispatch('click');
  await flush();
  assert.doesNotMatch(h.root.querySelector('.sidebar-pane').innerHTML, /unread-badge/);

  h.win.triggerBeforeUnload();
});

test('Windows message notifications use the default Toast sound without local audio', async (t) => {
  const h = createHarness();
  const previousWindow = globalThis.window;
  h.win.__TAURI_INTERNALS__ = {};
  globalThis.window = h.win;
  t.after(() => {
    h.win.triggerBeforeUnload();
    if (previousWindow === undefined) delete globalThis.window;
    else globalThis.window = previousWindow;
  });
  let localSounds = 0;
  h.win.AudioContext = class { constructor() { localSounds += 1; } };
  h.state.settings.message_notifications = true;
  h.state.devices[0].incoming_count = 1;
  await h.app.ready;
  await flush();
  h.state.devices[0].latest_preview = '收到新消息';
  h.state.devices[0].incoming_count = 2;
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(h.win.notifications.length, 1);
  assert.equal(h.win.notifications[0].sound, 'Default');
  assert.deepEqual(h.win.notifications[0].extra, { peerId: 'dev-online' });
  assert.equal(localSounds, 0);

  h.win.Notification.permission = 'denied';
  h.win.Notification.requestPermission = async () => 'denied';
  h.state.devices[0].incoming_count = 3;
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(h.win.notifications.length, 1);
  assert.equal(localSounds, 0);
});

test('an open chat sends read receipts for new incoming messages and completed transfers only', async (t) => {
  const h = createHarness();
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  h.root.querySelector('[data-device="dev-online"]').dispatch('click');
  await flush();
  const receipts = () => h.calls.filter((c) => c.cmd === 'mark_conversation_read').map((c) => c.args.peerId);
  const initial = receipts().length;
  assert.ok(initial > 0, 'opening the chat marks existing history read');

  const incoming = { sender_id: 'dev-online', message_id: 'live', direction: 'incoming', text: '会话打开时收到', status: 'received', created_at_ms: 6000 };
  h.state.messages['dev-online'].push(incoming);
  h.state.messages['dev-offline'].push({ ...incoming, sender_id: 'dev-offline', message_id: 'other' });
  h.emit('dropcat-state-changed');
  await flush();
  assert.deepEqual(receipts().slice(initial), ['dev-online']);

  const file = h.state.files['dev-online'][0];
  file.transferred_bytes = 1500;
  h.state.messages['dev-online'][1].status = 'acknowledged';
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(receipts().length, initial + 1, 'outgoing status and incoming progress do not resend read receipts');

  file.status = 'completed';
  h.emit('dropcat-state-changed');
  await flush();
  assert.deepEqual(receipts().slice(initial), ['dev-online', 'dev-online']);

  h.root.querySelector('button[data-action="settings"]').dispatch('click');
  h.state.messages['dev-online'].push({ ...incoming, message_id: 'not-open' });
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(receipts().length, initial + 2, 'a closed chat does not send a receipt');
});

test('an open chat defers read receipts and keeps unread counts while the window is unfocused', async (t) => {
  const h = createHarness();
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  h.root.querySelector('[data-device="dev-online"]').dispatch('click');
  await flush();
  const receipts = () => h.calls.filter((c) => c.cmd === 'mark_conversation_read').map((c) => c.args.peerId);
  const initial = receipts().length;

  h.win.setFocused(false);
  const incoming = { sender_id: 'dev-online', message_id: 'background', direction: 'incoming', text: '后台收到的新消息', status: 'received', created_at_ms: 6000 };
  h.state.messages['dev-online'].push(incoming);
  h.state.devices[0].incoming_count = 1;
  h.emit('dropcat-state-changed');
  await flush();
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /后台收到的新消息/);
  assert.equal(receipts().length, initial);

  // Leaving the chat before returning to the foreground must not send a receipt for it.
  h.root.querySelector('button[data-action="discovery"]').dispatch('click');
  h.win.setFocused(true);
  assert.equal(h.root.querySelector('.sidebar-pane').dataset.collapsed, '1');
  assert.equal(receipts().length, initial);

  // Return to device list so the sidebar is visible again.
  h.root.querySelector('button[data-action="devices"]').dispatch('click');
  assert.match(h.root.querySelector('.sidebar-pane').innerHTML, /unread-badge[^>]*>1</);

  h.win.setHidden(true);
  h.root.querySelector('[data-device="dev-online"]').dispatch('click');
  await flush();
  assert.equal(receipts().length, initial, 'a hidden window does not mark an opened chat read');
  h.win.setHidden(false);
  h.win.setFocused(true);
  assert.deepEqual(receipts().slice(initial), ['dev-online'], 'restoring the window sends the deferred receipt once');

  h.win.setFocused(false);
  h.state.messages['dev-online'].push({ ...incoming, message_id: 'same-chat', created_at_ms: 7000 });
  h.state.devices[0].incoming_count = 2;
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(receipts().length, initial + 1);
  h.win.setFocused(true);
  assert.deepEqual(receipts().slice(initial), ['dev-online', 'dev-online'], 'refocusing the same chat sends the deferred receipt');
  h.root.querySelector('button[data-action="discovery"]').dispatch('click');
  h.root.querySelector('button[data-action="devices"]').dispatch('click');
  assert.doesNotMatch(h.root.querySelector('.sidebar-pane').innerHTML, /unread-badge/);
});

test('GitHub release updater parses semver, validates URLs, shows banner and opens release download', async () => {
  assert.equal(parseSemver('v0.2.0')?.normalized, '0.2.0');
  assert.equal(parseSemver('0.2.0+meta')?.normalized, '0.2.0');
  assert.equal(parseSemver('invalid'), null);
  assert.equal(compareSemver('0.1.0', 'v0.2.0'), -1);
  assert.equal(compareSemver('0.2.0-rc.1', '0.2.0'), -1);
  assert.equal(compareSemver('0.2.0', 'v0.2.0'), 0);

  assert.equal(isAllowedGitHubUrl('https://github.com/ChaoCcWang/DropCat/releases/tag/v0.2.0'), true);
  assert.equal(isAllowedGitHubUrl('https://evil.example.com/ChaoCcWang/DropCat/releases'), false);

  const untrusted = parseGitHubRelease({
    tag_name: 'v0.9.0',
    draft: false,
    prerelease: false,
    html_url: 'https://evil.example.com/v0.9.0',
    assets: [],
  }, '0.1.0');
  assert.equal(untrusted.status, 'error');

  const releasePayload = {
    tag_name: 'v0.2.0',
    name: '抛猫 v0.2.0',
    body: '新增自动更新检测与打包流水线',
    draft: false,
    prerelease: false,
    html_url: 'https://github.com/ChaoCcWang/DropCat/releases/tag/v0.2.0',
    assets: [
      {
        name: 'DropCat-0.2.0-macOS-universal.dmg',
        browser_download_url: 'https://github.com/ChaoCcWang/DropCat/releases/download/v0.2.0/DropCat-0.2.0-macOS-universal.dmg',
      },
      {
        name: 'DropCat-0.2.0-windows-x64-setup.exe',
        browser_download_url: 'https://github.com/ChaoCcWang/DropCat/releases/download/v0.2.0/DropCat-0.2.0-windows-x64-setup.exe',
      },
    ],
  };

  let fetchCount = 0;
  const h = createHarness({
    fetch: async () => {
      fetchCount += 1;
      return { status: 200, json: async () => releasePayload };
    },
  });
  await h.app.ready;
  await flush();

  assert.equal(fetchCount, 1);
  // Devices sidebar shows update banner
  assert.match(h.root.querySelector('.sidebar-pane').innerHTML, /发现新版本 v0\.2\.0/);
  h.root.querySelector('button[data-action="open-update-download"]').dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'download_and_open_update'
    && c.args.url.endsWith('DropCat-0.2.0-windows-x64-setup.exe')
    && c.args.version === '0.2.0'));
  assert.match(h.root.querySelector('.page-notice').innerHTML, /安装包已打开/);

  // Settings view shows release details and allows manual re-check
  h.root.querySelector('button[data-action="settings"]').dispatch('click');
  await flush();
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /软件更新（GitHub Release）/);
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /新增自动更新检测与打包流水线/);
  h.root.querySelector('button[data-action="check-updates"]').dispatch('click');
  await flush();
  assert.equal(fetchCount, 2);

  h.win.triggerBeforeUnload();
});

test('update check prefers latest.json and resolves the Windows asset from expanded assets without the API', async () => {
  const manifest = {
    tag_name: 'v0.2.0',
    name: '抛猫 v0.2.0',
    body: '',
    draft: false,
    prerelease: false,
    html_url: 'https://github.com/ChaoCcWang/DropCat/releases/tag/v0.2.0',
    assets: [{
      name: 'DropCat-0.2.0-macOS-universal.dmg',
      browser_download_url: 'https://github.com/ChaoCcWang/DropCat/releases/download/v0.2.0/DropCat-0.2.0-macOS-universal.dmg',
    }],
  };
  const assetsHtml = [
    '<a href="/ChaoCcWang/DropCat/releases/download/v0.2.0/DropCat-0.2.0-Windows-x64-setup.exe">',
    '<a href="/ChaoCcWang/DropCat/releases/download/v0.2.0/DropCat-0.2.0-macOS-universal.dmg">',
  ].join('');
  const requests = [];
  const h = createHarness({
    fetch: async (url) => {
      requests.push(url);
      if (url === GITHUB_LATEST_MANIFEST_URL) return { status: 200, json: async () => manifest };
      if (url === `${GITHUB_EXPANDED_ASSETS_URL}v0.2.0`) return { status: 200, text: async () => assetsHtml };
      throw new Error(`unexpected request: ${url}`);
    },
  });
  await h.app.ready;
  await flush();

  assert.deepEqual(requests, [GITHUB_LATEST_MANIFEST_URL, `${GITHUB_EXPANDED_ASSETS_URL}v0.2.0`]);
  assert.match(h.root.querySelector('.sidebar-pane').innerHTML, /发现新版本 v0\.2\.0/);
  h.root.querySelector('button[data-action="open-update-download"]').dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'download_and_open_update'
    && c.args.url.endsWith('DropCat-0.2.0-Windows-x64-setup.exe')
    && c.args.version === '0.2.0'));

  h.win.triggerBeforeUnload();
});

test('update check falls back to the releases/latest redirect when latest.json is unavailable', async () => {
  const finalUrl = 'https://github.com/ChaoCcWang/DropCat/releases/tag/v0.2.0';
  const requests = [];
  const h = createHarness({
    fetch: async (url) => {
      requests.push(url);
      if (url === GITHUB_LATEST_MANIFEST_URL) return { status: 404, url, text: async () => '', json: async () => ({}) };
      if (url === GITHUB_LATEST_RELEASE_PAGE_URL) return { status: 200, url: finalUrl, text: async () => '' };
      if (url === `${GITHUB_EXPANDED_ASSETS_URL}v0.2.0`) {
        return {
          status: 200,
          text: async () => '<a href="/ChaoCcWang/DropCat/releases/download/v0.2.0/DropCat-0.2.0-Windows-x64-setup.exe">x</a>',
        };
      }
      throw new Error(`unexpected request: ${url}`);
    },
  });
  await h.app.ready;
  await flush();

  assert.deepEqual(requests, [
    GITHUB_LATEST_MANIFEST_URL,
    GITHUB_LATEST_RELEASE_PAGE_URL,
    `${GITHUB_EXPANDED_ASSETS_URL}v0.2.0`,
  ]);
  assert.match(h.root.querySelector('.sidebar-pane').innerHTML, /发现新版本 v0\.2\.0/);
  assert.equal(extractReleaseTagFromUrl(finalUrl), 'v0.2.0');
  assert.equal(extractReleaseTagFromUrl('https://evil.example.com/ChaoCcWang/DropCat/releases/tag/v0.2.0'), null);
  assert.equal(parseReleaseAssetsHtml('<a href="/Other/Repo/releases/download/v1/a.exe">').length, 0);
  assert.equal(parseReleaseAssetsHtml('<a href="/ChaoCcWang/DropCat/releases/download/v0.2.0/a.exe">')[0].name, 'a.exe');

  h.win.triggerBeforeUnload();
});

test('manual update check reports the API quota reset time when every feed is rate limited', async () => {
  const reset = Math.floor(Date.now() / 1000) + 120;
  const h = createHarness({
    fetch: async (url) => {
      if (url === GITHUB_LATEST_MANIFEST_URL) return { status: 500, url, text: async () => '' };
      if (url === GITHUB_LATEST_RELEASE_PAGE_URL) return { status: 500, url, text: async () => '' };
      if (url === GITHUB_LATEST_RELEASE_URL) return { status: 403, url, rateLimitReset: reset, text: async () => '{}' };
      throw new Error(`unexpected request: ${url}`);
    },
  });
  await h.app.ready;
  await flush();

  h.root.querySelector('button[data-action="settings"]').dispatch('click');
  await flush();
  h.root.querySelector('button[data-action="check-updates"]').dispatch('click');
  await flush();
  await flush();

  const html = h.root.querySelector('.page-scroll').innerHTML;
  assert.match(html, /GitHub API 请求受限/);
  assert.match(html, /约 2 分钟/);

  h.win.triggerBeforeUnload();
});

test('device relay intro waits for an interactive foreground paint and saves without taking focus', async () => {
  const h = createHarness({ hidden: true, focused: false, deviceRelay: { enabled: true, intro_seen: false } });
  const writes = () => h.calls.filter(({ cmd }) => cmd === 'update_device_relay_settings');
  const intro = () => h.root.querySelector('.device-relay-intro');
  await h.app.ready;
  h.win.paintFrame();
  h.win.paintFrame();
  assert.equal(intro(), null);
  assert.equal(writes().length, 0);

  h.win.setHidden(false);
  assert.equal(intro(), null, 'visible but unfocused does not qualify');
  const settings = h.root.querySelector('button[data-action="settings"]');
  settings.focus();
  h.win.setFocused(true);
  assert.match(intro().textContent, /默认开启.*带宽.*密文|默认开启.*密文.*带宽/);
  assert.equal(h.doc.activeElement, settings);
  h.win.paintFrame();
  assert.equal(writes().length, 0, 'DOM insertion and the first frame do not count');
  h.win.setHidden(true);
  h.win.paintFrame();
  assert.equal(writes().length, 0, 'hiding before presentation cancels authorization');
  h.win.setHidden(false);
  h.win.paintFrame();
  h.win.paintFrame();
  await flush();
  assert.deepEqual(writes().map(({ args }) => args), [{ enabled: null, markIntroSeen: true }]);
  assert.deepEqual(h.state.deviceRelay, { enabled: true, intro_seen: true });
  assert.equal(h.doc.activeElement, settings);
  assert.ok(intro(), 'authorization does not require dismissing the prompt');
  settings.dispatch('click');
  await flush();
  assert.ok(h.root.querySelector('input[data-setting="device_relay_enabled"]')?.checked, 'settings remain usable');
  h.win.setHidden(true);
  h.win.setHidden(false);
  h.win.paintFrame();
  h.win.paintFrame();
  assert.equal(intro(), null);
  assert.equal(writes().length, 1);
  h.app.close();
});

test('device relay intro waits behind an existing pairing dialog and retries a failed save', async () => {
  let fail = true;
  const h = createHarness({
    deviceRelay: { enabled: true, intro_seen: false },
    handlers: {
      update_device_relay_settings: ({ markIntroSeen }, state) => {
        if (fail) throw '设备中继写入失败';
        state.deviceRelay.intro_seen = markIntroSeen;
        return structuredClone(state.deviceRelay);
      },
    },
  });
  h.state.snapshot.active_pairing.phase = 1;
  await h.app.ready;
  h.win.paintFrame();
  h.win.paintFrame();
  assert.equal(h.root.querySelector('.device-relay-intro'), null);
  assert.equal(h.calls.filter(({ cmd }) => cmd === 'update_device_relay_settings').length, 0);
  h.state.snapshot.active_pairing.phase = 0;
  h.emit('dropcat-state-changed', {});
  await flush();
  h.win.paintFrame();
  h.win.paintFrame();
  await flush();
  assert.equal(h.state.deviceRelay.intro_seen, false);
  assert.match(h.root.querySelector('.device-relay-intro').textContent, /设备中继写入失败/);
  h.win.paintFrame();
  h.win.paintFrame();
  assert.equal(h.calls.filter(({ cmd }) => cmd === 'update_device_relay_settings').length, 1);
  fail = false;
  h.root.querySelector('button[data-action="dismiss-device-relay-intro"]').dispatch('click');
  await flush();
  assert.equal(h.state.deviceRelay.intro_seen, true);
  assert.equal(h.root.querySelector('.device-relay-intro'), null);
  h.app.close();
});

test('closing device relay in the intro persists across restarts without changing public relay', async () => {
  const durable = { enabled: true, intro_seen: false };
  const h = createHarness({ deviceRelay: durable });
  h.state.settings.relay_enabled = true;
  h.state.settings.relay_url = 'wss://relay.example.test/ws';
  await h.app.ready;
  h.win.paintFrame();
  h.win.paintFrame();
  await flush();
  h.root.querySelector('button[data-action="disable-device-relay-intro"]').dispatch('click');
  await flush();
  assert.deepEqual(durable, { enabled: false, intro_seen: true });
  assert.equal(h.root.querySelector('.device-relay-intro'), null);
  assert.deepEqual(h.calls.filter(({ cmd }) => cmd === 'update_device_relay_settings').at(-1).args,
    { enabled: false, markIntroSeen: false });
  assert.equal(h.calls.some(({ cmd }) => cmd === 'save_settings'), false);
  assert.equal(h.state.settings.relay_enabled, true);
  assert.equal(h.state.settings.relay_url, 'wss://relay.example.test/ws');
  h.app.close();

  const restarted = createHarness({ deviceRelay: durable });
  await restarted.app.ready;
  restarted.win.paintFrame();
  restarted.win.paintFrame();
  assert.equal(restarted.root.querySelector('.device-relay-intro'), null);
  restarted.root.querySelector('button[data-action="settings"]').dispatch('click');
  await flush();
  const toggle = restarted.root.querySelector('input[data-setting="device_relay_enabled"]');
  assert.equal(toggle.checked, false);
  assert.equal(toggle.disabled, false);
  toggle.checked = true;
  toggle.dispatch('change');
  await flush();
  assert.equal(durable.enabled, true);
  assert.equal(restarted.calls.some(({ cmd }) => cmd === 'save_settings'), false);
  assert.equal(restarted.root.querySelector('.device-relay-intro'), null);
  restarted.app.close();
});

test('a failed intro disable keeps the retry visible without permitting keep enabled', async () => {
  let failDisable = true;
  const h = createHarness({
    deviceRelay: { enabled: true, intro_seen: false },
    handlers: {
      update_device_relay_settings: ({ enabled, markIntroSeen }, state) => {
        if (enabled === false && failDisable) throw '无法保存关闭选择';
        if (enabled !== null) state.deviceRelay.enabled = enabled;
        if (markIntroSeen) state.deviceRelay.intro_seen = true;
        return structuredClone(state.deviceRelay);
      },
    },
  });
  await h.app.ready;
  h.win.paintFrame();
  h.win.paintFrame();
  await flush();
  const disable = () => h.root.querySelector('button[data-action="disable-device-relay-intro"]');
  disable().dispatch('click');
  await flush();
  assert.match(h.root.querySelector('.device-relay-intro').textContent, /无法保存关闭选择/);
  assert.equal(h.root.querySelector('button[data-action="dismiss-device-relay-intro"]').disabled, true);
  failDisable = false;
  disable().dispatch('click');
  await flush();
  assert.deepEqual(h.state.deviceRelay, { enabled: false, intro_seen: true });
  assert.equal(h.root.querySelector('.device-relay-intro'), null);
  h.app.close();
});

test('device relay candidates use an unverified target and name the locally paired intermediary', async () => {
  const h = createHarness({ deviceRelay: { enabled: false, intro_seen: true } });
  const peer = '1f'.repeat(32);
  const windowHandle = '18446744073709551615';
  h.state.snapshot.device_relay_pairing_candidates = [
    { via: 'dev-online', peer, window: windowHandle, display_name: '目标 Mac <办公>' },
    { via: 'dev-online', peer: '2e'.repeat(32), window: '9' },
  ];
  await h.app.ready;
  h.root.querySelector('button[data-action="discovery"]').dispatch('click');
  const candidate = () => h.root.querySelector('button[data-action="device-relay-peer"]');
  assert.equal(candidate(), null);
  h.root.querySelector('button[data-action="enter-mode"]').dispatch('click');
  await flush();
  assert.match(candidate().textContent, /目标 Mac <办公>.*设备 ID 前缀 1f1f1f1f1f1f1f1f.*未经身份认证.*经 客厅笔记本 中继/s);
  assert.match(h.root.querySelectorAll('button[data-action="device-relay-peer"]')[1].textContent, /设备 2e2e2e2e…/);
  assert.doesNotMatch(candidate().textContent, /公网中继|已连接|局域网/);
  candidate().dispatch('click');
  await flush();
  assert.deepEqual(h.calls.find(({ cmd }) => cmd === 'connect_pairing_via_device_relay')?.args,
    { via: 'dev-online', peer, windowHandle });
  assert.equal(h.calls.some(({ cmd }) => cmd === 'connect_pairing_via_relay'), false);
  h.root.querySelector('button[data-action="exit-mode"]').dispatch('click');
  await flush();
  assert.equal(candidate(), null);
  h.app.close();
});

test('device relay sessions label the intermediary separately from LAN, AWDL and public relay', async () => {
  const h = createHarness();
  const peer = h.state.snapshot.online_devices[0];
  const paths = [
    { transport_kind: 'awdl', address: 'awdl', verified: true },
    { transport_kind: 'lan', address: '192.168.1.20:47890', verified: true },
    { transport_kind: 'device_relay', address: 'dev-offline', verified: true, is_active: true },
    { transport_kind: 'relay', address: 'relay', verified: true },
  ];
  h.state.devices[1].note = '<中继 B>';
  Object.assign(peer, { transport_kind: 'device_relay', address: 'dev-offline', paths });
  await h.app.ready;
  assert.match(h.root.querySelector('[data-device="dev-online"]').textContent, /联通方式：经 <中继 B> 中继/);
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  const top = () => h.root.querySelector('.top-bar');
  const footer = () => h.root.querySelector('.page-footer');
  assert.match(top().textContent, /经 <中继 B> 中继/);
  assert.match(top().innerHTML, /经 &lt;中继 B&gt; 中继/);
  assert.match(footer().textContent, /当前经 <中继 B> 中继.*200 MiB/);
  h.root.querySelector('button[data-action="toggle-transport-panel"]').dispatch('click');
  const strip = h.root.querySelector('.page-strip');
  for (const title of ['AWDL 点对点', '局域网 · 192.168.1.20:47890', '经 <中继 B> 中继', '公网中继（小文件）']) {
    assert.ok(strip.textContent.includes(title), title);
  }
  assert.equal(strip.querySelector('button[data-id="device_relay|dev-offline"]'), null);
  Object.assign(peer, { transport_kind: 'relay', address: 'relay', paths: [] });
  h.emit('dropcat-state-changed', {});
  await flush();
  assert.match(top().textContent, /公网中继/);
  assert.match(footer().textContent, /当前通过公网中继/);
  assert.doesNotMatch(top().textContent, /经 <中继 B> 中继/);
  h.app.close();
});

test('relay pairing candidates render with local prefix and invoke connect_pairing_via_relay', async () => {
  const h = createHarness();
  h.state.settings.relay_enabled = true;
  h.state.snapshot.relay_status = {
    state: 'connected',
    state_label: '已连接',
    enabled: true,
    online: true,
    used_bytes_today: 0,
    daily_budget_bytes: 512 * 1024 * 1024,
    matched_peers: 0,
    last_error: null,
    server_version: 2,
    pairing_available: true,
  };
  h.state.snapshot.relay_pairing_available = true;
  h.state.snapshot.relay_pairing_peers = ['2222222222222222', '3333333333333333'];
  await h.app.ready;
  await flush();

  h.root.querySelector('button[data-action="discovery"]').dispatch('click');
  await flush();
  // 未开启配对模式时不展示中继配对候选。
  assert.doesNotMatch(h.root.querySelector('.page-scroll').innerHTML, /同一公网中继上的配对模式设备/);

  h.root.querySelector('button[data-action="enter-mode"]').dispatch('click');
  await flush();
  const html = h.root.querySelector('.page-scroll').innerHTML;
  assert.match(html, /同一公网中继上的配对模式设备（未认证）/);
  assert.match(html, /本机前缀 a1b2c3d4…/);
  assert.match(html, /22222222…/);
  assert.match(html, /33333333…/);
  assert.match(html, /经公网中继发起配对/);

  h.root.querySelector('button[data-action="relay-peer"][data-id="2222222222222222"]').dispatch('click');
  await flush();
  assert.ok(
    h.calls.some((c) => c.cmd === 'connect_pairing_via_relay' && c.args.didPrefix === '2222222222222222'),
    'clicking a relay peer should invoke connect_pairing_via_relay'
  );

  // 退出配对模式后中继配对候选从界面清空。
  h.root.querySelector('button[data-action="exit-mode"]').dispatch('click');
  await flush();
  assert.doesNotMatch(h.root.querySelector('.page-scroll').innerHTML, /同一公网中继上的配对模式设备/);
  h.win.triggerBeforeUnload();
});

test('relay pairing shows broadcast display name instead of did prefix', async () => {
  const h = createHarness();
  h.state.settings.relay_enabled = true;
  h.state.snapshot.relay_status = {
    state: 'connected', state_label: '已连接', enabled: true, online: true,
    used_bytes_today: 0, daily_budget_bytes: 0, matched_peers: 0,
    last_error: null, server_version: 2, pairing_available: true,
  };
  h.state.snapshot.relay_pairing_available = true;
  h.state.snapshot.relay_pairing_peers = [
    { did_prefix: '2222222222222222', display_name: '客厅 Windows' },
  ];
  await h.app.ready;
  await flush();
  h.root.querySelector('button[data-action="discovery"]').dispatch('click');
  await flush();
  h.root.querySelector('button[data-action="enter-mode"]').dispatch('click');
  await flush();
  const html = h.root.querySelector('.page-scroll').innerHTML;
  assert.match(html, /客厅 Windows/);
  assert.ok(html.indexOf('客厅 Windows') < html.indexOf('22222222…') || !html.includes('22222222…'));
  h.root.querySelector('button[data-action="relay-peer"][data-id="2222222222222222"]').dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'connect_pairing_via_relay' && c.args.didPrefix === '2222222222222222'));
  h.win.triggerBeforeUnload();
});

test('lan candidates already shown via relay pairing are hidden', async () => {
  const h = createHarness();
  h.state.settings.relay_enabled = true;
  h.state.snapshot.relay_status = {
    state: 'connected', state_label: '已连接', enabled: true, online: true,
    used_bytes_today: 0, daily_budget_bytes: 0, matched_peers: 0,
    last_error: null, server_version: 2, pairing_available: true,
  };
  h.state.snapshot.relay_pairing_available = true;
  h.state.snapshot.relay_pairing_peers = [
    { did_prefix: 'a1b2c3d4e5f60718', display_name: 'DESKTOP-K02CA1T' },
  ];
  h.state.candidates = [
    { id: 'cand-dup', display_name: 'DESKTOP-K02CA1T', interface_description: '局域网 mDNS', address: '172.18.1.5', port: 47890, source: 'mDNS/DNS-SD', device_id_prefix: 'a1b2c3d4e5f60718' },
    { id: 'cand-other', display_name: 'OtherPC', interface_description: '局域网 mDNS', address: '172.18.1.6', port: 47890, source: 'mDNS/DNS-SD', device_id_prefix: 'ffffffffffffffff' },
  ];
  await h.app.ready;
  await flush();
  h.root.querySelector('button[data-action="discovery"]').dispatch('click');
  await flush();
  h.root.querySelector('button[data-action="enter-mode"]').dispatch('click');
  await flush();
  const html = h.root.querySelector('.page-scroll').innerHTML;
  assert.doesNotMatch(html, /data-id="cand-dup"/);
  assert.match(html, /data-id="cand-other"/);
  h.win.triggerBeforeUnload();
});

test('relay pairing hint explains when relay is disabled', async () => {
  const h = createHarness();
  await h.app.ready;
  await flush();
  h.root.querySelector('button[data-action="discovery"]').dispatch('click');
  await flush();
  h.root.querySelector('button[data-action="enter-mode"]').dispatch('click');
  await flush();
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /中继未启用：请在「设置 → 中继发现」开启/);
  h.win.triggerBeforeUnload();
});

test('relay settings, connection test, relay badge and 200MB error message work', async () => {
  const h = createHarness({
    handlers: {
      test_relay_connection: () => ({ ok: true, code: 'ok', message: '连接成功，TLS 证书有效' }),
      send_files: () => { throw '文件超过中继小文件上限（200 MB），请改用直连、AWDL 或有线后再试。'; },
    },
  });
  h.state.snapshot.relay_status = {
    state: 'connected',
    state_label: '已连接',
    enabled: true,
    online: true,
    used_bytes_today: 1024 * 1024,
    daily_budget_bytes: 512 * 1024 * 1024,
    matched_peers: 1,
    last_error: null,
  };
  h.state.snapshot.relay_candidates = [{
    device_id: 'dev-offline',
    did_prefix: '2222222222222222',
    kind: 'lan',
    address: '10.0.0.8:47890',
  }];
  h.state.snapshot.online_devices = [{
    device_id: 'dev-online',
    display_name: 'MacBook',
    address: '127.0.0.1:50001',
    transport_kind: 'relay',
    manual_override: false,
    has_active_file_transfer: false,
    paths: [{ transport_kind: 'relay', address: 'relay', verified: true, rtt_ms: null, is_active: true }],
  }];
  await h.app.ready;
  await flush();

  const homeHtml = h.root.querySelector('.sidebar-pane').innerHTML;
  assert.match(homeHtml, /联通方式：公网中继（小文件）/);
  assert.match(homeHtml, /中继发现 1 个候选地址/);

  // Navigate to chat and verify relay small-file banner + 200 MB error notice
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  assert.match(h.root.querySelector('.page-footer').innerHTML, /当前通过公网中继（仅支持单文件小于 200 MiB/);
  h.emit('dropcat-file-drop', { paths: ['C:\\temp\\big.bin'] });
  await flush();
  assert.match(h.root.querySelector('.page-notice').innerHTML, /超过中继小文件上限（200 MB），请改用直连、AWDL 或有线/);

  // Navigate to settings directly from top bar
  h.root.querySelector('button[data-action="settings"]').dispatch('click');
  await flush();
  h.root.querySelector('button[data-action="edit-relay"]').dispatch('click');
  await flush();
  const urlInput = h.root.querySelector('#relay-url');
  urlInput.value = 'wss://relay.chaocc.cn:19443/ws';
  urlInput.dispatch('input');
  h.root.querySelector('form[data-form="relay-url"]').dispatch('submit');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'save_settings' && c.args.settings.relay_url === 'wss://relay.chaocc.cn:19443/ws'));

  // 设置页不应再出现任何访问令牌输入
  assert.equal(h.root.querySelector('#relay-token'), null);
  assert.doesNotMatch(h.root.querySelector('.page-scroll').innerHTML, /访问令牌/);

  h.root.querySelector('button[data-action="test-relay"]').dispatch('click');
  await flush();
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /连接成功，TLS 证书有效/);

  h.win.triggerBeforeUnload();
});

test('transport switch shows in-progress, success and failure notices with refreshed path state', async () => {
  let switchShouldFail = false;
  const h = createHarness({
    handlers: {
      switch_peer_transport(args) {
        if (switchShouldFail) {
          throw '目标网口无法连接（对端可能离线或该地址已失效）';
        }
        h.state.snapshot.online_devices[0].transport_kind = args.transportKind;
        h.state.snapshot.online_devices[0].manual_override = true;
        h.state.snapshot.online_devices[0].paths = h.state.snapshot.online_devices[0].paths.map((p) => ({
          ...p,
          is_active: p.transport_kind === args.transportKind && p.address === args.ipPort,
        }));
        return true;
      },
    },
  });
  h.state.snapshot.online_devices = [{
    device_id: 'dev-online',
    display_name: 'MacBook',
    address: '192.168.1.20:47890',
    transport_kind: 'lan',
    manual_override: false,
    has_active_file_transfer: false,
    paths: [
      { transport_kind: 'lan', address: '192.168.1.20:47890', verified: true, rtt_ms: 2, is_active: true },
      { transport_kind: 'lan', address: '10.0.0.5:47890', verified: false, rtt_ms: null, is_active: false },
      { transport_kind: 'relay', address: 'relay', verified: true, rtt_ms: null, is_active: false },
    ],
  }];
  await h.app.ready;
  await flush();

  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  h.root.querySelector('button[data-action="toggle-transport-panel"]').dispatch('click');
  await flush();

  // Cached unverified LAN path shows 缓存网口 and no switch button; Relay shows 已验证可达 + 切换
  const stripHtml = h.root.querySelector('.page-strip').innerHTML;
  assert.match(stripHtml, /缓存网口/);
  assert.match(stripHtml, /中继（小文件）/);
  const switchBtns = h.root.querySelectorAll('button[data-action="request-switch-transport"]');
  assert.equal(switchBtns.length, 1);
  assert.equal(switchBtns[0].dataset.id, 'relay|relay');

  // Switch to relay succeeds and shows success notice
  switchBtns[0].dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'switch_peer_transport' && c.args.transportKind === 'relay' && c.args.ipPort === 'relay'));
  assert.match(h.root.querySelector('.page-notice').innerHTML, /已切换至「公网中继（小文件）」/);
  assert.match(h.root.querySelector('.top-bar').innerHTML, /中继（小文件·手动）/);

  // Failure path shows explicit error notice
  switchShouldFail = true;
  h.root.querySelector('button[data-action="toggle-transport-panel"]').dispatch('click');
  await flush();
  h.root.querySelector('button[data-action="request-switch-transport"][data-id="lan|192.168.1.20:47890"]').dispatch('click');
  await flush();
  assert.match(h.root.querySelector('.page-notice').innerHTML, /目标网口无法连接/);

  h.win.triggerBeforeUnload();
});

test('right-click on a text bubble opens a custom select-all/copy menu', async () => {
  const h = createHarness();
  await h.app.ready;
  await flush();
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  const bubble = h.root.querySelector('.msg-bubble');
  const evt = bubble.dispatch('contextmenu', { clientX: 80, clientY: 120 });
  assert.equal(evt.defaultPrevented, true);
  const menu = h.root.ownerDocument.body.querySelector('.context-menu');
  assert.ok(menu, 'custom context menu should be rendered');
  const items = menu.querySelectorAll('.context-menu-item');
  assert.deepEqual(items.map((item) => item.textContent), ['全选', '复制']);

  items[1].dispatch('click');
  await flush();
  assert.equal(h.win.clipboardWrites.at(-1), 'Hello <b>XSS</b>');
  assert.equal(h.root.ownerDocument.body.querySelector('.context-menu'), null);

  // 非消息气泡区域仍然不显示任何菜单。
  const blankEvt = h.root.dispatch('contextmenu', { clientX: 10, clientY: 10 });
  assert.equal(blankEvt.defaultPrevented, true);
  assert.equal(h.root.ownerDocument.body.querySelector('.context-menu'), null);
  h.win.triggerBeforeUnload();
});

test('bubble menus stay inside the window and anchor on the button rather than its icon', async (t) => {
  const h = createHarness();
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  const doc = h.root.ownerDocument;
  const menu = () => doc.body.querySelector('.context-menu');
  const control = h.root.querySelector('button[data-kind="file"][data-id="f2"]');
  control.getBoundingClientRect = () => ({ left: 410, right: 432, top: 650, bottom: 672 });
  const glyph = control.querySelector('svg');
  glyph.getBoundingClientRect = () => ({ left: 417, right: 425, top: 657, bottom: 665 });
  glyph.dispatch('click');
  assert.equal(menu().style.left, '272px');
  assert.ok(parseFloat(menu().style.top) + menu().getBoundingClientRect().height <= h.win.innerHeight - 8);
  h.win.resize(340, 420);
  assert.equal(menu().style.left, '200px');
  assert.ok(parseFloat(menu().style.top) + menu().getBoundingClientRect().height <= h.win.innerHeight - 8);
  menu().querySelector('.context-menu-item').dispatch('click');
  await flush();
  assert.equal(h.calls.filter((call) => call.cmd === 'open_in_explorer').length, 1);

  h.root.querySelector('.msg-bubble').dispatch('contextmenu', { clientX: 438, clientY: 678 });
  const bounds = menu().getBoundingClientRect();
  assert.ok(parseFloat(menu().style.left) + bounds.width <= h.win.innerWidth - 8);
  assert.ok(parseFloat(menu().style.top) + bounds.height <= h.win.innerHeight - 8);
  menu().querySelector('.context-menu-item').dispatch('keydown', { key: 'Escape' });
  assert.equal(menu(), null);
});

test('chat updates the file speed from snapshots and stops sampling when leaving', async (t) => {
  const h = createHarness();
  t.after(() => h.win.triggerBeforeUnload());
  const incoming = h.state.files['dev-online'][0];
  await h.app.ready;
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  assert.equal(h.root.querySelector('.file-rate'), null);
  assert.equal(h.win.activeTimerCount, 1);

  h.win.advanceTime(500);
  incoming.transferred_bytes = 1524;
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(h.root.querySelector('.file-rate')?.textContent, '1 KB/s');

  const callsBeforeStall = h.calls.length;
  h.win.advanceTime(2000);
  h.win.tickTimers();
  assert.equal(h.root.querySelector('.file-rate')?.textContent, '0 B/s');
  assert.equal(h.calls.length, callsBeforeStall, 'rate expiry does not fetch extra snapshots');

  incoming.status = 'completed';
  incoming.transferred_bytes = incoming.total_bytes;
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(h.root.querySelector('.file-rate'), null);
  assert.equal(h.win.activeTimerCount, 0);

  incoming.status = 'transferring';
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(h.win.activeTimerCount, 1);
  h.root.querySelector('button[data-action="settings"]').dispatch('click');
  assert.equal(h.win.activeTimerCount, 0);
});

test('completed outgoing files show a disabled recall action instead of a bubble hint', async (t) => {
  const h = createHarness({ handlers: { recall_file: () => true } });
  t.after(() => h.win.triggerBeforeUnload());
  const [incoming, outgoing] = h.state.files['dev-online'];
  Object.assign(outgoing, { kind: 'file', status: 'transferring' });
  const image = { ...outgoing, file_id: 'image', kind: 'image', status: 'completed', created_at_ms: 5000 };
  h.state.files['dev-online'].push(image);
  await h.app.ready;
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();

  const menu = () => h.root.ownerDocument.body.querySelector('.context-menu');
  const menuItem = (title) => menu().querySelectorAll('.context-menu-item').find((item) => item.textContent === title);
  const openMenu = (id) => h.root.querySelector(`button[data-kind="file"][data-id="${id}"]`).dispatch('click');
  openMenu(outgoing.file_id);
  const cancel = menuItem('取消发送');
  assert.equal(cancel.disabled, false);

  outgoing.status = 'completed';
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(menu(), null, 'completion closes the stale cancel menu');
  cancel.dispatch('click');
  assert.ok(!h.calls.some(({ cmd }) => cmd === 'recall_file'));
  assert.doesNotMatch(h.root.querySelector('.page-scroll').innerHTML, /已接收，无法撤回|file-hint/);

  openMenu(outgoing.file_id);
  const disabledRecall = menuItem('撤回');
  assert.equal(disabledRecall.disabled, true);
  disabledRecall.dispatch('click');
  assert.ok(!h.calls.some(({ cmd }) => cmd === 'recall_file'));
  assert.equal(menuItem('打开目录').disabled, false);

  openMenu(incoming.file_id);
  assert.equal(menuItem('撤回'), undefined);
  openMenu(image.file_id);
  const imageRecall = menuItem('撤回');
  assert.equal(imageRecall.disabled, false);
  imageRecall.dispatch('click');
  await flush();
  assert.deepEqual(h.calls.filter(({ cmd }) => cmd === 'recall_file').map(({ args }) => args.fileId), [image.file_id]);
});

test('text message menu stays clickable across a timeline redraw and dismisses when the message disappears', async (t) => {
  const h = createHarness();
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  const doc = h.root.ownerDocument;
  const menu = () => doc.body.querySelector('.context-menu');
  const more = () => h.root.querySelectorAll('button[data-kind="message"]')
    .find((button) => button.dataset.id === JSON.stringify(['self', 'm2']));
  more().dispatch('click');
  const opened = menu();
  const copy = opened.querySelector('.context-menu-item');
  copy.dispatch('pointerdown');
  h.state.messages['dev-online'][1].status = 'acknowledged';
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(menu(), opened);
  assert.equal(menu().querySelector('.context-menu-item'), copy);
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /已送达/);
  copy.dispatch('click');
  assert.equal(h.win.clipboardWrites.at(-1), 'Reply');
  assert.equal(menu(), null);

  const pressed = more();
  pressed.dispatch('pointerdown', { button: 0, pointerId: 1 });
  h.state.messages['dev-online'][1].status = 'failed';
  h.emit('dropcat-state-changed');
  await flush();
  assert.notEqual(more(), pressed);
  assert.equal(h.root.contains(pressed), false);
  more().dispatch('pointerup', { button: 0, pointerId: 1 });
  assert.ok(menu());
  h.root.dispatch('pointerdown', { button: 0, pointerId: 1 });
  assert.equal(menu(), null);

  // Pending messages show a spinner in the menu slot and hide the more menu.
  h.state.messages['dev-online'][1].status = 'pending';
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(more(), undefined);
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /bubble-loading/);

  h.state.messages['dev-online'][1].status = 'acknowledged';
  h.emit('dropcat-state-changed');
  await flush();
  more().dispatch('click');
  h.state.messages['dev-online'][1].recalled_at_ms = 9000;
  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(menu(), null);
});

test('Markdown bubbles escape inert content, wrap long code, and copy source separately', async (t) => {
  const h = createHarness({ handlers: { open_chat_url: () => true } });
  t.after(() => h.win.triggerBeforeUnload());
  const raw = '**bold** <b>literal</b> ![picture](https://example.org/image.png)';
  const longCode = 'x'.repeat(400);
  const text = (value) => ({ kind: 'text', text: value });
  const nodes = [{ kind: 'paragraph', children: [
    { kind: 'strong', children: [text('bold')] }, text(' <b>literal</b> '),
    { kind: 'group', children: [text('picture')] },
    { kind: 'link', url: 'file:///tmp/a', children: [text(' blocked ')] },
    { kind: 'link', url: 'https://example.org/path', children: [text('browser')] },
  ] }, { kind: 'code_block', children: [text(longCode)] }];
  const message = { sender_id: 'dev-online', message_id: 'md', direction: 'incoming', status: 'received', text: raw, format: 'markdown', markdown: nodes, created_at_ms: 8000 };
  h.state.messages['dev-online'].push(message, { ...message, message_id: 'plain', text: '**plain**', format: 'plain', created_at_ms: 8001 },
    { ...message, message_id: 'fallback', text: '**fallback**', markdown: null, created_at_ms: 8002 });
  await h.app.ready;
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  const html = h.root.querySelector('.page-scroll').innerHTML;
  assert.match(html, /<strong>bold<\/strong>/);
  assert.match(html, /&lt;b&gt;literal&lt;\/b&gt;/);
  assert.match(html, /<pre><code>x{400}<\/code><\/pre>/);
  assert.match(html, />\*\*plain\*\*<\/div>/);
  assert.match(html, />\*\*fallback\*\*<\/div>/);
  assert.doesNotMatch(html, /image\.png|file:\/\/|<img[^>]*example\.org|href="https:\/\/example\.org/);
  assert.ok(!h.calls.some(({ cmd }) => cmd === 'open_chat_url'));
  const link = h.root.querySelector('button[data-action="open-chat-link"]');
  link.dispatch('click');
  await flush();
  assert.deepEqual(h.calls.filter(({ cmd }) => cmd === 'open_chat_url').map(({ args }) => args.url), ['https://example.org/path']);

  const bubble = h.root.querySelector('.markdown-bubble');
  const bold = bubble.querySelector('strong');
  h.win.getSelection = () => ({ rangeCount: 1, isCollapsed: false, anchorNode: bold, focusNode: bold, toString: () => 'bold' });
  const menuItem = (name) => h.root.ownerDocument.body.querySelectorAll('.context-menu-item').find((item) => item.textContent === name);
  bubble.dispatch('contextmenu');
  menuItem('复制').dispatch('click');
  await flush();
  assert.equal(h.win.clipboardWrites.at(-1), 'bold');
  bubble.dispatch('contextmenu');
  menuItem('复制 Markdown 源文').dispatch('click');
  await flush();
  assert.equal(h.win.clipboardWrites.at(-1), raw);
  const css = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8');
  assert.match(css, /(?:^|\n)\.msg-bubble\s*\{[^}]*background:\s*#eef1f5;/);
  assert.match(css, /(?:^|\n)\.msg-bubble\s*\{[^}]*font-family:\s*"Microsoft YaHei"/);
  assert.match(css, /\.timeline-row\.outgoing \.msg-bubble\s*\{[^}]*background:\s*#dbe7df;/);
  assert.match(css, /\.markdown-bubble\s*\{[^}]*font-synthesis:\s*weight style;/);
  assert.match(css, /\.markdown-bubble code\s*\{[^}]*font-family:\s*inherit;[^}]*padding:\s*0\.12em 0\.42em;[^}]*border-radius:\s*5px;/);
  assert.match(css, /\.markdown-bubble pre\s*\{[^}]*padding:\s*0\.55em 0\.75em;[^}]*border-radius:\s*6px;/);
  assert.match(css, /\.markdown-bubble pre code\s*\{[^}]*white-space:\s*pre-wrap;[^}]*overflow-wrap:\s*anywhere;/);
  assert.match(css, /\.markdown-table-wrap\s*\{[^}]*overflow-x:\s*auto;/);
  assert.match(css, /\.markdown-bubble table\s*\{[^}]*border-collapse:\s*collapse;/);
});

test('Markdown tables render thead, tbody, alignments, and inline cells in direct and group chats', async (t) => {
  const text = (value) => ({ kind: 'text', text: value });
  const cell = (...children) => ({ kind: 'table_cell', children });
  const table = {
    kind: 'table',
    alignments: ['left', 'center', 'right', 'none'],
    children: [
      { kind: 'table_head', children: [cell(text('名称')), cell(text('状态')), cell(text('大小')), cell(text('备注'))] },
      { kind: 'table_row', children: [
        cell({ kind: 'strong', children: [text('doc')] }),
        cell({ kind: 'code', text: 'ok' }),
        cell(text('12 KB')),
        cell({ kind: 'link', url: 'https://example.org/doc', children: [text('web')] }),
      ] },
      { kind: 'table_row', children: [cell(text('short'))] },
    ],
  };
  const h = createHarness({
    handlers: {
      group_request: ({ request }) => request.action === 'list'
        ? { groups: [{ id: 'grp-table', name: '表格群' }], candidates: [] }
        : {
            id: 'grp-table',
            name: '表格群',
            status: 'active',
            local_id: 'self',
            owner_id: 'self',
            members: [{ id: 'self', name: 'Me' }, { id: 'dev-online', name: 'Peer' }],
            events: [{
              id: 'ge-md-table',
              kind: 'markdown',
              sender_id: 'dev-online',
              created_at: 8200,
              payload: { text: '| 名称 | 状态 |\n| --- | --- |\n| doc | ok |' },
              markdown: [table],
            }],
          },
    },
  });
  t.after(() => h.win.triggerBeforeUnload());
  h.state.messages['dev-online'].push({
    sender_id: 'dev-online',
    message_id: 'md-table',
    direction: 'incoming',
    status: 'received',
    text: '| 名称 | 状态 | 大小 | 备注 |\n| :--- | :---: | ---: | --- |\n| **doc** | `ok` | 12 KB | [web](https://example.org/doc) |',
    format: 'markdown',
    markdown: [table],
    created_at_ms: 8100,
  });
  await h.app.ready;
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  const tableWrap = h.root.querySelector('.markdown-bubble')?.querySelector('.markdown-table-wrap');
  assert.ok(tableWrap);
  const html = tableWrap.innerHTML;
  assert.match(html, /<thead><tr><th class="md-align-left">名称<\/th><th class="md-align-center">状态<\/th><th class="md-align-right">大小<\/th><th>备注<\/th><\/tr><\/thead>/);
  assert.match(html, /<tbody><tr><td class="md-align-left"><strong>doc<\/strong><\/td><td class="md-align-center"><code>ok<\/code><\/td><td class="md-align-right">12 KB<\/td><td><button[^>]*data-url="https:\/\/example\.org\/doc"[^>]*>web<\/button><\/td><\/tr><tr><td class="md-align-left">short<\/td><td class="md-align-center"><\/td><td class="md-align-right"><\/td><td><\/td><\/tr><\/tbody>/);

  h.root.querySelector('[data-group-row="grp-table"]').dispatch('click');
  await flush();
  const groupWrap = h.root.querySelector('[data-group-event="ge-md-table"]')?.querySelector('.markdown-table-wrap');
  assert.ok(groupWrap);
  assert.match(groupWrap.innerHTML, /<thead><tr><th class="md-align-left">名称<\/th>/);
});

test('Markdown strikethrough and task lists render del and disabled checkboxes', async (t) => {
  const h = createHarness();
  t.after(() => h.win.triggerBeforeUnload());
  const text = (value) => ({ kind: 'text', text: value });
  const nodes = [
    { kind: 'paragraph', children: [{ kind: 'strikethrough', children: [text('已废弃')] }] },
    {
      kind: 'list',
      start: null,
      children: [
        { kind: 'item', checked: true, children: [text('已完成')] },
        { kind: 'item', checked: false, children: [text('待处理')] },
        { kind: 'item', children: [text('普通项')] },
      ],
    },
  ];
  h.state.messages['dev-online'].push({
    sender_id: 'dev-online',
    message_id: 'md-gfm',
    direction: 'incoming',
    status: 'received',
    text: '~~已废弃~~\n\n- [x] 已完成\n- [ ] 待处理\n- 普通项',
    format: 'markdown',
    markdown: nodes,
    created_at_ms: 8150,
  });
  await h.app.ready;
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  const bubble = h.root.querySelector('.markdown-bubble');
  assert.ok(bubble);
  assert.match(bubble.innerHTML, /<p><del>已废弃<\/del><\/p>/);
  assert.match(bubble.innerHTML, /<li class="markdown-task-item"><input type="checkbox" class="markdown-task-box" disabled checked><div class="markdown-task-body">已完成<\/div><\/li>/);
  assert.match(bubble.innerHTML, /<li class="markdown-task-item"><input type="checkbox" class="markdown-task-box" disabled><div class="markdown-task-body">待处理<\/div><\/li>/);
  assert.match(bubble.innerHTML, /<li>普通项<\/li>/);
});

test('Markdown display mode toggles from both menus and stays local to one message', async (t) => {
  const h = createHarness();
  t.after(() => h.win.triggerBeforeUnload());
  const markdown = [{ kind: 'strong', children: [{ kind: 'text', text: '加粗' }] }];
  const shared = { message_id: 'same-id', text: '**加粗**', format: 'markdown', markdown, created_at_ms: 8000 };
  h.state.messages['dev-online'].push(
    { ...shared, sender_id: 'dev-online', direction: 'incoming', status: 'received' },
    { ...shared, sender_id: 'self', direction: 'outgoing', status: 'acknowledged', created_at_ms: 8001 },
    { ...shared, sender_id: 'dev-online', message_id: 'no-preview', markdown: null, created_at_ms: 8002 },
  );
  await h.app.ready;
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  const bubble = (sender, id = 'same-id') => h.root.querySelectorAll('.msg-bubble')
    .find((item) => item.dataset.messageKey === JSON.stringify([sender, id]));
  const menuItems = () => h.root.ownerDocument.body.querySelectorAll('.context-menu-item');
  const menuItem = (title) => menuItems().find((item) => item.textContent === title);

  assert.equal(bubble('dev-online').textContent, '加粗');
  bubble('dev-online').closest('.bubble-line').querySelector('.bubble-menu-btn').dispatch('click');
  menuItem('展示原文').dispatch('click');
  assert.equal(bubble('dev-online').textContent, '**加粗**');
  assert.equal(bubble('self').textContent, '加粗');

  h.emit('dropcat-state-changed');
  await flush();
  assert.equal(bubble('dev-online').textContent, '**加粗**');
  bubble('dev-online').dispatch('contextmenu');
  menuItem('展示预览').dispatch('click');
  assert.equal(bubble('dev-online').textContent, '加粗');
  bubble('dev-online', 'no-preview').dispatch('contextmenu');
  assert.deepEqual(menuItems().map((item) => item.textContent), ['全选', '复制', '复制 Markdown 源文']);
});

test('composer uses one input box, keeps send at bottom-right, and pastes files or text', async () => {
  let paths = ['C:\\Users\\Alice\\Paste\\note.txt'];
  const h = createHarness({
    handlers: {
      clipboard_file_paths: () => paths,
      send_files: () => 'req-paste',
    },
  });
  await h.app.ready;
  await flush();
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();

  assert.ok(h.root.querySelector('.chat-composer-box'));
  h.root.querySelector('button[data-action="pick-composer-files"]').dispatch('click');
  await flush();
  assert.ok(h.calls.some(({ cmd, args }) => cmd === 'send_files' && args.peerId === 'dev-online' && args.paths[0] === 'C:\\temp\\hello.txt'));
  const send = h.root.querySelector('#send-message-button');
  assert.equal(send.disabled, true);
  assert.equal(h.root.querySelector('.chat-format-btn').disabled, false);
  const css = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8');
  assert.match(css, /\.chat-format-btn,\s*\.chat-send-btn\s*\{[^}]*width:\s*26px;[^}]*height:\s*26px;[^}]*border-radius:\s*6px;/);
  assert.match(css, /\.chat-format-btn\[aria-pressed="true"\],\s*\.chat-send-btn:not\(:disabled\)\s*\{[^}]*background:\s*#2d6cdf;/);
  const disabledStyle = css.match(/\.chat-send-btn:disabled\s*\{([^}]*)\}/)?.[1] ?? '';
  assert.match(disabledStyle, /opacity:\s*1;/);
  assert.doesNotMatch(disabledStyle, /(?:color|background):/);

  const textarea = h.root.querySelector('#chat-text');
  textarea.dispatch('paste', { clipboardData: { getData: () => '' } });
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'clipboard_file_paths'));
  assert.ok(h.calls.some((c) => c.cmd === 'send_files' && c.args.paths[0] === 'C:\\Users\\Alice\\Paste\\note.txt'));

  paths = [];
  const textareaAfter = h.root.querySelector('#chat-text');
  textareaAfter.dispatch('paste', {
    clipboardData: { getData: (type) => (type === 'text' ? '粘贴文本' : '') },
  });
  await flush();
  assert.equal(textareaAfter.value, '粘贴文本');
  assert.equal(h.root.querySelector('#send-message-button').disabled, false);
  h.win.triggerBeforeUnload();
});

test('formatMessageTime omits date for today and includes YYYY-MM-DD for other days, and native clipboard image paste sends image', async () => {
  const now = new Date(2026, 11, 10, 14, 30, 0);
  const sameDay = new Date(2026, 11, 10, 9, 5, 7).getTime();
  const prevDay = new Date(2026, 11, 9, 23, 59, 59).getTime();
  assert.equal(formatMessageTime(sameDay, now), '09:05:07');
  assert.equal(formatMessageTime(prevDay, now), '2026-12-09 23:59:59');

  const h = createHarness({
    handlers: {
      clipboard_file_paths: () => [],
      clipboard_image_path: () => 'C:\\Users\\Alice\\AppData\\Local\\DropCat\\pasted\\clipboard-1.png',
      send_images: () => 'req-img',
    },
  });
  await h.app.ready;
  await flush();
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  const chatHtml = h.root.querySelector('.page-scroll').innerHTML;
  assert.ok(chatHtml.indexOf('timeline-time') < chatHtml.indexOf('msg-bubble'));

  const textarea = h.root.querySelector('#chat-text');
  textarea.dispatch('paste', { clipboardData: { getData: () => '' } });
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'clipboard_image_path'));
  assert.ok(h.calls.some((c) => c.cmd === 'send_images' && c.args.paths[0].endsWith('clipboard-1.png')));
  h.win.triggerBeforeUnload();
});

test('unpaired device session can be cleared via context menu and removed from the device list', async () => {
  const h = createHarness({ handlers: { clear_session: () => true } });
  h.state.devices[1].pairing_state = 'none';
  await h.app.ready;
  await flush();
  h.root.querySelector('[data-device="dev-offline"]').dispatch('contextmenu', { clientX: 60, clientY: 140 });
  const clearItem = h.doc.body.querySelector('button[data-menu-action="ask-clear-session"]');
  assert.ok(clearItem, 'unpaired device context menu should show 清理会话');
  assert.equal(clearItem.textContent, '清理会话');
  clearItem.dispatch('click');
  await flush();
  const confirm = h.root.querySelector('button[data-action="confirm-clear-session"][data-id="dev-offline"]');
  assert.ok(confirm, 'clear session confirmation should be rendered');
  confirm.dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'clear_session' && c.args.peerId === 'dev-offline'));
  h.win.triggerBeforeUnload();
});

test('desktop conversation divider clamps dragging and keyboard resize to half the window', async (t) => {
  let width = 960;
  let requested = 272;
  const h = createHarness({ getElementBounds: (node) => {
    if (node.className === 'workspace') return { width };
    if (node.className === 'sidebar-pane') return { width: Math.min(requested, width / 2) };
  } });
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  const workspace = h.root.querySelector('.workspace');
  const divider = h.root.querySelector('.conversation-divider');
  workspace.style.setProperty = (name, value) => {
    assert.equal(name, '--conversation-width');
    requested = parseFloat(value);
  };
  let captured;
  divider.setPointerCapture = (id) => { captured = id; };
  divider.hasPointerCapture = (id) => captured === id;
  divider.releasePointerCapture = () => { captured = undefined; };
  const pointer = (type, x, id = 1) => divider.dispatch(type, { button: 0, pointerId: id, clientX: x });
  const actual = () => Number(divider.getAttribute('aria-valuenow'));
  assert.equal(actual(), 272);
  pointer('pointerdown', 275);
  assert.equal(captured, 1);
  pointer('pointermove', 410, 2);
  assert.equal(actual(), 272);
  pointer('pointermove', 410);
  assert.equal(actual(), 407);
  pointer('pointermove', 800);
  assert.equal(actual(), 480);
  pointer('pointercancel', 800);
  assert.equal(captured, undefined);
  pointer('pointermove', 250);
  assert.equal(actual(), 480);

  width = 761;
  h.win.resize(width, 680);
  assert.equal(actual(), 380);
  divider.dispatch('keydown', { key: 'Home' });
  assert.equal(actual(), 200);
  divider.dispatch('keydown', { key: 'ArrowRight' });
  assert.equal(actual(), 216);
  pointer('pointerdown', 219);
  h.root.querySelector('[data-action="layout-compact"]').dispatch('click');
  assert.equal(divider.hidden, true);
  assert.equal(captured, undefined);
  divider.dispatch('keydown', { key: 'End' });
  h.root.querySelector('[data-action="layout-desktop"]').dispatch('click');
  assert.equal(divider.hidden, false);
  assert.equal(actual(), 216);
});

test('startup restores the saved mode and size, and each mode keeps its own dimensions', async (t) => {
  const storage = new Map([
    ['dropcat.ui.layoutMode', 'compact'],
    ['dropcat.ui.windowSize.compact', JSON.stringify({ width: 512, height: 600 })],
    ['dropcat.ui.windowSize.desktop', JSON.stringify({ width: 1180, height: 760 })],
  ]);
  const localStorage = { getItem: (key) => storage.get(key), setItem: (key, value) => storage.set(key, value) };
  const h = createHarness({ localStorage });
  t.after(() => h.win.triggerBeforeUnload());
  assert.equal(h.root.querySelector('.shell').dataset.layout, 'compact');
  await h.app.ready;
  const layoutCalls = () => h.calls.filter(({ cmd }) => cmd === 'set_window_layout_mode').map(({ args }) => args);
  assert.deepEqual(layoutCalls(), [{ mode: 'compact', width: 512, height: 600, initialize: true }]);
  h.win.resize(560, 620);
  await flush();
  h.root.querySelector('[data-action="layout-desktop"]').dispatch('click');
  await flush();
  assert.deepEqual(layoutCalls()[1], { mode: 'desktop', width: 1180, height: 760, initialize: false });
  h.win.resize(1200, 780);
  await flush();
  h.win.triggerBeforeUnload();
  assert.equal(storage.get('dropcat.ui.layoutMode'), 'desktop');
  const reopened = createHarness({ localStorage });
  t.after(() => reopened.win.triggerBeforeUnload());
  await reopened.app.ready;
  assert.equal(reopened.root.querySelector('.shell').dataset.layout, 'desktop');
  assert.deepEqual(reopened.calls.find(({ cmd }) => cmd === 'set_window_layout_mode')?.args,
    { mode: 'desktop', width: 1200, height: 780, initialize: true });
  reopened.root.querySelector('[data-action="layout-compact"]').dispatch('click');
  await flush();
  assert.deepEqual(reopened.calls.filter(({ cmd }) => cmd === 'set_window_layout_mode').at(-1)?.args,
    { mode: 'compact', width: 560, height: 620, initialize: false });
});

test('clear chat history uses an accessible icon and still needs confirmation', async (t) => {
  const h = createHarness();
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;
  h.root.querySelector('[data-device="dev-online"]').dispatch('click');
  await flush();
  const click = (action) => h.root.querySelector(`[data-action="${action}"]`).dispatch('click');
  const clear = h.root.querySelector('[data-action="ask-clear"]');
  assert.equal(clear.getAttribute('aria-label'), '清空记录');
  assert.ok(clear.querySelector('svg'));
  click('ask-clear');
  assert.equal(h.calls.some(({ cmd }) => cmd === 'clear_history'), false);
  click('cancel-clear');
  assert.equal(h.root.querySelector('[data-action="clear-history"]'), null);
  click('ask-clear');
  click('clear-history');
  await flush();
  assert.deepEqual(h.calls.filter(({ cmd }) => cmd === 'clear_history').map(({ args }) => args), [{ peerId: 'dev-online' }]);
});

test('desktop and compact layout modes switch from top bar, persist, and toggle sidebar/back button', async () => {
  const h = createHarness();
  await h.app.ready;
  await flush();

  // Default mode is desktop split view
  assert.equal(h.root.querySelector('.shell').dataset.layout, 'desktop');
  assert.match(h.root.querySelector('.sidebar-pane').innerHTML, /dev-online/);
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /选择一个会话开始聊天/);

  // Open a chat in desktop mode: chat header hides back button, sidebar remains populated
  h.root.querySelector('[data-device="dev-online"]').dispatch('click');
  await flush();
  assert.equal(h.root.querySelector('.top-bar').querySelector('button[data-action="devices"]'), null);
  assert.match(h.root.querySelector('.sidebar-pane').innerHTML, /device-card online selected/);

  // Switch to compact mode from top bar: chat stays open with back button, sidebar clears
  h.root.querySelector('button[data-action="layout-compact"]').dispatch('click');
  await flush();
  assert.equal(h.root.querySelector('.shell').dataset.layout, 'compact');
  assert.equal(h.root.querySelector('.sidebar-pane').innerHTML, '');
  assert.ok(h.root.querySelector('.top-bar').querySelector('button[data-action="devices"]'));
  assert.ok(h.calls.some((c) => c.cmd === 'set_window_layout_mode' && c.args.mode === 'compact'));

  // Navigate back to device list in compact mode: session list renders inside page-scroll
  h.root.querySelector('.top-bar').querySelector('button[data-action="devices"]').dispatch('click');
  await flush();
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /dev-online/);

  // Switch back to desktop mode
  h.root.querySelector('button[data-action="layout-desktop"]').dispatch('click');
  await flush();
  assert.equal(h.root.querySelector('.shell').dataset.layout, 'desktop');
  assert.ok(h.calls.some((c) => c.cmd === 'set_window_layout_mode' && c.args.mode === 'desktop'));

  // Listen port is not shown in the main top bar, and is displayed in Settings
  assert.doesNotMatch(h.root.querySelector('.window-topbar').innerHTML, /47890/);

  // Opening settings in desktop mode hides the session sidebar; technical device details start collapsed
  h.root.querySelector('button[data-action="settings"]').dispatch('click');
  await flush();
  assert.equal(h.root.querySelector('.sidebar-pane').innerHTML, '');
  assert.equal(h.root.querySelector('.sidebar-pane').dataset.collapsed, '1');
  const detailsToggle = h.root.querySelector('button[data-action="toggle-device-details"]');
  assert.ok(detailsToggle);
  assert.equal(detailsToggle.getAttribute('aria-expanded'), 'false');
  assert.match(detailsToggle.textContent, /监听端口 47890/);
  assert.doesNotMatch(h.root.querySelector('.page-scroll').innerHTML, /网络接口与 IP/);
  detailsToggle.dispatch('click');
  await flush();
  assert.equal(h.root.querySelector('button[data-action="toggle-device-details"]').getAttribute('aria-expanded'), 'true');
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /本机监听端口[\s\S]*47890/);
  assert.match(h.root.querySelector('.page-scroll').innerHTML, /网络接口与 IP/);
  h.root.querySelector('button[data-action="toggle-device-details"]').dispatch('click');
  await flush();
  assert.equal(h.root.querySelector('button[data-action="toggle-device-details"]').getAttribute('aria-expanded'), 'false');
  assert.doesNotMatch(h.root.querySelector('.page-scroll').innerHTML, /网络接口与 IP/);
  h.root.querySelector('button[data-action="settings"]').dispatch('click');
  await flush();
  assert.match(h.root.querySelector('.sidebar-pane').innerHTML, /dev-online/);
  assert.equal(h.root.querySelector('.sidebar-pane').dataset.collapsed, '0');

  // Opening pairing/discovery in desktop mode also hides the session sidebar
  h.root.querySelector('button[data-action="discovery"]').dispatch('click');
  await flush();
  assert.equal(h.root.querySelector('.sidebar-pane').innerHTML, '');
  assert.equal(h.root.querySelector('.sidebar-pane').dataset.collapsed, '1');
  h.root.querySelector('button[data-action="discovery"]').dispatch('click');
  await flush();
  assert.match(h.root.querySelector('.sidebar-pane').innerHTML, /dev-online/);
  assert.equal(h.root.querySelector('.sidebar-pane').dataset.collapsed, '0');

  h.win.triggerBeforeUnload();
});

test('sortDevices orders pinned items by latest message time then pinned time, and context menu supports pin & reconnect', async () => {
  const ordered = sortDevices([
    { id: 'n-hot', name: 'Hot', note: null, latest_timestamp_ms: 9000, pinned_at_ms: null },
    { id: 'p-old-msg', name: 'Alpha', note: null, latest_timestamp_ms: 1000, pinned_at_ms: 500 },
    { id: 'p-new-msg', name: 'Beta', note: null, latest_timestamp_ms: 2000, pinned_at_ms: 100 },
    { id: 'p-no-msg-old', name: 'Delta', note: null, latest_timestamp_ms: 0, pinned_at_ms: 300 },
    { id: 'p-no-msg-new', name: 'Gamma', note: null, latest_timestamp_ms: 0, pinned_at_ms: 800 },
    { id: 'n-cold', name: 'Cold', note: null, latest_timestamp_ms: 0, pinned_at_ms: null },
  ]);
  assert.deepEqual(
    ordered.map((d) => d.id),
    ['p-new-msg', 'p-old-msg', 'p-no-msg-new', 'p-no-msg-old', 'n-hot', 'n-cold'],
  );

  const h = createHarness();
  await h.app.ready;
  await flush();

  // Offline paired device context menu exposes 置顶会话, 修改备注, 重新连接, 解除配对
  h.root.querySelector('[data-device="dev-offline"]').dispatch('contextmenu', { clientX: 60, clientY: 140 });
  const menuActions = h.doc.body.querySelectorAll('.context-menu-item').map((el) => el.dataset.menuAction);
  assert.deepEqual(menuActions, ['toggle-pin', 'edit-note', 'reconnect', 'ask-unpair']);

  // Trigger pin via context menu
  h.doc.body.querySelector('button[data-menu-action="toggle-pin"]').dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'set_device_pinned' && c.args.deviceId === 'dev-offline' && c.args.pinned === true));
  const sidebarHtml = h.root.querySelector('.sidebar-pane').innerHTML;
  assert.ok(sidebarHtml.indexOf('dev-offline') < sidebarHtml.indexOf('dev-online'));
  assert.match(sidebarHtml, /session-group-divider/);

  // Reopen context menu on pinned offline device -> label is 取消置顶, reconnect works
  h.root.querySelector('[data-device="dev-offline"]').dispatch('contextmenu', { clientX: 60, clientY: 90 });
  assert.equal(h.doc.body.querySelector('button[data-menu-action="toggle-pin"]').textContent, '取消置顶');
  h.doc.body.querySelector('button[data-menu-action="reconnect"]').dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'connect_paired' && c.args.deviceId === 'dev-offline'));

  // Online device context menu omits 重新连接 and renders hover transport tooltip
  h.root.querySelector('[data-device="dev-online"]').dispatch('contextmenu', { clientX: 60, clientY: 140 });
  const onlineActions = h.doc.body.querySelectorAll('.context-menu-item').map((el) => el.dataset.menuAction);
  assert.deepEqual(onlineActions, ['toggle-pin', 'edit-note', 'ask-unpair']);
  assert.match(sidebarHtml, /session-transport-tooltip[\s\S]*联通方式：/);

  h.win.triggerBeforeUnload();
});

test('sticker bubble renders thumbnail placeholder and add action', () => {
  const message = {
    sender_id: 'peer', message_id: 'm-sticker', direction: 'incoming', text: '[表情]',
    status: 'received', created_at_ms: 1000, recalled_at_ms: null, read_at_ms: null,
    sticker: {
      hash: 'a'.repeat(64), mime: 'image/gif', byte_size: 1024, pack_kind: 'custom',
      pack_name: '测试包', title: '开心', asset_state: 'pending',
      thumb_path: '/tmp/thumb.png', original_path: null,
    },
  };
  const pending = renderStickerBubble(message, true, false);
  assert.match(pending, /data-sticker-path="\/tmp\/thumb.png"/);
  assert.match(pending, /正在接收原图/);
  assert.doesNotMatch(pending, /title="测试包 · 开心"/);
  assert.doesNotMatch(pending, /data-action="add-sticker"/);

  const missing = renderStickerBubble({
    ...message,
    sticker: { ...message.sticker, asset_state: 'missing', thumb_path: null },
  }, false, false);
  assert.match(missing, /原始文件未接收/);

  const ready = renderStickerBubble({
    ...message,
    sticker: { ...message.sticker, asset_state: 'available', original_path: '/tmp/orig.gif' },
  }, true, false);
  assert.match(ready, /data-sticker-path="\/tmp\/orig.gif"/);
  assert.doesNotMatch(ready, /data-action="add-sticker"/);
  assert.match(ready, /sticker-bubble custom"/);
});

test('sticker picker uses bottom tabs, thumbnails and folder import only', () => {
  const offline = renderStickerPanel({ stickerPickerOpen: false, stickerPacks: [], busy: new Set() });
  assert.equal(offline, '');
  const packs = [
    { id: 'builtin', name: '内置表情', builtin: true, entries: [
      { hash: 'a'.repeat(64), title: 'Smiling face', thumb_path: '/tmp/a.png' },
    ] },
    { id: 'pack-1', name: '我的包', builtin: false, cover_hash: 'b'.repeat(64), entries: [
      { hash: 'b'.repeat(64), title: '开心', thumb_path: '/tmp/b.png' },
    ] },
  ];
  const html = renderStickerPanel({
    stickerPickerOpen: true, stickerActiveTab: 'default', stickerRecent: ['a'.repeat(64)],
    busy: new Set(), stickerPacks: packs,
  });
  assert.match(html, /data-action="send-sticker" data-id="aaaa/);
  assert.match(html, /data-sticker-thumb-hash="aaaa/);
  assert.match(html, /data-action="select-sticker-tab" data-id="default"/);
  assert.match(html, /data-action="select-sticker-tab" data-id="favorites"/);
  assert.match(html, /data-action="select-sticker-tab" data-id="pack-1"/);
  assert.match(html, /data-action="import-sticker-folder"/);
  assert.doesNotMatch(html, /data-action="import-sticker-zip"/);
  assert.doesNotMatch(html, />关闭</);
  assert.match(html, /最近使用/);
  assert.match(html, /sticker-tabbar/);

  const packView = renderStickerPanel({
    stickerPickerOpen: true, stickerActiveTab: 'pack-1', busy: new Set(), stickerPacks: packs,
  });
  assert.match(packView, /data-action="send-sticker" data-id="bbbb/);
  assert.match(packView, /data-action="delete-sticker-pack" data-id="pack-1"/);

  const favorites = renderStickerPanel({
    stickerPickerOpen: true, stickerActiveTab: 'favorites', busy: new Set(), stickerPacks: packs,
  });
  assert.match(favorites, /暂无收藏表情/);
});

test('custom sticker display size caps at 100px, preserves ratio and center-crops extreme aspect', () => {
  assert.deepEqual(fitStickerDisplaySize(60, 60), { width: 60, height: 60 });
  assert.deepEqual(fitStickerDisplaySize(200, 100), { width: 100, height: 50 });
  assert.deepEqual(fitStickerDisplaySize(100, 200), { width: 50, height: 100 });
  assert.deepEqual(fitStickerDisplaySize(1000, 200), { width: 100, height: 50 });
  assert.deepEqual(fitStickerDisplaySize(200, 1000), { width: 50, height: 100 });
  assert.deepEqual(fitStickerDisplaySize(0, 0), { width: 32, height: 32 });
});

test('image viewer geometry helpers compute fit scale, rotation, zoom steps, anchored zoom, and pan clamp', () => {
  assert.deepEqual(orientedDimensions(2000, 1000, 0), { width: 2000, height: 1000 });
  assert.deepEqual(orientedDimensions(2000, 1000, 90), { width: 1000, height: 2000 });
  assert.deepEqual(orientedDimensions(2000, 1000, -90), { width: 1000, height: 2000 });

  assert.ok(Math.abs(computeFitScale(2000, 1000, 0, 1064, 664, 32) - 0.5) < 0.001);
  assert.ok(Math.abs(computeFitScale(2000, 1000, 90, 1064, 664, 32) - 0.3) < 0.001);
  // Small images stay at 100% rather than upscaling blurry.
  assert.equal(computeFitScale(200, 150, 0, 800, 600, 32), 1.0);

  assert.equal(stepZoom(1.0, true), 1.25);
  assert.equal(stepZoom(1.0, false), 0.75);
  assert.equal(stepZoom(8.0, true), 8.0);
  assert.equal(stepZoom(0.1, false), 0.1);

  assert.deepEqual(computeAnchoredPan({ x: 0, y: 0 }, 1.0, 2.0, 100, -50), { x: -100, y: 50 });
  assert.deepEqual(clampPan({ x: 120, y: -80 }, 300, 200, 0, 1.0, 800, 600), { x: 0, y: 0 });
  assert.deepEqual(clampPan({ x: 500, y: -500 }, 1000, 800, 0, 1.0, 600, 400), { x: 200, y: -200 });
});

test('collectViewableImages filters non-image, recalled, failed, and incomplete incoming files', () => {
  const items = collectViewableImages([
    { file_id: 'late', kind: 'image', direction: 'incoming', status: 'completed', name: 'late.png', local_path: 'C:\\late.png', total_bytes: 200, created_at_ms: 3000 },
    { file_id: 'doc', kind: 'file', direction: 'incoming', status: 'completed', name: 'a.pdf', local_path: 'C:\\a.pdf', total_bytes: 100, created_at_ms: 1500 },
    { file_id: 'recalled', kind: 'image', direction: 'outgoing', status: 'completed', name: 'r.png', local_path: 'C:\\r.png', total_bytes: 100, created_at_ms: 1200, recalled_at_ms: 2000 },
    { file_id: 'failed', kind: 'image', direction: 'outgoing', status: 'failed', name: 'f.png', local_path: 'C:\\f.png', total_bytes: 100, created_at_ms: 1100 },
    { file_id: 'inc-pending', kind: 'image', direction: 'incoming', status: 'transferring', name: 'p.png', local_path: 'C:\\p.png', total_bytes: 100, created_at_ms: 1300 },
    { file_id: 'out-sending', kind: 'image', direction: 'outgoing', status: 'transferring', name: 's.png', local_path: 'C:\\s.png', total_bytes: 100, created_at_ms: 2000 },
    { file_id: 'first', kind: 'image', direction: 'incoming', status: 'completed', name: 'first.png', local_path: 'C:\\first.png', total_bytes: 100, created_at_ms: 1000 },
  ]);
  assert.deepEqual(items.map((item) => item.file_id), ['first', 'out-sending', 'late']);
});

test('clicking a chat image opens the built-in image viewer with conversation gallery instead of explorer', async (t) => {
  const h = createHarness({
    handlers: {
      image_thumbnail: () => 'data:image/png;base64,AA==',
    },
  });
  t.after(() => h.win.triggerBeforeUnload());
  h.state.files['dev-online'].push(
    {
      file_id: 'img-1', request_id: 'r-img-1', direction: 'incoming', kind: 'image',
      name: 'cat.png', total_bytes: 4096, transferred_bytes: 4096, status: 'completed',
      local_path: 'C:\\Users\\Alice\\Pictures\\cat.png', created_at_ms: 5000,
    },
    {
      file_id: 'img-2', request_id: 'r-img-2', direction: 'outgoing', kind: 'image',
      name: 'dog.jpg', total_bytes: 8192, transferred_bytes: 8192, status: 'completed',
      local_path: 'C:\\Users\\Alice\\Pictures\\dog.jpg', created_at_ms: 6000,
    },
  );
  await h.app.ready;
  h.root.querySelector('[data-device="dev-online"]').dispatch('click');
  await flush();

  const imgBtn = h.root.querySelector('button[data-action="open-image"][data-id="img-2"]');
  assert.ok(imgBtn, 'image bubble renders open-image button');
  imgBtn.dispatch('click');
  await flush();

  const openViewerCall = h.calls.find((c) => c.cmd === 'open_image_viewer');
  assert.ok(openViewerCall, 'clicking image invokes open_image_viewer');
  assert.equal(openViewerCall.args.initialFileId, 'img-2');
  assert.deepEqual(openViewerCall.args.items.map((i) => i.file_id), ['img-1', 'img-2']);
  assert.equal(h.calls.filter((c) => c.cmd === 'open_in_explorer').length, 0);

  // Image hover menu includes 查看图片 and 复制图片.
  h.root.querySelector('button[data-kind="file"][data-id="img-1"]').dispatch('click');
  const menu = h.root.ownerDocument.body.querySelector('.context-menu');
  const labels = menu.querySelectorAll('.context-menu-item').map((el) => el.textContent);
  assert.ok(labels.includes('查看图片'));
  assert.ok(labels.includes('复制图片'));
  assert.ok(labels.includes('打开目录'));
  menu.querySelectorAll('.context-menu-item').find((el) => el.textContent === '复制图片').dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'copy_image_to_clipboard' && c.args.path === 'C:\\Users\\Alice\\Pictures\\cat.png'));
});

test('mountImageViewer loads full-res images, navigates gallery, transforms, handles errors, and triggers native actions', async () => {
  const doc = new FakeNode('#document', null);
  doc.body = new FakeNode('body', doc);
  doc.appendChild(doc.body);
  const root = new FakeNode('div', doc);
  doc.body.appendChild(root);

  const winListeners = new Map();
  const win = {
    document: doc,
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, new Set());
      winListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) { winListeners.get(type)?.delete(fn); },
    setTimeout(fn) { return setImmediate(fn); },
    clearTimeout(id) { clearImmediate(id); },
  };

  const events = new Map();
  const calls = [];
  const session = {
    current_index: 1,
    items: [
      { file_id: 'img-1', file_name: 'first.png', local_path: 'C:\\pics\\first.png', total_bytes: 1200, created_at_ms: 1000 },
      { file_id: 'img-2', file_name: 'second.gif', local_path: 'C:\\pics\\second.gif', total_bytes: 4096, created_at_ms: 2000 },
      { file_id: 'img-3', file_name: 'missing.png', local_path: 'C:\\pics\\missing.png', total_bytes: 500, created_at_ms: 3000 },
    ],
  };

  const viewer = mountImageViewer(root, {
    window: win,
    listen: async (name, handler) => {
      events.set(name, handler);
      return () => { events.delete(name); };
    },
    invoke: async (cmd, args) => {
      calls.push({ cmd, args });
      if (cmd === 'get_image_viewer_session') return structuredClone(session);
      if (cmd === 'load_viewer_image') {
        if (args.path === 'C:\\pics\\missing.png') throw '图片文件不存在或已被移动。';
        if (args.path === 'C:\\pics\\second.gif') {
          return { data_url: 'data:image/gif;base64,R0lGOD==', width: 1600, height: 800, byte_size: 4096, format: 'GIF', file_name: 'second.gif' };
        }
        return { data_url: 'data:image/png;base64,iVBORw==', width: 400, height: 300, byte_size: 1200, format: 'PNG', file_name: 'first.png' };
      }
      if (cmd === 'image_thumbnail') return 'data:image/png;base64,thumb==';
      if (cmd === 'copy_image_to_clipboard' || cmd === 'save_image_as' || cmd === 'open_in_explorer' || cmd === 'close_image_viewer') return true;
      throw new Error(`Unexpected viewer command: ${cmd}`);
    },
  });

  await viewer.ready;
  await flush();

  assert.match(root.querySelector('.iv-topbar').innerHTML, /second\.gif/);
  assert.match(root.querySelector('.iv-topbar').innerHTML, /1600 × 800/);
  assert.match(root.querySelector('.iv-topbar').innerHTML, /2 \/ 3/);
  assert.match(root.querySelector('.iv-stage').innerHTML, /data:image\/gif;base64,R0lGOD==/);

  // Zoom in, rotate right, actual size.
  root.querySelector('button[data-action="actual"]').dispatch('click');
  assert.equal(viewer.state.zoom, 1.0);
  root.querySelector('button[data-action="zoom-in"]').dispatch('click');
  assert.equal(viewer.state.zoom, 1.25);
  root.querySelector('button[data-action="rotate-right"]').dispatch('click');
  assert.equal(viewer.state.rotation, 90);

  // Copy, Save As, and Open Folder invoke native commands.
  root.querySelector('button[data-action="copy"]').dispatch('click');
  root.querySelector('button[data-action="save"]').dispatch('click');
  root.querySelector('button[data-action="open-folder"]').dispatch('click');
  await flush();
  assert.ok(calls.some((c) => c.cmd === 'copy_image_to_clipboard' && c.args.path === 'C:\\pics\\second.gif'));
  assert.ok(calls.some((c) => c.cmd === 'save_image_as' && c.args.path === 'C:\\pics\\second.gif' && c.args.fileName === 'second.gif'));
  assert.ok(calls.some((c) => c.cmd === 'open_in_explorer' && c.args.path === 'C:\\pics\\second.gif'));

  // Navigate to previous image via ArrowLeft resets rotation and updates counter.
  doc.dispatch('keydown', { key: 'ArrowLeft' });
  await flush();
  assert.equal(viewer.state.currentIndex, 0);
  assert.equal(viewer.state.rotation, 0);
  assert.match(root.querySelector('.iv-topbar').innerHTML, /first\.png/);
  assert.match(root.querySelector('.iv-topbar').innerHTML, /1 \/ 3/);

  // Navigate to missing image via thumbnail click shows error state with open-folder fallback.
  root.querySelector('button[data-action="select-thumb"][data-index="2"]').dispatch('click');
  await flush();
  assert.match(root.querySelector('.iv-stage').innerHTML, /图片文件不存在或已被移动/);
  assert.ok(root.querySelector('.iv-stage').querySelector('button[data-action="open-folder"]'));

  // Escape closes the image viewer window.
  doc.dispatch('keydown', { key: 'Escape' });
  await flush();
  assert.ok(calls.some((c) => c.cmd === 'close_image_viewer'));

  viewer.close();
});

test('ipv6_direct transport renders badge, supports manual switch, and hides relay file cap banner', async () => {
  const h = createHarness({
    handlers: {
      switch_peer_transport(args) {
        h.state.snapshot.online_devices[0].transport_kind = args.transportKind;
        h.state.snapshot.online_devices[0].address = args.ipPort;
        h.state.snapshot.online_devices[0].manual_override = true;
        h.state.snapshot.online_devices[0].paths = h.state.snapshot.online_devices[0].paths.map((p) => ({
          ...p,
          is_active: p.transport_kind === args.transportKind && p.address === args.ipPort,
        }));
        return true;
      },
    },
  });
  h.state.snapshot.online_devices = [{
    device_id: 'dev-online',
    display_name: 'MacBook',
    address: 'relay',
    transport_kind: 'relay',
    manual_override: false,
    has_active_file_transfer: false,
    paths: [
      { transport_kind: 'ipv6_direct', address: '[240e:390::42]:47890', verified: true, rtt_ms: 19, is_active: false },
      { transport_kind: 'relay', address: 'relay', verified: true, rtt_ms: null, is_active: true },
    ],
  }];
  await h.app.ready;
  await flush();

  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  assert.ok(h.root.querySelector('.chat-relay-banner'), 'relay session shows 200 MiB banner');

  h.root.querySelector('button[data-action="toggle-transport-panel"]').dispatch('click');
  await flush();
  const stripHtml = h.root.querySelector('.page-strip').innerHTML;
  assert.match(stripHtml, /IPv6 直连 · \[240e:390::42\]:47890/);
  assert.match(stripHtml, /AWDL > 局域网 > IPv6 直连 > 设备中继 > 公网中继/);

  h.root.querySelector('button[data-action="request-switch-transport"][data-id="ipv6_direct|[240e:390::42]:47890"]').dispatch('click');
  await flush();
  assert.ok(h.calls.some((c) => c.cmd === 'switch_peer_transport' && c.args.transportKind === 'ipv6_direct' && c.args.ipPort === '[240e:390::42]:47890'));
  assert.match(h.root.querySelector('.top-bar').innerHTML, /IPv6 直连 · \[240e:390::42\]:47890（手动）/);
  assert.equal(h.root.querySelector('.chat-relay-banner'), null, 'ipv6_direct session hides relay 200 MiB banner');

  h.win.triggerBeforeUnload();
});

test('web mode: tab title, authoritative unread across reconnect without historical notification spam, and disconnect write lock', async () => {
  assert.equal(formatWebTabTitle(0), '抛猫');
  assert.equal(formatWebTabTitle(12), '(12) 抛猫');
  assert.equal(formatWebTabTitle(99), '(99) 抛猫');
  assert.equal(formatWebTabTitle(100), '(99+) 抛猫');

  const webNotifs = [];
  let webNotifEnabled = true;
  let reconnectCalls = 0;
  const host = {
    mode: 'web',
    connection: { state: 'connected', detail: '已连接本地抛猫服务' },
    capabilities: {
      mode: 'web',
      native_file_picker: false,
      open_in_explorer: false,
      pick_directory: false,
      launch_at_login: false,
      window_layout: false,
      native_updater: false,
      browser_upload: true,
      browser_notifications: true,
    },
    isBrowserNotificationsEnabled: () => webNotifEnabled,
    notificationPermission: () => 'granted',
    setBrowserNotificationsEnabled: async (enabled) => {
      webNotifEnabled = enabled;
      return { enabled, permission: 'granted' };
    },
    sendBrowserNotification: (item) => {
      webNotifs.push(item);
      return true;
    },
    reconnectNow: () => { reconnectCalls += 1; },
  };

  const h = createHarness({
    host,
    handlers: {
      devices_snapshot() {
        return h.state.devices.map((d) => ({ ...d }));
      },
      group_request(args) {
        if (args.request.action === 'list') {
          return {
            groups: [{ id: 'g-1', name: '项目组', unread: h.state.groupUnread ?? 1, latest_preview: 'hi', latest_timestamp_ms: 10 }],
            candidates: [],
          };
        }
        return {};
      },
    },
  });
  h.state.devices[0].incoming_count = 2;
  h.state.devices[0].unread_count = 2;
  h.state.groupUnread = 1;

  await h.app.ready;
  await flush();
  // Initial authoritative unread = 2 direct + 1 group = 3 -> "(3) 抛猫"
  assert.equal(h.doc.title, '(3) 抛猫');
  assert.equal(webNotifs.length, 0, 'initial load must not fire historical notifications');

  // Open chat & write a draft, then disconnect local service.
  h.root.querySelector('button[data-action="chat"][data-id="dev-online"]').dispatch('click');
  await flush();
  const textarea = h.root.querySelector('#chat-text');
  textarea.value = '保留中的草稿';
  textarea.dispatch('input');
  await flush();

  h.emit('dropcat-web-connection', { state: 'reconnecting', detail: '与本地服务断开', retryInSeconds: 2 });
  await flush();

  assert.ok(h.root.querySelector('.web-conn-banner'), 'shows local-service reconnecting banner');
  assert.equal(h.root.querySelector('#send-message-button').disabled, true, 'disables send while disconnected');
  assert.equal(h.root.querySelector('#chat-text').value, '保留中的草稿', 'preserves unsent draft across disconnect');
  assert.equal(h.doc.title, '(1) 抛猫', 'preserves last confirmed unread title during disconnect (1 group unread)');

  // Manual reconnect button delegates to host.reconnectNow().
  h.root.querySelector('button[data-action="web-reconnect"]').dispatch('click');
  assert.equal(reconnectCalls, 1);

  // While disconnected, desktop read old messages and 1 new direct message arrived (group read too).
  h.state.devices[0].incoming_count = 4;
  h.state.devices[0].unread_count = 0;
  h.state.devices[1].incoming_count = 1;
  h.state.devices[1].unread_count = 1;
  h.state.groupUnread = 0;

  h.emit('dropcat-web-connection', { state: 'connected', reconnected: true, detail: '已连接本地抛猫服务' });
  await flush();
  await flush();

  assert.equal(h.root.querySelector('.web-conn-banner'), null, 'banner clears on reconnect');
  assert.equal(h.doc.title, '(1) 抛猫', 'reconciles authoritative unread count from client on reconnect');
  assert.equal(webNotifs.length, 0, 'does not replay notifications for messages received during disconnect');

  // While connected, a new message on non-active peer triggers independent Web notification.
  h.state.devices[1].incoming_count = 2;
  h.state.devices[1].unread_count = 2;
  h.emit('dropcat-state-changed', { sequence: 99 });
  await flush();
  await flush();
  assert.equal(h.doc.title, '(2) 抛猫');
  assert.equal(webNotifs.length, 1, 'fires independent browser notification for live incoming message');

  // Settings in Web mode shows independent browser notification toggle & hides desktop-only controls.
  h.root.querySelector('button[data-action="settings"]').dispatch('click');
  await flush();
  const settingsHtml = h.root.querySelector('.page-scroll').innerHTML;
  assert.match(settingsHtml, /启用浏览器系统通知/);
  assert.doesNotMatch(settingsHtml, /data-setting="launch_at_login"/);
  assert.doesNotMatch(settingsHtml, /data-action="open-log"/);

  h.win.triggerBeforeUnload();
});

test('desktop settings copy browser link generates a fresh bootstrap key only on click', async (t) => {
  let issuedCount = 0;
  let webRunning = false;
  const copied = [];
  const h = createHarness({
    handlers: {
      get_web_status: () => ({
        enabled: webRunning,
        running: webRunning,
        port: 47891,
        tls_mode: 'off',
        url: webRunning ? 'http://127.0.0.1:47891' : null,
        active_connections: 0,
      }),
      create_web_bootstrap_url: () => {
        issuedCount += 1;
        return `http://127.0.0.1:47891/#bootstrap=key-${issuedCount}`;
      },
    },
  });
  h.win.navigator = { clipboard: { writeText: async (text) => { copied.push(text); } } };
  const heldTimeouts = new Map();
  let heldTimerId = 1;
  const origSetTimeout = h.win.setTimeout.bind(h.win);
  const origClearTimeout = h.win.clearTimeout.bind(h.win);
  h.win.setTimeout = (fn, ms) => {
    if (ms >= 1000) {
      const id = heldTimerId++;
      heldTimeouts.set(id, fn);
      return id;
    }
    return origSetTimeout(fn, ms);
  };
  h.win.clearTimeout = (id) => {
    if (heldTimeouts.delete(id)) return;
    origClearTimeout(id);
  };
  t.after(() => h.win.triggerBeforeUnload());
  await h.app.ready;

  // Stopped state: copy button disabled, no key generated
  h.root.querySelector('button[data-action="settings"]').dispatch('click');
  await flush();
  await flush();
  let copyBtn = h.root.querySelector('button[data-action="web-copy-link"]');
  assert.ok(copyBtn);
  assert.equal(copyBtn.disabled, true);
  assert.equal(issuedCount, 0);

  // Running state: opening settings still does not pre-generate a key
  webRunning = true;
  h.root.querySelector('button[data-action="settings"]').dispatch('click');
  await flush();
  h.root.querySelector('button[data-action="settings"]').dispatch('click');
  await flush();
  await flush();
  copyBtn = h.root.querySelector('button[data-action="web-copy-link"]');
  assert.equal(copyBtn.disabled, false);
  assert.equal(issuedCount, 0);

  // Clicking generates a fresh one-time key and writes it to clipboard
  copyBtn.dispatch('click');
  await flush();
  await flush();
  assert.equal(issuedCount, 1);
  assert.deepEqual(copied, ['http://127.0.0.1:47891/#bootstrap=key-1']);
  assert.match(h.root.querySelector('.toast-host').textContent, /已复制浏览器链接/);

  // Clicking again generates a new key
  h.root.querySelector('button[data-action="web-copy-link"]').dispatch('click');
  await flush();
  await flush();
  assert.equal(issuedCount, 2);
  assert.deepEqual(copied, [
    'http://127.0.0.1:47891/#bootstrap=key-1',
    'http://127.0.0.1:47891/#bootstrap=key-2',
  ]);
});

test('Web in-page image viewer supports initial selection, zoom/rotate/pan, clipboard copy, download, and close without overwriting tab title', async (t) => {
  const doc = new FakeNode('#document', null);
  doc.title = '(3) 抛猫';
  doc.body = new FakeNode('body', doc);
  doc.appendChild(doc.body);
  const downloads = [];
  let drawnCanvas = false;
  doc.createElement = (tag) => {
    const el = new FakeNode(tag, doc);
    if (tag === 'a') {
      el.click = () => { downloads.push({ href: el.href, download: el.download }); };
    }
    if (tag === 'canvas') {
      el.getContext = () => ({
        drawImage() { drawnCanvas = true; },
      });
      el.toBlob = (cb, mime) => cb(new Blob([new Uint8Array([137, 80, 78, 71])], { type: mime || 'image/png' }));
    }
    return el;
  };
  doc.getElementBounds = (node) => (node.className === 'iv-stage'
    ? { left: 0, top: 0, width: 900, height: 600 }
    : null);

  const createdUrls = [];
  const revokedUrls = [];
  const clipboardWrites = [];
  class FakeClipboardItem {
    constructor(data) { this.data = data; }
  }
  const winListeners = new Map();
  const win = {
    document: doc,
    location: { protocol: 'http:', host: '127.0.0.1:47891', pathname: '/', search: '', hash: '' },
    navigator: {
      clipboard: {
        write: async (items) => {
          for (const item of items) {
            const blob = await item.data['image/png'];
            clipboardWrites.push({ type: blob.type, size: blob.size });
          }
        },
      },
    },
    ClipboardItem: FakeClipboardItem,
    URL: {
      createObjectURL(blob) {
        const u = `blob:http://127.0.0.1:47891/${createdUrls.length + 1}-${blob.type}`;
        createdUrls.push(u);
        return u;
      },
      revokeObjectURL(u) { revokedUrls.push(u); },
    },
    createImageBitmap: async (blob) => ({
      width: blob.type === 'image/jpeg' ? 1600 : 800,
      height: blob.type === 'image/jpeg' ? 1200 : 600,
      close() {},
    }),
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, new Set());
      winListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) { winListeners.get(type)?.delete(fn); },
    setTimeout(fn, ms) {
      if (ms >= 1000) return 999;
      return setImmediate(fn);
    },
    clearTimeout(id) { if (id !== 999) clearImmediate(id); },
  };

  const host = createWebHost({
    window: win,
    fetch: async (url) => {
      if (url.includes('/media/file/img-2')) {
        return { ok: true, blob: async () => new Blob([new Uint8Array(2048)], { type: 'image/jpeg' }) };
      }
      return { ok: true, blob: async () => new Blob([new Uint8Array(1024)], { type: 'image/png' }) };
    },
  });
  t.after(() => host.close());

  const items = [
    { file_id: 'img-1', file_name: 'one.png', local_path: 'web-file:img-1', total_bytes: 1024, created_at_ms: 1000 },
    { file_id: 'img-2', file_name: 'two.jpg', local_path: 'web-file:img-2', total_bytes: 2048, created_at_ms: 2000 },
  ];

  await host.invoke('open_image_viewer', { items, initialFileId: 'img-2' });
  await flush();
  await flush();

  const modal = doc.body.querySelector('.web-image-modal-backdrop');
  assert.ok(modal, 'opens in-page image viewer modal');
  assert.equal(doc.title, '(3) 抛猫', 'embedded modal preserves main browser tab unread title');
  assert.match(modal.querySelector('.iv-topbar').innerHTML, /two\.jpg/, 'selects requested initialFileId');
  assert.match(modal.querySelector('.iv-topbar').innerHTML, /1600 × 1200/, 'reads real image dimensions');
  assert.match(modal.querySelector('.iv-topbar').innerHTML, /2 \/ 2/);
  assert.ok(!modal.querySelector('button[data-action="open-folder"]'), 'hides native open-folder button in Web mode');
  assert.ok(modal.querySelector('button[data-action="close"]'), 'renders close button in modal topbar');

  // Zoom in, zoom out, actual size, rotate, and pan produce valid CSS transforms with no NaN.
  modal.querySelector('button[data-action="actual"]').dispatch('click');
  const canvasItem = modal.querySelector('.iv-canvas-item');
  assert.equal(canvasItem.style.width, '1600px');
  assert.equal(canvasItem.style.height, '1200px');
  assert.match(canvasItem.style.transform, /scale\(1\)/);
  assert.doesNotMatch(canvasItem.style.transform, /NaN/);

  modal.querySelector('button[data-action="zoom-in"]').dispatch('click');
  assert.match(modal.querySelector('.iv-zoom-pill').textContent, /125%/);
  assert.match(canvasItem.style.transform, /scale\(1\.25\)/);
  assert.doesNotMatch(canvasItem.style.transform, /NaN/);

  modal.querySelector('button[data-action="zoom-out"]').dispatch('click');
  assert.match(modal.querySelector('.iv-zoom-pill').textContent, /100%/);

  modal.querySelector('button[data-action="rotate-right"]').dispatch('click');
  assert.match(canvasItem.style.transform, /rotate\(90deg\)/);

  // Copy JPEG image converts via canvas to image/png and writes clipboard.
  modal.querySelector('button[data-action="copy"]').dispatch('click');
  await flush();
  await flush();
  assert.equal(drawnCanvas, true);
  assert.equal(clipboardWrites.length, 1);
  assert.equal(clipboardWrites[0].type, 'image/png');
  assert.match(modal.querySelector('.iv-toast-host').textContent, /已复制图片/);

  // Download image uses file download endpoint and preserves file_name.
  modal.querySelector('button[data-action="save"]').dispatch('click');
  await flush();
  assert.equal(downloads.length, 1);
  assert.equal(downloads[0].href, '/api/v1/files/img-2/download');
  assert.equal(downloads[0].download, 'two.jpg');
  assert.match(modal.querySelector('.iv-toast-host').textContent, /已开始下载图片/);

  // Embedded viewer does not suppress browser context menu.
  const ctxEvent = modal.querySelector('.image-viewer-shell').dispatch('contextmenu');
  assert.equal(ctxEvent.defaultPrevented, false);

  // Closing removes modal and revokes object URLs.
  modal.querySelector('button[data-action="close"]').dispatch('click');
  await flush();
  assert.equal(doc.body.querySelector('.web-image-modal-backdrop'), null);
  assert.deepEqual(revokedUrls, createdUrls);

  host.close();
});

test('createWebHost reconnects across restart, retries immediately on tab resume, and reloads on asset_version change', async (t) => {
  const sockets = [];
  class FakeWebSocket {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      this.listeners = new Map();
      sockets.push(this);
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, new Set());
      this.listeners.get(type).add(fn);
    }
    send() {}
    close() { this.readyState = 3; }
    emit(type, event = {}) {
      for (const fn of [...(this.listeners.get(type) ?? [])]) fn(event);
    }
  }

  let reloadCount = 0;
  let healthBehavior = 'unreachable';
  const winListeners = new Map();
  const docListeners = new Map();
  const timers = new Map();
  let nextTimerId = 1;

  const win = {
    location: {
      protocol: 'http:',
      host: '127.0.0.1:47891',
      pathname: '/',
      search: '',
      hash: '',
      reload() { reloadCount += 1; },
    },
    document: {
      visibilityState: 'visible',
      addEventListener(type, fn) {
        if (!docListeners.has(type)) docListeners.set(type, new Set());
        docListeners.get(type).add(fn);
      },
      removeEventListener(type, fn) { docListeners.get(type)?.delete(fn); },
    },
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, new Set());
      winListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) { winListeners.get(type)?.delete(fn); },
    setTimeout(fn) {
      const id = nextTimerId++;
      timers.set(id, fn);
      return id;
    },
    clearTimeout(id) { timers.delete(id); },
    setInterval() { return 9000; },
    clearInterval() {},
  };

  const host = createWebHost({
    window: win,
    WebSocketCtor: FakeWebSocket,
    fetch: async (url) => {
      if (url === '/api/v1/health') {
        if (healthBehavior === 'unreachable') throw new Error('ECONNREFUSED');
        if (healthBehavior === 'revoked') {
          return { ok: true, json: async () => ({ ok: true, authenticated: false }) };
        }
        return { ok: true, json: async () => ({ ok: true, authenticated: true }) };
      }
      return { ok: true, json: async () => ({}) };
    },
  });
  t.after(() => host.close());

  const stateEvents = [];
  const connEvents = [];
  host.listen('dropcat-state-changed', (ev) => stateEvents.push(ev.payload));
  host.listen('dropcat-web-connection', (ev) => connEvents.push(ev.payload));

  await host.ready;
  assert.equal(sockets.length, 1);

  // 1. Initial connection establishes instance + asset_version.
  sockets[0].emit('open');
  sockets[0].emit('message', {
    data: JSON.stringify({
      v: 1,
      type: 'hello',
      instance_id: 'inst-1',
      asset_version: 'aaaa1111bbbb2222',
      revision: 5,
    }),
  });
  assert.equal(host.connection.state, 'connected');
  assert.equal(reloadCount, 0);

  // 2. Process stops (1001 Away + health unreachable) -> schedules reconnect backoff.
  healthBehavior = 'unreachable';
  sockets[0].emit('close', { code: 1001 });
  await flush();
  assert.equal(host.connection.state, 'reconnecting');
  assert.equal(timers.size, 1, 'schedules reconnect timer while service is restarting');

  // 3. Returning to tab triggers immediate reconnect without waiting for backoff.
  for (const fn of [...(docListeners.get('visibilitychange') ?? [])]) fn();
  assert.equal(sockets.length, 2, 'visibilitychange immediately opens a new WebSocket');

  // 4. Service restarted with new instance_id and same asset_version -> seamless reconnect, no reload.
  sockets[1].emit('open');
  sockets[1].emit('message', {
    data: JSON.stringify({
      v: 1,
      type: 'hello',
      instance_id: 'inst-2',
      asset_version: 'aaaa1111bbbb2222',
      revision: 9,
    }),
  });
  assert.equal(host.connection.state, 'connected');
  assert.equal(host.connection.instanceChanged, true);
  assert.equal(reloadCount, 0, 'same asset_version does not reload page');
  assert.equal(stateEvents.at(-1).instanceChanged, true);

  // 5. Service upgraded (new asset_version) -> triggers automatic page reload.
  sockets[1].emit('close', { code: 1001 });
  await flush();
  for (const [, fn] of [...timers]) { timers.clear(); fn(); }
  assert.equal(sockets.length, 3);
  sockets[2].emit('open');
  sockets[2].emit('message', {
    data: JSON.stringify({
      v: 1,
      type: 'hello',
      instance_id: 'inst-3',
      asset_version: 'cccc3333dddd4444',
      revision: 10,
    }),
  });
  assert.equal(reloadCount, 1, 'changed asset_version triggers location.reload()');
  assert.equal(connEvents.at(-1).assetChanged, true);

  // 6. Explicit session revocation (authenticated: false) transitions to unavailable and stops retrying.
  healthBehavior = 'revoked';
  sockets[2].emit('close', { code: 1006 });
  await flush();
  assert.equal(host.connection.state, 'unavailable');
  assert.equal(timers.size, 0, 'does not schedule reconnect after explicit revocation');
});
