// 桌面前端启动兜底：若主界面脚本加载失败或长时间未挂载，
// 用与抛猫一致的桌面卡片替换白屏/浏览器错误页，而不是暴露 Web 页面外观。
const BOOT_TIMEOUT_MS = 8000;

function renderBootFailure(detail) {
  if (globalThis.__dropcatMounted || globalThis.__dropcatBootFailed) return;
  globalThis.__dropcatBootFailed = true;
  const root = globalThis.document?.querySelector('#app');
  if (!root) return;
  root.className = 'boot-screen';
  root.innerHTML = `
    <main class="boot-card" role="alert">
      <div class="boot-badge" aria-hidden="true">!</div>
      <h1>抛猫界面加载受阻</h1>
      <p>本地核心服务未受影响。请点击下方按钮重新载入界面；若反复出现，请重新安装抛猫安装包。</p>
      <div class="boot-detail">${detail === 'timeout' ? '启动超时' : '前端资源加载失败'}</div>
      <button type="button" class="boot-retry">重新载入</button>
    </main>`;
  root.querySelector('.boot-retry')?.addEventListener('click', () => globalThis.location.reload());
}

if (globalThis.document) {
  globalThis.setTimeout(() => renderBootFailure('timeout'), BOOT_TIMEOUT_MS);
  globalThis.addEventListener('error', () => renderBootFailure('error'));
  globalThis.addEventListener('unhandledrejection', () => renderBootFailure('error'));
}
