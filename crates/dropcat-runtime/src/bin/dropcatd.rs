use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

use clap::{Parser, ValueEnum};
use dropcat_core::lan_runtime::DEFAULT_LISTEN_PORT;
use dropcat_ipc::default_data_dir;
use dropcat_runtime::{RuntimeDaemon, RuntimeDaemonConfig, SecretStoreMode};

static SIGNAL_STOP: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, ValueEnum)]
enum SecretStoreArg {
    Auto,
    System,
    File,
}

impl From<SecretStoreArg> for SecretStoreMode {
    fn from(v: SecretStoreArg) -> Self {
        match v {
            SecretStoreArg::Auto => Self::Auto,
            SecretStoreArg::System => Self::System,
            SecretStoreArg::File => Self::File,
        }
    }
}

/// DropCat headless background Runtime Core (`dropcatd`).
/// Owns device identity, encrypted history storage, P2P/Relay networking,
/// local user-only IPC (`runtime.sock`), and the optional dynamic Web module.
#[derive(Parser, Debug)]
#[command(name = "dropcatd", version, about = "抛猫（DropCat）无界面后台 Runtime Core")]
struct Args {
    /// 数据目录（默认遵循平台标准目录，与桌面客户端共享数据）
    #[arg(long, env = "DROPCAT_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// 本地 IPC Socket 路径（默认 <data_dir>/run/runtime.sock）
    #[arg(long, env = "DROPCAT_SOCKET")]
    socket: Option<PathBuf>,

    /// Web 前端静态资源目录（默认自动探测 share/dropcat/web-ui 等路径）
    #[arg(long, env = "DROPCAT_WEB_UI_DIR")]
    web_ui_dir: Option<PathBuf>,

    /// P2P 局域网监听端口（默认 47890；传 0 使用系统随机端口）
    #[arg(long, default_value_t = DEFAULT_LISTEN_PORT)]
    port: u16,

    /// 启动时自动开启本地 Web 模式
    #[arg(long)]
    web: bool,

    /// 启动时覆盖本地 Web 服务端口（默认读取设置中的 47891）
    #[arg(long)]
    web_port: Option<u16>,

    /// 禁用局域网 mDNS 发现广播
    #[arg(long)]
    no_mdns: bool,

    /// 密钥存储后端（auto: 标准数据目录用系统钥匙串/DPAPI，隔离目录用 0600 文件）
    #[arg(long, value_enum, default_value_t = SecretStoreArg::Auto)]
    secret_store: SecretStoreArg,

    /// 显式允许以 root 身份运行（默认拒绝以防钥匙串和目录权限错乱）
    #[arg(long, hide = true)]
    allow_root: bool,
}

fn install_signal_handlers() {
    #[cfg(unix)]
    unsafe {
        extern "C" fn handle_sig(_sig: libc::c_int) {
            SIGNAL_STOP.store(true, Ordering::SeqCst);
        }
        libc::signal(libc::SIGINT, handle_sig as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_sig as *const () as libc::sighandler_t);
    }
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
        extern "system" fn ctrl_handler(_ctrl_type: u32) -> i32 {
            SIGNAL_STOP.store(true, Ordering::SeqCst);
            1
        }
        SetConsoleCtrlHandler(Some(ctrl_handler), 1);
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    install_signal_handlers();

    let config = RuntimeDaemonConfig {
        data_dir: args.data_dir.unwrap_or_else(default_data_dir),
        socket_path: args.socket,
        web_ui_dir: args.web_ui_dir,
        p2p_port: args.port,
        secret_store: args.secret_store.into(),
        enable_mdns: !args.no_mdns,
        force_web_enabled: args.web,
        override_web_port: args.web_port,
        allow_root: args.allow_root,
    };

    let mut daemon = match RuntimeDaemon::start(config) {
        Ok(d) => d,
        Err(err) => {
            eprintln!("dropcatd 启动失败：{err}");
            return ExitCode::FAILURE;
        }
    };

    let info = daemon.daemon_info();
    let device_id = info["identity"]["device_id"]
        .as_str()
        .map(|s| &s[..s.len().min(12)])
        .unwrap_or("unavailable");
    let web_url = info["web"]["url"].as_str().unwrap_or("disabled");
    eprintln!(
        "dropcatd v{} 已就绪 | pid={} | device={}… | p2p_port={} | web={} | ipc={}",
        env!("CARGO_PKG_VERSION"),
        std::process::id(),
        device_id,
        daemon.listen_port(),
        web_url,
        daemon.socket_path().display()
    );

    daemon.wait_for_shutdown(Some(&SIGNAL_STOP));
    daemon.shutdown();
    ExitCode::SUCCESS
}
