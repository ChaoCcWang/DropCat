use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand, ValueEnum};
use dropcat_ipc::{
    default_data_dir, default_log_path, lock_file_path, probe_runtime, socket_path, IpcClient,
    RuntimeProbe,
};
use serde_json::{json, Value};

#[derive(Parser, Debug)]
#[command(name = "dropcat", version, about = "抛猫（DropCat）命令行控制工具")]
struct Cli {
    /// 数据目录（默认遵循平台标准目录）
    #[arg(long, global = true, env = "DROPCAT_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// 本地 IPC Socket 路径（默认自动从 runtime.lock / <data_dir>/run/runtime.sock 解析）
    #[arg(long, global = true, env = "DROPCAT_SOCKET")]
    socket: Option<PathBuf>,

    /// 输出机器可读的 JSON 格式
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// 查看运行状态、本机身份、在线设备、未读数与 Web 模式状态
    Status,
    /// 诊断本机锁文件、IPC Socket、身份钥匙串/密钥、历史库与 Web 前端资源
    Doctor,
    /// 后台 Runtime Core（dropcatd）管理
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },
    /// 动态 Web 模块控制（启停、改端口、TLS 证书、一键唤起浏览器、撤销会话）
    Web {
        #[command(subcommand)]
        action: WebAction,
    },
    /// 已配对设备管理
    Devices {
        #[command(subcommand)]
        action: DevicesAction,
    },
    /// 配对模式、局域网/中继发现与 SAS 核对确认
    Pair {
        #[command(subcommand)]
        action: PairAction,
    },
    /// 向已配对设备发送文本或 Markdown 消息
    Send {
        /// 对端设备 ID（支持完整 ID、前缀或名称/备注）
        peer: String,
        /// 消息内容
        text: String,
        /// 以 Markdown 格式发送
        #[arg(long)]
        markdown: bool,
    },
    /// 向已配对设备发送本地文件或图片
    SendFile {
        /// 对端设备 ID（支持完整 ID、前缀或名称/备注）
        peer: String,
        /// 要发送的一个或多个本地文件路径
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// 以图片消息形式发送
        #[arg(long)]
        image: bool,
    },
    /// 查看与某设备的近期消息与文件时间线
    Messages {
        /// 对端设备 ID（支持完整 ID、前缀或名称/备注）
        peer: String,
        /// 返回条目数量（默认 30）
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// 将当前拉取到的最新入站条目标记为已读
        #[arg(long)]
        mark_read: bool,
    },
    /// 查看跨端权威未读汇总（单聊 + 群聊 + 总数）
    Unread,
    /// 待处理入站文件请求管理
    Files {
        #[command(subcommand)]
        action: FilesAction,
    },
    /// 群聊列表、收发消息/文件与时间线
    Groups {
        #[command(subcommand)]
        action: GroupsAction,
    },
    /// 读取或修改运行时设置
    Settings {
        #[command(subcommand)]
        action: SettingsAction,
    },
    /// 订阅并实时流式打印核心状态变更事件（Ctrl+C 退出自动退订）
    Events,
}

#[derive(Subcommand, Debug)]
enum DaemonAction {
    /// 启动 dropcatd（默认后台拉起并等待 IPC 就绪；传 --foreground 在前台运行）
    Start(DaemonStartArgs),
    /// 优雅停止运行中的 dropcatd
    Stop,
    /// 查看 dropcatd 进程与锁状态
    Status,
}

#[derive(Args, Debug)]
struct DaemonStartArgs {
    /// 在当前终端前台运行（不后台分离）
    #[arg(long)]
    foreground: bool,
    /// P2P 监听端口（默认 47890）
    #[arg(long)]
    port: Option<u16>,
    /// 启动时同时开启本地 Web 模式
    #[arg(long)]
    web: bool,
    /// 启动时覆盖本地 Web 端口
    #[arg(long)]
    web_port: Option<u16>,
    /// 指定 Web 前端静态资源目录
    #[arg(long)]
    web_ui_dir: Option<PathBuf>,
    /// 禁用 mDNS 局域网发现
    #[arg(long)]
    no_mdns: bool,
    /// 密钥后端（auto/system/file）
    #[arg(long)]
    secret_store: Option<String>,
    /// 后台启动等待 IPC 就绪的最大秒数（默认 25 秒，留足系统钥匙串授权时间）
    #[arg(long, default_value_t = 25)]
    wait_timeout: u64,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum TlsModeArg {
    Off,
    SelfSigned,
    CustomPem,
}

impl TlsModeArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::SelfSigned => "self_signed",
            Self::CustomPem => "custom_pem",
        }
    }
}

#[derive(Subcommand, Debug)]
enum WebAction {
    /// 查看 Web 模块运行状态
    Status,
    /// 动态启用/更新本地 Web 模式（支持改端口与切换 HTTP/HTTPS）
    Start {
        #[arg(long)]
        port: Option<u16>,
        #[arg(long, value_enum)]
        tls: Option<TlsModeArg>,
        #[arg(long)]
        cert: Option<PathBuf>,
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// 停用并卸载本地 Web 模块（释放端口、断开连接、零转发开销）
    Stop,
    /// 签发一次性启动链接并在系统默认浏览器中打开（若未启用默认自动启动）
    Open {
        /// 若 Web 模式尚未启动，不自动启动而是直接返回错误
        #[arg(long)]
        no_start: bool,
        /// 仅打印启动链接，不唤起浏览器
        #[arg(long)]
        no_browser: bool,
    },
    /// 仅生成并输出一次性启动链接（30 秒内单次有效）
    Url {
        #[arg(long)]
        start: bool,
    },
    /// 撤销全部已登录的浏览器会话并断开所有活跃 WS 标签页
    Revoke,
    /// 一键生成独立 ECDSA P-256 本地自签证书并展示 SHA-256 指纹
    CertGenerate,
}

#[derive(Subcommand, Debug)]
enum DevicesAction {
    /// 列出所有已配对设备
    List,
    /// 主动重连已配对设备
    Connect { peer: String },
    /// 解除配对（保留历史记录）
    Unpair { peer: String },
    /// 设置或清空设备备注（不传 note 则清空）
    Note { peer: String, note: Option<String> },
    /// 查看某设备的候选与活跃传输通道（AWDL / LAN / IPv6 / 设备中继 / Relay）
    Paths { peer: String },
}

#[derive(Subcommand, Debug)]
enum PairAction {
    /// 进入配对模式（默认 120 秒）
    Start {
        #[arg(long, default_value_t = 120)]
        duration: u64,
    },
    /// 退出配对模式
    Stop,
    /// 查看当前发现的局域网、Relay 与设备中继配对候选
    Scan,
    /// 手动向 host:port 发起首次配对连接
    Connect {
        /// 目标地址，格式如 192.168.1.10:47890 或 [2001:db8::1]:47890
        address: String,
    },
    /// 查看当前活跃配对阶段与 6 位 SAS 校验码
    Status,
    /// 确认当前配对（强制带 attempt_id 防重放）
    Confirm {
        #[arg(long)]
        attempt: Option<u64>,
    },
    /// 拒绝当前配对
    Reject {
        #[arg(long)]
        attempt: Option<u64>,
    },
}

#[derive(Subcommand, Debug)]
enum FilesAction {
    /// 列出待确认的入站文件请求及文件明细
    Pending,
    /// 接收指定文件请求（支持唯一 ID 前缀与临时目录覆盖）
    Accept {
        /// 文件请求 ID（支持完整 ID 或唯一前缀）
        request_id: String,
        /// 临时指定本次保存目录（默认使用设置中的下载目录）
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// 拒绝指定文件请求（支持唯一 ID 前缀）
    Reject {
        /// 文件请求 ID（支持完整 ID 或唯一前缀）
        request_id: String,
    },
}

#[derive(Subcommand, Debug)]
enum GroupsAction {
    /// 列出所有群聊
    List,
    /// 向指定群聊发送文本或 Markdown 消息
    Send {
        /// 群聊 ID（支持完整 ID、前缀或群名称）
        group: String,
        /// 消息内容
        text: String,
        /// 以 Markdown 格式发送
        #[arg(long)]
        markdown: bool,
    },
    /// 向指定群聊发送本地文件或图片
    SendFile {
        /// 群聊 ID（支持完整 ID、前缀或群名称）
        group: String,
        /// 要发送的一个或多个本地文件路径
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// 以群图片消息形式发送
        #[arg(long)]
        image: bool,
    },
    /// 列出群聊中的文件与图片附件（含 file_id、状态与本地路径）
    Files {
        /// 群聊 ID（支持完整 ID、前缀或群名称）
        group: String,
        /// 扫描近期时间线条目数（默认 100）
        #[arg(long, default_value_t = 100)]
        limit: usize,
    },
    /// 下载群聊中的指定文件或图片
    Download {
        /// 群聊 ID（支持完整 ID、前缀或群名称）
        group: String,
        /// 文件 ID（支持完整 ID、唯一前缀或唯一文件名）
        file_id: String,
        /// 临时指定保存目录（默认使用设置中的下载目录）
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// 查看群聊时间线
    Messages {
        /// 群聊 ID（支持完整 ID、前缀或群名称）
        group: String,
        /// 返回条目数量（默认 30）
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// 将当前群聊最新消息标记为已读
        #[arg(long)]
        mark_read: bool,
    },
}

#[derive(Subcommand, Debug)]
enum SettingsAction {
    /// 查看当前设置
    Get,
    /// 更新部分设置字段
    Set {
        /// 设置广播展示名称
        #[arg(long)]
        name: Option<String>,
        /// 清空自定义展示名称（恢复使用系统主机名）
        #[arg(long)]
        clear_name: bool,
        /// 设置默认文件下载目录
        #[arg(long)]
        download_dir: Option<String>,
        /// 清空自定义下载目录（恢复系统默认下载目录）
        #[arg(long)]
        clear_download_dir: bool,
        /// 开启或关闭公网中继发现与配对
        #[arg(long)]
        relay_enabled: Option<bool>,
        /// 设置公网中继 WSS 地址
        #[arg(long)]
        relay_url: Option<String>,
        /// 接收文件前是否需要确认
        #[arg(long)]
        file_prompt: Option<bool>,
        /// 配对通知开关
        #[arg(long)]
        pairing_notifications: Option<bool>,
        /// 文件通知开关
        #[arg(long)]
        file_notifications: Option<bool>,
        /// 消息通知开关
        #[arg(long)]
        message_notifications: Option<bool>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let data_dir = cli.data_dir.clone().unwrap_or_else(default_data_dir);
    let result = run(&cli, &data_dir);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if cli.json {
                println!("{}", json!({ "ok": false, "error": err }));
            } else {
                eprintln!("错误：{err}");
            }
            ExitCode::FAILURE
        }
    }
}

fn resolve_socket(cli: &Cli, data_dir: &Path) -> PathBuf {
    if let Some(sock) = &cli.socket {
        return sock.clone();
    }
    if let Some(meta) = dropcat_ipc::lock::read_lock_metadata(&lock_file_path(data_dir)) {
        let p = PathBuf::from(&meta.socket_path);
        if !p.as_os_str().is_empty() {
            return p;
        }
    }
    socket_path(data_dir)
}

fn connect_client(cli: &Cli, data_dir: &Path) -> Result<IpcClient, String> {
    let sock = resolve_socket(cli, data_dir);
    IpcClient::connect(&sock).map_err(|e| e.to_string())
}

fn print_json(val: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(val).unwrap_or_else(|_| val.to_string())
    );
}

fn extract_devices_list(val: &Value) -> Vec<Value> {
    val.as_array()
        .or_else(|| val["devices"].as_array())
        .cloned()
        .unwrap_or_default()
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn display_width(s: &str) -> usize {
    s.chars()
        .map(|c| {
            let cp = c as u32;
            let wide = matches!(
                cp,
                0x1100..=0x115F
                    | 0x2E80..=0x303E
                    | 0x3041..=0x33FF
                    | 0x3400..=0x4DBF
                    | 0x4E00..=0xA4CF
                    | 0xAC00..=0xD7A3
                    | 0xF900..=0xFAFF
                    | 0xFE10..=0xFE6F
                    | 0xFF01..=0xFF60
                    | 0xFFE0..=0xFFE6
                    | 0x1F300..=0x1FAFF
            );
            if wide { 2 } else { 1 }
        })
        .sum()
}

fn pad_display_width(s: &str, target: usize) -> String {
    let w = display_width(s);
    if w >= target {
        s.to_owned()
    } else {
        format!("{s}{}", " ".repeat(target - w))
    }
}

fn latest_incoming_cursor(items: &[Value]) -> Option<Value> {
    let latest = items
        .iter()
        .filter(|it| {
            it["data"]["direction"].as_str() == Some("incoming")
                && matches!(it["type"].as_str(), Some("message" | "file"))
        })
        .max_by_key(|it| it["data"]["created_at_ms"].as_i64().unwrap_or(i64::MIN))?;
    let kind = latest["type"].as_str()?;
    let data = &latest["data"];
    let id = if kind == "message" {
        data["message_id"].as_str()?
    } else {
        data["file_id"].as_str()?
    };
    if id.is_empty() {
        return None;
    }
    Some(json!({
        "created_at_ms": data["created_at_ms"],
        "kind": kind,
        "id": id,
    }))
}

fn format_direct_timeline_line(item: &Value) -> Option<String> {
    let kind = item["type"].as_str().unwrap_or("");
    let data = &item["data"];
    let who = if data["direction"] == "outgoing" { "我" } else { "对方" };
    if kind == "message" {
        let body = if data["recalled_at_ms"].is_i64() {
            "[已撤回]".to_owned()
        } else if let Some(sticker) = data.get("sticker").filter(|v| v.is_object()) {
            let title = sticker["title"].as_str().unwrap_or("").trim();
            if title.is_empty() {
                "[表情]".to_owned()
            } else {
                format!("[表情: {title}]")
            }
        } else {
            data["text"].as_str().unwrap_or("").to_owned()
        };
        Some(format!("[{who}] {body}"))
    } else if kind == "file" {
        if data["recalled_at_ms"].is_i64() {
            return Some(format!("[{who}] [已撤回文件]"));
        }
        let label = if data["kind"].as_str() == Some("image") {
            "图片"
        } else {
            "文件"
        };
        let name = data["name"].as_str().unwrap_or("");
        let size = format_bytes(data["total_bytes"].as_u64().unwrap_or(0));
        let status = data["status"].as_str().unwrap_or("");
        Some(format!("[{who}] [{label}: {name} | {size} | {status}]"))
    } else {
        None
    }
}

fn format_group_event_line(
    event: &Value,
    member_names: &HashMap<String, String>,
    local_id: Option<&str>,
) -> String {
    let sender_id = event["sender_id"].as_str().unwrap_or("").trim();
    let sender = if sender_id.is_empty() {
        "系统".to_owned()
    } else if local_id == Some(sender_id) {
        member_names
            .get(sender_id)
            .map(|n| format!("我({n})"))
            .unwrap_or_else(|| "我".to_owned())
    } else if let Some(name) = member_names.get(sender_id) {
        name.clone()
    } else if let Some(name) = event["sender_name"].as_str().filter(|s| !s.is_empty()) {
        name.to_owned()
    } else {
        format!("{}…", &sender_id[..sender_id.len().min(12)])
    };

    let kind = event["kind"].as_str().unwrap_or("");
    let payload = &event["payload"];
    let body = match kind {
        "image" | "file" => {
            let label = if kind == "image" { "图片" } else { "文件" };
            let name = payload["name"].as_str().unwrap_or("未命名");
            let size = payload["size"]
                .as_u64()
                .or_else(|| event["asset"]["size"].as_u64())
                .map(format_bytes)
                .unwrap_or_else(|| "-".into());
            let state = event["asset"]["state"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(|s| format!(" | {s}"))
                .unwrap_or_default();
            let id_hint = payload["file_id"]
                .as_str()
                .or_else(|| event["asset"]["id"].as_str())
                .filter(|s| !s.is_empty())
                .map(|id| format!(" | id={}", &id[..id.len().min(12)]))
                .unwrap_or_default();
            format!("[{label}: {name} | {size}{state}{id_hint}]")
        }
        "sticker" => {
            let title = event["sticker"]["title"]
                .as_str()
                .or_else(|| payload["title"].as_str())
                .unwrap_or("")
                .trim();
            if title.is_empty() {
                "[表情]".to_owned()
            } else {
                format!("[表情: {title}]")
            }
        }
        _ => payload["text"]
            .as_str()
            .or_else(|| event["text"].as_str())
            .unwrap_or("")
            .to_owned(),
    };
    format!("[{sender}] {body}")
}

fn resolve_peer_id(client: &mut IpcClient, query: &str) -> Result<String, String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("请提供对端设备 ID 或名称。".into());
    }
    let snap = client
        .call("devices_snapshot", json!({}))
        .map_err(|e| e.to_string())?;
    let list = extract_devices_list(&snap);
    if list.is_empty() {
        return Err(format!("当前无已配对设备，无法匹配：{trimmed}"));
    }
    if let Some(exact) = list.iter().find(|d| d["id"].as_str() == Some(trimmed)) {
        return Ok(exact["id"].as_str().unwrap().to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();
    let matches: Vec<&Value> = list
        .iter()
        .filter(|d| {
            let id_match = d["id"]
                .as_str()
                .is_some_and(|id| id.to_ascii_lowercase().starts_with(&lower));
            let name_match = d["name"]
                .as_str()
                .is_some_and(|n| n.to_ascii_lowercase() == lower);
            let note_match = d["note"]
                .as_str()
                .is_some_and(|n| n.trim().to_ascii_lowercase() == lower);
            id_match || name_match || note_match
        })
        .collect();
    match matches.len() {
        1 => Ok(matches[0]["id"].as_str().unwrap().to_owned()),
        0 => Err(format!("找不到匹配的已配对设备：{trimmed}")),
        _ => {
            let candidates: Vec<String> = matches
                .iter()
                .map(|d| {
                    let id = d["id"].as_str().unwrap_or("");
                    let name = d["name"].as_str().unwrap_or("");
                    format!("{} ({})", &id[..id.len().min(12)], name)
                })
                .collect();
            Err(format!(
                "匹配到多个设备，请提供更精确的 ID 前缀：{}",
                candidates.join(", ")
            ))
        }
    }
}

fn resolve_group_id(client: &mut IpcClient, query: &str) -> Result<String, String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("请提供群聊 ID 或名称。".into());
    }
    let res = client
        .call("group_request", json!({ "request": { "action": "list" } }))
        .map_err(|e| e.to_string())?;
    let list = res["groups"].as_array().cloned().unwrap_or_default();
    if let Some(exact) = list.iter().find(|g| g["id"].as_str() == Some(trimmed)) {
        return Ok(exact["id"].as_str().unwrap().to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();
    let matches: Vec<&Value> = list
        .iter()
        .filter(|g| {
            let id_match = g["id"]
                .as_str()
                .is_some_and(|id| id.to_ascii_lowercase().starts_with(&lower));
            let name_match = g["name"]
                .as_str()
                .is_some_and(|n| n.to_ascii_lowercase() == lower);
            id_match || name_match
        })
        .collect();
    match matches.len() {
        1 => Ok(matches[0]["id"].as_str().unwrap().to_owned()),
        0 => Err(format!("找不到匹配的群聊：{trimmed}")),
        _ => {
            let candidates: Vec<String> = matches
                .iter()
                .map(|g| {
                    let id = g["id"].as_str().unwrap_or("");
                    let name = g["name"].as_str().unwrap_or("");
                    format!("{} ({})", &id[..id.len().min(12)], name)
                })
                .collect();
            Err(format!(
                "匹配到多个群聊，请提供更精确的 ID 前缀：{}",
                candidates.join(", ")
            ))
        }
    }
}

fn resolve_cli_dir(dir: &Path) -> Result<PathBuf, String> {
    if dir.is_absolute() {
        Ok(dir.to_path_buf())
    } else {
        let cwd = std::env::current_dir().map_err(|e| format!("无法获取当前工作目录：{e}"))?;
        Ok(cwd.join(dir))
    }
}

fn resolve_pending_offer_in_list<'a>(
    offers: &'a [Value],
    query: &str,
) -> Result<&'a Value, String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("请提供文件请求 ID（或前缀）。".into());
    }
    if offers.is_empty() {
        return Err("当前无待确认的文件传输请求。".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(exact) = offers.iter().find(|o| {
        o["request_id"]
            .as_str()
            .is_some_and(|id| id.eq_ignore_ascii_case(&lower))
    }) {
        return Ok(exact);
    }
    let matches: Vec<&Value> = offers
        .iter()
        .filter(|o| {
            o["request_id"]
                .as_str()
                .is_some_and(|id| id.to_ascii_lowercase().starts_with(&lower))
        })
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(format!(
            "找不到匹配的待确认文件请求：{trimmed}（运行 `dropcat files pending` 查看）"
        )),
        _ => {
            let candidates: Vec<String> = matches
                .iter()
                .map(|o| {
                    let id = o["request_id"].as_str().unwrap_or("");
                    let peer = o["peer_name"].as_str().unwrap_or("");
                    format!("{} ({peer})", &id[..id.len().min(12)])
                })
                .collect();
            Err(format!(
                "匹配到多个待确认文件请求，请提供更精确的 ID 前缀：{}",
                candidates.join(", ")
            ))
        }
    }
}

fn format_pending_offer_lines(offer: &Value) -> Vec<String> {
    let req_id = offer["request_id"].as_str().unwrap_or("");
    let short_id = &req_id[..req_id.len().min(12)];
    let peer = offer["peer_name"].as_str().unwrap_or("未知设备");
    let total = format_bytes(offer["total_bytes"].as_u64().unwrap_or(0));
    let files = offer["files"].as_array();
    let count = files.map_or(0, Vec::len);
    let mut lines = vec![format!(
        "{short_id}…  来自={peer}  共 {count} 个文件（{total}）"
    )];
    if let Some(items) = files {
        for f in items {
            let name = f["name"].as_str().unwrap_or("未命名");
            let size = format_bytes(f["size"].as_u64().unwrap_or(0));
            lines.push(format!("  - {name} ({size})"));
        }
    }
    lines
}

fn extract_group_files(timeline: &Value) -> Vec<Value> {
    let member_names: HashMap<String, String> = timeline["members"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|m| {
                    let id = m["id"].as_str()?.to_owned();
                    let name = m["name"].as_str()?.to_owned();
                    Some((id, name))
                })
                .collect()
        })
        .unwrap_or_default();
    let local_id = timeline["local_id"].as_str();
    let Some(events) = timeline["events"].as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for event in events {
        let kind = event["kind"].as_str().unwrap_or("");
        if kind != "file" && kind != "image" {
            continue;
        }
        let payload = &event["payload"];
        let asset = &event["asset"];
        let Some(file_id) = payload["file_id"]
            .as_str()
            .or_else(|| asset["id"].as_str())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let sender_id = event["sender_id"].as_str().unwrap_or("");
        let sender = if local_id == Some(sender_id) {
            member_names
                .get(sender_id)
                .map(|n| format!("我({n})"))
                .unwrap_or_else(|| "我".to_owned())
        } else if let Some(name) = member_names.get(sender_id) {
            name.clone()
        } else {
            format!("{}…", &sender_id[..sender_id.len().min(12)])
        };
        let name = payload["name"].as_str().unwrap_or("未命名");
        let size = payload["size"]
            .as_u64()
            .or_else(|| asset["size"].as_u64())
            .unwrap_or(0);
        let state = asset["state"].as_str().unwrap_or("unknown");
        let local_path = asset["local_path"].as_str();
        out.push(json!({
            "file_id": file_id,
            "kind": kind,
            "name": name,
            "size": size,
            "sender_id": sender_id,
            "sender": sender,
            "state": state,
            "local_path": local_path,
            "created_at": event["created_at"],
        }));
    }
    out
}

fn resolve_group_file_in_list<'a>(files: &'a [Value], query: &str) -> Result<&'a Value, String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("请提供群文件 ID（或前缀/文件名）。".into());
    }
    if files.is_empty() {
        return Err("该群聊近期记录中暂无文件或图片。".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(exact) = files.iter().find(|f| {
        f["file_id"]
            .as_str()
            .is_some_and(|id| id.eq_ignore_ascii_case(&lower))
    }) {
        return Ok(exact);
    }
    let matches: Vec<&Value> = files
        .iter()
        .filter(|f| {
            let id_match = f["file_id"]
                .as_str()
                .is_some_and(|id| id.to_ascii_lowercase().starts_with(&lower));
            let name_match = f["name"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(&lower));
            id_match || name_match
        })
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(format!(
            "找不到匹配的群文件：{trimmed}（运行 `dropcat groups files <group>` 查看）"
        )),
        _ => {
            let candidates: Vec<String> = matches
                .iter()
                .map(|f| {
                    let id = f["file_id"].as_str().unwrap_or("");
                    let name = f["name"].as_str().unwrap_or("");
                    format!("{} ({name})", &id[..id.len().min(12)])
                })
                .collect();
            Err(format!(
                "匹配到多个群文件，请提供更精确的 file_id 前缀：{}",
                candidates.join(", ")
            ))
        }
    }
}

fn stop_initializing_daemon_by_lock(
    data_dir: &Path,
    explicit_socket: Option<&Path>,
) -> Result<Option<u32>, String> {
    let RuntimeProbe::Stopped {
        stale_metadata: Some(meta),
        ..
    } = probe_runtime(data_dir, explicit_socket)
    else {
        return Ok(None);
    };
    if meta.host_kind != dropcat_ipc::HostKind::Daemon || meta.pid == 0 {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        let pid_str = meta.pid.to_string();
        let Ok(out) = Command::new("ps")
            .args(["-p", &pid_str, "-o", "comm="])
            .output()
        else {
            return Ok(None);
        };
        if !out.status.success() {
            return Ok(None);
        }
        let comm = String::from_utf8_lossy(&out.stdout);
        if !comm.trim().ends_with("dropcatd") {
            return Ok(None);
        }
        let status = Command::new("kill")
            .args(["-TERM", &pid_str])
            .status()
            .map_err(|e| format!("无法终止初始化中的 dropcatd（PID {}）：{e}", meta.pid))?;
        if !status.success() {
            return Ok(None);
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let still = Command::new("kill")
                .args(["-0", &pid_str])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if !still {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(Some(meta.pid))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        Ok(None)
    }
}

fn find_dropcatd_binary() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let name = if cfg!(windows) {
                "dropcatd.exe"
            } else {
                "dropcatd"
            };
            let sibling = dir.join(name);
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    PathBuf::from(if cfg!(windows) {
        "dropcatd.exe"
    } else {
        "dropcatd"
    })
}

fn open_browser(url: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let status = Command::new("open").arg(url).status();
    #[cfg(target_os = "windows")]
    let status = Command::new("cmd").args(["/C", "start", "", url]).status();
    #[cfg(all(unix, not(target_os = "macos")))]
    let status = Command::new("xdg-open").arg(url).status();

    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("唤起系统浏览器失败（退出码：{s}）")),
        Err(e) => Err(format!("无法执行系统浏览器唤起命令：{e}")),
    }
}

fn parse_host_port(raw: &str) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, port_part) = rest
            .split_once("]:")
            .ok_or_else(|| "IPv6 地址请使用 [host]:port 格式。".to_owned())?;
        let port = port_part
            .parse::<u16>()
            .map_err(|_| "端口必须是 1–65535 的整数。".to_owned())?;
        return Ok((host.to_owned(), port));
    }
    let (host, port_part) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| "目标地址请使用 host:port 格式（例如 192.168.1.10:47890）。".to_owned())?;
    let port = port_part
        .parse::<u16>()
        .map_err(|_| "端口必须是 1–65535 的整数。".to_owned())?;
    Ok((host.to_owned(), port))
}

fn run(cli: &Cli, data_dir: &Path) -> Result<(), String> {
    match &cli.command {
        Commands::Daemon { action } => handle_daemon(cli, data_dir, action),
        Commands::Doctor => handle_doctor(cli, data_dir),
        Commands::Status => {
            let mut client = connect_client(cli, data_dir)?;
            let info = client.call("daemon_info", json!({})).map_err(|e| e.to_string())?;
            let snap = client.call("app_snapshot", json!({})).map_err(|e| e.to_string())?;
            let unread = client.call("unread_summary", json!({})).map_err(|e| e.to_string())?;
            let settings = client.call("get_settings", json!({})).unwrap_or(Value::Null);
            let hostname = client.call("system_hostname", json!({})).unwrap_or(Value::Null);
            if cli.json {
                print_json(&json!({ "daemon": info, "snapshot": snap, "unread": unread }));
                return Ok(());
            }
            let display_name = settings["device_name"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| hostname.as_str())
                .unwrap_or("本机");
            let device_id = info["identity"]["device_id"].as_str().unwrap_or("unavailable");
            let online_count = snap["online_devices"].as_array().map_or(0, Vec::len);
            let web_running = info["web"]["running"].as_bool().unwrap_or(false);
            let web_desc = if web_running {
                format!(
                    "{}（活跃连接 {}）",
                    info["web"]["url"].as_str().unwrap_or(""),
                    info["web"]["active_connections"].as_u64().unwrap_or(0)
                )
            } else {
                "已关闭（零开销）".into()
            };
            println!("抛猫 Runtime Core 运行中");
            println!("  版本       : {} (PID {})", info["version"].as_str().unwrap_or(""), info["pid"]);
            println!("  设备名称   : {display_name}");
            println!("  设备指纹   : {device_id}");
            println!("  P2P 端口   : {}", info["listen_port"]);
            println!("  在线设备   : {online_count}");
            println!("  总未读数   : {}", unread["total_unread"].as_u64().unwrap_or(0));
            println!("  Relay 状态 : {}", snap["relay_status"]["state_label"].as_str().unwrap_or("已关闭"));
            println!("  Web 模式   : {web_desc}");
            println!("  IPC 路径   : {}", info["socket_path"].as_str().unwrap_or(""));
            if let Some(err) = info["history_error"].as_str() {
                println!("  [警告] 历史库不可用：{err}");
            }
            Ok(())
        }
        Commands::Web { action } => handle_web(cli, data_dir, action),
        Commands::Devices { action } => handle_devices(cli, data_dir, action),
        Commands::Pair { action } => handle_pair(cli, data_dir, action),
        Commands::Send { peer, text, markdown } => {
            let mut client = connect_client(cli, data_dir)?;
            let peer_id = resolve_peer_id(&mut client, peer)?;
            let format = if *markdown { "markdown" } else { "plain" };
            let res = client
                .call(
                    "send_message",
                    json!({ "peer_id": peer_id, "text": text, "format": format }),
                )
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&json!({ "ok": true, "peer_id": peer_id, "message_id": res }));
            } else {
                println!("已发送消息（id={}）", res.as_str().unwrap_or(""));
            }
            Ok(())
        }
        Commands::SendFile { peer, paths, image } => {
            let mut client = connect_client(cli, data_dir)?;
            let peer_id = resolve_peer_id(&mut client, peer)?;
            let abs_paths: Vec<String> = paths
                .iter()
                .map(|p| {
                    std::fs::canonicalize(p)
                        .unwrap_or_else(|_| p.clone())
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            let method = if *image {
                "send_local_images"
            } else {
                "send_local_files"
            };
            let res = client
                .call(method, json!({ "peer_id": peer_id, "paths": abs_paths }))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
            } else {
                println!(
                    "已发起{}传输（request_id={}）",
                    if *image { "图片" } else { "文件" },
                    res["request_id"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        Commands::Messages {
            peer,
            limit,
            mark_read,
        } => {
            let mut client = connect_client(cli, data_dir)?;
            let peer_id = resolve_peer_id(&mut client, peer)?;
            let page = client
                .call(
                    "timeline_page",
                    json!({ "peer_id": peer_id, "mode": "latest", "limit": limit }),
                )
                .map_err(|e| e.to_string())?;
            if *mark_read {
                if let Some(items) = page["items"].as_array() {
                    if let Some(cursor) = latest_incoming_cursor(items) {
                        client
                            .call(
                                "mark_conversation_read",
                                json!({ "peer_id": peer_id, "cursor": cursor }),
                            )
                            .map_err(|e| format!("标记已读失败：{e}"))?;
                    }
                }
            }
            if cli.json {
                print_json(&page);
                return Ok(());
            }
            let mut items = page["items"].as_array().cloned().unwrap_or_default();
            if items.is_empty() {
                println!("暂无消息记录。");
                return Ok(());
            }
            // `timeline_page(mode="latest")` returns newest-first; display chronologically (oldest -> newest).
            items.sort_by_key(|it| it["data"]["created_at_ms"].as_i64().unwrap_or(0));
            for item in &items {
                if let Some(line) = format_direct_timeline_line(item) {
                    println!("{line}");
                }
            }
            Ok(())
        }
        Commands::Unread => {
            let mut client = connect_client(cli, data_dir)?;
            let unread = client
                .call("unread_summary", json!({}))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&unread);
                return Ok(());
            }
            println!(
                "总未读数：{}（revision={}）",
                unread["total_unread"].as_u64().unwrap_or(0),
                unread["revision"].as_u64().unwrap_or(0)
            );
            let direct_has_unread = unread["direct"]
                .as_object()
                .is_some_and(|m| m.values().any(|v| v.as_u64().unwrap_or(0) > 0));
            let device_names: HashMap<String, String> = if direct_has_unread {
                client
                    .call("devices_snapshot", json!({}))
                    .ok()
                    .map(|v| {
                        extract_devices_list(&v)
                            .into_iter()
                            .filter_map(|d| {
                                let id = d["id"].as_str()?.to_owned();
                                let note = d["note"].as_str().unwrap_or("").trim();
                                let name = d["name"].as_str().unwrap_or("");
                                let label = if note.is_empty() {
                                    name.to_owned()
                                } else {
                                    format!("{note} ({name})")
                                };
                                Some((id, label))
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                HashMap::new()
            };
            if let Some(direct) = unread["direct"].as_object() {
                for (id, cnt) in direct {
                    if cnt.as_u64().unwrap_or(0) > 0 {
                        let short = &id[..id.len().min(12)];
                        if let Some(label) = device_names.get(id) {
                            println!("  单聊 {label} ({short}…) : {cnt}");
                        } else {
                            println!("  单聊 {short}… : {cnt}");
                        }
                    }
                }
            }
            let group_has_unread = unread["groups"]
                .as_object()
                .is_some_and(|m| m.values().any(|v| v.as_u64().unwrap_or(0) > 0));
            let group_names: HashMap<String, String> = if group_has_unread {
                client
                    .call("group_request", json!({ "request": { "action": "list" } }))
                    .ok()
                    .and_then(|v| v["groups"].as_array().cloned())
                    .map(|arr| {
                        arr.into_iter()
                            .filter_map(|g| {
                                Some((
                                    g["id"].as_str()?.to_owned(),
                                    g["name"].as_str().unwrap_or("").to_owned(),
                                ))
                            })
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                HashMap::new()
            };
            if let Some(groups) = unread["groups"].as_object() {
                for (id, cnt) in groups {
                    if cnt.as_u64().unwrap_or(0) > 0 {
                        let short = &id[..id.len().min(12)];
                        if let Some(label) = group_names.get(id) {
                            println!("  群聊 {label} ({short}…) : {cnt}");
                        } else {
                            println!("  群聊 {short}… : {cnt}");
                        }
                    }
                }
            }
            Ok(())
        }
        Commands::Files { action } => handle_files(cli, data_dir, action),
        Commands::Groups { action } => handle_groups(cli, data_dir, action),
        Commands::Settings { action } => handle_settings(cli, data_dir, action),
        Commands::Events => {
            let mut client = connect_client(cli, data_dir)?;
            client.subscribe().map_err(|e| e.to_string())?;
            if !cli.json {
                eprintln!(
                    "已订阅状态变更事件（instance={}，按 Ctrl+C 退出）…",
                    client.hello().instance_id
                );
            }
            loop {
                match client.next_event() {
                    Ok(Some(ev)) => {
                        if cli.json {
                            println!(
                                "{}",
                                json!({ "revision": ev.revision, "topics": ev.topics })
                            );
                        } else {
                            println!("rev={} topics={}", ev.revision, ev.topics.join(","));
                        }
                        let _ = std::io::stdout().flush();
                    }
                    Ok(None) => break,
                    Err(dropcat_ipc::IpcError::Io(msg)) if msg == "timeout" => continue,
                    Err(e) => return Err(e.to_string()),
                }
            }
            Ok(())
        }
    }
}

fn handle_daemon(cli: &Cli, data_dir: &Path, action: &DaemonAction) -> Result<(), String> {
    match action {
        DaemonAction::Status => {
            let probe = probe_runtime(data_dir, cli.socket.as_deref());
            match probe {
                RuntimeProbe::Running {
                    hello,
                    metadata,
                    socket_path,
                } => {
                    if cli.json {
                        print_json(&json!({
                            "running": true,
                            "hello": hello,
                            "metadata": metadata,
                            "socket_path": socket_path.to_string_lossy(),
                        }));
                    } else {
                        println!(
                            "运行中 | host_kind={} | pid={} | version={} | ipc={}",
                            hello.host_kind,
                            hello.pid,
                            hello.version,
                            socket_path.display()
                        );
                    }
                    Ok(())
                }
                RuntimeProbe::Stopped {
                    stale_metadata,
                    socket_path,
                } => {
                    if cli.json {
                        print_json(&json!({
                            "running": false,
                            "stale_metadata": stale_metadata,
                            "socket_path": socket_path.to_string_lossy(),
                        }));
                    } else {
                        println!("未运行（预期 IPC：{}）", socket_path.display());
                    }
                    Ok(())
                }
            }
        }
        DaemonAction::Stop => {
            match connect_client(cli, data_dir) {
                Ok(mut client) => {
                    let res = client
                        .call("daemon_shutdown", json!({}))
                        .map_err(|e| e.to_string())?;
                    drop(client);
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while Instant::now() < deadline {
                        if matches!(
                            probe_runtime(data_dir, cli.socket.as_deref()),
                            RuntimeProbe::Stopped { .. }
                        ) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    if cli.json {
                        print_json(&res);
                    } else {
                        println!("dropcatd 已停止。");
                    }
                    Ok(())
                }
                Err(ipc_err) => {
                    // Fallback: if dropcatd holds runtime.lock while still initializing
                    // (e.g. blocked on a macOS Keychain prompt before creating runtime.sock),
                    // verify the lock PID is an actual dropcatd process and stop it cleanly.
                    if let Some(pid) = stop_initializing_daemon_by_lock(data_dir, cli.socket.as_deref())? {
                        if cli.json {
                            print_json(&json!({ "ok": true, "pid": pid, "method": "signal" }));
                        } else {
                            println!("dropcatd（PID {pid}，初始化阶段）已停止。");
                        }
                        return Ok(());
                    }
                    Err(ipc_err)
                }
            }
        }
        DaemonAction::Start(args) => {
            if let RuntimeProbe::Running { hello, .. } =
                probe_runtime(data_dir, cli.socket.as_deref())
            {
                return Err(format!(
                    "本地抛猫核心已在运行（形态：{}，PID：{}）。",
                    hello.host_kind, hello.pid
                ));
            }
            let bin = find_dropcatd_binary();
            let mut cmd = Command::new(&bin);
            cmd.arg("--data-dir").arg(data_dir);
            if let Some(sock) = &cli.socket {
                cmd.arg("--socket").arg(sock);
            }
            if let Some(port) = args.port {
                cmd.arg("--port").arg(port.to_string());
            }
            if args.web {
                cmd.arg("--web");
            }
            if let Some(wp) = args.web_port {
                cmd.arg("--web-port").arg(wp.to_string());
            }
            if let Some(dir) = &args.web_ui_dir {
                cmd.arg("--web-ui-dir").arg(dir);
            }
            if args.no_mdns {
                cmd.arg("--no-mdns");
            }
            if let Some(ss) = &args.secret_store {
                cmd.arg("--secret-store").arg(ss);
            }

            if args.foreground {
                let status = cmd
                    .status()
                    .map_err(|e| format!("无法启动 {}：{e}", bin.display()))?;
                if status.success() {
                    return Ok(());
                }
                return Err(format!("dropcatd 异常退出（{status}）。"));
            }

            let start_log_path = data_dir.join("run").join("dropcatd-start.log");
            if let Some(parent) = start_log_path.parent() {
                let _ = fs::create_dir_all(parent);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
            let stderr_stdio = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&start_log_path)
                .map(Stdio::from)
                .unwrap_or_else(|_| Stdio::null());

            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(stderr_stdio);
            let mut child = cmd
                .spawn()
                .map_err(|e| format!("无法后台拉起 {}：{e}", bin.display()))?;
            let child_pid = child.id();

            let wait_secs = args.wait_timeout.clamp(3, 120);
            let start_at = Instant::now();
            let deadline = start_at + Duration::from_secs(wait_secs);
            let mut hinted_slow = false;
            while Instant::now() < deadline {
                if let Ok(Some(exit)) = child.try_wait() {
                    let detail = fs::read_to_string(&start_log_path)
                        .ok()
                        .map(|s| s.trim().to_owned())
                        .filter(|s| !s.is_empty());
                    return match detail {
                        Some(msg) => Err(format!("dropcatd 启动后退出（{exit}）：\n{msg}")),
                        None => Err(format!(
                            "dropcatd 启动后立即退出（{exit}），请运行 `dropcat daemon start --foreground` 查看详情。"
                        )),
                    };
                }
                if let RuntimeProbe::Running {
                    hello,
                    socket_path,
                    ..
                } = probe_runtime(data_dir, cli.socket.as_deref())
                {
                    if cli.json {
                        print_json(&json!({
                            "ok": true,
                            "pid": hello.pid,
                            "socket_path": socket_path.to_string_lossy(),
                        }));
                    } else {
                        println!(
                            "dropcatd 已在后台启动（PID {}，IPC：{}）",
                            hello.pid,
                            socket_path.display()
                        );
                    }
                    return Ok(());
                }
                if !hinted_slow && !cli.json && start_at.elapsed() >= Duration::from_secs(3) {
                    hinted_slow = true;
                    #[cfg(target_os = "macos")]
                    eprintln!(
                        "dropcatd（PID {child_pid}）仍在初始化… 若弹出 macOS 钥匙串授权框，请点击「始终允许」。"
                    );
                    #[cfg(not(target_os = "macos"))]
                    eprintln!("dropcatd（PID {child_pid}）仍在初始化，请稍候…");
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let log_path = default_log_path(data_dir);
            let start_tail = fs::read_to_string(&start_log_path)
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let mut msg = format!(
                "等待 dropcatd（PID {child_pid}）IPC 就绪超时（{wait_secs}s）。\n  运行日志：{}\n  启动输出：{}",
                log_path.display(),
                start_log_path.display()
            );
            #[cfg(target_os = "macos")]
            msg.push_str("\n  提示：若使用了默认数据目录，dropcatd 可能正在等待 macOS 钥匙串授权弹窗；确认授权后运行 `dropcat status` 即可。");
            if let Some(tail) = start_tail {
                msg.push_str(&format!("\n  启动 stderr：{tail}"));
            }
            Err(msg)
        }
    }
}

fn handle_doctor(cli: &Cli, data_dir: &Path) -> Result<(), String> {
    let lock_path = lock_file_path(data_dir);
    let probe = probe_runtime(data_dir, cli.socket.as_deref());
    let (running, info) = match probe {
        RuntimeProbe::Running { socket_path, .. } => {
            let info = IpcClient::connect(&socket_path)
                .ok()
                .and_then(|mut c| c.call("daemon_info", json!({})).ok());
            (true, info)
        }
        RuntimeProbe::Stopped { .. } => (false, None),
    };
    let report = json!({
        "data_dir": data_dir.to_string_lossy(),
        "data_dir_exists": data_dir.is_dir(),
        "lock_file": lock_path.to_string_lossy(),
        "lock_file_exists": lock_path.is_file(),
        "history_db_exists": data_dir.join("history.sqlite").is_file(),
        "devices_db_exists": data_dir.join("devices.sqlite").is_file(),
        "daemon_running": running,
        "daemon_info": info,
    });
    if cli.json {
        print_json(&report);
        return Ok(());
    }
    println!("抛猫本地环境诊断（dropcat doctor）");
    println!("  数据目录   : {} ({})", data_dir.display(), if data_dir.is_dir() { "存在" } else { "尚未初始化" });
    println!("  历史数据库 : {}", if data_dir.join("history.sqlite").is_file() { "存在（SQLCipher 加密）" } else { "尚未创建" });
    println!("  设备数据库 : {}", if data_dir.join("devices.sqlite").is_file() { "存在（明文配对库）" } else { "尚未创建" });
    println!("  后台核心   : {}", if running { "运行中（IPC 可达）" } else { "未运行" });
    if let Some(d) = report.get("daemon_info").filter(|v| !v.is_null()) {
        println!("  身份状态   : {} ({})", d["identity"]["status"].as_str().unwrap_or(""), d["identity"]["protection_level"].as_str().unwrap_or(""));
        println!("  P2P 端口   : {}", d["listen_port"]);
        println!(
            "  Web 模式   : {}",
            if d["web"]["running"].as_bool().unwrap_or(false) {
                format!(
                    "{}（活跃连接 {}）",
                    d["web"]["url"].as_str().unwrap_or(""),
                    d["web"]["active_connections"].as_u64().unwrap_or(0)
                )
            } else {
                "已关闭".into()
            }
        );
        println!("  Web 资源   : {} ({})", d["web_ui_dir"].as_str().unwrap_or(""), if d["web_ui_ready"].as_bool().unwrap_or(false) { "就绪" } else { "缺失" });
        println!("  运行日志   : {}", d["log_file_path"].as_str().unwrap_or(""));
        if let Some(err) = d["history_error"].as_str() {
            println!("  [异常] 历史库：{err}");
        }
    } else {
        println!("  预期日志   : {}", default_log_path(data_dir).display());
    }
    Ok(())
}

fn handle_web(cli: &Cli, data_dir: &Path, action: &WebAction) -> Result<(), String> {
    let mut client = connect_client(cli, data_dir)?;
    match action {
        WebAction::Status => {
            let status = client.call("web_status", json!({})).map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&status);
                return Ok(());
            }
            if status["running"].as_bool().unwrap_or(false) {
                println!(
                    "Web 模式：运行中 | {} | TLS={} | 活跃连接={}",
                    status["url"].as_str().unwrap_or(""),
                    status["tls_mode"].as_str().unwrap_or("off"),
                    status["active_connections"].as_u64().unwrap_or(0)
                );
                if let Some(fp) = status["cert_fingerprint"].as_str() {
                    println!("  证书 SHA-256：{fp}");
                }
            } else {
                println!(
                    "Web 模式：已关闭（配置端口 {}，零事件转发开销）",
                    status["port"].as_u64().unwrap_or(47891)
                );
            }
            Ok(())
        }
        WebAction::Start {
            port,
            tls,
            cert,
            key,
        } => {
            let mut params = serde_json::Map::new();
            params.insert("enabled".into(), Value::Bool(true));
            if let Some(p) = port {
                params.insert("port".into(), json!(p));
            }
            if let Some(t) = tls {
                params.insert("tls_mode".into(), json!(t.as_str()));
            }
            if let Some(c) = cert {
                params.insert("cert_path".into(), json!(c.to_string_lossy()));
            }
            if let Some(k) = key {
                params.insert("key_path".into(), json!(k.to_string_lossy()));
            }
            let status = client
                .call("web_set_config", Value::Object(params))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&status);
            } else {
                println!("本地 Web 服务已启动：{}", status["url"].as_str().unwrap_or(""));
            }
            Ok(())
        }
        WebAction::Stop => {
            let status = client
                .call("web_set_config", json!({ "enabled": false }))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&status);
            } else {
                println!("本地 Web 服务已停止并卸载。");
            }
            Ok(())
        }
        WebAction::Open { no_start, no_browser } => {
            let res = client
                .call("web_create_bootstrap_url", json!({ "auto_start": !no_start }))
                .map_err(|e| e.to_string())?;
            let url = res["url"]
                .as_str()
                .ok_or_else(|| "服务端未返回启动链接。".to_owned())?;
            if !*no_browser {
                open_browser(url)?;
            }
            if cli.json {
                print_json(&res);
            } else if *no_browser {
                println!("{url}");
            } else {
                println!("已在浏览器中打开抛猫 Web 端（一次性启动链接 30 秒内有效）。");
            }
            Ok(())
        }
        WebAction::Url { start } => {
            let res = client
                .call("web_create_bootstrap_url", json!({ "auto_start": start }))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
            } else {
                println!("{}", res["url"].as_str().unwrap_or(""));
            }
            Ok(())
        }
        WebAction::Revoke => {
            let res = client
                .call("web_revoke_sessions", json!({}))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
            } else {
                println!("已撤销所有 Web 浏览器会话。");
            }
            Ok(())
        }
        WebAction::CertGenerate => {
            let res = client
                .call("web_generate_self_signed_cert", json!({}))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
            } else {
                println!("已生成本地自签证书：");
                println!("  证书路径 : {}", res["cert_path"].as_str().unwrap_or(""));
                println!("  私钥路径 : {}", res["key_path"].as_str().unwrap_or(""));
                println!("  SHA-256  : {}", res["fingerprint_sha256"].as_str().unwrap_or(""));
            }
            Ok(())
        }
    }
}

fn handle_devices(cli: &Cli, data_dir: &Path, action: &DevicesAction) -> Result<(), String> {
    let mut client = connect_client(cli, data_dir)?;
    match action {
        DevicesAction::List => {
            let devs = client
                .call("devices_snapshot", json!({}))
                .map_err(|e| e.to_string())?;
            let snap = client
                .call("app_snapshot", json!({}))
                .map_err(|e| e.to_string())?;
            let list = extract_devices_list(&devs);
            if cli.json {
                print_json(&json!({
                    "devices": list,
                    "online_devices": snap["online_devices"],
                    "revision": snap["revision"],
                }));
                return Ok(());
            }
            if list.is_empty() {
                println!("暂无已配对设备。");
                return Ok(());
            }
            let online_map: HashMap<String, (String, String)> = snap["online_devices"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|p| {
                            let id = p["device_id"].as_str()?.to_owned();
                            let kind = p["transport_kind"].as_str().unwrap_or("lan").to_owned();
                            let addr = p["address"].as_str().unwrap_or("").to_owned();
                            Some((id, (kind, addr)))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let title_col = list
                .iter()
                .map(|d| {
                    let pin = if d["pinned_at_ms"].as_i64().is_some_and(|v| v > 0) {
                        "★ "
                    } else {
                        ""
                    };
                    let name = d["name"].as_str().unwrap_or("");
                    let note = d["note"].as_str().unwrap_or("").trim();
                    let label = if note.is_empty() {
                        format!("{pin}{name}")
                    } else {
                        format!("{pin}{note} ({name})")
                    };
                    display_width(&label)
                })
                .max()
                .unwrap_or(12)
                .clamp(12, 32);
            for d in list {
                let id = d["id"].as_str().unwrap_or("");
                let pin = if d["pinned_at_ms"].as_i64().is_some_and(|v| v > 0) {
                    "★ "
                } else {
                    ""
                };
                let name = d["name"].as_str().unwrap_or("");
                let note = d["note"].as_str().unwrap_or("").trim();
                let title = if note.is_empty() {
                    format!("{pin}{name}")
                } else {
                    format!("{pin}{note} ({name})")
                };
                let state = d["pairing_state"].as_str().unwrap_or("available");
                let fallback_addr = d["last_known_address"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("-");
                let (status, addr) = match online_map.get(id) {
                    Some((kind, addr)) => (
                        format!("在线/{kind}"),
                        if addr.is_empty() { "-" } else { addr.as_str() },
                    ),
                    None if state != "available" => (format!("已解除({state})"), fallback_addr),
                    None => ("离线".into(), fallback_addr),
                };
                let unread = d["unread_count"].as_u64().unwrap_or(0);
                println!(
                    "{}…  {}  {}  未读={:<3}  {}",
                    &id[..id.len().min(12)],
                    pad_display_width(&title, title_col),
                    pad_display_width(&status, 14),
                    unread,
                    addr
                );
            }
            Ok(())
        }
        DevicesAction::Connect { peer } => {
            let peer_id = resolve_peer_id(&mut client, peer)?;
            let res = client
                .call("connect_paired", json!({ "device_id": peer_id }))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
            } else {
                println!("已触发重连请求（peer={}…）。", &peer_id[..peer_id.len().min(12)]);
            }
            Ok(())
        }
        DevicesAction::Unpair { peer } => {
            let peer_id = resolve_peer_id(&mut client, peer)?;
            let res = client
                .call("unpair_device", json!({ "device_id": peer_id }))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
            } else {
                println!("已解除配对（peer={}…，历史记录已保留）。", &peer_id[..peer_id.len().min(12)]);
            }
            Ok(())
        }
        DevicesAction::Note { peer, note } => {
            let peer_id = resolve_peer_id(&mut client, peer)?;
            let res = client
                .call(
                    "update_device_note",
                    json!({ "device_id": peer_id, "note": note }),
                )
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
            } else {
                println!("已更新设备备注。");
            }
            Ok(())
        }
        DevicesAction::Paths { peer } => {
            let peer_id = resolve_peer_id(&mut client, peer)?;
            let res = client
                .call("peer_paths", json!({ "device_id": peer_id }))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
                return Ok(());
            }
            let list = res.as_array().cloned().unwrap_or_default();
            if list.is_empty() {
                println!("当前无活跃传输通道。");
                return Ok(());
            }
            for p in list {
                let mark = if p["is_active"].as_bool().unwrap_or(false) { "*" } else { " " };
                let verified = if p["verified"].as_bool().unwrap_or(false) {
                    "已验证"
                } else {
                    "未验证"
                };
                let rtt = match p["rtt_ms"].as_u64() {
                    Some(ms) => format!("{ms}ms"),
                    None => "-".into(),
                };
                println!(
                    "{mark} {:<14} {:<26} {}  rtt={}",
                    p["transport_kind"].as_str().unwrap_or(""),
                    p["address"].as_str().unwrap_or(""),
                    verified,
                    rtt
                );
            }
            Ok(())
        }
    }
}

fn handle_pair(cli: &Cli, data_dir: &Path, action: &PairAction) -> Result<(), String> {
    let mut client = connect_client(cli, data_dir)?;
    match action {
        PairAction::Start { duration } => {
            let res = client
                .call("enter_pairing_mode", json!({ "duration_seconds": duration }))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
            } else {
                let effective = res["remaining_seconds"].as_u64().unwrap_or(*duration);
                println!("已进入配对模式（有效期 {effective} 秒）。");
            }
            Ok(())
        }
        PairAction::Stop => {
            let res = client
                .call("exit_pairing_mode", json!({}))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
            } else {
                println!("已退出配对模式。");
            }
            Ok(())
        }
        PairAction::Scan => {
            let lan = client
                .call("discovered_candidates", json!({}))
                .map_err(|e| e.to_string())?;
            let snap = client
                .call("app_snapshot", json!({}))
                .map_err(|e| e.to_string())?;
            let relay = snap["relay_pairing_peers"].clone();
            let dev_relay = snap["device_relay_pairing_candidates"].clone();
            if cli.json {
                print_json(&json!({
                    "lan": lan,
                    "relay": relay,
                    "device_relay": dev_relay,
                }));
                return Ok(());
            }
            if !snap["pairing_mode_active"].as_bool().unwrap_or(false) {
                println!("当前未开启配对模式（请先运行 `dropcat pair start` 再扫描候选设备）。");
                return Ok(());
            }
            let lan_list = lan.as_array().cloned().unwrap_or_default();
            println!("局域网发现候选（{}）：", lan_list.len());
            for c in lan_list {
                println!(
                    "  {}  {}:{}  [{}]",
                    c["display_name"].as_str().unwrap_or(""),
                    c["address"].as_str().unwrap_or(""),
                    c["port"].as_u64().unwrap_or(0),
                    c["source"].as_str().unwrap_or("")
                );
            }
            if let Some(rel_list) = relay.as_array().filter(|l| !l.is_empty()) {
                println!("公网 Relay 候选（{}）：", rel_list.len());
                for c in rel_list {
                    println!(
                        "  {}  did_prefix={}",
                        c["display_name"].as_str().unwrap_or("未命名"),
                        c["did_prefix"].as_str().unwrap_or("")
                    );
                }
            }
            if let Some(dr_list) = dev_relay.as_array().filter(|l| !l.is_empty()) {
                println!("设备中继候选（{}）：", dr_list.len());
                for c in dr_list {
                    let peer = c["peer"].as_str().unwrap_or("");
                    let via = c["via"].as_str().unwrap_or("");
                    println!(
                        "  {}  peer={}…  via={}…  window={}",
                        c["display_name"].as_str().unwrap_or("未命名"),
                        &peer[..peer.len().min(12)],
                        &via[..via.len().min(12)],
                        c["window"].as_str().unwrap_or("")
                    );
                }
            }
            Ok(())
        }
        PairAction::Connect { address } => {
            let (host, port) = parse_host_port(address)?;
            let res = client
                .call("connect_pairing", json!({ "host": host, "port": port }))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
            } else {
                println!("已向 {host}:{port} 发起配对连接，请运行 `dropcat pair status` 核对 6 位校验码。");
            }
            Ok(())
        }
        PairAction::Status => {
            let snap = client
                .call("app_snapshot", json!({}))
                .map_err(|e| e.to_string())?;
            let pairing = &snap["active_pairing"];
            if cli.json {
                print_json(&json!({
                    "pairing_mode_active": snap["pairing_mode_active"],
                    "pairing_remaining_seconds": snap["pairing_remaining_seconds"],
                    "active_pairing": pairing,
                }));
                return Ok(());
            }
            println!(
                "配对模式：{}（剩余 {} 秒）",
                if snap["pairing_mode_active"].as_bool().unwrap_or(false) { "开启" } else { "关闭" },
                snap["pairing_remaining_seconds"].as_u64().unwrap_or(0)
            );
            let phase_label = match pairing["phase"].as_u64().unwrap_or(0) {
                0 => "idle（空闲）",
                1 => "handshaking（握手中）",
                2 => "awaiting_confirmation（等待核对 SAS 校验码）",
                3 => "commit_uncertain（提交确认中）",
                4 => "completed（配对完成）",
                5 => "failed（配对失败）",
                _ => "unknown",
            };
            println!("当前阶段：{phase_label}");
            if let Some(code) = pairing["sas_code"].as_str().filter(|s| !s.is_empty()) {
                println!(
                    "对端设备：{}（attempt_id={}）",
                    pairing["peer_name"].as_str().unwrap_or(""),
                    pairing["attempt_id"].as_u64().unwrap_or(0)
                );
                println!("SAS 校验码：{code}");
            }
            Ok(())
        }
        PairAction::Confirm { attempt } => {
            let attempt_id = match attempt {
                Some(id) => *id,
                None => {
                    let snap = client
                        .call("app_snapshot", json!({}))
                        .map_err(|e| e.to_string())?;
                    snap["active_pairing"]["attempt_id"]
                        .as_u64()
                        .filter(|&v| v > 0)
                        .ok_or_else(|| "当前没有待确认的配对会话。".to_owned())?
                }
            };
            let res = client
                .call("confirm_pairing", json!({ "attempt_id": attempt_id }))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
            } else {
                println!("已确认配对（attempt_id={attempt_id}）。");
            }
            Ok(())
        }
        PairAction::Reject { attempt } => {
            let attempt_id = match attempt {
                Some(id) => *id,
                None => {
                    let snap = client
                        .call("app_snapshot", json!({}))
                        .map_err(|e| e.to_string())?;
                    snap["active_pairing"]["attempt_id"]
                        .as_u64()
                        .filter(|&v| v > 0)
                        .ok_or_else(|| "当前没有待拒绝的配对会话。".to_owned())?
                }
            };
            let res = client
                .call("reject_pairing", json!({ "attempt_id": attempt_id }))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
            } else {
                println!("已拒绝配对（attempt_id={attempt_id}）。");
            }
            Ok(())
        }
    }
}

fn handle_files(cli: &Cli, data_dir: &Path, action: &FilesAction) -> Result<(), String> {
    let mut client = connect_client(cli, data_dir)?;
    match action {
        FilesAction::Pending => {
            let snap = client
                .call("app_snapshot", json!({}))
                .map_err(|e| e.to_string())?;
            let offers = &snap["pending_file_offers"];
            if cli.json {
                print_json(offers);
                return Ok(());
            }
            let list = offers.as_array().cloned().unwrap_or_default();
            if list.is_empty() {
                println!("当前无待确认的文件传输请求。");
                return Ok(());
            }
            for o in &list {
                for line in format_pending_offer_lines(o) {
                    println!("{line}");
                }
            }
            Ok(())
        }
        FilesAction::Accept { request_id, dir } => {
            let snap = client
                .call("app_snapshot", json!({}))
                .map_err(|e| e.to_string())?;
            let offers = snap["pending_file_offers"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let resolved_id = resolve_pending_offer_in_list(offers, request_id)?["request_id"]
                .as_str()
                .unwrap_or(request_id)
                .to_owned();
            let resolved_dir = dir.as_deref().map(resolve_cli_dir).transpose()?;
            let mut params = json!({ "request_id": resolved_id });
            if let Some(save_dir) = &resolved_dir {
                params["save_dir"] = Value::String(save_dir.to_string_lossy().into_owned());
            }
            let res = client
                .call("accept_file_offer", params)
                .map_err(|e| e.to_string())?;
            let effective_dir = resolved_dir
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .or_else(|| snap["effective_download_dir"].as_str().map(str::to_owned))
                .unwrap_or_default();
            if cli.json {
                print_json(&json!({
                    "ok": res,
                    "request_id": resolved_id,
                    "save_dir": effective_dir,
                }));
            } else if effective_dir.is_empty() {
                println!("已接收文件请求：{resolved_id}");
            } else {
                println!("已接收文件请求：{resolved_id}（保存目录：{effective_dir}）");
            }
            Ok(())
        }
        FilesAction::Reject { request_id } => {
            let snap = client
                .call("app_snapshot", json!({}))
                .map_err(|e| e.to_string())?;
            let offers = snap["pending_file_offers"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let resolved_id = resolve_pending_offer_in_list(offers, request_id)?["request_id"]
                .as_str()
                .unwrap_or(request_id)
                .to_owned();
            let res = client
                .call("reject_file_offer", json!({ "request_id": resolved_id }))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&json!({ "ok": res, "request_id": resolved_id }));
            } else {
                println!("已拒绝文件请求：{resolved_id}");
            }
            Ok(())
        }
    }
}

fn handle_groups(cli: &Cli, data_dir: &Path, action: &GroupsAction) -> Result<(), String> {
    let mut client = connect_client(cli, data_dir)?;
    match action {
        GroupsAction::List => {
            let res = client
                .call("group_request", json!({ "request": { "action": "list" } }))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
                return Ok(());
            }
            let list = res["groups"].as_array().cloned().unwrap_or_default();
            if list.is_empty() {
                println!("暂无群聊。");
                return Ok(());
            }
            let name_col = list
                .iter()
                .map(|g| display_width(g["name"].as_str().unwrap_or("")))
                .max()
                .unwrap_or(10)
                .clamp(10, 28);
            for g in list {
                let id = g["id"].as_str().unwrap_or("");
                println!(
                    "{}…  {}  状态={:<8}  未读={}",
                    &id[..id.len().min(12)],
                    pad_display_width(g["name"].as_str().unwrap_or(""), name_col),
                    g["status"].as_str().unwrap_or(""),
                    g["unread"].as_u64().unwrap_or(0)
                );
            }
            Ok(())
        }
        GroupsAction::Send {
            group,
            text,
            markdown,
        } => {
            let group_id = resolve_group_id(&mut client, group)?;
            let res = client
                .call(
                    "group_request",
                    json!({
                        "request": {
                            "action": "send",
                            "group_id": group_id,
                            "text": text,
                            "markdown": markdown,
                        }
                    }),
                )
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
            } else {
                println!("已发送群消息（id={}）。", res["id"].as_str().unwrap_or(""));
            }
            Ok(())
        }
        GroupsAction::SendFile {
            group,
            paths,
            image,
        } => {
            let group_id = resolve_group_id(&mut client, group)?;
            let mut results = Vec::with_capacity(paths.len());
            for path in paths {
                let abs = fs::canonicalize(path)
                    .map_err(|e| format!("无法读取本地文件 {}：{e}", path.display()))?;
                let res = client
                    .call(
                        "group_request",
                        json!({
                            "request": {
                                "action": "share",
                                "group_id": group_id,
                                "path": abs.to_string_lossy(),
                                "image": image,
                            }
                        }),
                    )
                    .map_err(|e| e.to_string())?;
                results.push(json!({
                    "path": abs.to_string_lossy(),
                    "id": res["id"],
                }));
            }
            if cli.json {
                print_json(&json!({ "group_id": group_id, "items": results }));
            } else {
                let label = if *image { "群图片" } else { "群文件" };
                for item in &results {
                    println!(
                        "已发送{label}：{}（id={}）",
                        item["path"].as_str().unwrap_or(""),
                        item["id"].as_str().unwrap_or("")
                    );
                }
            }
            Ok(())
        }
        GroupsAction::Files { group, limit } => {
            let group_id = resolve_group_id(&mut client, group)?;
            let timeline = client
                .call(
                    "group_request",
                    json!({
                        "request": {
                            "action": "timeline",
                            "group_id": group_id,
                            "limit": limit,
                        }
                    }),
                )
                .map_err(|e| e.to_string())?;
            let files = extract_group_files(&timeline);
            if cli.json {
                print_json(&json!({ "group_id": group_id, "files": files }));
                return Ok(());
            }
            if files.is_empty() {
                println!("该群聊近期记录中暂无文件或图片。");
                return Ok(());
            }
            for f in &files {
                let fid = f["file_id"].as_str().unwrap_or("");
                let short_id = &fid[..fid.len().min(12)];
                let label = if f["kind"].as_str() == Some("image") {
                    "图片"
                } else {
                    "文件"
                };
                let name = f["name"].as_str().unwrap_or("未命名");
                let size = format_bytes(f["size"].as_u64().unwrap_or(0));
                let sender = f["sender"].as_str().unwrap_or("");
                let state = f["state"].as_str().unwrap_or("unknown");
                let path_hint = f["local_path"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(|p| format!("  路径={p}"))
                    .unwrap_or_default();
                println!(
                    "{short_id}…  [{label}] {name} ({size})  发送者={sender}  状态={state}{path_hint}"
                );
            }
            Ok(())
        }
        GroupsAction::Download {
            group,
            file_id,
            dir,
        } => {
            let group_id = resolve_group_id(&mut client, group)?;
            let timeline = client
                .call(
                    "group_request",
                    json!({
                        "request": {
                            "action": "timeline",
                            "group_id": group_id,
                            "limit": 500,
                        }
                    }),
                )
                .map_err(|e| e.to_string())?;
            let files = extract_group_files(&timeline);
            let target = resolve_group_file_in_list(&files, file_id)?;
            let resolved_file_id = target["file_id"].as_str().unwrap_or(file_id).to_owned();
            let resolved_name = target["name"].as_str().unwrap_or(&resolved_file_id).to_owned();
            let resolved_dir = dir.as_deref().map(resolve_cli_dir).transpose()?;
            let mut req = json!({
                "action": "download",
                "group_id": group_id,
                "file_id": resolved_file_id,
            });
            if let Some(dest) = &resolved_dir {
                req["destination"] = Value::String(dest.to_string_lossy().into_owned());
            }
            let res = client
                .call("group_request", json!({ "request": req }))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&res);
                return Ok(());
            }
            let state = res["state"].as_str().unwrap_or("unknown");
            let dest = res["destination"].as_str().unwrap_or("");
            let short_id = &resolved_file_id[..resolved_file_id.len().min(12)];
            match state {
                "available" => {
                    if let Some(path) = res["local_path"].as_str().filter(|s| !s.is_empty()) {
                        println!("群文件已在本地：{path}");
                    } else {
                        println!("群文件已就绪：{resolved_name}（file_id={short_id}…）");
                    }
                    Ok(())
                }
                "fetching" => {
                    println!(
                        "已开始下载群文件：{resolved_name}（file_id={short_id}…，保存目录：{dest}）"
                    );
                    Ok(())
                }
                "source_offline" => Err(format!(
                    "暂时无法下载群文件 {resolved_name}（file_id={short_id}…）：来源成员当前不在线。"
                )),
                "blocked_by_relay_limit" => Err(format!(
                    "无法经公网中继下载群文件 {resolved_name}（file_id={short_id}…）：文件达到 200 MiB 中继上限，请等待局域网直连。"
                )),
                "unavailable" => Err(format!(
                    "群文件 {resolved_name}（file_id={short_id}…）已超过可分享有效期，无法下载。"
                )),
                "file_missing" => Err(format!(
                    "本机源群文件已丢失：{resolved_name}（file_id={short_id}…）。"
                )),
                other => {
                    println!(
                        "群文件下载请求已提交：{resolved_name}（file_id={short_id}…，当前状态={other}）"
                    );
                    Ok(())
                }
            }
        }
        GroupsAction::Messages {
            group,
            limit,
            mark_read,
        } => {
            let group_id = resolve_group_id(&mut client, group)?;
            let res = client
                .call(
                    "group_request",
                    json!({
                        "request": {
                            "action": "timeline",
                            "group_id": group_id,
                            "limit": limit,
                        }
                    }),
                )
                .map_err(|e| e.to_string())?;
            if *mark_read {
                if let Some(through) = res["latest"].as_i64().filter(|&v| v > 0) {
                    let seen: Vec<String> = res["read_pending_ids"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default();
                    client
                        .call(
                            "group_request",
                            json!({
                                "request": {
                                    "action": "read",
                                    "group_id": group_id,
                                    "through": through,
                                    "seen": seen,
                                }
                            }),
                        )
                        .map_err(|e| format!("标记群聊已读失败：{e}"))?;
                }
            }
            if cli.json {
                print_json(&res);
                return Ok(());
            }
            let events = res["events"].as_array().cloned().unwrap_or_default();
            if events.is_empty() {
                println!("暂无群消息记录。");
                return Ok(());
            }
            let member_names: HashMap<String, String> = res["members"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|m| {
                            let id = m["id"].as_str()?.to_owned();
                            let name = m["name"].as_str()?.to_owned();
                            Some((id, name))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let local_id = res["local_id"].as_str();
            for e in &events {
                println!("{}", format_group_event_line(e, &member_names, local_id));
            }
            Ok(())
        }
    }
}

fn handle_settings(cli: &Cli, data_dir: &Path, action: &SettingsAction) -> Result<(), String> {
    let mut client = connect_client(cli, data_dir)?;
    match action {
        SettingsAction::Get => {
            let s = client
                .call("get_settings", json!({}))
                .map_err(|e| e.to_string())?;
            if cli.json {
                print_json(&s);
                return Ok(());
            }
            let yn = |v: &Value| if v.as_bool().unwrap_or(false) { "开启" } else { "关闭" };
            println!("抛猫当前配置");
            println!("  设备展示名 : {}", s["device_name"].as_str().unwrap_or("（跟随系统主机名）"));
            println!("  下载目录   : {}", s["download_directory"].as_str().unwrap_or("（系统默认下载目录）"));
            println!("  接收前确认 : {}", yn(&s["file_transfer_prompt"]));
            println!("  公网中继   : {}", yn(&s["relay_enabled"]));
            println!("  中继地址   : {}", s["relay_url"].as_str().unwrap_or("（未设置）"));
            println!(
                "  Web 模式   : {}（端口 {}，TLS={}）",
                yn(&s["web_enabled"]),
                s["web_port"].as_u64().unwrap_or(47891),
                s["web_tls_mode"].as_str().unwrap_or("off")
            );
            println!(
                "  通知开关   : 配对={} / 文件={} / 消息={}",
                yn(&s["pairing_notifications"]),
                yn(&s["file_notifications"]),
                yn(&s["message_notifications"])
            );
            Ok(())
        }
        SettingsAction::Set {
            name,
            clear_name,
            download_dir,
            clear_download_dir,
            relay_enabled,
            relay_url,
            file_prompt,
            pairing_notifications,
            file_notifications,
            message_notifications,
        } => {
            let has_change = name.is_some()
                || *clear_name
                || download_dir.is_some()
                || *clear_download_dir
                || relay_enabled.is_some()
                || relay_url.is_some()
                || file_prompt.is_some()
                || pairing_notifications.is_some()
                || file_notifications.is_some()
                || message_notifications.is_some();
            if !has_change {
                return Err("请至少提供一个要修改的设置选项（运行 `dropcat settings set --help` 查看）。".into());
            }
            let mut s = client
                .call("get_settings", json!({}))
                .map_err(|e| e.to_string())?;
            if let Some(obj) = s.as_object_mut() {
                if *clear_name {
                    obj.insert("device_name".into(), Value::Null);
                } else if let Some(v) = name {
                    obj.insert("device_name".into(), json!(v));
                }
                if *clear_download_dir {
                    obj.insert("download_directory".into(), Value::Null);
                } else if let Some(v) = download_dir {
                    obj.insert("download_directory".into(), json!(v));
                }
                if let Some(v) = relay_enabled {
                    obj.insert("relay_enabled".into(), json!(v));
                }
                if let Some(v) = relay_url {
                    obj.insert("relay_url".into(), json!(v));
                }
                if let Some(v) = file_prompt {
                    obj.insert("file_transfer_prompt".into(), json!(v));
                }
                if let Some(v) = pairing_notifications {
                    obj.insert("pairing_notifications".into(), json!(v));
                }
                if let Some(v) = file_notifications {
                    obj.insert("file_notifications".into(), json!(v));
                }
                if let Some(v) = message_notifications {
                    obj.insert("message_notifications".into(), json!(v));
                }
            }
            client
                .call("save_settings", json!({ "settings": s }))
                .map_err(|e| e.to_string())?;
            let refreshed = client
                .call("get_settings", json!({}))
                .unwrap_or(s);
            if cli.json {
                print_json(&refreshed);
            } else {
                println!("设置已保存。");
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_ipv6_host_port() {
        assert_eq!(
            parse_host_port("192.168.1.5:47890").unwrap(),
            ("192.168.1.5".to_owned(), 47890)
        );
        assert_eq!(
            parse_host_port("[2001:db8::1]:47890").unwrap(),
            ("2001:db8::1".to_owned(), 47890)
        );
        assert!(parse_host_port("invalid").is_err());
    }

    #[test]
    fn extracts_devices_from_bare_array_or_object() {
        let arr = json!([{ "id": "a" }, { "id": "b" }]);
        assert_eq!(extract_devices_list(&arr).len(), 2);
        let obj = json!({ "devices": [{ "id": "c" }] });
        assert_eq!(extract_devices_list(&obj).len(), 1);
    }

    #[test]
    fn picks_newest_incoming_cursor_regardless_of_sort_order() {
        let desc = vec![
            json!({
                "type": "message",
                "data": { "direction": "outgoing", "created_at_ms": 300, "message_id": "m3" }
            }),
            json!({
                "type": "file",
                "data": { "direction": "incoming", "created_at_ms": 200, "file_id": "f2" }
            }),
            json!({
                "type": "message",
                "data": { "direction": "incoming", "created_at_ms": 100, "message_id": "m1" }
            }),
        ];
        let cursor = latest_incoming_cursor(&desc).expect("should find newest incoming");
        assert_eq!(cursor["created_at_ms"], 200);
        assert_eq!(cursor["kind"], "file");
        assert_eq!(cursor["id"], "f2");

        let mut asc = desc.clone();
        asc.reverse();
        assert_eq!(latest_incoming_cursor(&asc).unwrap(), cursor);
    }

    #[test]
    fn formats_group_events_with_member_names_and_media() {
        let members = HashMap::from([
            ("peer1".to_owned(), "超帅".to_owned()),
            ("me".to_owned(), "mac mini".to_owned()),
        ]);
        let notice = json!({
            "kind": "group_members_added",
            "sender_id": "",
            "payload": { "text": "超帅邀请mac mini加入群聊" }
        });
        assert_eq!(
            format_group_event_line(&notice, &members, Some("me")),
            "[系统] 超帅邀请mac mini加入群聊"
        );
        let text = json!({
            "kind": "text",
            "sender_id": "me",
            "payload": { "text": "hi" }
        });
        assert_eq!(
            format_group_event_line(&text, &members, Some("me")),
            "[我(mac mini)] hi"
        );
        let image = json!({
            "kind": "image",
            "sender_id": "peer1",
            "payload": { "name": "a.png", "size": 2048 },
            "asset": { "state": "available" }
        });
        assert_eq!(
            format_group_event_line(&image, &members, Some("me")),
            "[超帅] [图片: a.png | 2.0 KiB | available]"
        );
        let file = json!({
            "kind": "file",
            "sender_id": "peer1",
            "payload": { "file_id": "abcdef0123456789abcdef0123456789", "name": "spec.pdf", "size": 4096 },
            "asset": { "id": "abcdef0123456789abcdef0123456789", "state": "remote" }
        });
        assert_eq!(
            format_group_event_line(&file, &members, Some("me")),
            "[超帅] [文件: spec.pdf | 4.0 KiB | remote | id=abcdef012345]"
        );
    }

    #[test]
    fn resolves_pending_file_offer_by_unique_prefix_and_formats_files() {
        let offers = vec![
            json!({
                "request_id": "aa11223344556677889900aabbccddeeff",
                "peer_name": "超帅",
                "total_bytes": 3072,
                "files": [
                    { "file_id": "f1", "name": "a.txt", "size": 1024 },
                    { "file_id": "f2", "name": "b.pdf", "size": 2048 }
                ]
            }),
            json!({
                "request_id": "aa99887766554433221100ffeeddccbbaa",
                "peer_name": "mac mini",
                "total_bytes": 512,
                "files": [
                    { "file_id": "f3", "name": "c.bin", "size": 512 }
                ]
            }),
        ];
        assert_eq!(
            resolve_pending_offer_in_list(&offers, "aa11").unwrap()["request_id"],
            "aa11223344556677889900aabbccddeeff"
        );
        assert!(resolve_pending_offer_in_list(&offers, "aa").is_err());
        assert!(resolve_pending_offer_in_list(&offers, "ff00").is_err());

        let lines = format_pending_offer_lines(&offers[0]);
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("aa1122334455…"));
        assert!(lines[0].contains("超帅"));
        assert!(lines[1].contains("a.txt (1.0 KiB)"));
        assert!(lines[2].contains("b.pdf (2.0 KiB)"));
    }

    #[test]
    fn extracts_and_resolves_group_files_by_prefix_or_name() {
        let timeline = json!({
            "local_id": "me",
            "members": [
                { "id": "me", "name": "mac mini" },
                { "id": "peer1", "name": "超帅" }
            ],
            "events": [
                { "kind": "text", "sender_id": "peer1", "payload": { "text": "hello" } },
                {
                    "kind": "file",
                    "sender_id": "peer1",
                    "payload": { "file_id": "11223344556677889900aabbccddeeff", "name": "doc.pdf", "size": 4096 },
                    "asset": { "id": "11223344556677889900aabbccddeeff", "state": "remote", "local_path": null },
                    "created_at": 100
                },
                {
                    "kind": "image",
                    "sender_id": "me",
                    "payload": { "file_id": "1199887766554433221100aabbccddeeff", "name": "pic.png", "size": 1024 },
                    "asset": { "id": "1199887766554433221100aabbccddeeff", "state": "available", "local_path": "/tmp/pic.png" },
                    "created_at": 200
                }
            ]
        });
        let files = extract_group_files(&timeline);
        assert_eq!(files.len(), 2);
        assert_eq!(files[0]["sender"], "超帅");
        assert_eq!(files[1]["sender"], "我(mac mini)");
        assert_eq!(files[1]["local_path"], "/tmp/pic.png");

        assert_eq!(
            resolve_group_file_in_list(&files, "1122").unwrap()["name"],
            "doc.pdf"
        );
        assert_eq!(
            resolve_group_file_in_list(&files, "pic.png").unwrap()["file_id"],
            "1199887766554433221100aabbccddeeff"
        );
        assert!(resolve_group_file_in_list(&files, "11").is_err());
    }
}
