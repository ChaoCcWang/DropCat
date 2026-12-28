use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use rustls::{ServerConnection, StreamOwned};

use crate::auth::{
    build_clear_session_cookie, build_session_cookie, extract_session_cookie, validate_host,
    validate_origin, AuthState,
};
use crate::backend::{
    MediaBody, MediaKind, MediaRequest, UploadStore, WebRuntimeBackend, MAX_STAGED_UPLOAD_BYTES,
};
use crate::ws::{run_websocket_connection, LazySubscriptionHub};

/// Concrete HTTP/WS transport stream (plain TCP or rustls TLS).
/// Exposes the actual underlying `TcpStream` directly so `SO_RCVTIMEO` / `SO_SNDTIMEO`
/// are applied to the socket handle performing I/O (on Windows, `TcpStream::try_clone`
/// does NOT propagate socket timeout options across duplicated handles).
pub enum WebStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ServerConnection, TcpStream>>),
}

impl WebStream {
    pub fn tcp_stream(&self) -> &TcpStream {
        match self {
            Self::Plain(tcp) => tcp,
            Self::Tls(tls) => &tls.sock,
        }
    }
}

impl Read for WebStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(tcp) => tcp.read(buf),
            Self::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for WebStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(tcp) => tcp.write(buf),
            Self::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(tcp) => tcp.flush(),
            Self::Tls(tls) => tls.flush(),
        }
    }
}

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_AUTH_BODY_BYTES: usize = 16 * 1024;

pub struct HttpContext {
    pub active_port: u16,
    pub tls: bool,
    pub static_dir: PathBuf,
    pub auth: Arc<AuthState>,
    pub uploads: UploadStore,
    pub backend: Arc<dyn WebRuntimeBackend>,
    pub hub: Arc<LazySubscriptionHub>,
    pub server_stop: Arc<AtomicBool>,
}

struct ParsedRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    trailing: Vec<u8>,
}

/// Stream wrapper that yields any bytes already read past `\r\n\r\n` before reading the inner stream.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }

    pub fn inner(&self) -> &S {
        &self.inner
    }
}

impl<S: Read> Read for PrefixedStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.offset < self.prefix.len() {
            let avail = &self.prefix[self.offset..];
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            self.offset += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

impl<S: Write> Write for PrefixedStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub fn handle_connection(mut stream: WebStream, ctx: Arc<HttpContext>) {
    let _ = stream
        .tcp_stream()
        .set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream
        .tcp_stream()
        .set_write_timeout(Some(Duration::from_secs(30)));

    let req = match read_http_request(&mut stream) {
        Ok(Some(req)) => req,
        Ok(None) => return,
        Err(status) => {
            let _ = write_json_error(&mut stream, status, "invalid_request", "请求无效。");
            return;
        }
    };

    let host = req.headers.get("host").map(String::as_str);
    if !validate_host(host, ctx.active_port) {
        let _ = write_json_error(
            &mut stream,
            421,
            "invalid_host",
            "拒绝非本机回环 Host 访问。",
        );
        return;
    }

    let (path, query) = split_target(&req.target);
    let origin = req.headers.get("origin").map(String::as_str);
    let cookie = req.headers.get("cookie").map(String::as_str);
    let session_id = extract_session_cookie(cookie);

    if req.method == "GET" && path == "/api/v1/ws" {
        handle_ws_upgrade(stream, &req, &ctx, host, origin, session_id);
        return;
    }

    if req.method == "POST" && path == "/api/v1/auth/exchange" {
        if !validate_origin(origin, host, ctx.active_port, ctx.tls) {
            let _ = write_json_error(&mut stream, 403, "invalid_origin", "拒绝跨源请求。");
            return;
        }
        handle_auth_exchange(stream, &req, &ctx);
        return;
    }

    if req.method == "POST" && path == "/api/v1/auth/logout" {
        if !validate_origin(origin, host, ctx.active_port, ctx.tls) {
            let _ = write_json_error(&mut stream, 403, "invalid_origin", "拒绝跨源请求。");
            return;
        }
        if let Some(sid) = session_id {
            ctx.auth.remove_session(&sid);
        }
        let clear = build_clear_session_cookie(ctx.tls);
        let body = br#"{"ok":true}"#;
        let _ = write_response(
            &mut stream,
            200,
            "OK",
            "application/json; charset=utf-8",
            &[("Set-Cookie", clear.as_str())],
            body,
        );
        return;
    }

    if req.method == "POST" && path == "/api/v1/uploads" {
        if !validate_origin(origin, host, ctx.active_port, ctx.tls) {
            let _ = write_json_error(&mut stream, 403, "invalid_origin", "拒绝跨源上传。");
            return;
        }
        let Some(sid) = session_id.filter(|s| ctx.auth.validate_session(s)) else {
            let _ = write_json_error(&mut stream, 401, "unauthorized", "Web 会话未认证或已失效。");
            return;
        };
        let _ = sid;
        handle_upload(stream, &req, &ctx);
        return;
    }

    if req.method == "GET" && path.starts_with("/api/v1/files/") && path.ends_with("/download") {
        if !session_id.as_deref().is_some_and(|s| ctx.auth.validate_session(s)) {
            let _ = write_json_error(&mut stream, 401, "unauthorized", "Web 会话未认证或已失效。");
            return;
        }
        let raw_id = &path["/api/v1/files/".len()..path.len() - "/download".len()];
        let file_id = percent_decode(raw_id);
        if file_id.is_empty() || file_id.contains('/') {
            let _ = write_json_error(&mut stream, 400, "invalid_params", "文件标识无效。");
            return;
        }
        serve_media(
            &mut stream,
            &ctx,
            MediaRequest {
                kind: MediaKind::FileDownload { file_id },
            },
        );
        return;
    }

    if req.method == "GET" && path.starts_with("/api/v1/media/") {
        if !session_id.as_deref().is_some_and(|s| ctx.auth.validate_session(s)) {
            let _ = write_json_error(&mut stream, 401, "unauthorized", "Web 会话未认证或已失效。");
            return;
        }
        let rest = &path["/api/v1/media/".len()..];
        let request = if let Some(raw_id) = rest.strip_prefix("file/") {
            let file_id = percent_decode(raw_id);
            let thumb = query_param(query, "thumb").is_some_and(|v| v == "1" || v == "true");
            MediaRequest {
                kind: MediaKind::FileMedia { file_id, thumb },
            }
        } else if let Some(raw_hash) = rest.strip_prefix("sticker/") {
            let hash = percent_decode(raw_hash);
            let original = query_param(query, "kind").is_some_and(|v| v == "original");
            MediaRequest {
                kind: MediaKind::Sticker { hash, original },
            }
        } else if let Some(raw_device) = rest.strip_prefix("avatar/") {
            let decoded = percent_decode(raw_device);
            let device_id = if decoded == "local" || decoded.is_empty() {
                None
            } else {
                Some(decoded)
            };
            MediaRequest {
                kind: MediaKind::Avatar { device_id },
            }
        } else {
            let _ = write_json_error(&mut stream, 404, "not_found", "未知的媒体资源路径。");
            return;
        };
        serve_media(&mut stream, &ctx, request);
        return;
    }

    if req.method == "GET" && path == "/api/v1/health" {
        let body = json!({
            "ok": true,
            "instance_id": ctx.backend.instance_id(),
            "asset_version": compute_asset_version(&ctx.static_dir),
            "authenticated": session_id.as_deref().is_some_and(|s| ctx.auth.validate_session(s)),
        })
        .to_string();
        let _ = write_response(
            &mut stream,
            200,
            "OK",
            "application/json; charset=utf-8",
            &[("Cache-Control", "no-store")],
            body.as_bytes(),
        );
        return;
    }

    if req.method == "GET" || req.method == "HEAD" {
        serve_static(&mut stream, &ctx, host.unwrap_or("127.0.0.1"), path, req.method == "HEAD");
        return;
    }

    let _ = write_json_error(&mut stream, 405, "method_not_allowed", "不支持的请求方法。");
}

fn handle_ws_upgrade(
    mut stream: WebStream,
    req: &ParsedRequest,
    ctx: &Arc<HttpContext>,
    host: Option<&str>,
    origin: Option<&str>,
    session_id: Option<String>,
) {
    if !validate_origin(origin, host, ctx.active_port, ctx.tls) {
        let _ = write_json_error(&mut stream, 403, "invalid_origin", "拒绝跨源 WebSocket 连接。");
        return;
    }
    let Some(sid) = session_id.filter(|s| ctx.auth.validate_session(s)) else {
        let _ = write_json_error(&mut stream, 401, "unauthorized", "Web 会话未认证或已失效。");
        return;
    };
    let upgrade_ok = req
        .headers
        .get("upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let Some(ws_key) = req.headers.get("sec-websocket-key").map(String::as_str) else {
        let _ = write_json_error(&mut stream, 400, "bad_websocket", "缺少 Sec-WebSocket-Key。");
        return;
    };
    if !upgrade_ok {
        let _ = write_json_error(&mut stream, 400, "bad_websocket", "缺少 WebSocket 升级头。");
        return;
    }
    let accept = tungstenite::handshake::derive_accept_key(ws_key.trim().as_bytes());
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    if stream.write_all(response.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }
    let asset_version = compute_asset_version(&ctx.static_dir);
    let prefixed = PrefixedStream::new(req.trailing.clone(), stream);
    run_websocket_connection(
        prefixed,
        Arc::clone(&ctx.backend),
        Arc::clone(&ctx.auth),
        sid,
        asset_version,
        Arc::clone(&ctx.hub),
        Arc::clone(&ctx.server_stop),
    );
}

pub(crate) fn compute_asset_version(static_dir: &Path) -> Option<String> {
    let bytes = fs::read(static_dir.join("index.html")).ok()?;
    let digest = Sha256::digest(&bytes);
    let mut out = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Some(out)
}

fn handle_auth_exchange<S: Read + Write>(
    mut stream: S,
    req: &ParsedRequest,
    ctx: &Arc<HttpContext>,
) {
    let content_len = req
        .headers
        .get("content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if content_len == 0 || content_len > MAX_AUTH_BODY_BYTES {
        let _ = write_json_error(&mut stream, 400, "invalid_body", "认证请求体无效。");
        return;
    }
    let mut reader = PrefixedStream::new(req.trailing.clone(), stream);
    let mut body = vec![0u8; content_len];
    if reader.read_exact(&mut body).is_err() {
        let _ = write_json_error(&mut reader, 400, "invalid_body", "读取认证请求失败。");
        return;
    }
    let token = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|v| v.get("token").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_default();
    match ctx.auth.exchange_bootstrap_token(&token) {
        Ok(session_id) => {
            let cookie = build_session_cookie(&session_id, ctx.tls);
            let resp = json!({
                "ok": true,
                "instance_id": ctx.backend.instance_id(),
            })
            .to_string();
            let _ = write_response(
                &mut reader,
                200,
                "OK",
                "application/json; charset=utf-8",
                &[
                    ("Set-Cookie", cookie.as_str()),
                    ("Cache-Control", "no-store"),
                ],
                resp.as_bytes(),
            );
        }
        Err(msg) => {
            let _ = write_json_error(&mut reader, 401, "invalid_token", &msg);
        }
    }
}

fn handle_upload<S: Read + Write>(mut stream: S, req: &ParsedRequest, ctx: &Arc<HttpContext>) {
    let Some(content_len) = req
        .headers
        .get("content-length")
        .and_then(|v| v.trim().parse::<u64>().ok())
    else {
        let _ = write_json_error(&mut stream, 411, "length_required", "上传请求缺少 Content-Length。");
        return;
    };
    if content_len > MAX_STAGED_UPLOAD_BYTES {
        let _ = write_json_error(&mut stream, 413, "payload_too_large", "上传文件超过上限。");
        return;
    }
    let raw_name = req
        .headers
        .get("x-file-name")
        .map(|s| percent_decode(s))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "upload.bin".to_owned());
    let content_type = req.headers.get("content-type").cloned();
    let mut reader = PrefixedStream::new(req.trailing.clone(), stream);
    match ctx
        .uploads
        .stage_reader(&raw_name, content_type, &mut reader, content_len)
    {
        Ok(entry) => {
            let resp = json!({
                "upload_id": entry.upload_id,
                "name": entry.original_name,
                "size": entry.size,
                "content_type": entry.content_type,
            })
            .to_string();
            let _ = write_response(
                &mut reader,
                200,
                "OK",
                "application/json; charset=utf-8",
                &[("Cache-Control", "no-store")],
                resp.as_bytes(),
            );
        }
        Err(err) => {
            let _ = write_json_error(&mut reader, 400, &err.code, &err.message);
        }
    }
}

fn serve_media<S: Write>(stream: &mut S, ctx: &Arc<HttpContext>, request: MediaRequest) {
    match ctx.backend.resolve_media(request) {
        Ok(resp) => {
            let mut extra_headers: Vec<(&str, String)> = vec![
                ("X-Content-Type-Options", "nosniff".into()),
                (
                    "Cache-Control",
                    if resp.download {
                        "no-store".into()
                    } else {
                        "private, max-age=300".into()
                    },
                ),
            ];
            if resp.download {
                let name = resp.file_name.as_deref().unwrap_or("download.bin");
                let ascii_fallback: String = name
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' })
                    .collect();
                let encoded = percent_encode_rfc5987(name);
                extra_headers.push((
                    "Content-Disposition",
                    format!("attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"),
                ));
            }
            match resp.body {
                MediaBody::Bytes(bytes) => {
                    let refs: Vec<(&str, &str)> =
                        extra_headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
                    let _ = write_response(stream, 200, "OK", &resp.content_type, &refs, &bytes);
                }
                MediaBody::FilePath(path) => {
                    let Ok(meta) = fs::metadata(&path) else {
                        let _ = write_json_error(stream, 404, "not_found", "文件不存在或已被移除。");
                        return;
                    };
                    let Ok(mut file) = File::open(&path) else {
                        let _ = write_json_error(stream, 404, "not_found", "无法读取文件。");
                        return;
                    };
                    let len = meta.len();
                    let mut header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {len}\r\nConnection: close\r\n",
                        resp.content_type
                    );
                    for (k, v) in &extra_headers {
                        header.push_str(&format!("{k}: {v}\r\n"));
                    }
                    header.push_str("\r\n");
                    if stream.write_all(header.as_bytes()).is_err() {
                        return;
                    }
                    let mut buf = [0u8; 64 * 1024];
                    loop {
                        match file.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).is_err() {
                                    return;
                                }
                            }
                            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => return,
                        }
                    }
                    let _ = stream.flush();
                }
            }
        }
        Err(err) => {
            let status = match err.code.as_str() {
                "not_found" => 404,
                "forbidden" => 403,
                "invalid_params" => 400,
                _ => 500,
            };
            let _ = write_json_error(stream, status, &err.code, &err.message);
        }
    }
}

fn serve_static<S: Write>(
    stream: &mut S,
    ctx: &Arc<HttpContext>,
    host: &str,
    raw_path: &str,
    head_only: bool,
) {
    let rel = if raw_path == "/" || raw_path.is_empty() {
        "index.html"
    } else {
        raw_path.trim_start_matches('/')
    };
    let Some(target) = safe_join(&ctx.static_dir, rel) else {
        let _ = write_json_error(stream, 403, "forbidden", "非法静态资源路径。");
        return;
    };
    let file_path = if target.is_file() {
        target
    } else if !rel.contains('.') {
        match safe_join(&ctx.static_dir, "index.html") {
            Some(index) if index.is_file() => index,
            _ => {
                let _ = write_json_error(
                    stream,
                    503,
                    "assets_missing",
                    "Web 前端静态资源未就绪，请重新构建或安装抛猫。",
                );
                return;
            }
        }
    } else {
        let _ = write_json_error(stream, 404, "not_found", "找不到请求的静态资源。");
        return;
    };

    let Ok(bytes) = fs::read(&file_path) else {
        let _ = write_json_error(stream, 404, "not_found", "无法读取静态资源。");
        return;
    };
    let mime = mime_for_path(&file_path);
    let ws_scheme = if ctx.tls { "wss" } else { "ws" };
    let csp = format!(
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' {ws_scheme}://{host}; frame-ancestors 'none'; base-uri 'self'"
    );
    let cache = if file_path.extension().and_then(|e| e.to_str()) == Some("html") {
        "no-store"
    } else {
        "public, max-age=3600"
    };
    let headers = [
        ("Content-Security-Policy", csp.as_str()),
        ("X-Frame-Options", "DENY"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", cache),
    ];
    let body = if head_only { &[][..] } else { &bytes[..] };
    let mut header_buf = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n",
        bytes.len()
    );
    for (k, v) in headers {
        header_buf.push_str(&format!("{k}: {v}\r\n"));
    }
    header_buf.push_str("\r\n");
    if stream.write_all(header_buf.as_bytes()).is_ok() && !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

fn safe_join(root: &Path, rel: &str) -> Option<PathBuf> {
    let decoded = percent_decode(rel);
    let candidate = Path::new(&decoded);
    let mut out = root.to_path_buf();
    for comp in candidate.components() {
        match comp {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            _ => return None,
        }
    }
    let canonical_root = fs::canonicalize(root).ok()?;
    let canonical_target = fs::canonicalize(&out).ok()?;
    canonical_target.starts_with(&canonical_root).then_some(canonical_target)
}

fn read_http_request<S: Read>(stream: &mut S) -> Result<Option<ParsedRequest>, u16> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Err(400);
            }
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_header_end(&buf) {
                    break pos;
                }
                if buf.len() > MAX_HEADER_BYTES {
                    return Err(431);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Ok(None),
        }
    };

    let header_bytes = &buf[..header_end];
    let trailing = buf[header_end + 4..].to_vec();
    let header_str = std::str::from_utf8(header_bytes).map_err(|_| 400u16)?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().ok_or(400u16)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(400u16)?.to_owned();
    let target = parts.next().ok_or(400u16)?.to_owned();
    let version = parts.next().ok_or(400u16)?;
    if !version.starts_with("HTTP/1.") {
        return Err(505);
    }

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(400);
        };
        let key = name.trim().to_ascii_lowercase();
        let val = value.trim().to_owned();
        headers
            .entry(key)
            .and_modify(|existing: &mut String| {
                if name.trim().eq_ignore_ascii_case("cookie") {
                    existing.push_str("; ");
                } else {
                    existing.push_str(", ");
                }
                existing.push_str(&val);
            })
            .or_insert(val);
    }

    Ok(Some(ParsedRequest {
        method,
        target,
        headers,
        trailing,
    }))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn split_target(target: &str) -> (&str, &str) {
    match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    }
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_encode_rfc5987(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn mime_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

fn write_json_error<S: Write>(stream: &mut S, status: u16, code: &str, message: &str) -> io::Result<()> {
    let reason = match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        421 => "Misdirected Request",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Internal Server Error",
    };
    let body = json!({ "ok": false, "error": { "code": code, "message": message } }).to_string();
    write_response(
        stream,
        status,
        reason,
        "application/json; charset=utf-8",
        &[("Cache-Control", "no-store")],
        body.as_bytes(),
    )
}

fn write_response<S: Write>(
    stream: &mut S,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        header.push_str(&format!("{k}: {v}\r\n"));
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()
}
