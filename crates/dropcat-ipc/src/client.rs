use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{json, Value};

use crate::protocol::{IpcChangeEvent, IpcHello, IpcResponse, IpcRpcError, IPC_PROTOCOL_VERSION};

#[derive(Debug)]
pub enum IpcError {
    NotRunning(String),
    Io(String),
    Protocol(String),
    Rpc(IpcRpcError),
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRunning(msg) => write!(f, "{msg}"),
            Self::Io(msg) => write!(f, "本地 IPC 通信失败：{msg}"),
            Self::Protocol(msg) => write!(f, "本地 IPC 协议错误：{msg}"),
            Self::Rpc(err) => write!(f, "{}（{}）", err.message, err.code),
        }
    }
}

impl std::error::Error for IpcError {}

pub struct IpcClient {
    reader: BufReader<Box<dyn Read + Send>>,
    writer: Box<dyn Write + Send>,
    hello: IpcHello,
    next_id: AtomicU64,
}

impl IpcClient {
    pub fn connect(socket_path: &Path) -> Result<Self, IpcError> {
        Self::connect_with_timeout(socket_path, Duration::from_secs(15))
    }

    pub fn connect_with_timeout(socket_path: &Path, timeout: Duration) -> Result<Self, IpcError> {
        let (reader, writer) = connect_platform(socket_path, Some(timeout))?;
        let mut buf_reader = BufReader::new(reader);
        let mut line = String::new();
        let n = buf_reader
            .read_line(&mut line)
            .map_err(|e| IpcError::Io(e.to_string()))?;
        if n == 0 {
            return Err(IpcError::Protocol("服务端未返回握手信息即断开连接。".into()));
        }
        let hello: IpcHello = serde_json::from_str(line.trim())
            .map_err(|e| IpcError::Protocol(format!("解析握手消息失败：{e}")))?;
        if hello.msg_type != "hello" || hello.v != IPC_PROTOCOL_VERSION {
            return Err(IpcError::Protocol(format!(
                "不兼容的 IPC 协议握手：v={}, type={}",
                hello.v, hello.msg_type
            )));
        }
        Ok(Self {
            reader: buf_reader,
            writer,
            hello,
            next_id: AtomicU64::new(1),
        })
    }

    pub fn hello(&self) -> &IpcHello {
        &self.hello
    }

    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, IpcError> {
        let id = format!("cli-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let req = json!({
            "v": IPC_PROTOCOL_VERSION,
            "type": "req",
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string();
        self.send_raw_line(&req)?;

        loop {
            let line = self.read_raw_line()?;
            let val: Value = serde_json::from_str(line.trim())
                .map_err(|e| IpcError::Protocol(format!("响应 JSON 解析失败：{e}")))?;
            if val.get("type").and_then(Value::as_str) == Some("event") {
                // Skip interleaved subscription events while waiting for this RPC response.
                continue;
            }
            let resp: IpcResponse = serde_json::from_value(val)
                .map_err(|e| IpcError::Protocol(format!("响应信封无效：{e}")))?;
            if resp.id.as_str() != Some(id.as_str()) {
                continue;
            }
            if resp.ok {
                return Ok(resp.result);
            }
            return Err(IpcError::Rpc(resp.error.unwrap_or_else(|| {
                IpcRpcError::internal("未知服务端错误。")
            })));
        }
    }

    pub fn subscribe(&mut self) -> Result<(), IpcError> {
        let id = format!("sub-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let req = json!({
            "v": IPC_PROTOCOL_VERSION,
            "type": "subscribe",
            "id": id,
        })
        .to_string();
        self.send_raw_line(&req)?;
        loop {
            let line = self.read_raw_line()?;
            let val: Value = serde_json::from_str(line.trim())
                .map_err(|e| IpcError::Protocol(format!("订阅响应解析失败：{e}")))?;
            if val.get("type").and_then(Value::as_str) == Some("res")
                && val.get("id").and_then(Value::as_str) == Some(id.as_str())
            {
                return Ok(());
            }
        }
    }

    pub fn next_event(&mut self) -> Result<Option<IpcChangeEvent>, IpcError> {
        loop {
            let mut line = String::new();
            match self.reader.read_line(&mut line) {
                Ok(0) => return Ok(None),
                Ok(_) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let val: Value = serde_json::from_str(trimmed)
                        .map_err(|e| IpcError::Protocol(format!("事件 JSON 无效：{e}")))?;
                    if val.get("type").and_then(Value::as_str) != Some("event") {
                        continue;
                    }
                    let revision = val.get("revision").and_then(Value::as_u64).unwrap_or(0);
                    let topics = val
                        .get("topics")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default();
                    return Ok(Some(IpcChangeEvent { revision, topics }));
                }
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::TimedOut =>
                {
                    return Err(IpcError::Io("timeout".into()));
                }
                Err(err) => return Err(IpcError::Io(err.to_string())),
            }
        }
    }

    fn send_raw_line(&mut self, line: &str) -> Result<(), IpcError> {
        self.writer
            .write_all(line.as_bytes())
            .and_then(|_| self.writer.write_all(b"\n"))
            .and_then(|_| self.writer.flush())
            .map_err(|e| IpcError::Io(e.to_string()))
    }

    fn read_raw_line(&mut self) -> Result<String, IpcError> {
        let mut line = String::new();
        let n = self
            .reader
            .read_line(&mut line)
            .map_err(|e| IpcError::Io(e.to_string()))?;
        if n == 0 {
            return Err(IpcError::Io("本地服务已断开连接。".into()));
        }
        Ok(line)
    }
}

#[cfg(unix)]
fn connect_platform(
    socket_path: &Path,
    timeout: Option<Duration>,
) -> Result<(Box<dyn Read + Send>, Box<dyn Write + Send>), IpcError> {
    use std::os::unix::net::UnixStream;

    let stream = UnixStream::connect(socket_path).map_err(|e| {
        IpcError::NotRunning(format!(
            "无法连接本地抛猫服务（{}）：{e}。请先运行 `dropcat daemon start` 或启动 `dropcatd`。",
            socket_path.display()
        ))
    })?;
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    let writer = stream
        .try_clone()
        .map_err(|e| IpcError::Io(e.to_string()))?;
    Ok((Box::new(stream), Box::new(writer)))
}

#[cfg(windows)]
fn connect_platform(
    socket_path: &Path,
    _timeout: Option<Duration>,
) -> Result<(Box<dyn Read + Send>, Box<dyn Write + Send>), IpcError> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(socket_path)
        .map_err(|e| {
            IpcError::NotRunning(format!(
                "无法连接本地抛猫服务（{}）：{e}。请先运行 `dropcat daemon start` 或启动 `dropcatd`。",
                socket_path.display()
            ))
        })?;
    let writer = file
        .try_clone()
        .map_err(|e| IpcError::Io(e.to_string()))?;
    Ok((Box::new(file), Box::new(writer)))
}
