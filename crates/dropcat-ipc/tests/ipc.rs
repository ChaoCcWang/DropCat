use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use dropcat_ipc::{
    probe_runtime, HostKind, IpcBackend, IpcChangeEvent, IpcChangeReceiver, IpcClient, IpcRpcError,
    IpcServer, RuntimeLockGuard, RuntimeProbe,
};
use serde_json::{json, Value};

struct MockIpcBackend {
    revision: AtomicU64,
    active_subs: Arc<AtomicUsize>,
    senders: Mutex<Vec<mpsc::Sender<IpcChangeEvent>>>,
}

struct MockSub {
    rx: mpsc::Receiver<IpcChangeEvent>,
    active_subs: Arc<AtomicUsize>,
}

impl IpcChangeReceiver for MockSub {
    fn recv_timeout(&mut self, timeout: Duration) -> Option<IpcChangeEvent> {
        self.rx.recv_timeout(timeout).ok()
    }
}

impl Drop for MockSub {
    fn drop(&mut self) {
        self.active_subs.fetch_sub(1, Ordering::SeqCst);
    }
}

impl MockIpcBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            revision: AtomicU64::new(1),
            active_subs: Arc::new(AtomicUsize::new(0)),
            senders: Mutex::new(Vec::new()),
        })
    }

    fn emit(&self, topic: &str) {
        let rev = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        for tx in self.senders.lock().unwrap().iter() {
            let _ = tx.send(IpcChangeEvent {
                revision: rev,
                topics: vec![topic.to_owned()],
            });
        }
    }
}

impl IpcBackend for MockIpcBackend {
    fn instance_id(&self) -> &str {
        "ipc-inst-1"
    }

    fn current_revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    fn host_kind(&self) -> HostKind {
        HostKind::Daemon
    }

    fn version(&self) -> &str {
        "0.1.21-test"
    }

    fn capabilities(&self) -> Value {
        json!({ "local_files": true })
    }

    fn handle_rpc(&self, method: &str, params: Value) -> Result<Value, IpcRpcError> {
        match method {
            "echo" => Ok(params),
            _ => Err(IpcRpcError::not_found("unknown")),
        }
    }

    fn subscribe_changes(&self) -> Box<dyn IpcChangeReceiver> {
        self.active_subs.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel();
        self.senders.lock().unwrap().push(tx);
        Box::new(MockSub {
            rx,
            active_subs: Arc::clone(&self.active_subs),
        })
    }
}

#[test]
fn single_instance_lock_rpc_and_lazy_subscription() {
    let dir = tempfile::Builder::new().prefix("dc-ipc-").tempdir().unwrap();
    let sock = dropcat_ipc::socket_path(dir.path());

    // 1. Acquire exclusive single-instance lock; second acquire must fail with AlreadyRunning.
    let lock = RuntimeLockGuard::acquire(dir.path(), HostKind::Daemon, &sock, "0.1.21").unwrap();
    let second = RuntimeLockGuard::acquire(dir.path(), HostKind::Desktop, &sock, "0.1.21");
    assert!(second.is_err());

    // 2. Start IPC server and verify probe detects Running.
    let backend = MockIpcBackend::new();
    let mut server = IpcServer::start(sock.clone(), backend.clone()).unwrap();
    match probe_runtime(dir.path(), Some(&sock)) {
        RuntimeProbe::Running { hello, metadata, .. } => {
            assert_eq!(hello.instance_id, "ipc-inst-1");
            assert_eq!(hello.host_kind, "daemon");
            assert_eq!(metadata.unwrap().pid, std::process::id());
        }
        RuntimeProbe::Stopped { .. } => panic!("expected Running probe"),
    }

    // 3. One-shot RPC must NOT register any upstream ChangeHub subscription!
    let mut client = IpcClient::connect(&sock).unwrap();
    let echoed = client.call("echo", json!({ "msg": "hi" })).unwrap();
    assert_eq!(echoed["msg"], "hi");
    assert_eq!(backend.active_subs.load(Ordering::SeqCst), 0);

    // 4. Explicit subscribe registers 1 subscription and delivers events; disconnect drops back to 0.
    client.subscribe().unwrap();
    assert_eq!(backend.active_subs.load(Ordering::SeqCst), 1);
    backend.emit("unread");
    let ev = client.next_event().unwrap().unwrap();
    assert_eq!(ev.topics, vec!["unread"]);

    drop(client);
    for _ in 0..40 {
        if backend.active_subs.load(Ordering::SeqCst) == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(backend.active_subs.load(Ordering::SeqCst), 0);

    server.stop();
    drop(lock);

    // 5. After drop, lock can be acquired cleanly again.
    let relock = RuntimeLockGuard::acquire(dir.path(), HostKind::Daemon, &sock, "0.1.21");
    assert!(relock.is_ok());
}
