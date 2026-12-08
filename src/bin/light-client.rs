//! Encrypted SOCKS5 tunnel client over iroh.
//!
//! Accepts plaintext SOCKS5 connections on a local address, dials the
//! remote proxy by `EndpointId` (no hostname, no port-forward), opens one
//! iroh bidirectional stream per browser connection, and forwards the
//! browser's SOCKS5 conversation through the existing ChaCha20-Poly1305
//! tunnel handshake.
//!
//! ## Transport bridge
//!
//! iroh is async/tokio; this module keeps its mio event loop. The bridge
//! is a `socketpair(2)`:
//!
//! ```text
//!  tokio task (async)                            mio loop (sync)
//!  ──────────────────                            ───────────────
//!  RecvStream ──┐                               ┌── MioUnixStream ──► remote.read()
//!               ├── socketpair ──(a, b)─────────┤
//!  SendStream ◄─┘                               └── MioUnixStream ◄── remote.write()
//! ```
//!
//! `RemoteSocket` makes the mio side polymorphic over TCP (for tests
//! against a real TCP server) and iroh (production). Both implement
//! `Read + Write + Source`.

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::Bytes;
use mio::net::{TcpListener, TcpStream};
use mio::{Events, Interest, Poll, Registry, Token, Waker};
use mio::event::Source;
use iroh::address_lookup::PkarrResolver;
use iroh::endpoint::{BindOpts, VarInt, presets};
use iroh::endpoint::{ConnectOptions, Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointId, RelayMode, RelayUrl, SecretKey};
use tokio::sync::oneshot::Sender;

use proxy_attest::ConnectionId;
use proxy_attest::crypto::attest::{self, SessionId};
use proxy_attest::crypto::attest::hex;
use proxy_core::auth::identity::ProxySecret;
use proxy_core::auth::nonce::gen_nonce;
use proxy_core::crypto::tunnel::{
    self, Decryptor, Encryptor, TunnelKeys, HELLO_FIXED_LEN, WELCOME_LEN,
};
use proxy_core::support::blockchain::address::SthAddress;
use proxy_core::support::time::unix_timestamp;
use proxy_core::tunnel_v2;

use lib::trace;

// ─────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────

/// ALPN that the server's `PeerEndpoint` must offer.
pub const SOCKS5_ALPN: &[u8] = b"socks5/1";

const MAX_BUFFER_SIZE: usize = 1024 * 1024;
const READ_CHUNK_SIZE: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const POLL_TIMEOUT: Duration = Duration::from_millis(100);

const LISTENER_TOKEN: Token = Token(0);
const ATTESTATION_LISTENER_TOKEN: Token = Token(usize::MAX - 2);
const NEW_CONN_TOKEN: Token = Token(usize::MAX - 1);

const DATAGRAM_BUFFER_SIZE: usize = 1600;

// ─────────────────────────────────────────────────────────────────────
// Public config and handle
// ─────────────────────────────────────────────────────────────────────

pub struct BrowserClientConfig {
    /// Local address the relay listens on.
    pub listen_addr: SocketAddr,
    pub internal_attest_listen_addr: SocketAddr,

    /// iroh `EndpointId` of the remote SOCKS5 server.
    pub remote_id: EndpointId,

    /// Proxy address registered with the hub (peer_type = 0x00) or client address (peer_type = 0x01).
    /// Sent in the tunnel Hello.
    pub address: String,

    pub tunnel_auth: ProxySecret,
    pub tunnel_kdf: ProxySecret,

    pub bandwith_reporter: Option<Sender<(u64, u64)>>,

    /// iroh transport configuration.
    pub iroh: IrohClientConfig,

    pub client_type: u8,

    /// `https://hub.example.com/api/v1/bandwidth/attest`. When `None`,
    /// no attestation is sent; the hub will not credit CLIENT sessions
    /// produced by this client.
    pub hub_attest_url: Option<String>,
}

#[derive(Clone)]
pub struct IrohClientConfig {
    /// Path to the client endpoint's `SecretKey` file. Generated on first
    /// run if missing. Use an ephemeral key (temp file) for tests.
    pub key_path: PathBuf,

    /// Relay to register with. Must be the same relay the server is on
    /// (because the server is relay-only).
    pub relay_url: RelayUrl,

    /// PKARR resolver URL. `None` uses `presets::Minimal` defaults
    /// (no discovery — you must then also supply the server's relay URL
    /// out-of-band, which defeats the purpose; only useful for tests).
    pub pkarr_url: Option<String>,

    pub socket_address_to_bind: String,
    pub socket_address_subnet_prefix: Option<u8>,
    pub socket_address_is_default: bool,

    pub advertise_socket_address: Option<String>,
}

impl std::fmt::Debug for BrowserClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserClientConfig")
            .field("listen_addr", &self.listen_addr)
            .field("remote_id", &self.remote_id)
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct BrowserClient {
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<io::Result<()>>>,
    local_addr: SocketAddr,
    bandwith_reporter: Option<Sender<(u64, u64)>>,
    total_upload: Arc<AtomicU64>,
    total_download: Arc<AtomicU64>,
}

impl BrowserClient {
    /// Bind the listener and spawn the event loop on a background thread.
    pub fn spawn(mut config: BrowserClientConfig) -> io::Result<Self> {
        let listener = TcpListener::bind(config.listen_addr)?;
        let attest_listener = TcpListener::bind(config.internal_attest_listen_addr)?;

        let local_addr = listener.local_addr()?;

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_for_thread = Arc::clone(&shutdown);

        let reporter = config.bandwith_reporter.take();

        let up_counter = Arc::new(AtomicU64::new(0));
        let down_counter = Arc::new(AtomicU64::new(0));
        let rup_counter = Arc::clone(&up_counter);
        let rdown_counter = Arc::clone(&down_counter);

        let handle = thread::Builder::new()
            .name("browser-client".into())
            .spawn(move || run(config, listener, attest_listener, shutdown_for_thread, Some((rup_counter, rdown_counter))))?;

        Ok(Self {
            shutdown,
            handle: Some(handle),
            local_addr,
            bandwith_reporter: reporter,
            total_upload: up_counter,
            total_download: down_counter,
        })
    }

    /// Run the event loop on the current thread.
    pub fn run_blocking(config: BrowserClientConfig) -> io::Result<()> {
        let listener = TcpListener::bind(config.listen_addr)?;
        let attest_listener = TcpListener::bind(config.internal_attest_listen_addr)?;
        let shutdown = Arc::new(AtomicBool::new(false));

        let up_counter = Arc::new(AtomicU64::new(0));
        let down_counter = Arc::new(AtomicU64::new(0));
        let rup_counter = Arc::clone(&up_counter);
        let rdown_counter = Arc::clone(&down_counter);

        run(config, listener, attest_listener, shutdown, Some((rup_counter, rdown_counter)))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    pub fn join(mut self) -> io::Result<()> {
        self.shutdown();

        if let Some(reporter) = self.bandwith_reporter.take() {
            if let Err(_) = reporter.send((
                self.total_upload.load(Ordering::Relaxed),
                self.total_download.load(Ordering::Relaxed),
            )) {
                tracing::error!(
                    client=?self.local_addr,
                    "Failed to report total bandwidth"
                );
            };
        }

        if let Some(handle) = self.handle.take() {
            handle
                .join()
                .map_err(|_| io::Error::other("browser-client thread panicked"))??;
        }

        Ok(())
    }
}

impl Drop for BrowserClient {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

/// Tracks attestations that have been dispatched but not yet delivered.
/// Drained by the shutdown path below so the process doesn't exit with
/// unflushed attestations.
struct InFlightAttestation(Arc<AtomicU64>);

impl InFlightAttestation {
    fn new(counter: Arc<AtomicU64>) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for InFlightAttestation {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

// ── Platform duplex abstraction ────────────────────────────
#[cfg(unix)]
type MioDuplex = mio::net::UnixStream;
#[cfg(windows)]
type MioDuplex = mio::net::TcpStream;

#[cfg(unix)]
type TokioDuplex = tokio::net::UnixStream;
#[cfg(windows)]
type TokioDuplex = tokio::net::TcpStream;

#[cfg(unix)]
fn socketpair() -> std::io::Result<(MioDuplex, TokioDuplex)> {
    use std::os::unix::net::UnixStream as StdUnixStream;
    let (a, b) = StdUnixStream::pair()?;
    a.set_nonblocking(true)?;
    b.set_nonblocking(true)?;
    Ok((
        mio::net::UnixStream::from_std(a),
        tokio::net::UnixStream::from_std(b)?,
    ))
}

#[cfg(windows)]
fn socketpair() -> std::io::Result<(MioDuplex, TokioDuplex)> {
    use std::net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream};
    let listener = StdTcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let client = StdTcpStream::connect(addr)?;
    let (server, _) = listener.accept()?;
    client.set_nonblocking(true)?;
    server.set_nonblocking(true)?;
    Ok((
        mio::net::TcpStream::from_std(server),
        tokio::net::TcpStream::from_std(client)?,
    ))
}

// ─────────────────────────────────────────────────────────────────────
// RemoteSocket — polymorphic over TCP and iroh(socketpair)
// ─────────────────────────────────────────────────────────────────────

enum RemoteSocket {
    #[allow(unused)]
    Tcp(TcpStream),
    Iroh(MioDuplex),
}

impl Read for RemoteSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            Self::Iroh(s) => s.read(buf),
        }
    }
}

impl Write for RemoteSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.write(buf),
            Self::Iroh(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Source for RemoteSocket {
    fn register(&mut self, registry: &Registry, token: Token, interests: Interest) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.register(registry, token, interests),
            Self::Iroh(s) => s.register(registry, token, interests),
        }
    }
    fn reregister(&mut self, registry: &Registry, token: Token, interests: Interest) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.reregister(registry, token, interests),
            Self::Iroh(s) => s.reregister(registry, token, interests),
        }
    }
    fn deregister(&mut self, registry: &Registry) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.deregister(registry),
            Self::Iroh(s) => s.deregister(registry),
        }
    }
}

impl RemoteSocket {
    fn shutdown(&mut self, how: Shutdown) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.shutdown(how),
            Self::Iroh(s) => s.shutdown(how),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────
// State machine — `Connecting` removed
// ─────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Hello has been sent; waiting for the plaintext Welcome.
    AwaitWelcome,
    /// Tunnel is established. All bytes are encrypted frames.
    Relay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SocketKind {
    Browser,
    Remote,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum V2Phase {
    /// Haven't seen enough bytes to decide yet.
    Detect,
    /// Saw 0x05 → treat as V1 SOCKS5 (existing transparent relay).
    Legacy,
    HttpConnect { host: String, port: u16 },
    /// Saw `S5T2` with CMD=CONNECT → transparent TCP relay.
    Connect,
    /// Saw `S5T2` with CMD=CONNECT_UDP; `assoc_id` is echoed in datagrams.
    ConnectUdp(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpConnectStage {
    /// Waiting for the 2-byte greeting reply `[VER, METHOD]`.
    GreetingReply,
    /// Waiting for the 10-byte CONNECT reply `[VER, REP, RSV, ATYP, ...]`.
    ConnectReply,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectionOrigin {
    Browser,
    InternalAttestation,
}

// ─────────────────────────────────────────────────────────────────────
// Connection
// ─────────────────────────────────────────────────────────────────────

struct ClientConnection {
    id: ConnectionId,

    browser_token: Token,
    remote_token: Token,

    browser: TcpStream,
    remote: RemoteSocket,

    state: State,

    // ── Browser side ─────────────────────────────────────────────
    /// Plaintext bytes read from the browser, waiting to be encrypted
    /// and pushed to `remote_wire_out`.
    browser_in: Vec<u8>,

    /// Plaintext bytes waiting to be written to the browser.
    browser_out: Vec<u8>,
    browser_out_pos: usize,

    browser_read_closed: bool,
    browser_write_shutdown: bool,
    browser_registered: bool,

    // ── Remote side ──────────────────────────────────────────────
    /// Ciphertext read from the remote. Before `Relay`, this holds the
    /// plaintext Welcome; after, it holds encrypted frames.
    remote_wire_in: Vec<u8>,

    /// Ciphertext waiting to be written to the remote. Before `Relay`,
    /// this holds the plaintext Hello.
    remote_wire_out: Vec<u8>,
    remote_wire_out_pos: usize,

    remote_read_closed: bool,
    remote_write_shutdown: bool,
    remote_registered: bool,

    // ── Tunnel handshake state ───────────────────────────────────
    client_nonce: [u8; 16],
    client_tag: [u8; 32],
    encryptor: Option<Encryptor>,
    decryptor: Option<Decryptor>,

    created_at: Instant,
    last_activity: Instant,

    upload_bytes: u64,
    download_bytes: u64,

    // ── V2 CONNECT-UDP state ─────────────────────────────────────
    /// Clone of the iroh Connection, used for `send_datagram` from mio
    /// and to keep the Connection alive while UDP is active.
    iroh_conn: Option<Connection>,

    /// Protocol phase on the browser-facing socket.
    v2_phase: V2Phase,

    /// Accumulator for the STAT_OK reply split across frames.
    v2_stat_buffer: Vec<u8>,

    /// True while a translated HTTP `CONNECT` is mid-handshake with the
    /// server; bytes in `remote_wire_in` must be interpreted as SOCKS5
    /// replies and rewritten as HTTP.
    http_connect_pending: bool,

    /// Which SOCKS5 reply we are currently waiting for.
    http_connect_stage: HttpConnectStage,

    session_id: [u8; 16],
    attest_nonce: u64,
    bytes_at_last_attest: (u64, u64), // (upload, download) as of last attestation
    attest_scheduled: bool, // true once the final attestation has been dispatched
    origin: ConnectionOrigin,
}

impl ClientConnection {
    fn new(
        id: ConnectionId,
        browser_token: Token,
        remote_token: Token,
        browser: TcpStream,
        remote: RemoteSocket,
        origin: ConnectionOrigin,
        session_id: Option<SessionId>,
    ) -> Self {
        Self {
            id,
            browser_token,
            remote_token,
            browser,
            remote,
            // Already past iroh connect + open_bi; Hello is queued by the
            // caller via `build_hello`.
            state: State::AwaitWelcome,
            browser_in: Vec::with_capacity(4096),
            browser_out: Vec::with_capacity(4096),
            browser_out_pos: 0,
            browser_read_closed: false,
            browser_write_shutdown: false,
            browser_registered: false,
            remote_wire_in: Vec::with_capacity(4096),
            remote_wire_out: Vec::with_capacity(4096),
            remote_wire_out_pos: 0,
            remote_read_closed: false,
            remote_write_shutdown: false,
            remote_registered: false,
            client_nonce: [0u8; 16],
            client_tag: [0u8; 32],
            encryptor: None,
            decryptor: None,
            created_at: Instant::now(),
            last_activity: Instant::now(),
            upload_bytes: 0,
            download_bytes: 0,
            iroh_conn: None,
            v2_phase: V2Phase::Detect,
            v2_stat_buffer: Vec::with_capacity(16),
            http_connect_pending: false,
            http_connect_stage: HttpConnectStage::GreetingReply,
            attest_nonce: 0,
            bytes_at_last_attest: (0, 0),
            attest_scheduled: false,
            session_id: session_id.unwrap_or([0u8; 16]),
            origin,
        }
    }

    fn socket_kind(&self, token: Token) -> Option<SocketKind> {
        if token == self.browser_token {
            Some(SocketKind::Browser)
        } else if token == self.remote_token {
            Some(SocketKind::Remote)
        } else {
            None
        }
    }

    fn handshake_timed_out(&self) -> bool {
        !matches!(self.state, State::Relay) && self.created_at.elapsed() >= HANDSHAKE_TIMEOUT
    }

    fn idle_timed_out(&self) -> bool {
        self.state == State::Relay && self.last_activity.elapsed() >= idle_timeout()
    }

    // ============================================================
    // Tunnel handshake
    // ============================================================

    /// Build the plaintext Hello into `remote_wire_out`.
    ///
    /// Layout (see `lib::crypto::tunnel`):
    ///   MAGIC_HELLO || sig_type || addr_len || address || timestamp || nonce || tag
    fn build_hello(&mut self, sig_type: u8, address: &str, secret: &[u8; 32]) -> Result<(), &'static str> {
        let addr_bytes = address.as_bytes();
        if addr_bytes.is_empty() || addr_bytes.len() > u8::MAX as usize {
            return Err("address must be 1..=255 bytes");
        }

        // Generate the nonce BEFORE computing the HMAC that covers it.
        rand::fill(&mut self.client_nonce);

        // Only generate if not pre-assigned by the InternalAttestation path.
        if self.session_id == [0u8; 16] {
            rand::fill(&mut self.session_id);
        }

        let timestamp = unix_timestamp();
        self.client_tag = tunnel::hello_tag(secret, sig_type, &self.session_id, address, timestamp, &self.client_nonce)?;

        self.remote_wire_out.clear();
        self.remote_wire_out_pos = 0;
        self.remote_wire_out.reserve(HELLO_FIXED_LEN + addr_bytes.len());

        self.remote_wire_out.extend_from_slice(tunnel::MAGIC_HELLO);
        self.remote_wire_out.push(sig_type);
        self.remote_wire_out.extend_from_slice(&self.session_id);
        self.remote_wire_out.push(addr_bytes.len() as u8);
        self.remote_wire_out.extend_from_slice(addr_bytes);
        self.remote_wire_out.extend_from_slice(&timestamp.to_be_bytes());
        self.remote_wire_out.extend_from_slice(&self.client_nonce);
        self.remote_wire_out.extend_from_slice(&self.client_tag);

        Ok(())
    }

    /// Verify the Welcome and install the ciphers.
    ///
    /// Returns `Ok(true)` once the tunnel is live. Returns `Ok(false)`
    /// if more bytes are needed.
    fn process_welcome(&mut self, tunnel_auth: &[u8; 32], tunnel_kdf: &[u8; 32]) -> io::Result<bool> {
        if self.remote_wire_in.len() < WELCOME_LEN {
            return Ok(false);
        }

        if &self.remote_wire_in[..16] != tunnel::MAGIC_WELCOME {
            return Err(io::Error::new(ErrorKind::InvalidData, "tunnel welcome: bad magic"));
        }

        let expected = tunnel::welcome_tag(tunnel_auth, &self.client_tag);
        let received = &self.remote_wire_in[16..WELCOME_LEN];
        let expected_slice: &[u8] = &expected;

        if received != expected_slice {
            return Err(io::Error::new(ErrorKind::InvalidData, "tunnel welcome: tag mismatch"));
        }

        // Consume the Welcome. Any bytes left over would be the first
        // encrypted frames — but the server never sends those until it
        // sees an encrypted request from us, so this should be empty.
        self.remote_wire_in.drain(..WELCOME_LEN);

        // Derive keys. Direction is flipped relative to the server:
        //   server encrypts with s2c → we decrypt with s2c
        //   we encrypt with c2s      → server decrypts with c2s
        let keys = TunnelKeys::derive(tunnel_kdf, &self.client_nonce);
        self.encryptor = Some(Encryptor::new(keys.c2s));
        self.decryptor = Some(Decryptor::new(keys.s2c));

        tracing::debug!("[{}] tunnel established", self.id.0);

        Ok(true)
    }

    /// Peek at the browser's first bytes to decide protocol mode.
    ///
    /// * `0x05` → Legacy V1 (existing transparent path)
    /// * `S5T2 CMD=0x01` → V2 CONNECT (also transparent)
    /// * `S5T2 CMD=0x03` → V2 CONNECT-UDP (bind UDP, arm stat rewrite)
    fn detect_v2_phase(
        &mut self,
        registry: &Registry,
        next_token: &mut usize,
    ) -> io::Result<()> {
        if !matches!(self.v2_phase, V2Phase::Detect) {
            return Ok(());
        }
        if self.browser_in.is_empty() {
            return Ok(());
        }

        // ── HTTP CONNECT ────────────────────────────────
        if self.browser_in.starts_with(b"CONNECT ") {
            return self.translate_http_connect();
        }

        if self.browser_in[0] == 0x05 {
            self.v2_phase = V2Phase::Legacy;
            return Ok(());
        }

        if self.browser_in.len() < 6 {
            return Ok(());
        }
        if &self.browser_in[..4] != tunnel_v2::MAGIC {
            // Not V2. Treat as opaque legacy bytes and let the server sort it out.
            self.v2_phase = V2Phase::Legacy;
            return Ok(());
        }

        let cmd = self.browser_in[5];
        match cmd {
            tunnel_v2::CMD_CONNECT => {
                self.v2_phase = V2Phase::Connect;
                Ok(())
            }
            other => {
                tracing::warn!("[{}] unknown V2 CMD {:#x}", self.id.0, other);
                self.v2_phase = V2Phase::Legacy; // fall through; server will reject
                Ok(())
            }
        }
    }

    fn translate_http_connect(&mut self) -> io::Result<()> {
        // Require the full header block before acting.
        let Some(end) = self.browser_in
            .windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
        else { return Ok(()); };

        let first_line_end = self.browser_in
            .windows(2).position(|w| w == b"\r\n").unwrap_or(end);

        // Parse into owned values so the borrow on browser_in ends.
        let (host, port): (String, u16) = {
            let first_line = std::str::from_utf8(&self.browser_in[..first_line_end])
                .map_err(|_| io::Error::new(ErrorKind::InvalidData, "bad CONNECT line"))?;

            let mut it = first_line.split_whitespace();
            let (Some(method), Some(authority), _http) =
                (it.next(), it.next(), it.next())
            else { return Err(io::Error::new(ErrorKind::InvalidData, "malformed CONNECT")); };

            if !method.eq_ignore_ascii_case("CONNECT") {
                return Err(io::Error::new(ErrorKind::InvalidData, "expected CONNECT"));
            }
            let Some((host, port_str)) = authority.rsplit_once(':') else {
                return Err(io::Error::new(ErrorKind::InvalidData, "no port in CONNECT authority"));
            };
            let port: u16 = port_str.parse()
                .map_err(|_| io::Error::new(ErrorKind::InvalidData, "bad port"))?;
            if host.len() > 255 {
                return Err(io::Error::new(ErrorKind::InvalidData, "host too long"));
            }
            (host.to_string(), port)
        };

        // Drop the CONNECT headers; any pipelined TLS stays in browser_in.
        self.browser_in.drain(..end);

        // Synthesise: SOCKS5 greeting + SOCKS5 CONNECT.
        //
        // The server never accepts a CONNECT without a greeting first, so
        // both frames must go out as one logical block.
        let mut s5 = Vec::with_capacity(3 + 7 + host.len());

        // Greeting: VER=0x05, NMETHODS=1, METHODS=[NO AUTH]
        s5.extend_from_slice(&[0x05, 0x01, 0x00]);

        // CONNECT (RFC 1928 §4): VER, CMD=1, RSV, ATYP=3(domain), LEN, HOST, PORT
        s5.push(0x05);
        s5.push(0x01);
        s5.push(0x00);
        s5.push(0x03);
        s5.push(host.len() as u8);
        s5.extend_from_slice(host.as_bytes());
        s5.extend_from_slice(&port.to_be_bytes());

        // Prepend; the whole thing goes out as one encrypted frame.
        self.browser_in.splice(0..0, s5);

        self.v2_phase = V2Phase::HttpConnect { host: host.clone(), port };
        self.http_connect_pending = true;
        self.http_connect_stage = HttpConnectStage::GreetingReply;

        tracing::debug!("[{}] HTTP CONNECT {}:{} → SOCKS5 (greeting+connect)",
                        self.id.0, host, port);
        Ok(())
    }

    // ============================================================
    // Socket I/O
    // ============================================================

    fn read_browser(&mut self) -> io::Result<()> {
        if self.browser_read_closed {
            return Ok(());
        }

        let mut buf = [0u8; READ_CHUNK_SIZE];

        loop {
            if self.browser_in.len() >= MAX_BUFFER_SIZE {
                return Err(io::Error::new(ErrorKind::InvalidData, "browser buffer exceeded limit"));
            }

            let remaining = MAX_BUFFER_SIZE - self.browser_in.len();
            let read_size = remaining.min(buf.len());

            match self.browser.read(&mut buf[..read_size]) {
                Ok(0) => {
                    self.browser_read_closed = true;
                    return Ok(());
                }
                Ok(n) => {
                    self.browser_in.extend_from_slice(&buf[..n]);
                    self.upload_bytes += n as u64;
                    self.last_activity = Instant::now();

                    if n < read_size {
                        return Ok(());
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe
                    ) =>
                {
                    self.browser_read_closed = true;
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn read_remote(&mut self) -> io::Result<()> {
        if self.remote_read_closed {
            return Ok(());
        }

        // Backpressure: don't pull more ciphertext from the remote
        // than we can decrypt and hand off to the browser.
        if self.browser_out.len() >= MAX_BUFFER_SIZE {
            return Ok(());
        }

        let mut buf = [0u8; READ_CHUNK_SIZE];

        loop {
            if self.remote_wire_in.len() >= MAX_BUFFER_SIZE * 2 {
                return Err(io::Error::new(ErrorKind::InvalidData, "remote wire buffer exceeded limit"));
            }

            match self.remote.read(&mut buf) {
                Ok(0) => {
                    self.remote_read_closed = true;
                    return Ok(());
                }
                Ok(n) => {
                    self.remote_wire_in.extend_from_slice(&buf[..n]);
                    self.download_bytes += n as u64;
                    self.last_activity = Instant::now();

                    if n < buf.len() {
                        return Ok(());
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe
                    ) =>
                {
                    self.remote_read_closed = true;
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn flush_remote(&mut self) -> io::Result<()> {
        tracing::trace!(
            "[{}] flush_remote pos={} would_block_count={}",
            self.id.0, self.remote_wire_out_pos, self.remote_wire_out.len(),
        );
        while self.remote_wire_out_pos < self.remote_wire_out.len() {
            let pos = self.remote_wire_out_pos;

            match self.remote.write(&self.remote_wire_out[pos..]) {
                Ok(0) => {
                    return Err(io::Error::new(ErrorKind::WriteZero, "remote write returned zero"));
                }
                Ok(n) => {
                    self.remote_wire_out_pos += n;
                    self.last_activity = Instant::now();
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                    ) =>
                {
                    self.remote_write_shutdown = true;
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }

        self.remote_wire_out.clear();
        self.remote_wire_out_pos = 0;

        Ok(())
    }

    fn flush_browser(&mut self) -> io::Result<()> {
        while self.browser_out_pos < self.browser_out.len() {
            let pos = self.browser_out_pos;

            match self.browser.write(&self.browser_out[pos..]) {
                Ok(0) => {
                    return Err(io::Error::new(ErrorKind::WriteZero, "browser write returned zero"));
                }
                Ok(n) => {
                    self.browser_out_pos += n;
                    self.last_activity = Instant::now();
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                    ) =>
                {
                    self.browser_write_shutdown = true;
                    return Err(e);
                }
                Err(e) => return Err(e),
            }
        }

        self.browser_out.clear();
        self.browser_out_pos = 0;

        Ok(())
    }

    // ============================================================
    // Encryption / decryption plumbing
    // ============================================================

    /// Seal everything in `browser_in` and append to `remote_wire_out`.
    /// No-op until the tunnel is live.
    fn seal_browser_in(&mut self) -> io::Result<()> {
        if self.state != State::Relay || self.browser_in.is_empty() {
            return Ok(());
        }

        let enc = match self.encryptor.as_mut() {
            Some(enc) => enc,
            None => return Ok(()),
        };

        enc.seal(&std::mem::take(&mut self.browser_in), &mut self.remote_wire_out)
            .map_err(|e| io::Error::new(ErrorKind::InvalidData, e))?;

        Ok(())
    }

    /// Decrypt every complete frame in `remote_wire_in` and append the
    /// plaintext to `browser_out`. No-op until the tunnel is live.
    fn unseal_remote_wire_in(&mut self) -> io::Result<()> {
        if self.state != State::Relay {
            return Ok(());
        }

        let dec = match self.decryptor.as_mut() {
            Some(dec) => dec,
            None => return Ok(()),
        };

        loop {
            match dec.open(&mut self.remote_wire_in) {
                Ok(Some(plaintext)) => {
                    if self.browser_out.len() + plaintext.len() + 32 > MAX_BUFFER_SIZE {
                        return Err(io::Error::new(
                            ErrorKind::InvalidData,
                            "browser out buffer exceeded limit",
                        ));
                    }

                    // ── HTTP CONNECT reply translation ────────────────────────────
                    if self.http_connect_pending {
                        self.v2_stat_buffer.extend_from_slice(&plaintext);

                        loop {
                            match self.http_connect_stage {
                                HttpConnectStage::GreetingReply => {
                                    if self.v2_stat_buffer.len() < 2 { break; }
                                    let reply: Vec<u8> = self.v2_stat_buffer.drain(..2).collect();
                                    if reply[0] != 0x05 || reply[1] == 0xFF {
                                        self.browser_out.extend_from_slice(
                                            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
                                        self.http_connect_pending = false;
                                        break;
                                    }
                                    self.http_connect_stage = HttpConnectStage::ConnectReply;
                                }
                                HttpConnectStage::ConnectReply => {
                                    if self.v2_stat_buffer.len() < 10 { break; }
                                    let reply: Vec<u8> = self.v2_stat_buffer.drain(..10).collect();
                                    let http: &[u8] = if reply[1] == 0x00 {
                                        b"HTTP/1.1 200 Connection Established\r\n\r\n"
                                    } else {
                                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n"
                                    };
                                    self.browser_out.extend_from_slice(http);
                                    self.http_connect_pending = false;
                                    tracing::debug!("[{}] SOCKS5 REP={:#04x} → HTTP {}",
                                                    self.id.0, reply[1],
                                                    if reply[1] == 0 { "200" } else { "502" });
                                    break;
                                }
                            }
                        }

                        // Any bytes arriving after the CONNECT reply are TLS from the
                        // destination and must go straight through.
                        if !self.http_connect_pending && !self.v2_stat_buffer.is_empty() {
                            // SAFTY: restricted by the MAX_BUFFER_SIZE limit.
                            self.browser_out.append(&mut self.v2_stat_buffer);
                        }
                        continue;
                    }

                    // V2 CONNECT-UDP reply rewrite.
                    //
                    // The server sends an 8-byte `S5T2 VER STAT FLAGS 0 0`
                    // frame. That is not enough for the browser to know
                    // where to send datagrams, so we append the client's
                    // UDP bind address as `[ATYP][ADDR][PORT]` (7 bytes
                    // for IPv4, 19 for IPv6) and forward the extended
                    // version.
                    if false {

                    } else {
                        self.browser_out.extend_from_slice(&plaintext);
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    return Err(io::Error::new(ErrorKind::InvalidData, e));
                }
            }
        }
        Ok(())
    }

    // ============================================================
    // Event handling
    // ============================================================

    fn process_remote_event(
        &mut self,
        tunnel_auth: &[u8; 32],
        tunnel_kdf: &[u8; 32],
        readable: bool,
        writable: bool,
    ) -> io::Result<()> {
        if readable {
            self.read_remote()?;

            if self.state == State::AwaitWelcome && self.process_welcome(tunnel_auth, tunnel_kdf)? {
                self.state = State::Relay;
                self.last_activity = Instant::now();
            }

            // Only meaningful once Relay is active.
            self.unseal_remote_wire_in()?;
        }

        if writable {
            self.flush_remote()?;
        }

        Ok(())
    }

    fn process_browser_event(
        &mut self,
        readable: bool,
        writable: bool,
        registry: &Registry,
        next_token: &mut usize,
    ) -> io::Result<()> {
        if readable {
            self.read_browser()?;
            self.detect_v2_phase(registry, next_token)?;
        }

        if writable {
            self.flush_browser()?;
        }

        Ok(())
    }

    /// Called once per event for the connection, after the socket-specific
    /// handler. Moves plaintext into ciphertext, flushes, propagates
    /// half-closes.
    fn process(&mut self) -> io::Result<()> {
        self.seal_browser_in()?;

        self.flush_remote()?;
        self.flush_browser()?;

        self.propagate_shutdown()?;

        Ok(())
    }

    // ============================================================
    // Half-close propagation
    // ============================================================

    fn propagate_shutdown(&mut self) -> io::Result<()> {
        // Browser EOF: propagate once every byte of ours has reached
        // the remote.
        if self.browser_read_closed
            && self.browser_in.is_empty()
            && self.remote_wire_out.is_empty()
            && !self.remote_write_shutdown
        {
            let _ = self.remote.shutdown(Shutdown::Write);
            self.remote_write_shutdown = true;
        }

        // Remote EOF: propagate once every byte of theirs has reached
        // the browser.
        if self.remote_read_closed
            && self.remote_wire_in.is_empty()
            && self.browser_out.is_empty()
            && !self.browser_write_shutdown
        {
            let _ = self.browser.shutdown(Shutdown::Write);
            self.browser_write_shutdown = true;
        }
        Ok(())
    }

    fn complete(&self) -> bool {
        self.browser_read_closed
            && self.remote_read_closed
            && self.browser_in.is_empty()
            && self.browser_out.is_empty()
            && self.remote_wire_in.is_empty()
            && self.remote_wire_out.is_empty()
    }

    fn update_interest(&mut self, registry: &Registry) -> io::Result<()> {
        // ── Browser ──────────────────────────────────────────────
        let browser_target: Option<Interest> = if self.browser_read_closed {
            if self.browser_out.is_empty() || self.browser_write_shutdown {
                None
            } else {
                Some(Interest::WRITABLE)
            }
        } else {
            let mut interest = Interest::READABLE;
            if !self.browser_out.is_empty() && !self.browser_write_shutdown {
                interest |= Interest::WRITABLE;
            }
            Some(interest)
        };
        apply_interest(
            registry,
            &mut self.browser,
            self.browser_token,
            &mut self.browser_registered,
            browser_target,
        )?;

        // ── Remote ───────────────────────────────────────────────
        let remote_target: Option<Interest> = if self.remote_read_closed {
            if self.remote_wire_out.is_empty() {
                None
            } else {
                Some(Interest::WRITABLE)
            }
        } else {
            let mut interest = Interest::READABLE;
            if !self.remote_wire_out.is_empty() {
                interest |= Interest::WRITABLE;
            }
            Some(interest)
        };
        apply_interest(
            registry,
            &mut self.remote,
            self.remote_token,
            &mut self.remote_registered,
            remote_target,
        )?;

        Ok(())
    }
}

fn idle_timeout() -> Duration {
    std::env::var("CLIENT_IDLE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(120))
}

// ─────────────────────────────────────────────────────────────────────
// Interest helper
// ─────────────────────────────────────────────────────────────────────

fn apply_interest<S: Source>(
    registry: &Registry,
    socket: &mut S,
    token: Token,
    registered: &mut bool,
    target: Option<Interest>,
) -> io::Result<()> {
    match (target, *registered) {
        (Some(interest), true) => registry.reregister(socket, token, interest)?,
        (Some(interest), false) => {
            registry.register(socket, token, interest)?;
            *registered = true;
        }
        (None, true) => {
            let _ = registry.deregister(socket);
            *registered = false;
        }
        (None, false) => {}
    }
    Ok(())
}

fn close_connection(
    poll: &Poll,
    token_map: &mut HashMap<Token, ConnectionId>,
    connection: &mut ClientConnection,
    bandwith_counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
) {
    if connection.browser_registered {
        let _ = poll.registry().deregister(&mut connection.browser);
        connection.browser_registered = false;
    }
    if connection.remote_registered {
        let _ = poll.registry().deregister(&mut connection.remote);
        connection.remote_registered = false;
    }

    // Drop the iroh Connection clone. The bidi pump keeps the underlying
    // Connection alive until it exits, so this is safe.
    connection.iroh_conn = None;

    token_map.remove(&connection.browser_token);
    token_map.remove(&connection.remote_token);

    let _ = connection.browser.shutdown(Shutdown::Both);
    let _ = connection.remote.shutdown(Shutdown::Both);

    if let Some(reporter) = bandwith_counters {
        reporter
            .0
            .fetch_add(connection.upload_bytes, Ordering::Relaxed);
        reporter
            .1
            .fetch_add(connection.download_bytes, Ordering::Relaxed);
    }
}

async fn load_secret(path: &std::path::Path) -> anyhow::Result<SecretKey> {
    match tokio::fs::read(path).await {
        Ok(bytes) => {
            let arr: &[u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("endpoint key: expected 32 bytes, got {}", bytes.len()))?;
            Ok(SecretKey::from_bytes(arr))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let key = SecretKey::generate();
            if let Some(parent) = path.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            tokio::fs::write(path, key.to_bytes()).await?;
            Ok(key)
        }
        Err(e) => Err(e.into()),
    }
}

async fn build_client_endpoint(config: &IrohClientConfig) -> anyhow::Result<Endpoint> {
    let secret = load_secret(&config.key_path).await?;

    let transport_config = iroh::endpoint::QuicTransportConfig::builder()
        // Send keepalives every 2s
        .keep_alive_interval(Duration::from_secs(2))
        // Idle timeout 30s
        .max_idle_timeout(Some(
            iroh::endpoint::IdleTimeout::try_from(Duration::from_secs(30)).unwrap()
        ))
        // THE important line for WebTransport handshakes: big enough that
        // a burst of fragmented QUIC Initial / Handshake / 1-RTT packets
        // never hits SendDatagramFull. 4 MiB ≈ 4 500 × 900 B fragments.
        .datagram_send_buffer_size(4 * 1024 * 1024)
        .datagram_receive_buffer_size(Some(4 * 1024 * 1024))
        // Deliberately NOT touching multipath / NAT-traversal fields.
        .build();

    let mut builder = Endpoint::builder(presets::N0)
        .secret_key(secret)
        .clear_ip_transports()
        .clear_address_lookup()
        .relay_mode(RelayMode::Custom(iroh::RelayMap::from_iter([
            config.relay_url.clone(),
        ])))
        .transport_config(transport_config);
        // .portmapper_config(PortmapperConfig::Disabled);

    if let Some(pkarr) = &config.pkarr_url {
        builder = builder.address_lookup(PkarrResolver::builder(pkarr.parse()?));
    }

    // https://docs.rs/iroh/latest/iroh/endpoint/struct.BindOpts.html
    let mut bind_opts = BindOpts::default();

    if let Some(prefix) = config.socket_address_subnet_prefix {
        bind_opts = bind_opts.set_prefix_len(prefix);
    }

    if config.socket_address_is_default {
        bind_opts = bind_opts.set_is_default_route(true);
    }

    builder = builder.bind_addr_with_opts(&config.socket_address_to_bind, bind_opts)?;

    if let Some(ref advertise) = config.advertise_socket_address {
        builder = builder.external_addr(advertise.parse()?);
    }

    Ok(builder.bind().await?)
}

// ─────────────────────────────────────────────────────────────────────
// iroh plumbing
// ─────────────────────────────────────────────────────────────────────

/// Established iroh session; kept alive for the lifetime of the pump so
/// the `SendStream`/`RecvStream` remain valid.
type IrohSession = (Connection, SendStream, RecvStream);

async fn connect_iroh_session(
    endpoint: &Endpoint,
    remote_id: EndpointId,
) -> anyhow::Result<IrohSession> {
    let connecting = endpoint
        .connect_with_opts(remote_id, SOCKS5_ALPN, ConnectOptions::default())
        .await?;
    let conn = connecting.await?;
    let (send, recv) = conn.open_bi().await?;
    Ok((conn, send, recv))
}

/// Pump bytes between the iroh bidi pair and the tokio end of the socketpair.
/// Holds `_conn` so the QUIC connection stays alive for the whole pump.
async fn pump_bi(
    conn: Connection,
    mut send: SendStream,
    mut recv: RecvStream,
    duplex: TokioDuplex,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut unix_rx, mut unix_tx) = duplex.into_split();

    let uplink = async move {
        let mut buf = vec![0u8; READ_CHUNK_SIZE];
        loop {
            match unix_rx.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if send.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = send.finish();
    };

    let downlink = async move {
        let mut buf = vec![0u8; READ_CHUNK_SIZE];
        loop {
            match recv.read(&mut buf).await {
                Ok(None) | Err(_) => break,
                Ok(Some(0)) => break,
                Ok(Some(n)) => {
                    if unix_tx.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = unix_tx.shutdown().await;
    };

    tokio::join!(uplink, downlink);

    // The bidi stream carried the whole tunnel for this browser.
    // Once both directions are done, explicitly close the QUIC
    // connection. This causes `read_datagram()` on sibling tasks to
    // error out with `close_reason() == Some(...)`, so they exit
    // instead of holding a Connection clone open indefinitely.
    //
    // For V2 CONNECT-UDP this is also correct: SOCKS5 (RFC 1928)
    // says the UDP association lives inside the TCP control
    // connection, so TCP close ⇒ association close.
    conn.close(VarInt::from_u32(0), b"bidi pump finished");
}

// ─────────────────────────────────────────────────────────────────────
// Event loop
// ─────────────────────────────────────────────────────────────────────

/// Browser connection accepted but iroh not yet ready. Held here until the
/// socketpair arrives (or the iroh task reports failure).
struct PendingBrowser {
    socket: TcpStream,
    browser_token: Token,
    remote_token: Token,
    created_at: Instant,
    origin: ConnectionOrigin,
    session_id_override: Option<SessionId>,
}

pub fn run(
    config: BrowserClientConfig,
    mut listener: TcpListener,
    mut attestation_listener: TcpListener,
    shutdown: Arc<AtomicBool>,
    bandwith_counters: Option<(Arc<AtomicU64>, Arc<AtomicU64>)>,
) -> io::Result<()> {
    let mut poll = Poll::new()?;
    poll.registry()
        .register(&mut listener, LISTENER_TOKEN, Interest::READABLE)?;

    poll.registry().register(
        &mut attestation_listener,
        ATTESTATION_LISTENER_TOKEN,
        Interest::READABLE,
    )?;

    // Single main-loop waker. mio 1.x allows exactly one Waker per Poll,
    // so both the "new connection ready" and "datagram ready" channels
    // share it. On each wake we drain BOTH channels; whichever has data
    // gets handled, the other's try_recv is a cheap no-op.
    let main_loop_waker = Arc::new(Waker::new(poll.registry(), NEW_CONN_TOKEN)?);

    // One tokio runtime for the whole run.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let endpoint = Arc::new(
        rt.block_on(build_client_endpoint(&config.iroh))
            .map_err(|e| io::Error::other(format!("iroh endpoint: {e}")))?,
    );
    tracing::debug!("iroh endpoint id = {}", endpoint.id());

    // tokio → mio hand-off. `None` means the iroh side failed.
    let (new_conn_tx, new_conn_rx) =
        std::sync::mpsc::channel::<(ConnectionId, Option<MioDuplex>, Option<Connection>)>();

    let mut events = Events::with_capacity(4096);
    let mut next_token: usize = 1;

    let mut connections: HashMap<ConnectionId, ClientConnection> = HashMap::new();
    let mut token_map: HashMap<Token, ConnectionId> = HashMap::new();
    let mut pending_browsers: HashMap<ConnectionId, PendingBrowser> = HashMap::new();

    let address = config.address.clone();
    let tunnel_auth = *config.tunnel_auth.as_bytes();
    let tunnel_kdf = *config.tunnel_kdf.as_bytes();

    let client_type = config.client_type;

    tracing::debug!(
        "browser-client type: [{}] listening on {} -> iroh endpoint {}",
        config.client_type,
        config.listen_addr,
        config.remote_id,
    );

    // In-flight attestation counter — incremented when a blocking
    // task starts, decremented on Drop. Read at shutdown.
    let in_flight: Arc<AtomicU64> = Arc::new(AtomicU64::new(0));

    let client_address: [u8; 20] = {
        let Ok(server_address_parsed) = SthAddress::from_str(&config.address) else {
            return Err(std::io::Error::other(format!("account address does not parse {}", config.address)));
        };
        *server_address_parsed.hash()
    };
    let hub_attest_url = &config.hub_attest_url;
    let client_secret = *config.tunnel_auth.as_bytes();
    let attest_socks_addr = config.internal_attest_listen_addr;

    while !shutdown.load(Ordering::SeqCst) {
        poll.poll(&mut events, Some(POLL_TIMEOUT))?;

        let now = Instant::now();

        // ── Timeouts & Reassembly Sweep ──────────────────────────
        let mut expired = Vec::new();
        for (id, conn) in connections.iter_mut() {
            // 3. Check for handshake / idle timeouts
            if conn.handshake_timed_out() || conn.idle_timed_out() {
                expired.push(*id);
            }
        }

        for id in expired {
            if let Some(mut conn) = connections.remove(&id) {
                tracing::debug!("[{}] timeout", id.0);
                token_map.remove(&conn.browser_token);
                token_map.remove(&conn.remote_token);
                close_connection(&poll, &mut token_map, &mut conn, None);
            }
        }

        // Also time out browsers stuck waiting for iroh.
        let pending_expired: Vec<ConnectionId> = pending_browsers
            .iter()
            .filter(|(_, p)| p.created_at.elapsed() >= HANDSHAKE_TIMEOUT)
            .map(|(id, _)| *id)
            .collect();

        for id in pending_expired {
            if let Some(p) = pending_browsers.remove(&id) {
                tracing::warn!("[{}] iroh connect timeout", id.0);
                let _ = p.socket.shutdown(Shutdown::Both);
            }
        }

        // ── Events ───────────────────────────────────────────────
        for event in events.iter() {
            let token = event.token();

            // ── tokio → mio hand-off ─────────────────────────────
            if token == NEW_CONN_TOKEN {
                // -- new bidi pumps from tokio --
                while let Ok((id, mio_end, iroh_conn)) = new_conn_rx.try_recv() {
                    let Some(pending) = pending_browsers.remove(&id) else {
                        continue;
                    };
                    let Some(mut mio_end) = mio_end else {
                        tracing::warn!("[{}] iroh connect failed; closing browser", id.0);
                        let _ = pending.socket.shutdown(Shutdown::Both);
                        continue;
                    };

                    let mut browser = pending.socket;

                    if let Err(e) = browser.set_nodelay(true) {
                        tracing::warn!("[{}] browser set_nodelay: {}", id.0, e);
                        let _ = browser.shutdown(Shutdown::Both);
                        continue;
                    }

                    if let Err(e) = poll.registry().register(
                        &mut browser,
                        pending.browser_token,
                        Interest::READABLE,
                    ) {
                        tracing::warn!("[{}] register browser: {}", id.0, e);
                        let _ = browser.shutdown(Shutdown::Both);
                        continue;
                    }

                    if let Err(e) = poll.registry().register(
                        &mut mio_end,
                        pending.remote_token,
                        Interest::READABLE | Interest::WRITABLE,
                    ) {
                        tracing::warn!("[{}] register remote: {}", id.0, e);
                        let _ = browser.shutdown(Shutdown::Both);
                        let _ = mio_end.shutdown(Shutdown::Both);
                        continue;
                    }

                    let mut conn = ClientConnection::new(
                        id,
                        pending.browser_token,
                        pending.remote_token,
                        browser,
                        RemoteSocket::Iroh(mio_end),
                        pending.origin,
                        pending.session_id_override,
                    );
                    conn.iroh_conn = iroh_conn;
                    conn.browser_registered = true;
                    conn.remote_registered = true;

                    if let Err(e) = conn.build_hello(client_type, &address, &tunnel_auth) {
                        tracing::warn!("[{}] build initial Hello {}", id.0, e);
                        close_connection(&poll, &mut token_map, &mut conn, None);
                        continue;
                    }

                    tracing::debug!(
                        "[{}] hello built, wire_out={} bytes",
                        conn.id.0, conn.remote_wire_out.len()
                    );

                    if let Err(e) = conn.flush_remote() {
                        tracing::warn!("[{}] initial Hello flush: {}", id.0, e);
                        close_connection(&poll, &mut token_map, &mut conn, None);
                        continue;
                    }

                    if let Err(e) = conn.read_browser() {
                        tracing::warn!("[{}] initial read: {}", id.0, e);
                        close_connection(&poll, &mut token_map, &mut conn, None);
                        continue;
                    }

                    token_map.insert(conn.browser_token, id);
                    token_map.insert(conn.remote_token, id);

                    if let Err(e) = conn.update_interest(poll.registry()) {
                        tracing::warn!("[{}] interest: {}", id.0, e);
                        close_connection(&poll, &mut token_map, &mut conn, None);
                        continue;
                    }

                    connections.insert(id, conn);
                }

                continue;
            }

            // ── Listener ─────────────────────────────────────────
            if token == LISTENER_TOKEN {
                accept_loop(
                    &mut listener,
                    ConnectionOrigin::Browser,
                    &poll,
                    &mut next_token,
                    &mut pending_browsers,
                    &rt,
                    &endpoint,
                    &config,
                    &new_conn_tx,
                    &main_loop_waker,
                );
                continue;
            }

            if token == ATTESTATION_LISTENER_TOKEN {
                accept_loop(
                    &mut attestation_listener,
                    ConnectionOrigin::InternalAttestation,
                    &poll,
                    &mut next_token,
                    &mut pending_browsers,
                    &rt,
                    &endpoint,
                    &config,
                    &new_conn_tx,
                    &main_loop_waker,
                );
                continue;
            }

            let Some(&id) = token_map.get(&token) else {
                continue;
            };

            let mut close = false;

            {
                let Some(conn) = connections.get_mut(&id) else {
                    continue;
                };

                // UDP socket event for a V2 CONNECT-UDP association.
                if false {

                } else {
                    let result = match conn.socket_kind(token) {
                        Some(SocketKind::Browser) => {
                            let r = conn.process_browser_event(
                                event.is_readable(),
                                event.is_writable(),
                                poll.registry(),
                                &mut next_token,
                            );
                            r
                        },
                        Some(SocketKind::Remote) => {
                            let r = conn.process_remote_event(
                                &tunnel_auth,
                                &tunnel_kdf,
                                event.is_readable(),
                                event.is_writable(),
                            );
                            r
                        }
                        None => Ok(()),
                    };

                    if let Err(e) = result {
                        tracing::warn!("[{}] I/O error: {}", id.0, e);
                        close = true;
                    }

                    if !close {
                        if let Err(e) = conn.process() {
                            tracing::warn!("[{}] processing error: {}", id.0, e);
                            close = true;
                        }

                        // TODO: If you want intermediate settlement for long sessions, add a proper feature later (e.g. a compact "checkpoint" message without a carrier tunnel, batch-attested) — but don't keep ATT 1 as-is.
                        // // Periodic attestation every 1 MiB of new bytes.
                        // if !close
                        //     && conn.origin == ConnectionOrigin::Browser
                        //     && hub_attest_url.is_some()
                        // {
                        //     let total = conn.upload_bytes + conn.download_bytes;
                        //     let since = conn.bytes_at_last_attest.0 + conn.bytes_at_last_attest.1;
                        //     if total.saturating_sub(since) >= 1 << 20 {
                        //         tracing::debug!("[{}] ATT 1", id.0);
                        //         spawn_attestation(
                        //             &conn,
                        //             &hub_attest_url.as_ref().unwrap(),
                        //             client_secret,
                        //             attest_socks_addr,
                        //             client_address, &rt,
                        //         );
                        //         conn.bytes_at_last_attest = (conn.upload_bytes, conn.download_bytes);
                        //         conn.attest_nonce += 1;
                        //     }
                        // }
                    }

                    if !close && conn.complete() {
                        close = true;
                    }
                }
            }

            if close {
                if let Some(mut conn) = connections.remove(&id) {
                    maybe_final_attestation(
                        id, &mut conn, hub_attest_url,
                        client_secret, attest_socks_addr, client_address,
                        &rt, in_flight.clone(),
                    );
                    tracing::debug!(
                        "[{}] closed: upload={} download={}",
                        id.0,
                        conn.upload_bytes,
                        conn.download_bytes
                    );

                    token_map.remove(&conn.browser_token);
                    token_map.remove(&conn.remote_token);
                    close_connection(&poll, &mut token_map, &mut conn, bandwith_counters.clone());
                }
                continue;
            }

            if let Some(conn) = connections.get_mut(&id) {
                if let Err(e) = conn.update_interest(poll.registry()) {
                    tracing::warn!("[{}] interest update failed: {}", id.0, e);

                    if let Some(mut conn) = connections.remove(&id) {
                        token_map.remove(&conn.browser_token);
                        token_map.remove(&conn.remote_token);
                        close_connection(&poll, &mut token_map, &mut conn, None);
                    }
                }
            }
        }
    }

    // Clean shutdown.
    let shutdown_connections: Vec<(ConnectionId, ClientConnection)> =
        connections.drain().collect();

    for (id, mut conn) in shutdown_connections {
        maybe_final_attestation(
            id, &mut conn, hub_attest_url,
            client_secret, attest_socks_addr, client_address,
            &rt, in_flight.clone(),
        );
        close_connection(&poll, &mut token_map, &mut conn, None);
    }
    for (_, p) in pending_browsers.drain() {
        let _ = p.socket.shutdown(Shutdown::Both);
    }

    // ── Drain in-flight attestations ──
    //
    // Each in-flight attestation has a 5-minute retry budget; we don't
    // want to block shutdown that long. 30 s is the pragmatic window:
    // it lets a transient failure recover, and anything still pending
    // gets a loud ERROR.
    let drain_deadline = Instant::now() + Duration::from_secs(30);
    while in_flight.load(Ordering::SeqCst) > 0 && Instant::now() < drain_deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    let leftover = in_flight.load(Ordering::SeqCst);
    if leftover > 0 {
        tracing::error!(
            "{leftover} attestations still in flight at shutdown; \
            their sessions may be blocked at the hub"
        );
    }

    // `shutdown_timeout` gives blocking tasks time to finish naturally.
    // `shutdown_background` would cut them off mid-retry and lose the
    // attestation — the exact failure mode we're trying to avoid.
    rt.shutdown_timeout(Duration::from_secs(5));

    tracing::debug!("browser-client stopped");
    Ok(())
}

fn spawn_attestation(
    id: ConnectionId,
    conn: &ClientConnection,
    hub_url: &str,
    client_secret: [u8; 32],
    socks_addr: SocketAddr,
    client_address: [u8; 20],
    rt: &tokio::runtime::Runtime,
    in_flight: Arc<AtomicU64>,
) {
    if conn.origin != ConnectionOrigin::Browser {
        return;
    }

    // One id, used as both the body's carried_via and the prelude the
    // accept_loop will read. Cannot diverge.
    let carrier_session_id: SessionId = gen_nonce();

    let att = attest::ClientAttestation {
        session_id: conn.session_id,
        client_address,
        bytes_ingress: conn.download_bytes, // client received
        bytes_egress: conn.upload_bytes, // client sent
        at: unix_timestamp(),
        nonce: conn.attest_nonce,
        carried_via: Some(carrier_session_id),
    };
    let url = hub_url.to_string();

    // Attestation is blocking (TLS + HTTP). Spawn on a blocking thread
    // pool rather than the tokio worker, so a slow hub does not starve
    // the iroh runtime.
    rt.spawn_blocking(move || {
        // The counter lives for the whole retry loop; it only
        // decrements on Drop, i.e. when this blocking task ends.
        let _guard = InFlightAttestation::new(in_flight);

        // Retry window: 5 minutes. Matches the "specified period"
        // the hub blocks tokens for — delivering within this window
        // is what avoids that block entirely.
        let deadline = Instant::now() + Duration::from_secs(5 * 60);
        let mut backoff = Duration::from_millis(250);

        loop {
            match attest::send_blocking(id, socks_addr, &url, &att, &client_secret, carrier_session_id) {
                Ok(()) => {
                    tracing::debug!(
                        session = hex(&att.session_id),
                        nonce = att.nonce,
                        "[{}] attestation delivered",
                        id.0,
                    );
                    return;
                }
                Err(e) => {
                    if Instant::now() >= deadline {
                        tracing::error!(
                            session = hex(&att.session_id),
                            nonce = att.nonce,
                            "[{}] attestation gave up after 5 min: {e:#}; \
                             session may be blocked at the hub",
                            id.0,
                        );
                        return;
                    }
                    tracing::warn!(
                        session = hex(&att.session_id),
                        nonce = att.nonce,
                        "[{}] attestation retry in {:?}: {e:#}",
                        id.0,
                        backoff,
                    );
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_secs(5));
                }
            }
        }
    });
}

fn maybe_final_attestation(
    id: ConnectionId,
    conn: &mut ClientConnection,
    hub_attest_url: &Option<String>,
    client_secret: [u8; 32],
    attest_socks_addr: SocketAddr,
    client_address: [u8; 20],
    rt: &tokio::runtime::Runtime,
    in_flight: Arc<AtomicU64>,
) {
    if conn.origin != ConnectionOrigin::Browser
        || hub_attest_url.is_none()
        || conn.attest_scheduled
        || (conn.upload_bytes == 0 && conn.download_bytes == 0)
    {
        return;
    }

    tracing::debug!(
        "[{}] final attestation nonce={} upload={}B download={}B",
        id.0, conn.attest_nonce, conn.upload_bytes, conn.download_bytes,
    );
    spawn_attestation(
        id,
        conn,
        hub_attest_url.as_ref().unwrap(),
        client_secret,
        attest_socks_addr,
        client_address,
        rt,
        in_flight,
    );
    conn.attest_scheduled = true;
}

#[allow(clippy::too_many_arguments)]
fn accept_loop(
    listener: &mut TcpListener,
    attest_origin: ConnectionOrigin,
    poll: &Poll,
    next_token: &mut usize,
    pending_browsers: &mut HashMap<ConnectionId, PendingBrowser>,
    rt: &tokio::runtime::Runtime,
    endpoint: &Arc<Endpoint>,
    config: &BrowserClientConfig,
    new_conn_tx: &std::sync::mpsc::Sender<(
        ConnectionId,
        Option<MioDuplex>,
        Option<Connection>,
    )>,
    new_conn_waker: &Arc<Waker>,
) {
    use tokio_util::sync::CancellationToken;

    loop {
        match listener.accept() {
            Ok((mut browser, browser_addr)) => {
                let id = ConnectionId(*next_token);
                *next_token += 1;
                let browser_token = Token(*next_token);
                *next_token += 1;
                let remote_token = Token(*next_token);
                *next_token += 1;

                tracing::debug!("[{}] new browser from {}", id.0, browser_addr);

                let session_id_override: Option<SessionId> = if attest_origin == ConnectionOrigin::InternalAttestation {
                    match read_carrier_prelude(&mut browser) {
                        Some(sid) => Some(sid),
                        None => {
                            let _ = browser.shutdown(Shutdown::Both);
                            continue;
                        }
                    }
                } else {
                    None
                };

                pending_browsers.insert(
                    id,
                    PendingBrowser {
                        socket: browser,
                        browser_token,
                        remote_token,
                        created_at: Instant::now(),
                        origin: attest_origin,
                        session_id_override,
                    },
                );

                let endpoint = Arc::clone(endpoint);
                let remote_id = config.remote_id;
                let tx = new_conn_tx.clone();
                let waker = Arc::clone(new_conn_waker);

                rt.spawn(async move {
                    let result = tokio::time::timeout(
                        HANDSHAKE_TIMEOUT,
                        connect_iroh_session(&endpoint, remote_id),
                    )
                    .await;

                    let session = match result {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            tracing::error!("[{}] iroh connect: {}", id.0, e);
                            let _ = tx.send((id, None, None));
                            let _ = waker.wake();
                            return;
                        }
                        Err(_) => {
                            tracing::error!("[{}] iroh connect timeout", id.0);
                            let _ = tx.send((id, None, None));
                            let _ = waker.wake();
                            return;
                        }
                    };

                    let (conn, send, recv) = session;

                    // Cancellation handle shared between the datagram
                    // reader and the pump. The reader gets a clone; the
                    // pump (or the tx.send-failure path) cancels it when
                    // the bidi stream pair is finished, so the reader
                    // stops pinning a Connection clone forever on
                    // TCP-only sessions (SSH, HTTP, V2 CONNECT).
                    let datagram_cancel = CancellationToken::new();
                    let cancel_for_reader = datagram_cancel.clone();
                    let cancel_for_pump = datagram_cancel.clone();

                    // Create the socketpair for the bidi pump.
                    let (mio_end, tokio_end) = match socketpair() {
                        Ok(p) => p,
                        Err(e) => {
                            tracing::error!("[{}] socketpair: {}", id.0, e);
                            cancel_for_pump.cancel();
                            let _ = tx.send((id, None, None));
                            let _ = waker.wake();
                            return;
                        }
                    };

                    let conn_for_mio = conn.clone();

                    if tx.send((id, Some(mio_end), Some(conn_for_mio))).is_ok() {
                        let _ = waker.wake();

                        // pump_bi now closes the QUIC connection when both
                        // directions finish. That makes the reader's
                        // `read_datagram()` error out with a close reason,
                        // so it exits promptly and drops its Connection
                        // clone. The cancellation below is belt-and-braces
                        // for the case where the close doesn't propagate
                        // through the reader within a reasonable time.
                        pump_bi(conn, send, recv, tokio_end).await;
                        cancel_for_pump.cancel();
                    } else {
                        // The main loop is gone. We still own `conn` and
                        // `tokio_end`; drop them and cancel the reader so
                        // its clone goes away too. All clones dropped →
                        // Connection torn down.
                        cancel_for_pump.cancel();
                    }
                });
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => {
                tracing::error!("accept error: {}", e);
                break;
            }
        }
    }
    let _ = poll;
}

/// Read the 16-byte carrier prelude from an InternalAttestation connection.
///
/// mio sockets are non-blocking, so `read` returns `WouldBlock` until the
/// writer (same process, in `attest::send_blocking`) lands the bytes. Spin
/// with `yield_now` up to 500 ms — bounded by the fact that we control the
/// sender, and worst case only delays the accept loop briefly under a
/// pathological condition.
fn read_carrier_prelude(browser: &mut mio::net::TcpStream) -> Option<SessionId> {
    let mut sid = [0u8; attest::CARRIER_PRELUDE_LEN];
    let mut got = 0usize;
    let deadline = Instant::now() + Duration::from_millis(500);

    loop {
        match browser.read(&mut sid[got..]) {
            Ok(0) => {
                tracing::warn!(
                    "internal attest: prelude stream closed early (got {got}/16)"
                );
                return None;
            }
            Ok(n) => {
                got += n;
                if got == attest::CARRIER_PRELUDE_LEN {
                    return Some(sid);
                }
                // partial — loop to read the remainder
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if Instant::now() > deadline {
                    tracing::warn!(
                        "internal attest: prelude timeout (got {got}/16)"
                    );
                    return None;
                }
                std::thread::yield_now();
            }
            Err(e) => {
                tracing::warn!("internal attest: prelude read error: {e}");
                return None;
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────
// Example
// ─────────────────────────────────────────────────────────────────────

fn main() -> io::Result<()> {
    trace::init(Some("ctapp.log"));

    // let (send, recv) = tokio::sync::oneshot::channel();

    let relay_url: RelayUrl = std::env::var("RELAY_URL_PUBLIC")
        .unwrap_or("https://smartholdem-block.duckdns.org:3341".to_string())
        .parse()
        .map_err(|e| io::Error::other(format!("RELAY_URL_PUBLIC: {e}")))?;

    let remote_id_str = std::env::var("TARGET_ENDPOINT_X1_SOCKS5_13")
        .map_err(|_| io::Error::other("TARGET_ENDPOINT_X1_SOCKS5_13 not set"))?;
    let remote_id: EndpointId = remote_id_str
        .parse()
        .map_err(|e| io::Error::other(format!("remote endpoint id: {e}")))?;

    #[cfg(feature = "iroh-prod")]
    let address_lookup_url: &str = iroh::address_lookup::N0_DNS_PKARR_RELAY_PROD;

    #[cfg(not(feature = "iroh-prod"))]
    let address_lookup_url: &str = iroh::address_lookup::N0_DNS_PKARR_RELAY_STAGING;

    let encoded_secret = std::env::var("TUNNEL_ENCRYPTION_SECRET")
        .map_err(|_| io::Error::other("TUNNEL_ENCRYPTION_SECRET not set"))?;
    let tunnel_auth = ProxySecret::from_base64(&encoded_secret).unwrap();

    let encoded_secret = std::env::var("TUNNEL_KDF_ENCRYPTION_SECRET")
        .map_err(|_| io::Error::other("TUNNEL_KDF_ENCRYPTION_SECRET not set"))?;
    let tunnel_kdf = ProxySecret::from_base64(&encoded_secret).unwrap();

    let ident_address = std::env::var("REGISTRATION_IDENT_ADDRESS")
        .map_err(|_| io::Error::other("REGISTRATION_IDENT_ADDRESS not set"))?;

    let bind_host = std::env::var("CLIENT_SOCKET_ADDRESS_BIND")
        .ok();
    let bind_port = std::env::var("CLIENT_SOCKET_PORT_BIND")
        .ok();
    let bhp = bind_host.zip(bind_port);

    let Some(bhp) = bhp else {
        return Err(io::Error::other("CLIENT_SOCKET_ADDRESS_BIND|CLIENT_SOCKET_PORT_BIND not set"));
    };

    let advertise_addr_host = std::env::var("IROH_ADVERTISE_HOST")
        .ok();
    let advertise_addr_port = std::env::var("IROH_ADVERTISE_PORT")
        .ok();
    let adv = advertise_addr_host.zip(advertise_addr_port);

    let hub_attest_url = std::env::var("HUB_ATTEST_URL")
        .unwrap_or("https://crypto-ig.com/api/v1/reports/bandwidth/attest".to_string());

    let config = BrowserClientConfig {
        listen_addr: "127.0.0.1:1080".parse().unwrap(),
        internal_attest_listen_addr: "127.0.0.1:1081".parse().unwrap(),
        remote_id,
        address: ident_address,
        tunnel_auth,
        tunnel_kdf,
        bandwith_reporter: None,
        iroh: IrohClientConfig {
            key_path: PathBuf::from("endpoint_client_tunnel_key"),
            relay_url,
            pkarr_url: Some(address_lookup_url.to_string()),
            socket_address_to_bind: format!("{}:{}", bhp.0, bhp.1),
            socket_address_subnet_prefix: Some(24),
            socket_address_is_default: true,
            advertise_socket_address: adv.map(|e| format!("{}:{}", e.0, e.1)),
        },
        client_type: 0x01,
        hub_attest_url: Some(hub_attest_url),
    };

    let client = BrowserClient::spawn(config)?;
    tracing::debug!("local SOCKS5 relay: {}", client.local_addr());

    // In production install SIGINT/SIGTERM; example only.
    std::thread::sleep(Duration::from_secs(3600));
    client.shutdown();
    client.join()?;
    Ok(())
}
