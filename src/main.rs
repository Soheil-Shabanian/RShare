use anyhow::{anyhow, bail, Context, Result};
use indicatif::{ProgressBar, ProgressStyle};
use rand::RngCore;
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
    DigitallySignedStruct, DistinguishedName, Error as TlsError, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{BufReader, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader as AsyncBufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{mpsc, Mutex},
    time,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const TCP_PORT: u16 = 60000;
const DISCOVERY_PORT: u16 = 60001;
const CHUNK_SIZE: usize = 256 * 1024;
const MAX_CONTROL_FRAME: usize = 1024 * 1024;
const APP_DIR: &str = "RShare";
const APP_ID: &str = "rshare-v1";
const VERDICT_TIMEOUT: Duration = Duration::from_secs(120);
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
type StdinLines = tokio::io::Lines<AsyncBufReader<tokio::io::Stdin>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Beacon {
    app: String,
    name: String,
    port: u16,
    nonce: u64,
    version: String,
    #[serde(default)]
    reply: bool,
}

#[derive(Debug, Clone)]
struct Peer {
    name: String,
    addr: SocketAddr,
    last_seen: std::time::Instant,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Frame {
    Text { text: String },
    FileStart { name: String, size: u64, sha256: String },
    FileEnd,
    /// Result of this side's fingerprint check; both sides must send `accepted: true`.
    Verdict { accepted: bool },
    Ping,
    Exit,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct TrustStore {
    fingerprints: HashMap<String, String>,
}

fn app_dir() -> Result<PathBuf> {
    let base = dirs::data_local_dir().or_else(dirs::data_dir).ok_or_else(|| anyhow!("cannot determine application data directory"))?;
    let path = base.join(APP_DIR);
    fs::create_dir_all(&path)?;
    Ok(path)
}

fn save_dir() -> Result<PathBuf> {
    #[cfg(target_os = "android")]
    let base = PathBuf::from("/storage/emulated/0/Download");
    #[cfg(not(target_os = "android"))]
    let base = dirs::download_dir().unwrap_or(std::env::current_dir()?);
    let path = base.join("RShare");
    fs::create_dir_all(&path)?;
    Ok(path)
}

fn load_or_create_tls() -> Result<(TlsAcceptor, TlsConnector)> {
    let dir = app_dir()?;
    let cert_path = dir.join("identity-cert.pem");
    let key_path = dir.join("identity-key.pem");
    if !cert_path.exists() || !key_path.exists() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
        fs::write(&cert_path, certified.cert.pem())?;
        fs::write(&key_path, certified.key_pair.serialize_pem())?;
    }

    let cert_file = File::open(&cert_path)?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if certs.is_empty() { bail!("TLS certificate file is empty"); }

    let key_file = File::open(&key_path)?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow!("TLS private key is missing"))?;

    // Both sides present the same long-lived identity certificate, so each side
    // can compute and verify the *other* side's fingerprint (mutual TLS).
    let server = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(Arc::new(TrustOnFirstUseClientVerifier))
        .with_single_cert(certs.clone(), key.clone_key())?;
    let client = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TrustOnFirstUseVerifier))
        .with_client_auth_cert(certs, key)?;
    Ok((TlsAcceptor::from(Arc::new(server)), TlsConnector::from(Arc::new(client))))
}

#[derive(Debug)]
struct TrustOnFirstUseVerifier;
impl ServerCertVerifier for TrustOnFirstUseVerifier {
    fn verify_server_cert(&self, _end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _server_name: &ServerName<'_>, _ocsp: &[u8], _now: UnixTime) -> std::result::Result<ServerCertVerified, TlsError> {
        // The certificate is pinned by its SHA-256 fingerprint immediately after the handshake,
        // before any application data is sent. TLS still verifies handshake signatures below.
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls12_signature(message, cert, dss, &provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls13_signature(message, cert, dss, &provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Debug)]
struct TrustOnFirstUseClientVerifier;
impl ClientCertVerifier for TrustOnFirstUseClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] { &[] }
    fn verify_client_cert(&self, _end_entity: &CertificateDer<'_>, _intermediates: &[CertificateDer<'_>], _now: UnixTime) -> std::result::Result<ClientCertVerified, TlsError> {
        // Identity is pinned by fingerprint after the handshake (see verify_peer_mutually).
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls12_signature(message, cert, dss, &provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        let provider = rustls::crypto::ring::default_provider();
        rustls::crypto::verify_tls13_signature(message, cert, dss, &provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &Frame) -> Result<()> {
    let bytes = serde_json::to_vec(frame)?;
    if bytes.len() > MAX_CONTROL_FRAME { bail!("control frame too large"); }
    writer.write_u32(bytes.len() as u32).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Frame> {
    let len = reader.read_u32().await? as usize;
    if len == 0 || len > MAX_CONTROL_FRAME { bail!("invalid control frame length: {len}"); }
    let mut bytes = vec![0u8; len];
    reader.read_exact(&mut bytes).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; CHUNK_SIZE];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 { break; }
        hasher.update(&buffer[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn safe_filename(name: &str) -> Result<String> {
    let path = Path::new(name);
    if name.is_empty() || path.components().count() != 1 || path.file_name().and_then(|s| s.to_str()) != Some(name) || name == "." || name == ".." {
        bail!("unsafe filename received");
    }
    Ok(name.to_string())
}

fn unique_destination(dir: &Path, name: &str) -> PathBuf {
    let original = dir.join(name);
    if !original.exists() { return original; }
    let path = Path::new(name);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = path.extension().and_then(|s| s.to_str());
    for i in 1..=9999 {
        let candidate = match ext { Some(ext) => dir.join(format!("{stem} ({i}).{ext}")), None => dir.join(format!("{stem} ({i})")) };
        if !candidate.exists() { return candidate; }
    }
    dir.join(format!("{stem}-{}.tmp", std::process::id()))
}

fn progress_style() -> ProgressStyle {
    ProgressStyle::with_template("{msg}\n[{bar:40.cyan/blue}] {percent:>3}% | {bytes}/{total_bytes} | {bytes_per_sec} | ETA {eta}")
        .unwrap_or_else(|_| ProgressStyle::default_bar()).progress_chars("=> ")
}

async fn receive_session<R: AsyncRead + Unpin>(mut reader: R, peer_name: String, destination: PathBuf) -> Result<()> {
    loop {
        let frame = match read_frame(&mut reader).await {
            Ok(f) => f,
            Err(e) if e.to_string().contains("early eof") || e.to_string().contains("connection reset") => break,
            Err(e) => return Err(e),
        };
        match frame {
            Frame::Text { text } => println!("\n\x1b[36m[{}]\x1b[0m {}", peer_name, text),
            Frame::Ping | Frame::Verdict { .. } => {},
            Frame::Exit => { println!("\n[{}] disconnected", peer_name); break; },
            Frame::FileStart { name, size, sha256 } => {
                let name = safe_filename(&name)?;
                let final_path = unique_destination(&destination, &name);
                let mut random = [0u8; 8]; rand::thread_rng().fill_bytes(&mut random);
                let temp_path = destination.join(format!(".rshare-{}.part", hex::encode(random)));
                let mut output = tokio::fs::File::create(&temp_path).await?;
                let pb = ProgressBar::new(size);
                pb.set_style(progress_style());
                pb.set_message(format!("Receiving {name} from {peer_name}"));
                let mut hasher = Sha256::new();
                let mut remaining = size;
                let mut buffer = vec![0u8; CHUNK_SIZE];
                let transfer_result: Result<()> = async {
                    while remaining > 0 {
                        let take = remaining.min(buffer.len() as u64) as usize;
                        reader.read_exact(&mut buffer[..take]).await?;
                        output.write_all(&buffer[..take]).await?;
                        hasher.update(&buffer[..take]);
                        remaining -= take as u64;
                        pb.inc(take as u64);
                    }
                    output.flush().await?;
                    Ok(())
                }.await;
                if let Err(e) = transfer_result {
                    pb.abandon_with_message("Transfer interrupted");
                    drop(output);
                    let _ = tokio::fs::remove_file(&temp_path).await;
                    return Err(e);
                }
                drop(output);
                let actual = hex::encode(hasher.finalize());
                if actual != sha256 {
                    pb.abandon_with_message("SHA-256 mismatch; file rejected");
                    let _ = tokio::fs::remove_file(&temp_path).await;
                    continue;
                }
                tokio::fs::rename(&temp_path, &final_path).await?;
                pb.finish_with_message(format!("Received and verified: {}", final_path.display()));
                println!("\x1b[32mSaved:\x1b[0m {}", final_path.display());
            }
            Frame::FileEnd => {},
        }
    }
    Ok(())
}

async fn send_file<W: AsyncWrite + Unpin>(writer: &mut W, path: &Path) -> Result<()> {
    let metadata = tokio::fs::metadata(path).await?;
    if !metadata.is_file() { bail!("not a regular file"); }
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| anyhow!("file name is not valid UTF-8"))?.to_string();
    let size = metadata.len();
    println!("Calculating SHA-256...");
    let hash = sha256_file(path)?;
    write_frame(writer, &Frame::FileStart { name: name.clone(), size, sha256: hash }).await?;
    let mut file = tokio::fs::File::open(path).await?;
    let pb = ProgressBar::new(size);
    pb.set_style(progress_style());
    pb.set_message(format!("Sending {name}"));
    let mut buffer = vec![0u8; CHUNK_SIZE];
    loop {
        let n = file.read(&mut buffer).await?;
        if n == 0 { break; }
        writer.write_all(&buffer[..n]).await?;
        pb.inc(n as u64);
    }
    writer.flush().await?;
    write_frame(writer, &Frame::FileEnd).await?;
    pb.finish_with_message("File sent");
    Ok(())
}

async fn save_trust(peer: &str, fingerprint: &str) -> Result<()> {
    let path = app_dir()?.join("trusted-peers.json");
    let mut store = if path.exists() { serde_json::from_slice::<TrustStore>(&tokio::fs::read(&path).await?)? } else { TrustStore::default() };
    store.fingerprints.insert(peer.to_string(), fingerprint.to_string());
    tokio::fs::write(path, serde_json::to_vec_pretty(&store)?).await?;
    Ok(())
}

async fn check_trust(peer: &str, fingerprint: &str, lines: &mut StdinLines) -> Result<()> {
    let path = app_dir()?.join("trusted-peers.json");
    let store = if path.exists() { serde_json::from_slice::<TrustStore>(&tokio::fs::read(path).await?)? } else { TrustStore::default() };
    if let Some(old) = store.fingerprints.get(peer) {
        if old == fingerprint { return Ok(()); }
        bail!("SECURITY WARNING: fingerprint changed for {peer}. Previously: {old}; now: {fingerprint}. Remove the old trust entry only if you verified the new device identity.");
    }
    println!("\nNew device certificate fingerprint for {peer}:\n{fingerprint}");
    print!("Verify this fingerprint with the other device, then trust it? [y/N]: ");
    std::io::stdout().flush()?;
    let answer = lines.next_line().await?.unwrap_or_default();
    if !answer.trim().eq_ignore_ascii_case("y") { bail!("device not trusted; connection closed"); }
    save_trust(peer, fingerprint).await?;
    Ok(())
}

/// Runs the local fingerprint check, then exchanges verdicts with the peer.
/// The session may start only if BOTH users accepted. Any rejection, error,
/// unexpected frame or timeout fails closed.
async fn verify_peer_mutually<S>(stream: &mut S, peer: &str, fingerprint: &str, lines: &mut StdinLines) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let local = check_trust(peer, fingerprint, lines).await;
    // Always tell the peer our decision, even when it is "no".
    let _ = write_frame(stream, &Frame::Verdict { accepted: local.is_ok() }).await;
    local?;
    println!("Waiting for the other device to verify your fingerprint...");
    match time::timeout(VERDICT_TIMEOUT, read_frame(stream)).await {
        Ok(Ok(Frame::Verdict { accepted: true })) => Ok(()),
        Ok(Ok(Frame::Verdict { accepted: false })) => bail!("the other device did not trust this device; connection closed"),
        Ok(Ok(_)) => bail!("unexpected message during fingerprint verification; connection closed"),
        Ok(Err(e)) => bail!("fingerprint verification failed: {e}"),
        Err(_) => bail!("the other device did not answer fingerprint verification in time; connection closed"),
    }
}

fn peer_fingerprint(certs: Option<&[CertificateDer<'_>]>) -> Result<String> {
    let certs = certs.ok_or_else(|| anyhow!("peer did not provide a certificate"))?;
    let first = certs.first().ok_or_else(|| anyhow!("peer certificate chain is empty"))?;
    Ok(hex::encode(Sha256::digest(first.as_ref())))
}

async fn run_listener(
    acceptor: TlsAcceptor,
    incoming_tx: mpsc::Sender<tokio_rustls::server::TlsStream<TcpStream>>,
) -> Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", TCP_PORT)).await?;
    println!("Listening for secure connections on TCP {TCP_PORT}");
    loop {
        let (stream, addr) = listener.accept().await?;
        stream.set_nodelay(true)?;
        let acceptor = acceptor.clone();
        let tx = incoming_tx.clone();
        tokio::spawn(async move {
            let result = time::timeout(Duration::from_secs(12), acceptor.accept(stream)).await;
            match result {
                Ok(Ok(tls)) => {
                    println!("\nIncoming TLS connection from {} (fingerprint verification pending)", addr.ip());
                    if tx.send(tls).await.is_err() {
                        eprintln!("Incoming session could not be handed to the command loop.");
                    }
                }
                Ok(Err(e)) => eprintln!("TLS handshake from {} failed: {e}", addr.ip()),
                Err(_) => eprintln!("TLS handshake from {} timed out", addr.ip()),
            }
        });
    }
}

async fn run_discovery(name: String, peers: Arc<Mutex<HashMap<String, Peer>>>) -> Result<()> {
    // Send and receive from the same fixed UDP port. This is important on
    // Android hotspots: peers reply to the beacon's source port (60001),
    // rather than to an unrelated ephemeral sender port.
    let receiver = Arc::new(
        UdpSocket::bind(("0.0.0.0", DISCOVERY_PORT)).await
            .context("cannot bind UDP discovery port; another RShare instance may be running")?,
    );
    receiver.set_broadcast(true)?;

    let mut broadcasts = vec![std::net::Ipv4Addr::BROADCAST];
    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for iface in interfaces {
            if let if_addrs::IfAddr::V4(v4) = iface.addr {
                if !v4.ip.is_loopback() && !v4.ip.is_unspecified() {
                    if let Some(broadcast) = v4.broadcast {
                        if !broadcasts.contains(&broadcast) {
                            broadcasts.push(broadcast);
                        }
                    }
                }
            }
        }
    }

    let sender = receiver.clone();
    let beacon_name = name.clone();
    tokio::spawn(async move {
        let mut interval = time::interval(Duration::from_secs(2));
        loop {
            interval.tick().await;
            let beacon = Beacon {
                app: APP_ID.into(),
                name: beacon_name.clone(),
                port: TCP_PORT,
                nonce: rand::random(),
                version: APP_VERSION.into(),
                reply: false,
            };
            if let Ok(bytes) = serde_json::to_vec(&beacon) {
                for broadcast in &broadcasts {
                    let _ = sender.send_to(&bytes, (*broadcast, DISCOVERY_PORT)).await;
                }
            }
        }
    });

    let mut buf = [0u8; 2048];
    loop {
        let (n, addr) = receiver.recv_from(&mut buf).await?;
        let Ok(beacon) = serde_json::from_slice::<Beacon>(&buf[..n]) else { continue; };
        if beacon.app != APP_ID || beacon.name == name || beacon.port == 0 { continue; }

        if !beacon.reply {
            let response = Beacon {
                app: APP_ID.into(),
                name: name.clone(),
                port: TCP_PORT,
                nonce: rand::random(),
                version: APP_VERSION.into(),
                reply: true,
            };
            if let Ok(bytes) = serde_json::to_vec(&response) {
                // Reply directly to the sender's fixed discovery port.
                let _ = receiver.send_to(&bytes, SocketAddr::new(addr.ip(), DISCOVERY_PORT)).await;
            }
        }

        let key = format!("{}:{}", addr.ip(), beacon.port);
        let peer = Peer {
            name: format!("{} (v{})", beacon.name, beacon.version),
            addr: SocketAddr::new(addr.ip(), beacon.port),
            last_seen: std::time::Instant::now(),
        };
        let mut map = peers.lock().await;
        map.retain(|_, p| p.last_seen.elapsed() < Duration::from_secs(15));
        map.insert(key, peer);
    }
}

async fn interactive_session<S>(
    stream: S,
    peer_name: String,
    save_path: PathBuf,
    lines: &mut StdinLines,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut receiver = tokio::spawn(receive_session(read_half, peer_name.clone(), save_path));
    println!("\nConnected session with {peer_name}");
    println!("Commands:  t <message> | f <file-path> | exit");

    loop {
        print!("\x1b[1;36m$>\x1b[0m ");
        std::io::stdout().flush()?;
        tokio::select! {
            remote = &mut receiver => {
                match remote {
                    Ok(Ok(())) => println!("\nRemote device disconnected."),
                    Ok(Err(e)) => eprintln!("\nConnection ended: {e:#}"),
                    Err(e) => eprintln!("\nReceiver task stopped: {e}"),
                }
                break;
            }
            line_result = lines.next_line() => {
                let Some(line) = line_result? else {
                    let _ = write_frame(&mut write_half, &Frame::Exit).await;
                    receiver.abort();
                    break;
                };
                let line = line.trim();
                if line.eq_ignore_ascii_case("exit") {
                    let _ = write_frame(&mut write_half, &Frame::Exit).await;
                    match time::timeout(Duration::from_secs(3), &mut receiver).await {
                        Ok(Ok(Ok(()))) => {},
                        Ok(Ok(Err(e))) => eprintln!("Remote session ended: {e:#}"),
                        Ok(Err(e)) => eprintln!("Receiver task stopped: {e}"),
                        Err(_) => receiver.abort(),
                    }
                    println!("Disconnected.");
                    break;
                } else if let Some(text) = line.strip_prefix("t ") {
                    write_frame(&mut write_half, &Frame::Text { text: text.to_string() }).await?;
                } else if let Some(path) = line.strip_prefix("f ") {
                    let path = PathBuf::from(path.trim_matches('"'));
                    if let Err(e) = send_file(&mut write_half, &path).await { eprintln!("Send failed: {e:#}"); }
                } else if !line.is_empty() {
                    println!("Unknown command. Use t, f or exit.");
                }
            }
        }
    }
    Ok(())
}

async fn connect_peer(
    peer: Peer,
    connector: TlsConnector,
    save_path: PathBuf,
    lines: &mut StdinLines,
) -> Result<()> {
    println!("Connecting to {} ({})...", peer.name, peer.addr);
    let stream = time::timeout(Duration::from_secs(8), TcpStream::connect(peer.addr))
        .await
        .map_err(|_| anyhow!("connection timed out: {}", peer.addr))?
        .with_context(|| format!("cannot connect to {}; check firewall and TCP port {TCP_PORT}", peer.addr))?;
    stream.set_nodelay(true)?;
    let server_name = ServerName::try_from("localhost".to_string()).map_err(|_| anyhow!("invalid TLS server name"))?;
    let mut tls = time::timeout(Duration::from_secs(12), connector.connect(server_name, stream))
        .await
        .map_err(|_| anyhow!("TLS handshake timed out"))?
        .context("TLS handshake failed")?;
    let fingerprint = peer_fingerprint(tls.get_ref().1.peer_certificates())?;
    verify_peer_mutually(&mut tls, &peer.name, &fingerprint, lines).await?;
    println!("\x1b[32mConnected securely to {} ({})\x1b[0m", peer.name, peer.addr);
    interactive_session(tls, peer.name, save_path, lines).await
}

async fn connect_manual(connector: TlsConnector, save_path: PathBuf, lines: &mut StdinLines) -> Result<()> {
    print!("Enter device IP (optionally IP:PORT, default port {TCP_PORT}): ");
    std::io::stdout().flush()?;
    let input = lines.next_line().await?.unwrap_or_default();
    let input = input.trim();
    if input.is_empty() { bail!("IP address cannot be empty"); }
    let addr: SocketAddr = if let Ok(addr) = input.parse() {
        addr
    } else {
        let ip: std::net::IpAddr = input.parse().context("invalid IP address; use for example 192.168.1.20 or 192.168.1.20:60000")?;
        SocketAddr::new(ip, TCP_PORT)
    };
    let peer = Peer { name: addr.ip().to_string(), addr, last_seen: std::time::Instant::now() };
    connect_peer(peer, connector, save_path, lines).await
}

async fn choose_peer(peers: Arc<Mutex<HashMap<String, Peer>>>, lines: &mut StdinLines) -> Result<Option<Peer>> {
    let mut list: Vec<Peer> = peers.lock().await.values().cloned().collect();
    list.retain(|p| p.last_seen.elapsed() < Duration::from_secs(12));
    list.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    if list.is_empty() { println!("No devices discovered yet. Check that both devices are on the same Wi-Fi/LAN."); return Ok(None); }
    println!("\nDiscovered devices:");
    for (i, p) in list.iter().enumerate() { println!("  [{}] {}  {}", i + 1, p.name, p.addr.ip()); }
    print!("Select device number (0 = cancel): ");
    std::io::stdout().flush()?;
    let input = lines.next_line().await?.unwrap_or_default();
    let index: usize = input.trim().parse().unwrap_or(0);
    if index == 0 || index > list.len() { return Ok(None); }
    Ok(Some(list[index - 1].clone()))
}

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args().any(|arg| arg == "--version" || arg == "-V") {
        println!("RShare {APP_VERSION}");
        return Ok(());
    }
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("Failed to install Rustls CryptoProvider");

    let name = hostname::get()?.to_string_lossy().trim().to_string();
    let (acceptor, connector) = load_or_create_tls()?;
    let save_path = save_dir()?;
    let peers: Arc<Mutex<HashMap<String, Peer>>> = Arc::new(Mutex::new(HashMap::new()));
    let (incoming_tx, mut incoming_rx) = mpsc::channel(8);

    tokio::spawn(async move {
        if let Err(e) = run_listener(acceptor, incoming_tx).await {
            eprintln!("Listener stopped: {e:#}");
        }
    });
    {
        let peers = peers.clone();
        let name = name.clone();
        tokio::spawn(async move {
            if let Err(e) = run_discovery(name, peers).await {
                eprintln!("Discovery stopped: {e:#}");
            }
        });
    }

    println!("\n\x1b[1;36m╔══════════════════════════════════════════╗\x1b[0m");
    println!("\x1b[1;36m║                 RShare                   ║\x1b[0m");
    println!("\x1b[1;36m║       \x1b[1;32mSecure Peer-to-Peer LAN\x1b[1;36m            ║\x1b[0m");
    println!("\x1b[1;36m╚══════════════════════════════════════════╝\x1b[0m");
    println!("\x1b[1mRShare v{APP_VERSION}\x1b[0m\nDevice: \x1b[1;33m{name}\x1b[0m\nTCP: {TCP_PORT} | Discovery: UDP {DISCOVERY_PORT}\nSave directory: {}", save_path.display());
    println!("\nKeep this program open on both devices. Discovery may take a few seconds.");

    let stdin = tokio::io::stdin();
    let mut lines = AsyncBufReader::new(stdin).lines();
    loop {
        println!("\n\x1b[1;34m┌────────────── RShare Menu ──────────────┐\x1b[0m");
        println!("  \x1b[1;32m[1]\x1b[0m  Discover / list devices");
        println!("  \x1b[1;32m[2]\x1b[0m  Connect to discovered device");
        println!("  \x1b[1;32m[3]\x1b[0m  Connect manually by IP");
        println!("  \x1b[1;32m[4]\x1b[0m  Show save directory");
        println!("  \x1b[1;31m[0]\x1b[0m  Exit");
        println!("\x1b[1;34m└─────────────────────────────────────────┘\x1b[0m");
        print!("\x1b[1;35mRShare $>\x1b[0m ");
        std::io::stdout().flush()?;

        enum MenuEvent {
            Incoming(Option<tokio_rustls::server::TlsStream<TcpStream>>),
            Input(std::io::Result<Option<String>>),
        }
        let event = tokio::select! {
            incoming = incoming_rx.recv() => MenuEvent::Incoming(incoming),
            line = lines.next_line() => MenuEvent::Input(line),
        };
        match event {
            MenuEvent::Incoming(Some(mut tls)) => {
                let peer_ip = tls.get_ref().0.peer_addr().map(|a| a.ip().to_string()).unwrap_or_else(|_| "peer".into());
                let verified = match peer_fingerprint(tls.get_ref().1.peer_certificates()) {
                    Ok(fp) => verify_peer_mutually(&mut tls, &peer_ip, &fp, &mut lines).await,
                    Err(e) => Err(e),
                };
                if let Err(e) = verified {
                    eprintln!("Incoming connection rejected: {e:#}");
                    continue;
                }
                println!("\x1b[32mSecure connection established with {peer_ip}\x1b[0m");
                if let Err(e) = interactive_session(tls, peer_ip, save_path.clone(), &mut lines).await {
                    eprintln!("Incoming session ended: {e:#}");
                }
            }
            MenuEvent::Incoming(None) => break,
            MenuEvent::Input(line) => {
                let Some(choice) = line? else { break; };
                match choice.trim() {
                    "1" => {
                        time::sleep(Duration::from_millis(500)).await;
                        let map = peers.lock().await;
                        let mut list: Vec<_> = map.values().filter(|p| p.last_seen.elapsed() < Duration::from_secs(12)).collect();
                        list.sort_by(|a,b| a.name.cmp(&b.name));
                        if list.is_empty() { println!("No devices found."); }
                        for (i,p) in list.iter().enumerate() { println!("[{}] {} — {}", i+1, p.name, p.addr.ip()); }
                    }
                    "2" => if let Some(peer) = choose_peer(peers.clone(), &mut lines).await? {
                        if let Err(e) = connect_peer(peer, connector.clone(), save_path.clone(), &mut lines).await {
                            eprintln!("Connection ended: {e:#}");
                        }
                    },
                    "3" => if let Err(e) = connect_manual(connector.clone(), save_path.clone(), &mut lines).await {
                        eprintln!("Connection ended: {e:#}");
                    },
                    "4" => println!("{}", save_path.display()),
                    "0" => break,
                    _ => println!("Invalid option"),
                }
            }
        }
    }
    println!("Goodbye.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_path_traversal_names() {
        assert!(safe_filename("../secret.txt").is_err());
        assert!(safe_filename("folder/file.txt").is_err());
        assert!(safe_filename("safe.txt").is_ok());
    }
    #[test]
    fn chooses_non_overwriting_destination() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.txt"), b"x").unwrap();
        assert_eq!(unique_destination(dir.path(), "a.txt").file_name().unwrap(), "a (1).txt");
    }
    #[test]
    fn verdict_frame_round_trips() {
        let json = serde_json::to_string(&Frame::Verdict { accepted: false }).unwrap();
        assert_eq!(json, r#"{"type":"verdict","accepted":false}"#);
        assert!(matches!(serde_json::from_str::<Frame>(&json).unwrap(), Frame::Verdict { accepted: false }));
    }
    #[test]
    fn peer_fingerprint_requires_a_certificate() {
        assert!(peer_fingerprint(None).is_err());
        assert!(peer_fingerprint(Some(&[])).is_err());
    }
    #[test]
    fn hashes_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.bin");
        fs::write(&path, b"abc").unwrap();
        assert_eq!(sha256_file(&path).unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
