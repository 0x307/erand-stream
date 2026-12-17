//! Archive sessions over pqc-tls with the pqc-kem and pqc-sig backends.

use std::{
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    sync::{Arc, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use pqc_pki::{Usage, verify_leaf_strict};
use pqc_tls::{ML_DSA_65_OID, rustls};
use rustls::{
    ClientConfig, ClientConnection, CommonState, NamedGroup, ProtocolVersion, RootCertStore,
    ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::WebPkiClientVerifier,
};
use witan_trust::archive::{
    ArchiveDomain, ArchiveRole, ArchiveTrust, Fingerprint, SigAlgorithm, SigPublicKey,
};
use x509_cert::{Certificate, der::Decode};

use pqc_tls::pure_pq::pure_pq_crypto_provider;

/// Ecosystem ML-KEM-768 and ML-DSA-65 provider for mutually authenticated TLS services.
pub fn pure_pqc_provider() -> Arc<rustls::crypto::CryptoProvider> {
    pure_pq_crypto_provider()
}

use crate::{
    Scope, Source,
    wire::{WireSource, serve},
};

const ALPN: &[u8] = b"aethel-stream/1";
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const SESSION_DEADLINE: Duration = Duration::from_secs(300);
const TRUST_POLL: Duration = Duration::from_millis(100);

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Tls(#[from] rustls::Error),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Archive(#[from] crate::Error),
    #[error("archive session requires TLS 1.3, ML-KEM-768, and the archive ALPN")]
    Negotiation,
    #[error("the TLS identity failed the strict archive certificate policy")]
    Certificate,
    #[error("archive identity or active trust scope was refused")]
    Admission,
}

pub struct Identity {
    pub leaf: CertificateDer<'static>,
    pub private_key: PrivateKeyDer<'static>,
}

pub struct ArchiveClient {
    tls: Arc<ClientConfig>,
    roots: Vec<Certificate>,
    trust: Arc<ArchiveTrust>,
}

pub struct ArchiveServer {
    tls: Arc<ServerConfig>,
    roots: Vec<Certificate>,
    trust: Arc<ArchiveTrust>,
}

impl ArchiveClient {
    pub fn new(
        roots: Vec<CertificateDer<'static>>,
        identity: Identity,
        trust: Arc<ArchiveTrust>,
    ) -> Result<Self, Error> {
        if trust.role() != ArchiveRole::Serve {
            return Err(Error::Admission);
        }
        let (der_roots, parsed_roots) = root_store(&roots)?;
        let local = decode_certificate(&identity.leaf)?;
        check_leaf(&local, &parsed_roots, Usage::Client, None)?;
        let mut tls = ClientConfig::builder_with_provider(pure_pq_crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(der_roots)
            .with_client_auth_cert(vec![identity.leaf], identity.private_key)?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.resumption = rustls::client::Resumption::disabled();
        tls.enable_early_data = false;
        Ok(Self {
            tls: Arc::new(tls),
            roots: parsed_roots,
            trust,
        })
    }

    pub fn connect(
        &self,
        socket: TcpStream,
        server_name: &str,
    ) -> Result<WireSource<Session<ClientConnection>>, Error> {
        let name = ServerName::try_from(server_name.to_owned()).map_err(|_| Error::Certificate)?;
        let mut conn = ClientConnection::new(self.tls.clone(), name)?;
        let mut io = Handshake::new(socket);
        while conn.is_handshaking() {
            conn.complete_io(&mut io)?;
        }
        let lease = peer_lease(
            &conn,
            &self.roots,
            Usage::Server,
            Some(server_name),
            self.trust.clone(),
        )?;
        let scope = archive_scope(self.trust.domain());
        Ok(WireSource::new(
            Session::new(StreamOwned::new(conn, io.socket), lease)?,
            scope,
        ))
    }
}

impl ArchiveServer {
    pub fn new(
        roots: Vec<CertificateDer<'static>>,
        identity: Identity,
        trust: Arc<ArchiveTrust>,
    ) -> Result<Self, Error> {
        if trust.role() != ArchiveRole::Read {
            return Err(Error::Admission);
        }
        let (der_roots, parsed_roots) = root_store(&roots)?;
        let local = decode_certificate(&identity.leaf)?;
        check_leaf(&local, &parsed_roots, Usage::Server, None)?;
        let provider = pure_pq_crypto_provider();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(der_roots), provider.clone())
                .build()
                .map_err(|_| Error::Certificate)?;
        let mut tls = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![identity.leaf], identity.private_key)?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.send_tls13_tickets = 0;
        tls.max_early_data_size = 0;
        Ok(Self {
            tls: Arc::new(tls),
            roots: parsed_roots,
            trust,
        })
    }

    /// Serve an accepted TCP connection. The listener owner sets connection concurrency limits.
    pub fn serve_connection(
        &self,
        socket: TcpStream,
        source: &mut dyn Source,
    ) -> Result<(), Error> {
        if source.scope() != archive_scope(self.trust.domain()) {
            return Err(Error::Admission);
        }
        let mut conn = ServerConnection::new(self.tls.clone())?;
        let mut io = Handshake::new(socket);
        while conn.is_handshaking() {
            conn.complete_io(&mut io)?;
        }
        let lease = peer_lease(&conn, &self.roots, Usage::Client, None, self.trust.clone())?;
        let session = Session::new(StreamOwned::new(conn, io.socket), lease.clone())?;
        Ok(serve(session, source, move |_, _| lease.active())?)
    }
}

fn root_store(
    roots: &[CertificateDer<'static>],
) -> Result<(RootCertStore, Vec<Certificate>), Error> {
    if roots.is_empty() || roots.len() > pqc_tls::MAX_CA_CERTS {
        return Err(Error::Certificate);
    }
    let mut store = RootCertStore::empty();
    let mut parsed = Vec::with_capacity(roots.len());
    for root in roots {
        parsed.push(decode_certificate(root)?);
        store.add(root.clone()).map_err(|_| Error::Certificate)?;
    }
    Ok((store, parsed))
}

fn decode_certificate(der: &CertificateDer<'_>) -> Result<Certificate, Error> {
    let cert = Certificate::from_der(der.as_ref()).map_err(|_| Error::Certificate)?;
    let key = &cert.tbs_certificate.subject_public_key_info.algorithm;
    for algorithm in [
        key,
        &cert.signature_algorithm,
        &cert.tbs_certificate.signature,
    ] {
        if algorithm.oid != ML_DSA_65_OID || algorithm.parameters.is_some() {
            return Err(Error::Certificate);
        }
    }
    Ok(cert)
}

fn check_leaf(
    cert: &Certificate,
    roots: &[Certificate],
    usage: Usage,
    name: Option<&str>,
) -> Result<(), Error> {
    verify_leaf_strict(cert, roots, usage, name, SystemTime::now()).map_err(|_| Error::Certificate)
}

fn peer_lease(
    conn: &CommonState,
    roots: &[Certificate],
    usage: Usage,
    name: Option<&str>,
    trust: Arc<ArchiveTrust>,
) -> Result<Arc<Lease>, Error> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || conn
            .negotiated_key_exchange_group()
            .map(|group| group.name())
            != Some(NamedGroup::MLKEM768)
        || conn.alpn_protocol() != Some(ALPN)
    {
        return Err(Error::Negotiation);
    }
    let [leaf] = conn.peer_certificates().ok_or(Error::Certificate)? else {
        return Err(Error::Certificate);
    };
    let cert = decode_certificate(leaf)?;
    check_leaf(&cert, roots, usage, name)?;
    let key = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes()
        .ok_or(Error::Certificate)?;
    let fingerprint =
        Fingerprint::of_sig_public_key(&SigPublicKey::new(SigAlgorithm::MlDsa65, key.to_vec()));
    let epoch = trust.admitted_epoch(fingerprint).ok_or(Error::Admission)?;
    let deadline = Instant::now() + SESSION_DEADLINE;
    let leaf_expires = UNIX_EPOCH + cert.tbs_certificate.validity.not_after.to_unix_duration();
    Ok(Arc::new(Lease {
        trust,
        fingerprint,
        epoch,
        deadline,
        leaf_expires,
    }))
}

fn archive_scope(domain: ArchiveDomain) -> Scope {
    Scope {
        network: domain.network,
        genesis: domain.genesis,
    }
}

struct Lease {
    trust: Arc<ArchiveTrust>,
    fingerprint: Fingerprint,
    epoch: u64,
    deadline: Instant,
    leaf_expires: SystemTime,
}

impl Lease {
    fn active(&self) -> bool {
        Instant::now() < self.deadline
            && SystemTime::now() < self.leaf_expires
            && self.trust.admitted_epoch(self.fingerprint) == Some(self.epoch)
    }

    fn check(&self) -> io::Result<()> {
        if self.active() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "archive session no longer authorized",
            ))
        }
    }
}

/// A blocking, authenticated archive session with bounded I/O and live epoch checks.
pub struct Session<C> {
    stream: StreamOwned<C, TcpStream>,
    lease: Arc<Lease>,
    stop: mpsc::Sender<()>,
    watcher: Option<JoinHandle<()>>,
}

impl<C> Session<C> {
    fn new(stream: StreamOwned<C, TcpStream>, lease: Arc<Lease>) -> Result<Self, Error> {
        lease.check()?;
        stream.sock.set_read_timeout(Some(TRUST_POLL))?;
        stream.sock.set_write_timeout(Some(IO_TIMEOUT))?;
        let socket = stream.sock.try_clone()?;
        let (stop, stopped) = mpsc::channel();
        let watch = lease.clone();
        let watcher = thread::Builder::new()
            .name("archive-trust".into())
            .spawn(move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) = stopped.recv_timeout(TRUST_POLL) {
                    if !watch.active() {
                        let _ = socket.shutdown(Shutdown::Both);
                        break;
                    }
                }
            })?;
        Ok(Self {
            stream,
            lease,
            stop,
            watcher: Some(watcher),
        })
    }
}

impl<C> Drop for Session<C> {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(watcher) = self.watcher.take() {
            let _ = watcher.join();
        }
        let _ = self.stream.sock.shutdown(Shutdown::Both);
    }
}

impl<C> Read for Session<C>
where
    StreamOwned<C, TcpStream>: Read,
{
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            self.lease.check()?;
            match self.stream.read(bytes) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) && Instant::now() < deadline => {}
                result => {
                    self.lease.check()?;
                    return result;
                }
            }
        }
    }
}

impl<C> Write for Session<C>
where
    StreamOwned<C, TcpStream>: Write,
{
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.lease.check()?;
        self.stream.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.lease.check()?;
        self.stream.flush()
    }
}

struct Handshake {
    socket: TcpStream,
    deadline: Instant,
}

impl Handshake {
    fn new(socket: TcpStream) -> Self {
        Self {
            socket,
            deadline: Instant::now() + HANDSHAKE_DEADLINE,
        }
    }

    fn remaining(&self) -> io::Result<Duration> {
        let time = self.deadline.saturating_duration_since(Instant::now());
        if time.is_zero() {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "archive TLS handshake deadline",
            ))
        } else {
            Ok(time)
        }
    }
}

impl Read for Handshake {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(self.remaining()?))?;
        self.socket.read(bytes)
    }
}

impl Write for Handshake {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.socket.set_write_timeout(Some(self.remaining()?))?;
        self.socket.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}
