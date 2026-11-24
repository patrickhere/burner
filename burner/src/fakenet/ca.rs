//! --net fake's per-run CA (stream-x.md 2.7). burner run makes it, only for
//! `--net fake`: an ECDSA P-256 key and a self-signed cert that says which
//! run it's for, valid from an hour before now to an hour past the run's
//! time limit. the cert goes in the job for the guest's trust store. the key
//! goes once down a pipe to the process that answers the guest's tls (the
//! linux gateway, macnet), and burner run's copy is zeroized. it's never
//! written to a file, the job, the run log or the json. that process makes
//! a leaf for each name the guest asks for, signed by it, and dies with the
//! run, the key with it

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SerialNumber,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert, ServerConfig, ServerConnection};
use rustls::sign::CertifiedKey;
use zeroize::Zeroizing;

/// the CA's validity reaches this far either side of the run
const MARGIN: Duration = Duration::from_secs(3600);
/// names whose leaf is kept for the next connection; past that each one is
/// made anew
const LEAVES: usize = 256;
/// what the pipe carries starts with this
const MAGIC: &[u8; 4] = b"BCA1";
/// the most the pipe carries: a run id, a cert and a key, all small
pub const SECRET_MAX: usize = 8 << 10;

/// what burner run made: the cert for the guest, its sha256 for the run
/// record, and what goes down the pipe (the key among it), zeroized on drop
pub struct Made {
    pub pem: String,
    pub sha256: String,
    pub secret: Zeroizing<Vec<u8>>,
}

/// from and until, in seconds since 1970
fn valid(p: &mut CertificateParams, from: u64, until: u64) {
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    p.not_before = epoch + Duration::from_secs(from);
    p.not_after = epoch + Duration::from_secs(until);
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn random<const N: usize>() -> anyhow::Result<[u8; N]> {
    use ring::rand::SecureRandom;
    let mut b = [0u8; N];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| anyhow::anyhow!("no randomness for the run's CA"))?;
    Ok(b)
}

/// the CA's own fields, the same in burner run and in the process that
/// signs leaves with it: the issuer a leaf names has to be the CA's subject
fn ca_params(id: &str, from: u64, until: u64) -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("burner run {id} (throwaway)"));
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    valid(&mut p, from, until);
    p
}

/// a run's id names it in its CA: the ids burner makes, nothing else
fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'@')
}

/// no core file of this process from here on, which is about to hold a
/// CA's key: a crash mustn't put it on a disk. on linux nothing may attach
/// to it either. for good: the limit can't be raised again
pub fn no_dumps() -> std::io::Result<()> {
    let r = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit reads a live local
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &r) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[cfg(target_os = "linux")]
    // SAFETY: prctl with plain integer arguments
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// a CA for the run `id`, good for its time limit `ttl_secs` and an hour
/// either side
pub fn make(id: &str, ttl_secs: u32) -> anyhow::Result<Made> {
    anyhow::ensure!(id_ok(id), "a run id the CA can't name");
    let now = unix_now();
    let (from, until) = (
        now.saturating_sub(MARGIN.as_secs()),
        now + u64::from(ttl_secs) + MARGIN.as_secs(),
    );
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut p = ca_params(id, from, until);
    let mut serial = random::<16>()?;
    serial[0] &= 0x7f;
    p.serial_number = Some(SerialNumber::from_slice(&serial));
    let cert = p.self_signed(&key)?;
    let der = cert.der().to_vec();
    let digest = ring::digest::digest(&ring::digest::SHA256, &der);
    let sha256 = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let kd = Zeroizing::new(key.serialize_der());
    // rcgen's own copy of the key, wiped before it goes back to the heap.
    // ring's parsed key inside it isn't wiped by ring: it lives only this
    // long
    let mut key = key;
    zeroize::Zeroize::zeroize(&mut key);
    drop(key);
    let mut s = Zeroizing::new(Vec::with_capacity(64 + der.len() + kd.len()));
    s.extend_from_slice(MAGIC);
    s.extend_from_slice(&from.to_be_bytes());
    s.extend_from_slice(&until.to_be_bytes());
    s.push(id.len() as u8);
    s.extend_from_slice(id.as_bytes());
    s.extend_from_slice(&(der.len() as u16).to_be_bytes());
    s.extend_from_slice(&der);
    s.extend_from_slice(&(kd.len() as u16).to_be_bytes());
    s.extend_from_slice(&kd);
    anyhow::ensure!(s.len() <= SECRET_MAX, "the run's CA came out too big");
    Ok(Made {
        pem: cert.pem(),
        sha256,
        secret: s,
    })
}

/// the run's CA in burner run, from make until the process that answers
/// the guest's tls takes its key: the gateway on linux, macnet on a mac.
/// zeroized when it goes
static HELD: Mutex<Option<Made>> = Mutex::new(None);

fn held<T>(f: impl FnOnce(&mut Option<Made>) -> T) -> T {
    let mut g = HELD.lock().unwrap_or_else(|e| e.into_inner());
    f(&mut g)
}

pub fn hold(m: Made) {
    held(|h| *h = Some(m));
}

/// the key, for the one process that answers the guest's tls; nobody else
/// gets it after
pub fn take() -> Option<Made> {
    held(|h| h.take())
}

/// the CA's sha256, while it's held
pub fn held_sha256() -> Option<String> {
    held(|h| h.as_ref().map(|m| m.sha256.clone()))
}

/// the CA as the answering process holds it
pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    der: CertificateDer<'static>,
    from: u64,
    until: u64,
    provider: Arc<CryptoProvider>,
    leaves: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ca")
    }
}

/// what the pipe carries, its parts
struct Parts<'a> {
    from: u64,
    until: u64,
    id: &'a str,
    der: &'a [u8],
    key: &'a [u8],
}

/// the pipe's bytes: the magic, the validity, the id, the cert, the key
fn split(b: &[u8]) -> Option<Parts<'_>> {
    let b = b.strip_prefix(MAGIC)?;
    let from = u64::from_be_bytes(b.get(..8)?.try_into().ok()?);
    let until = u64::from_be_bytes(b.get(8..16)?.try_into().ok()?);
    let b = &b[16..];
    let n = usize::from(*b.first()?);
    let id = std::str::from_utf8(b.get(1..1 + n)?).ok()?;
    let b = &b[1 + n..];
    let n = usize::from(u16::from_be_bytes(b.get(..2)?.try_into().ok()?));
    let der = b.get(2..2 + n)?;
    let b = &b[2 + n..];
    let n = usize::from(u16::from_be_bytes(b.get(..2)?.try_into().ok()?));
    let key = b.get(2..2 + n)?;
    (b.len() == 2 + n && id_ok(id) && from < until).then_some(Parts {
        from,
        until,
        id,
        der,
        key,
    })
}

impl Ca {
    /// what came down the pipe, or None when it isn't what burner run sends
    pub fn from_secret(b: &[u8]) -> Option<Ca> {
        let Parts {
            from,
            until,
            id,
            der,
            key,
        } = split(b)?;
        // straight from the caller's (zeroizing) buffer, no copy of our own
        let key = KeyPair::from_pkcs8_der_and_sign_algo(
            &PrivatePkcs8KeyDer::from(key),
            &PKCS_ECDSA_P256_SHA256,
        )
        .ok()?;
        let provider = rustls::crypto::ring::default_provider();
        Some(Ca {
            issuer: Issuer::new(ca_params(id, from, until), key),
            der: CertificateDer::from(der.to_vec()),
            from,
            until,
            provider: Arc::new(provider),
            leaves: Mutex::new(HashMap::new()),
        })
    }

    /// a leaf for `name` (a dns name or an ip address), signed by the CA
    fn leaf(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        if let Some(k) = self.leaves.lock().ok()?.get(name) {
            return Some(k.clone());
        }
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).ok()?;
        let mut p = CertificateParams::new(vec![name.to_string()]).ok()?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name);
        p.distinguished_name = dn;
        valid(&mut p, self.from, self.until);
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.use_authority_key_identifier_extension = true;
        let mut serial = random::<16>().ok()?;
        serial[0] &= 0x7f;
        p.serial_number = Some(SerialNumber::from_slice(&serial));
        let cert = p.signed_by(&key, &self.issuer).ok()?;
        let kd = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let signer = self.provider.key_provider.load_private_key(kd).ok()?;
        let ck = Arc::new(CertifiedKey::new(
            vec![cert.der().clone(), self.der.clone()],
            signer,
        ));
        let mut l = self.leaves.lock().ok()?;
        if l.len() < LEAVES {
            l.insert(name.to_string(), ck.clone());
        }
        Some(ck)
    }

    /// the CA's own cert
    pub fn cert(&self) -> &CertificateDer<'static> {
        &self.der
    }

    /// a tls server for one caught connection to dst: a leaf for the name
    /// its hello asks for, or for dst itself when it names none. http/1.1
    /// only, so a client that would speak h2 falls back to what burner's
    /// own parser reads
    pub fn server(self: &Arc<Ca>, dst: Ipv4Addr) -> Option<ServerConnection> {
        let mut c = ServerConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()
            .ok()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Leaves {
                ca: self.clone(),
                dst,
            }));
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        c.send_tls13_tickets = 0;
        ServerConnection::new(Arc::new(c)).ok()
    }
}

#[derive(Debug)]
struct Leaves {
    ca: Arc<Ca>,
    dst: Ipv4Addr,
}

impl ResolvesServerCert for Leaves {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match hello.server_name() {
            Some(n) => self.ca.leaf(&n.to_ascii_lowercase()),
            None => self.ca.leaf(&self.dst.to_string()),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// one CA for every test in a process: making one is the slow part
    pub fn ca() -> Arc<Ca> {
        static CA: std::sync::OnceLock<Arc<Ca>> = std::sync::OnceLock::new();
        CA.get_or_init(|| {
            let m = make("burner-0123456789ab", 600).unwrap();
            Arc::new(Ca::from_secret(&m.secret).unwrap())
        })
        .clone()
    }

    #[test]
    fn what_goes_down_the_pipe() {
        let m = make("burner-0123456789ab", 600).unwrap();
        assert!(m.pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert_eq!(m.sha256.len(), 64);
        assert!(Ca::from_secret(&m.secret).is_some());
        // anything else is refused: cut short, one byte more, another magic
        assert!(Ca::from_secret(&m.secret[..m.secret.len() - 1]).is_none());
        let mut more = m.secret.to_vec();
        more.push(0);
        assert!(Ca::from_secret(&more).is_none());
        assert!(Ca::from_secret(b"BCA2").is_none());
        assert!(make("not an id\n", 60).is_err());
    }
}
