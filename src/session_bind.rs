//! `session-bind@openssh.com`: where a signature is going, from the host
//! itself instead of from the client's command line.
//!
//! Before it asks for a signature, OpenSSH (8.9+) tells the agent which
//! session the connection belongs to: the server's host key, the session
//! identifier from the key exchange, and the server's signature over that
//! identifier. The data the client then asks to have signed starts with the
//! same identifier. So a verified bind plus a matching request means the
//! signature is only good for a session with the holder of that host key —
//! which is what the prompt can then say, whatever the requester's argv says.
//!
//! With agent forwarding, the local `ssh` binds each forwarded connection to
//! the host it forwards to (flagged as forwarding), and the remote client
//! adds its own bind for where it is going.

use signature::Verifier as _;
use ssh_key::known_hosts::{Entry, HostPatterns, KnownHosts};
use ssh_key::public::KeyData;
use ssh_key::{HashAlg, PublicKey, Signature};

use crate::peer::Requester;

/// The extension's name on the wire.
pub const EXTENSION: &str = "session-bind@openssh.com";

/// OpenSSH's own limit (`AGENT_MAX_SESSION_IDS`).
const MAX_BINDS: usize = 16;

/// A server's host key, as a bind proved it: the server signed the session
/// with it.
#[derive(Clone, Debug, PartialEq)]
pub struct Host {
    pub key: KeyData,
    /// The server presented a host certificate; `key` is the key it certifies.
    pub certified: bool,
}

/// One host a request was forwarded through. `None`: the connection was
/// flagged as forwarded, but that bind did not verify.
pub type Hop = Option<Host>;

/// The bind a connection signs for.
struct AuthBind {
    host: Host,
    /// The host key exactly as sent, to compare with a host-bound request.
    host_blob: Vec<u8>,
    session_id: Vec<u8>,
}

/// The binds of one agent connection.
#[derive(Default)]
pub struct Binds {
    /// Forwarding binds, in the order they arrived.
    hops: Vec<Hop>,
    auth: Option<AuthBind>,
}

/// What a connection's binds say about one sign request.
#[derive(Debug, PartialEq)]
pub enum Target {
    /// The connection was never bound: an older or non-OpenSSH client.
    Unbound,
    /// The signature authenticates a session with the holder of this key.
    Host(Host),
    /// The request came through agent forwarding: `via` the hosts it was
    /// forwarded through, `to` where the far end says it is going (if it said).
    Forwarded { via: Vec<Hop>, to: Option<Host> },
    /// The connection is bound, but not to what it now asks to have signed.
    Mismatch,
}

impl Binds {
    /// Record a bind from the extension's payload, as `ssh-agent` does: the
    /// server's signature must verify, and once a connection is bound for
    /// authentication nothing more can be bound to it. `false` is a refusal.
    ///
    /// The one departure: a forwarding bind that does not verify is refused
    /// but still marks the connection as forwarded. The flag is the local
    /// client saying the far end is another machine, and that must not be
    /// lost because a host key is of a kind this agent cannot check.
    pub fn add(&mut self, payload: &[u8]) -> bool {
        let Some(bind) = Message::parse(payload) else {
            return false;
        };
        if self.auth.is_some() || self.hops.len() >= MAX_BINDS {
            return false;
        }
        let host = bind.verified_host();
        let verified = host.is_some();
        match (bind.forwarding, host) {
            (true, hop) => self.hops.push(hop),
            (false, Some(host)) => {
                self.auth = Some(AuthBind {
                    host,
                    host_blob: bind.host_blob.to_vec(),
                    session_id: bind.session_id.to_vec(),
                })
            }
            (false, None) => {}
        }
        verified
    }

    /// Where a signature over `data` would go.
    pub fn target(&self, data: &[u8]) -> Target {
        let Some(auth) = &self.auth else {
            return match self.hops.is_empty() {
                true => Target::Unbound,
                // Forwarded, and the far end did not bind where it is going.
                false => Target::Forwarded {
                    via: self.hops.clone(),
                    to: None,
                },
            };
        };
        let matches = userauth(data).is_some_and(|request| {
            request.session_id == auth.session_id
                && request.host_key.is_none_or(|blob| blob == auth.host_blob)
        });
        match (matches, self.hops.is_empty()) {
            (false, _) => Target::Mismatch,
            (true, true) => Target::Host(auth.host.clone()),
            (true, false) => Target::Forwarded {
                via: self.hops.clone(),
                to: Some(auth.host.clone()),
            },
        }
    }
}

/// The payload of a `session-bind@openssh.com` request (PROTOCOL.agent §1).
struct Message<'a> {
    host_blob: &'a [u8],
    session_id: &'a [u8],
    signature: &'a [u8],
    forwarding: bool,
}

impl<'a> Message<'a> {
    fn parse(mut payload: &'a [u8]) -> Option<Self> {
        let payload = &mut payload;
        let message = Self {
            host_blob: string(payload)?,
            session_id: string(payload)?,
            signature: string(payload)?,
            forwarding: byte(payload)? != 0,
        };
        payload.is_empty().then_some(message)
    }

    /// The host key, if it signed the session identifier. A host certificate
    /// stands for the key it certifies, which is the one that signs.
    fn verified_host(&self) -> Option<Host> {
        let (key, certified) = match certified_key(self.host_blob) {
            Some(key) => (key, true),
            None => (public_key(self.host_blob)?, false),
        };
        let signature = Signature::try_from(self.signature).ok()?;
        key.verify(self.session_id, &signature).ok()?;
        Some(Host { key, certified })
    }
}

fn public_key(blob: &[u8]) -> Option<KeyData> {
    Some(PublicKey::from_bytes(blob).ok()?.key_data().clone())
}

/// The key a host certificate certifies (PROTOCOL.certkeys): the algorithm
/// name, a nonce, then the same fields as the plain key, which are put back
/// together as one. Read by hand because `ssh_key::Certificate` refuses a
/// certificate that never expires, which is what `ssh-keygen -h` issues by
/// default. Nothing after the key is read: the authority's signature is ssh's
/// to judge, and it already has by the time a signature is asked for.
fn certified_key(mut blob: &[u8]) -> Option<KeyData> {
    let blob = &mut blob;
    let algorithm = string(blob)?.strip_suffix(b"-cert-v01@openssh.com")?;
    let _nonce = string(blob)?;
    // RSA and ECDSA keys are two fields. Any other kind does not come out of
    // this as a key the parser below accepts, which is the refusal.
    let fields = if algorithm == b"ssh-ed25519" { 1 } else { 2 };
    let (start, mut rest) = (*blob, *blob);
    for _ in 0..fields {
        string(&mut rest)?;
    }
    let mut plain = (algorithm.len() as u32).to_be_bytes().to_vec();
    plain.extend(algorithm);
    plain.extend(&start[..start.len() - rest.len()]);
    public_key(&plain)
}

/// The parts of a public-key `SSH_MSG_USERAUTH_REQUEST` signature payload
/// (RFC 4252 §7) that tie it to a session.
struct UserAuth<'a> {
    session_id: &'a [u8],
    /// With `publickey-hostbound-v00@openssh.com`, the server's host key.
    host_key: Option<&'a [u8]>,
}

fn userauth(mut data: &[u8]) -> Option<UserAuth<'_>> {
    const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
    let data = &mut data;
    let session_id = string(data)?;
    if byte(data)? != SSH_MSG_USERAUTH_REQUEST {
        return None;
    }
    let _user = string(data)?;
    let _service = string(data)?;
    let method = string(data)?;
    let _has_signature = byte(data)?;
    let _algorithm = string(data)?;
    let _public_key = string(data)?;
    let host_key = match method {
        b"publickey" => None,
        b"publickey-hostbound-v00@openssh.com" => Some(string(data)?),
        _ => return None,
    };
    data.is_empty().then_some(UserAuth {
        session_id,
        host_key,
    })
}

fn byte(data: &mut &[u8]) -> Option<u8> {
    let (first, rest) = data.split_first()?;
    *data = rest;
    Some(*first)
}

/// An SSH `string`: a big-endian u32 length, then that many bytes.
fn string<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = data.split_first_chunk::<4>()?;
    let (value, rest) = rest.split_at_checked(u32::from_be_bytes(*len) as usize)?;
    *data = rest;
    Some(value)
}

/// The usable entries of the given `known_hosts` files. Missing files and
/// lines that do not parse are skipped: this only names hosts for the prompt.
pub fn known_hosts(paths: &[std::path::PathBuf]) -> Vec<Entry> {
    paths
        .iter()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .flat_map(|text| KnownHosts::new(&text).flatten().collect::<Vec<_>>())
        .collect()
}

/// A host key as the user knows it: its `known_hosts` name, or its
/// fingerprint when it has none. A key can have several names (a host and
/// its address, or machines cloned with one host key), and the signature is
/// good for every holder of the key — so the others are named too, rather
/// than one being picked as if it were the answer.
///
/// shortcut: hashed entries (`HashKnownHosts yes`) are not reversed into a
/// name, and a certificate is not checked against `@cert-authority` lines to
/// name the host by its principals; add both if hosts show up unnamed in
/// practice.
fn host_label(host: &Host, known: &[Entry]) -> String {
    /// How many other names fit in a prompt before it is just a count.
    const OTHERS_SHOWN: usize = 2;

    let entries = || {
        known
            .iter()
            .filter(|e| e.marker().is_none() && e.public_key().key_data() == &host.key)
    };
    let mut names: Vec<&str> = Vec::new();
    for entry in entries() {
        if let HostPatterns::Patterns(patterns) = entry.host_patterns() {
            for name in patterns.iter().filter(|n| is_host_name(n)) {
                if !names.contains(&name.as_str()) {
                    names.push(name);
                }
            }
        }
    }
    let Some((name, others)) = names.split_first() else {
        let fingerprint = host.key.fingerprint(HashAlg::Sha256);
        return match (entries().next(), host.certified) {
            (Some(_), _) => "a known host (its name is hashed)".to_string(),
            // ssh accepted it through a certificate authority, so it is not
            // unknown to the user — only unnamed here.
            (None, true) => format!("a host with a host certificate (key {fingerprint})"),
            (None, false) => {
                format!("an UNKNOWN host (key {fingerprint} is not in known_hosts)")
            }
        };
    };
    if others.is_empty() {
        return format!("host \"{name}\"");
    }
    let shown: Vec<_> = others
        .iter()
        .take(OTHERS_SHOWN)
        .map(|n| format!("\"{n}\""))
        .collect();
    let more = match others.len().saturating_sub(OTHERS_SHOWN) {
        0 => String::new(),
        more => format!(" and {more} more"),
    };
    format!(
        "host \"{name}\" (same host key as {}{more})",
        shown.join(", ")
    )
}

fn hop_label(hop: &Hop, known: &[Entry]) -> String {
    match hop {
        Some(host) => host_label(host, known),
        None => "a host that could not be verified".to_string(),
    }
}

/// A name fit for the prompt: no negation or wildcard pattern, and nothing
/// but visible ASCII — the file is the user's, but the prompt is the gate.
fn is_host_name(pattern: &str) -> bool {
    !pattern.is_empty()
        && pattern.len() <= 128
        && pattern
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"!*?\"".contains(&b))
}

/// Who is asking and for where, as the prompt text and the grace scope.
#[derive(Debug, PartialEq)]
pub struct Origin {
    pub description: Option<String>,
    pub scope: Option<String>,
}

/// Put the requesting process together with what the binds proved. Unbound,
/// it is the process lookup alone, with its command-line destination. Bound,
/// the verified host replaces that destination in both the text and the
/// scope. A forwarded request has no scope: each one prompts.
pub fn origin(requester: Option<&Requester>, target: &Target, known: &[Entry]) -> Origin {
    let who = requester.map_or("an unidentified process", |r| r.who.as_str());
    let program = requester.and_then(|r| r.program.as_deref());
    match target {
        Target::Unbound | Target::Mismatch => Origin {
            description: requester.map(|r| r.description.clone()),
            scope: requester.and_then(|r| r.scope.clone()),
        },
        Target::Host(host) => Origin {
            description: Some(format!(
                "{who}; to {} (verified by its host key)",
                host_label(host, known)
            )),
            scope: program.map(|p| format!("{p}\0{}", host.key.fingerprint(HashAlg::Sha256))),
        },
        Target::Forwarded { via, to } => {
            let via: Vec<_> = via.iter().map(|hop| hop_label(hop, known)).collect();
            let to = match to {
                Some(host) => host_label(host, known),
                None => "a destination it did not name".to_string(),
            };
            Origin {
                description: Some(format!(
                    "{who}; FORWARDED through {} to {to}",
                    via.join(" and ")
                )),
                scope: None,
            }
        }
    }
}

/// Why a request for `target` is refused before anyone is asked, if it is.
pub fn refusal(target: &Target, allow_forwarded: bool) -> Option<&'static str> {
    match target {
        Target::Mismatch => {
            Some("the request does not match the session its connection is bound to")
        }
        Target::Forwarded { .. } if !allow_forwarded => {
            Some("it came through agent forwarding (authorization.allow_forwarded is off)")
        }
        _ => None,
    }
}

/// Hosts, binds and sign payloads as OpenSSH would send them, for tests here
/// and in the agent.
#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;
    use signature::{SignatureEncoding as _, Signer as _};
    use ssh_key::PrivateKey;

    /// A host key, one per seed.
    pub(crate) fn host(seed: u8) -> PrivateKey {
        let pair = ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]);
        PrivateKey::new(pair.into(), "").unwrap()
    }

    /// What a verified bind by `host` proves.
    pub(crate) fn proven(host: &PrivateKey) -> Host {
        Host {
            key: host.public_key().key_data().clone(),
            certified: false,
        }
    }

    /// `host`'s public key as it goes on the wire.
    pub(crate) fn blob(host: &PrivateKey) -> Vec<u8> {
        host.public_key().to_bytes().unwrap()
    }

    /// A host certificate for `host` on the wire, valid forever as
    /// `ssh-keygen -h` issues them. The authority's part is filler: the agent
    /// does not judge it.
    pub(crate) fn certificate(host: &PrivateKey) -> Vec<u8> {
        const PLAIN: &[u8] = b"ssh-ed25519";
        let mut cert = Vec::new();
        ssh_string(&mut cert, b"ssh-ed25519-cert-v01@openssh.com");
        ssh_string(&mut cert, &[7; 32]); // nonce
        cert.extend(&blob(host)[4 + PLAIN.len()..]); // the plain key's fields
        cert.extend(1u64.to_be_bytes()); // serial
        cert.extend(2u32.to_be_bytes()); // a host certificate
        ssh_string(&mut cert, b"key id");
        ssh_string(&mut cert, b"");
        cert.extend(0u64.to_be_bytes()); // valid after
        cert.extend(u64::MAX.to_be_bytes()); // valid before: forever
        for filler in [&b""[..], b"", b"", b"authority key", b"authority signature"] {
            ssh_string(&mut cert, filler);
        }
        cert
    }

    pub(crate) fn ssh_string(out: &mut Vec<u8>, value: &[u8]) {
        out.extend((value.len() as u32).to_be_bytes());
        out.extend(value);
    }

    /// A bind payload: `host_blob` on the wire, and `signer`'s signature over
    /// `signed` standing as the server's signature of `session_id`.
    pub(crate) fn raw_bind(
        host_blob: &[u8],
        session_id: &[u8],
        (signer, signed): (&PrivateKey, &[u8]),
        forwarding: bool,
    ) -> Vec<u8> {
        let signature: Signature = signer.try_sign(signed).unwrap();
        let mut payload = Vec::new();
        ssh_string(&mut payload, host_blob);
        ssh_string(&mut payload, session_id);
        ssh_string(&mut payload, &signature.to_vec());
        payload.push(forwarding as u8);
        payload
    }

    /// The bind `ssh` sends for a session with `host`.
    pub(crate) fn bind(host: &PrivateKey, session_id: &[u8], forwarding: bool) -> Vec<u8> {
        raw_bind(&blob(host), session_id, (host, session_id), forwarding)
    }

    /// The payload `ssh` asks the agent to sign for public-key userauth;
    /// `hostbound` is the server's host key on the wire, when the server
    /// supports the host-bound method.
    pub(crate) fn request(session_id: &[u8], hostbound: Option<&[u8]>) -> Vec<u8> {
        let mut data = Vec::new();
        ssh_string(&mut data, session_id);
        data.push(50);
        ssh_string(&mut data, b"git");
        ssh_string(&mut data, b"ssh-connection");
        match hostbound {
            Some(_) => ssh_string(&mut data, b"publickey-hostbound-v00@openssh.com"),
            None => ssh_string(&mut data, b"publickey"),
        }
        data.push(1);
        ssh_string(&mut data, b"ssh-ed25519");
        ssh_string(&mut data, b"user-public-key-blob");
        if let Some(host_key) = hostbound {
            ssh_string(&mut data, host_key);
        }
        data
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use crate::test_support::TmpDir;

    #[test]
    fn an_unbound_connection_has_no_target() {
        let binds = Binds::default();
        assert_eq!(binds.target(&request(b"sid", None)), Target::Unbound);
        assert_eq!(binds.target(b"SSHSIG..."), Target::Unbound);
    }

    #[test]
    fn a_bound_request_targets_the_host_that_signed_the_session() {
        let prod = host(1);
        let mut binds = Binds::default();
        assert!(binds.add(&bind(&prod, b"sid-1", false)));

        let target = Target::Host(proven(&prod));
        assert_eq!(binds.target(&request(b"sid-1", None)), target);
        assert_eq!(binds.target(&request(b"sid-1", Some(&blob(&prod)))), target);
    }

    /// A host certificate is signed for by the key it certifies, and the
    /// host-bound request names the certificate, exactly as sent.
    #[test]
    fn a_host_certificate_binds_as_the_key_it_certifies() {
        let (prod, other) = (host(1), host(2));
        let certificate = certificate(&prod);
        let mut binds = Binds::default();
        assert!(binds.add(&raw_bind(&certificate, b"sid", (&prod, b"sid"), false)));

        let target = Target::Host(Host {
            certified: true,
            ..proven(&prod)
        });
        assert_eq!(binds.target(&request(b"sid", Some(&certificate))), target);
        assert_eq!(binds.target(&request(b"sid", None)), target);
        // The plain key is not what the server presented.
        assert_eq!(
            binds.target(&request(b"sid", Some(&blob(&prod)))),
            Target::Mismatch
        );

        // Signed by another key than the certified one.
        let mut forged = Binds::default();
        assert!(!forged.add(&raw_bind(&certificate, b"sid", (&other, b"sid"), false)));
    }

    #[test]
    fn the_certified_key_is_read_for_the_key_types_hosts_use() {
        let prod = host(1);
        assert_eq!(certified_key(&certificate(&prod)), Some(proven(&prod).key));
        // A plain key, an unknown type, and every way of being cut short.
        assert_eq!(certified_key(&blob(&prod)), None);
        let mut unknown = Vec::new();
        ssh_string(&mut unknown, b"ssh-future-cert-v01@openssh.com");
        ssh_string(&mut unknown, b"nonce");
        ssh_string(&mut unknown, b"one field");
        ssh_string(&mut unknown, b"another");
        assert_eq!(certified_key(&unknown), None);
        let whole = certificate(&prod);
        let key_end = 4 + 32 + 4 + 32 + 4 + 32;
        for cut in 0..key_end {
            assert_eq!(certified_key(&whole[..cut]), None, "cut at {cut}");
        }
        assert!(certified_key(&whole[..key_end]).is_some());

        // Two fields for RSA and ECDSA, as real certificates carry them.
        let rsa = ssh_key::PrivateKey::from_openssh(crate::test_support::TEST_RSA_KEY).unwrap();
        let ecdsa = PublicKey::from_openssh(ECDSA_PUBLIC_KEY).unwrap();
        for (algorithm, key) in [
            ("ssh-rsa", rsa.public_key()),
            ("ecdsa-sha2-nistp256", &ecdsa),
        ] {
            let plain = key.to_bytes().unwrap();
            let mut cert = Vec::new();
            let name = format!("{algorithm}-cert-v01@openssh.com");
            ssh_string(&mut cert, name.as_bytes());
            ssh_string(&mut cert, b"nonce");
            cert.extend(&plain[4 + algorithm.len()..]);
            cert.extend([0; 12]);
            assert_eq!(
                certified_key(&cert).as_ref(),
                Some(key.key_data()),
                "{algorithm}"
            );
        }
    }

    /// The public half of an ECDSA P-256 key made for this test.
    const ECDSA_PUBLIC_KEY: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBD12sjbc9iECmWo7FPbsSBeLg7rH17+zpzMnNj9Z6FxG/IR710BsJZ8KI9BB48/EBmtlLaI0MpOMwz7uD3PlEwI=";

    #[test]
    fn a_request_for_anything_but_the_bound_session_is_a_mismatch() {
        let (prod, other) = (host(1), host(2));
        let mut binds = Binds::default();
        assert!(binds.add(&bind(&prod, b"sid-1", false)));

        // Another session, another host named in the request, not a userauth.
        assert_eq!(binds.target(&request(b"sid-2", None)), Target::Mismatch);
        assert_eq!(
            binds.target(&request(b"sid-1", Some(&blob(&other)))),
            Target::Mismatch
        );
        assert_eq!(binds.target(b"SSHSIG..."), Target::Mismatch);
    }

    #[test]
    fn a_bind_the_host_did_not_sign_is_refused() {
        let (prod, other) = (host(1), host(2));
        let good = bind(&prod, b"sid-1", false);
        let refused = [
            // Another key's signature, a signature over another session.
            raw_bind(&blob(&prod), b"sid-1", (&other, b"sid-1"), false),
            raw_bind(&blob(&prod), b"sid-1", (&prod, b"sid-2"), false),
            // Not a key, cut short, trailing bytes.
            raw_bind(b"not a key", b"sid-1", (&prod, b"sid-1"), false),
            good[..good.len() - 1].to_vec(),
            [&good[..], &[0]].concat(),
            Vec::new(),
        ];
        let mut binds = Binds::default();
        for payload in &refused {
            assert!(!binds.add(payload), "{payload:?}");
        }
        assert_eq!(binds.target(&request(b"sid-1", None)), Target::Unbound);
        // Nothing above spoiled the connection for the real bind.
        assert!(binds.add(&good));
    }

    #[test]
    fn nothing_is_bound_after_a_bind_for_authentication() {
        let prod = host(1);
        let mut binds = Binds::default();
        assert!(binds.add(&bind(&prod, b"sid-1", false)));
        assert!(!binds.add(&bind(&prod, b"sid-2", false)));
        assert!(!binds.add(&bind(&prod, b"sid-2", true)));
        assert_eq!(
            binds.target(&request(b"sid-1", None)),
            Target::Host(proven(&prod))
        );
    }

    #[test]
    fn a_connection_holds_a_bounded_number_of_binds() {
        let hop = host(1);
        let mut binds = Binds::default();
        for i in 0..MAX_BINDS {
            assert!(binds.add(&bind(&hop, &[i as u8], true)), "bind {i}");
        }
        assert!(!binds.add(&bind(&hop, b"one too many", true)));
        assert!(!binds.add(&bind(&hop, b"or to sign for", false)));
        let Target::Forwarded { via, to: None } = binds.target(b"") else {
            panic!("a full connection is still a forwarded one");
        };
        assert_eq!(via.len(), MAX_BINDS);
    }

    #[test]
    fn a_forwarded_request_names_the_hops_and_where_it_is_going() {
        let (devbox, prod) = (host(1), host(2));
        let mut binds = Binds::default();
        assert!(binds.add(&bind(&devbox, b"local-to-devbox", true)));
        // The far end has not said where it is going (yet, or ever).
        let unnamed = Target::Forwarded {
            via: vec![Some(proven(&devbox))],
            to: None,
        };
        assert_eq!(binds.target(&request(b"devbox-to-prod", None)), unnamed);
        assert_eq!(binds.target(b"SSHSIG..."), unnamed);

        assert!(binds.add(&bind(&prod, b"devbox-to-prod", false)));
        assert_eq!(
            binds.target(&request(b"devbox-to-prod", None)),
            Target::Forwarded {
                via: vec![Some(proven(&devbox))],
                to: Some(proven(&prod)),
            }
        );
        assert_eq!(
            binds.target(&request(b"local-to-devbox", None)),
            Target::Mismatch
        );
    }

    /// The forwarding flag survives a bind this agent cannot verify, so the
    /// far end cannot pass for a local request behind such a host key.
    #[test]
    fn a_forwarding_bind_that_does_not_verify_still_marks_the_connection() {
        let (devbox, prod) = (host(1), host(2));
        let mut binds = Binds::default();
        let unverifiable = raw_bind(b"a key of an unknown kind", b"hop", (&devbox, b"hop"), true);
        assert!(!binds.add(&unverifiable));
        assert_eq!(
            binds.target(&request(b"sid", None)),
            Target::Forwarded {
                via: vec![None],
                to: None,
            }
        );

        assert!(binds.add(&bind(&prod, b"sid", false)));
        assert_eq!(
            binds.target(&request(b"sid", None)),
            Target::Forwarded {
                via: vec![None],
                to: Some(proven(&prod)),
            }
        );
    }

    #[test]
    fn only_a_complete_publickey_userauth_request_is_read() {
        let good = request(b"sid", None);
        assert_eq!(userauth(&good).unwrap().session_id, b"sid");
        assert!(userauth(&good).unwrap().host_key.is_none());
        let hostbound = request(b"sid", Some(b"host-key"));
        assert_eq!(
            userauth(&hostbound).unwrap().host_key,
            Some(&b"host-key"[..])
        );

        for cut in 0..good.len() {
            assert!(userauth(&good[..cut]).is_none(), "cut at {cut}");
        }
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(userauth(&trailing).is_none());

        let mut not_userauth = good.clone();
        not_userauth[4 + 3] = 51;
        assert!(userauth(&not_userauth).is_none());

        let mut password = Vec::new();
        ssh_string(&mut password, b"sid");
        password.push(50);
        for part in [&b"git"[..], b"ssh-connection", b"password"] {
            ssh_string(&mut password, part);
        }
        password.push(1);
        ssh_string(&mut password, b"a");
        ssh_string(&mut password, b"b");
        assert!(userauth(&password).is_none());
    }

    fn known(lines: &str) -> Vec<Entry> {
        KnownHosts::new(lines).flatten().collect()
    }

    fn line(names: &str, host: &ssh_key::PrivateKey) -> String {
        format!("{names} {}\n", host.public_key().to_openssh().unwrap())
    }

    #[test]
    fn a_host_key_is_named_from_known_hosts() {
        let (prod, other) = (host(1), host(2));
        let key = proven(&prod);
        let label = |lines: &str| host_label(&key, &known(lines));

        assert_eq!(label(&line("prod.example", &prod)), "host \"prod.example\"");
        // Patterns and odd names are not names; the next usable one is.
        assert_eq!(
            label(&line("*.example,!bad,a\"b,[prod.example]:2222", &prod)),
            "host \"[prod.example]:2222\""
        );
        assert_eq!(
            label(&line("|1|c2FsdA==|AAAAAAAAAAAAAAAAAAAAAAAAAAA=", &prod)),
            "a known host (its name is hashed)"
        );

        let unknown = format!(
            "an UNKNOWN host (key {} is not in known_hosts)",
            key.key.fingerprint(HashAlg::Sha256)
        );
        assert_eq!(label(""), unknown);
        assert_eq!(label(&line("other.example", &other)), unknown);
        // A revoked or CA line does not make the key a known host.
        assert_eq!(
            label(&format!("@revoked {}", line("prod.example", &prod))),
            unknown
        );
        assert_eq!(
            label(&format!("@cert-authority {}", line("prod.example", &prod))),
            unknown
        );
    }

    /// ssh only got as far as asking for a signature because it accepted the
    /// certificate, so an unnamed certified host is not called unknown.
    #[test]
    fn a_certified_host_is_named_like_any_other_or_by_its_certificate() {
        let prod = host(1);
        let certified = Host {
            certified: true,
            ..proven(&prod)
        };
        assert_eq!(
            host_label(&certified, &known(&line("prod.example", &prod))),
            "host \"prod.example\""
        );
        assert_eq!(
            host_label(&certified, &[]),
            format!(
                "a host with a host certificate (key {})",
                certified.key.fingerprint(HashAlg::Sha256)
            )
        );
    }

    /// One key under several names is good for all of them, so the prompt
    /// says so instead of picking one.
    #[test]
    fn a_host_key_with_several_names_is_shown_with_the_others() {
        let prod = host(1);
        let key = proven(&prod);
        let label = |lines: &str| host_label(&key, &known(lines));
        let lines = |names: &[&str]| names.iter().map(|n| line(n, &prod)).collect::<String>();

        assert_eq!(
            label(&line("prod.example,10.0.0.1", &prod)),
            "host \"prod.example\" (same host key as \"10.0.0.1\")"
        );
        // Across lines, each name once.
        assert_eq!(
            label(&lines(&["dev", "dev,prod", "stage"])),
            "host \"dev\" (same host key as \"prod\", \"stage\")"
        );
        assert_eq!(
            label(&lines(&["a", "b", "c", "d"])),
            "host \"a\" (same host key as \"b\", \"c\" and 1 more)"
        );
        assert_eq!(
            label(&lines(&["a", "b", "c", "d", "e"])),
            "host \"a\" (same host key as \"b\", \"c\" and 2 more)"
        );
        // A hashed line adds no name, but does not hide the ones there are.
        let hashed = line("|1|c2FsdA==|AAAAAAAAAAAAAAAAAAAAAAAAAAA=", &prod);
        assert_eq!(
            label(&format!("{hashed}{}", line("prod", &prod))),
            "host \"prod\""
        );
    }

    #[test]
    fn only_short_visible_names_without_pattern_characters_are_host_names() {
        assert!(is_host_name("prod.example"));
        assert!(is_host_name(&"h".repeat(128)));
        for bad in [
            "",
            "a b",
            "a\nb",
            "é",
            "*.x",
            "h?st",
            "!x",
            "a\"b",
            &"h".repeat(129),
        ] {
            assert!(!is_host_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn known_hosts_are_read_from_every_file_that_exists_skipping_bad_lines() {
        let dir = TmpDir::new("known-hosts");
        let (prod, other) = (host(1), host(2));
        let user = dir.join("known_hosts");
        let system = dir.join("ssh_known_hosts");
        std::fs::write(
            &user,
            format!("not a known_hosts line\n{}", line("prod", &prod)),
        )
        .unwrap();
        std::fs::write(&system, line("other", &other)).unwrap();

        let entries = known_hosts(&[user, dir.join("missing"), system]);
        assert_eq!(host_label(&proven(&prod), &entries), "host \"prod\"");
        assert_eq!(host_label(&proven(&other), &entries), "host \"other\"");
    }

    fn ssh() -> Requester {
        Requester {
            description: "/usr/bin/ssh (pid 812); ssh destination argument \"typed\"".into(),
            scope: Some("/usr/bin/ssh\0/bin/zsh\0typed".into()),
            who: "/usr/bin/ssh (pid 812)".into(),
            program: Some("/usr/bin/ssh\0/bin/zsh".into()),
        }
    }

    #[test]
    fn unbound_the_origin_is_the_process_lookup_alone() {
        for target in [Target::Unbound, Target::Mismatch] {
            assert_eq!(
                origin(Some(&ssh()), &target, &[]),
                Origin {
                    description: Some(ssh().description),
                    scope: ssh().scope,
                }
            );
            assert_eq!(
                origin(None, &target, &[]),
                Origin {
                    description: None,
                    scope: None,
                }
            );
        }
    }

    #[test]
    fn bound_the_verified_host_replaces_the_typed_destination() {
        let prod = host(1);
        let fingerprint = proven(&prod).key.fingerprint(HashAlg::Sha256);
        let known = known(&line("prod.example", &prod));
        let target = Target::Host(proven(&prod));

        assert_eq!(
            origin(Some(&ssh()), &target, &known),
            Origin {
                description: Some(
                    "/usr/bin/ssh (pid 812); to host \"prod.example\" (verified by its host key)"
                        .into()
                ),
                scope: Some(format!("/usr/bin/ssh\0/bin/zsh\0{fingerprint}")),
            }
        );
        // Without a process there is still a destination, but no scope.
        assert_eq!(
            origin(None, &target, &known),
            Origin {
                description: Some(
                    "an unidentified process; to host \"prod.example\" (verified by its host key)"
                        .into()
                ),
                scope: None,
            }
        );
    }

    #[test]
    fn a_forwarded_origin_names_the_chain_and_has_no_scope() {
        let (devbox, prod) = (host(1), host(2));
        let known = known(&format!(
            "{}{}",
            line("devbox", &devbox),
            line("prod", &prod)
        ));
        let described = |target| {
            let origin = origin(Some(&ssh()), &target, &known);
            assert_eq!(origin.scope, None);
            origin.description.unwrap()
        };
        assert_eq!(
            described(Target::Forwarded {
                via: vec![Some(proven(&devbox))],
                to: Some(proven(&prod)),
            }),
            "/usr/bin/ssh (pid 812); FORWARDED through host \"devbox\" to host \"prod\""
        );
        assert_eq!(
            described(Target::Forwarded {
                via: vec![Some(proven(&devbox)), None],
                to: None,
            }),
            "/usr/bin/ssh (pid 812); FORWARDED through host \"devbox\" and \
             a host that could not be verified to a destination it did not name"
        );
    }

    #[test]
    fn mismatched_and_forwarded_requests_are_refused_unless_forwarding_is_allowed() {
        let forwarded = Target::Forwarded {
            via: vec![],
            to: None,
        };
        let host = Target::Host(proven(&host(1)));
        for allow in [false, true] {
            assert!(
                refusal(&Target::Mismatch, allow)
                    .unwrap()
                    .contains("does not match")
            );
            assert_eq!(refusal(&Target::Unbound, allow), None);
            assert_eq!(refusal(&host, allow), None);
        }
        assert!(
            refusal(&forwarded, false)
                .unwrap()
                .contains("agent forwarding")
        );
        assert_eq!(refusal(&forwarded, true), None);
    }
}
