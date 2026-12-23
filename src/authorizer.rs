use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result, anyhow, bail};
use async_trait::async_trait;

/// What the user is being asked to approve. The variant matters for `Grace`:
/// only signatures participate in the grace window — credential unlocks always
/// reach the real prompt, so a recent signature never silently unlocks the
/// backend credentials.
pub enum AuthContext<'a> {
    /// One SSH signature with the named key.
    Sign {
        key_comment: &'a str,
        /// Stable SHA-256 public-key fingerprint used to scope grace windows.
        key_fingerprint: &'a str,
        /// The process on the other end of the connection
        /// (`peer::Requester::description`), or `None` when the kernel would
        /// not say. Shown, never trusted.
        requester: Option<&'a str>,
        /// Which requests an approval of this one extends to in `Grace`
        /// (`peer::Requester::scope`). `None`: this request always prompts.
        grace_scope: Option<&'a str>,
    },
    /// Reading stored backend credentials (e.g. from the macOS Keychain).
    UnlockCredentials { reason: &'a str },
}

/// Gate that must pass before a private key produces a signature.
/// This is tapwarden's core value-add over other Bitwarden SSH agents.
#[async_trait]
pub trait Authorizer: Send + Sync {
    async fn approve(&self, ctx: &AuthContext<'_>) -> Result<bool>;
}

/// Test-only: approves everything. `#[cfg(test)]` enforces that it can never
/// be wired into a release build path.
#[cfg(test)]
pub struct AlwaysAllow;

#[cfg(test)]
#[async_trait]
impl Authorizer for AlwaysAllow {
    async fn approve(&self, _ctx: &AuthContext<'_>) -> Result<bool> {
        Ok(true)
    }
}

/// Whether this platform can build the biometric policy tapwarden uses. This
/// is a capability probe for `doctor` — it constructs the policy but never
/// authenticates, so it raises no prompt. It confirms LocalAuthentication is
/// available, not that a fingerprint is enrolled.
pub fn biometrics_available() -> bool {
    use robius_authentication::{BiometricStrength, PolicyBuilder};
    PolicyBuilder::new()
        .biometrics(Some(BiometricStrength::Strong))
        .password(true)
        .companion(true)
        .build()
        .is_some()
}

/// Biometric (Touch ID) approval via `robius-authentication` / LocalAuthentication.
///
/// Uses `DeviceOwnerAuthentication` (biometrics + password + watch), so a failed
/// fingerprint read falls back to the account password instead of a hard lockout.
pub struct Biometric;

/// How long an unanswered Touch ID prompt may hold a request. The framework
/// gives no verdict at all when the prompt is dismissed by a screen lock or
/// never drawn, so without a bound every client would wait forever.
const BIOMETRIC_PROMPT_TIMEOUT: Duration = Duration::from_secs(120);

/// Block on the prompt's reply channel. No verdict — dropped sender or
/// timeout — is never an approval.
fn await_verdict(
    rx: std::sync::mpsc::Receiver<Result<(), robius_authentication::Error>>,
    timeout: Duration,
) -> Result<bool> {
    use robius_authentication::Error;
    use std::sync::mpsc::RecvTimeoutError;
    match rx.recv_timeout(timeout) {
        Ok(Ok(())) => Ok(true),
        // User said no (or failed to authenticate): a denial, not an error.
        Ok(Err(Error::UserCanceled | Error::Authentication)) => Ok(false),
        // robius Error implements neither Display nor std::error::Error.
        Ok(Err(e)) => Err(anyhow!("biometric authentication failed: {e:?}")),
        Err(RecvTimeoutError::Disconnected) => {
            Err(anyhow!("the biometric prompt ended without a verdict"))
        }
        Err(RecvTimeoutError::Timeout) => Err(anyhow!(
            "the biometric prompt timed out after {}s without a verdict",
            timeout.as_secs()
        )),
    }
}

/// The prompt reads "tapwarden is trying to <reason>" on macOS. Only the key
/// comment and the requesting process go in — never key material or the data
/// to sign.
fn prompt_reason(ctx: &AuthContext<'_>) -> String {
    match ctx {
        AuthContext::Sign {
            key_comment,
            requester,
            ..
        } => format!(
            "sign an SSH request with key \"{key_comment}\" for {}",
            requester.unwrap_or("an unidentified process")
        ),
        AuthContext::UnlockCredentials { reason } => reason.to_string(),
    }
}

#[async_trait]
impl Authorizer for Biometric {
    async fn approve(&self, ctx: &AuthContext<'_>) -> Result<bool> {
        use robius_authentication::{
            AndroidText, BiometricStrength, Context, PolicyBuilder, Text, WindowsText,
        };

        let reason = prompt_reason(ctx);

        // `authenticate` only *raises* the prompt: the verdict arrives later on
        // a framework queue, so block a worker thread on the reply rather than
        // the async runtime. Context/policy are built inside the closure
        // because the underlying LAContext is not Send.
        let outcome = tokio::task::spawn_blocking(move || {
            let policy = PolicyBuilder::new()
                .biometrics(Some(BiometricStrength::Strong))
                .password(true) // DeviceOwnerAuthentication: password fallback allowed
                .companion(true)
                .build()
                .ok_or_else(|| anyhow!("biometric policy not supported on this platform"))?;
            let text = Text {
                android: AndroidText {
                    title: "tapwarden",
                    subtitle: None,
                    description: None,
                },
                apple: &reason,
                windows: WindowsText::new_truncated("tapwarden", &reason),
            };

            let (tx, rx) = std::sync::mpsc::channel();
            // An Err here means the prompt never went up, so the callback will
            // never fire — return instead of waiting for a reply that is not
            // coming.
            Context::new(())
                .authenticate(text, &policy, move |verdict| {
                    let _ = tx.send(verdict);
                })
                .map_err(|e| anyhow!("could not raise the biometric prompt: {e:?}"))?;
            await_verdict(rx, BIOMETRIC_PROMPT_TIMEOUT)
        })
        .await
        .context("biometric prompt task panicked")?;

        outcome.context("failed to evaluate biometric authorization")
    }
}

/// RP id used for both registration and per-signature assertions. Constant so
/// a credential registered once keeps working across upgrades.
pub const YUBIKEY_RP_ID: &str = "tapwarden";

/// Presence factor backed by a FIDO2 security key (e.g. YubiKey). Each
/// approval runs a `get_assertion` against the credential registered by
/// `register_yubikey`; the hardware only completes it after a physical touch,
/// so every signature (and every credential unlock) needs the key present and
/// tapped — the YubiKey analog of the Touch ID gate.
///
/// A touch has no prompt of its own, so approvals are taken one at a time and
/// each is announced first: the user can tell which request a touch releases.
pub struct YubikeyTouch {
    credential_id: Vec<u8>,
    public_key: ctap_hid_fido2::public_key::PublicKey,
    /// Held for the whole approval: one request waits on the key at a time.
    one_at_a_time: tokio::sync::Mutex<()>,
}

impl YubikeyTouch {
    pub fn new(credential_id: Vec<u8>, public_key: ctap_hid_fido2::public_key::PublicKey) -> Self {
        Self {
            credential_id,
            public_key,
            one_at_a_time: tokio::sync::Mutex::new(()),
        }
    }

    /// Say what the next touch approves, in the log and as a desktop
    /// notification. Best effort: a notification that fails to show must not
    /// block signing. The text travels as an argument, never as script source.
    fn announce(message: &str) {
        eprintln!("tapwarden: {message}");
        let _ = std::process::Command::new("/usr/bin/osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "display notification (item 1 of argv) with title \"tapwarden\"",
                "-e",
                "end run",
                message,
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

/// What the announcement before a security-key touch says.
fn touch_message(ctx: &AuthContext<'_>) -> String {
    format!("Touch your security key to {}", prompt_reason(ctx))
}

fn yubikey_credential_matches(expected: &[u8], returned: &[u8]) -> bool {
    // CTAP allows omitting the descriptor when the allow-list has one entry.
    // The verified signature still binds the response to the registered key.
    returned.is_empty() || returned == expected
}

fn yubikey_assertion_is_valid(
    credential_id: &[u8],
    public_key: &ctap_hid_fido2::public_key::PublicKey,
    challenge: &[u8],
    assertion: &ctap_hid_fido2::fidokey::get_assertion::get_assertion_params::Assertion,
) -> bool {
    yubikey_credential_matches(credential_id, &assertion.credential_id)
        && assertion.flags.user_present_result
        && !assertion.flags.attested_credential_data_included
        && ctap_hid_fido2::verifier::verify_assertion(
            YUBIKEY_RP_ID,
            public_key,
            challenge,
            assertion,
        )
}

#[async_trait]
impl Authorizer for YubikeyTouch {
    async fn approve(&self, ctx: &AuthContext<'_>) -> Result<bool> {
        let _one_at_a_time = self.one_at_a_time.lock().await;
        let message = touch_message(ctx);
        let credential_id = self.credential_id.clone();
        let public_key = self.public_key.clone();
        // Blocking HID I/O: keep it off the async runtime, like Biometric.
        tokio::task::spawn_blocking(move || -> Result<bool> {
            Self::announce(&message);
            use ctap_hid_fido2::{
                Cfg, FidoKeyHidFactory, fidokey::GetAssertionArgsBuilder, verifier,
            };
            let device = FidoKeyHidFactory::create(&Cfg::init()).map_err(|e| {
                anyhow!("no FIDO2 security key found (or more than one connected): {e:?}")
            })?;
            let challenge = verifier::create_challenge();
            let args = GetAssertionArgsBuilder::new(YUBIKEY_RP_ID, &challenge)
                .without_pin_and_uv()
                .credential_id(&credential_id)
                .build();
            match device.get_assertion_with_args(&args) {
                Ok(assertions) => Ok(matches!(
                    assertions.as_slice(),
                    [assertion]
                        if yubikey_assertion_is_valid(
                            &credential_id,
                            &public_key,
                            &challenge,
                            assertion
                        )
                )),
                // A timeout, wrong key, or no touch is a denial, not a crash:
                // the signature simply fails, like a canceled Touch ID prompt.
                Err(_) => Ok(false),
            }
        })
        .await
        .context("yubikey authorization task panicked")?
    }
}

/// True when a FIDO2 security key is reachable over HID. For `doctor`.
pub fn yubikey_present() -> bool {
    use ctap_hid_fido2::{Cfg, FidoKeyHidFactory};
    FidoKeyHidFactory::create(&Cfg::init()).is_ok()
}

pub struct RegisteredYubikey {
    pub credential_id: String,
    pub public_key_algorithm: &'static str,
    pub public_key_bytes: String,
}

/// Register a (non-resident) credential on the connected security key and
/// return its credential id and verifier public key for the config. Requires
/// a physical touch, and the key's PIN if one is set.
pub fn register_yubikey() -> Result<RegisteredYubikey> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use ctap_hid_fido2::{
        Cfg, FidoKeyHidFactory, fidokey::MakeCredentialArgsBuilder, public_key::PublicKeyType,
        verifier,
    };

    let device = FidoKeyHidFactory::create(&Cfg::init())
        .map_err(|e| anyhow!("no FIDO2 security key found (or more than one connected): {e:?}"))?;

    let pin = rpassword::prompt_password("YubiKey PIN (leave empty if the key has none): ")
        .context("failed to read the PIN")?;
    let pin = pin.trim();

    let challenge = verifier::create_challenge();
    let args = if pin.is_empty() {
        MakeCredentialArgsBuilder::new(YUBIKEY_RP_ID, &challenge).build()
    } else {
        MakeCredentialArgsBuilder::new(YUBIKEY_RP_ID, &challenge)
            .pin(pin)
            .build()
    };

    println!("Touch your YubiKey to register...");
    let attestation = device
        .make_credential_with_args(&args)
        .map_err(|e| anyhow!("registration failed (touch timed out or wrong PIN?): {e:?}"))?;

    let verify = verifier::verify_attestation(YUBIKEY_RP_ID, &challenge, &attestation);
    if !verify.is_success {
        bail!("attestation verification failed");
    }
    let public_key_algorithm = match verify.credential_public_key.key_type {
        PublicKeyType::Ecdsa256 => "es256",
        PublicKeyType::Ed25519 => "ed25519",
        _ => bail!("registered credential uses an unsupported public-key algorithm"),
    };
    if verify.credential_public_key.der.is_empty() {
        bail!("registered credential returned an empty public key");
    }
    Ok(RegisteredYubikey {
        credential_id: STANDARD.encode(verify.credential_id),
        public_key_algorithm,
        public_key_bytes: STANDARD.encode(verify.credential_public_key.der),
    })
}

/// One successful approval, timestamped on both clocks. `Instant` does not
/// advance during system sleep (CLOCK_UPTIME_RAW on macOS), so alone it would
/// keep a 60s window open across an overnight suspend; `SystemTime` alone can
/// be stepped backwards. Requiring BOTH inside the window covers each gap.
#[derive(Clone, Copy)]
struct Approval {
    instant: Instant,
    wall: SystemTime,
}

impl Approval {
    fn now() -> Self {
        Self {
            instant: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    fn within(&self, window: Duration) -> bool {
        // A backwards wall-clock jump makes elapsed() Err → treated as expired.
        Self::elapsed_within(self.instant.elapsed(), self.wall.elapsed().ok(), window)
    }

    /// The window is half-open: an approval exactly `window` old has expired.
    /// Split from the clock reads so the boundary is testable at all — with
    /// live clocks no test can land on it.
    fn elapsed_within(monotonic: Duration, wall: Option<Duration>, window: Duration) -> bool {
        monotonic < window && wall.is_some_and(|elapsed| elapsed < window)
    }
}

/// `AuthMode::Grace`: skip re-prompting if the last *successful* approval was
/// within `window`; otherwise delegate to `inner`. Denials are never cached.
/// Approvals are scoped per key and per requester scope: approving key A
/// never authorizes key B, and approving one program or destination never
/// authorizes another. A request without a scope always prompts.
pub struct Grace {
    inner: Box<dyn Authorizer>,
    window: Duration,
    /// Keyed by (key fingerprint, requester scope).
    last: Mutex<HashMap<(String, String), Approval>>,
}

impl Grace {
    pub fn new(inner: Box<dyn Authorizer>, window: Duration) -> Self {
        Self {
            inner,
            window,
            last: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl Authorizer for Grace {
    async fn approve(&self, ctx: &AuthContext<'_>) -> Result<bool> {
        // INVARIANT: only signatures ride the grace window. A credential
        // unlock always reaches the inner prompt and is never cached — and so
        // does a signature for a requester that could not be told apart.
        let AuthContext::Sign {
            key_fingerprint,
            grace_scope: Some(scope),
            ..
        } = ctx
        else {
            return self.inner.approve(ctx).await;
        };
        let key = (key_fingerprint.to_string(), scope.to_string());

        // ponytail: std Mutex, never held across an await; poisoning is unreachable
        // because the critical sections cannot panic.
        let within_window = self
            .last
            .lock()
            .expect("grace lock poisoned")
            .get(&key)
            .is_some_and(|approval| approval.within(self.window));
        if within_window {
            return Ok(true);
        }

        let approved = self.inner.approve(ctx).await?;
        if approved {
            let mut last = self.last.lock().expect("grace lock poisoned");
            // Each entry cost a touch, so this stays small; expired ones go here.
            last.retain(|_, approval| approval.within(self.window));
            last.insert(key, Approval::now());
        }
        Ok(approved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- The biometric verdict wait, driven through a bare channel: no prompt.

    #[test]
    fn biometric_verdict_maps_the_channel_outcomes() {
        use robius_authentication::Error;
        let short = Duration::from_millis(20);

        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(Ok(())).unwrap();
        assert!(await_verdict(rx, short).unwrap(), "success approves");

        for denial in [Error::UserCanceled, Error::Authentication] {
            let (tx, rx) = std::sync::mpsc::channel();
            tx.send(Err(denial)).unwrap();
            assert!(
                !await_verdict(rx, short).unwrap(),
                "a denial is not an error"
            );
        }

        let (tx, rx) = std::sync::mpsc::channel::<Result<(), Error>>();
        drop(tx);
        let err = format!("{:#}", await_verdict(rx, short).unwrap_err());
        assert!(err.contains("without a verdict"), "{err}");
    }

    /// A prompt nobody answers (screen locked, framework never calls back)
    /// must not wedge the agent forever: no verdict within the budget is a
    /// failure the caller can retry, not an approval.
    #[test]
    fn biometric_verdict_gives_up_when_nothing_answers() {
        let (_tx, rx) = std::sync::mpsc::channel::<Result<(), robius_authentication::Error>>();
        let started = Instant::now();
        let err = format!(
            "{:#}",
            await_verdict(rx, Duration::from_millis(50)).unwrap_err()
        );
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(err.contains("timed out"), "{err}");
    }
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Counts prompts; answers with a fixed verdict.
    struct Counting {
        allow: bool,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Authorizer for Counting {
        async fn approve(&self, _ctx: &AuthContext<'_>) -> Result<bool> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.allow)
        }
    }

    #[test]
    fn the_prompt_names_the_key_and_the_requester() {
        let sign = |requester| AuthContext::Sign {
            key_comment: "work@laptop",
            key_fingerprint: "SHA256:key-a",
            requester,
            grace_scope: None,
        };
        assert_eq!(
            prompt_reason(&sign(Some("/usr/bin/ssh (pid 812)"))),
            "sign an SSH request with key \"work@laptop\" for /usr/bin/ssh (pid 812)"
        );
        assert_eq!(
            prompt_reason(&sign(None)),
            "sign an SSH request with key \"work@laptop\" for an unidentified process"
        );
        assert_eq!(
            prompt_reason(&AuthContext::UnlockCredentials {
                reason: "unlock the backend credentials"
            }),
            "unlock the backend credentials"
        );
    }

    #[test]
    fn the_touch_announcement_names_what_the_touch_approves() {
        assert_eq!(
            touch_message(&AuthContext::Sign {
                key_comment: "work@laptop",
                key_fingerprint: "SHA256:key-a",
                requester: Some("/usr/bin/ssh (pid 812)"),
                grace_scope: None,
            }),
            "Touch your security key to sign an SSH request with key \"work@laptop\" for /usr/bin/ssh (pid 812)"
        );
    }

    fn ctx() -> AuthContext<'static> {
        scoped("SHA256:key-a", Some("ssh to dev"))
    }

    fn scoped(
        key_fingerprint: &'static str,
        grace_scope: Option<&'static str>,
    ) -> AuthContext<'static> {
        AuthContext::Sign {
            key_comment: "test@key",
            key_fingerprint,
            requester: None,
            grace_scope,
        }
    }

    fn unlock_ctx() -> AuthContext<'static> {
        AuthContext::UnlockCredentials {
            reason: "unlock backend credentials for Vaultwarden",
        }
    }

    fn counting(allow: bool) -> (Box<Counting>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Box::new(Counting {
                allow,
                calls: calls.clone(),
            }),
            calls,
        )
    }

    #[tokio::test]
    async fn grace_skips_prompt_within_window() {
        let (inner, calls) = counting(true);
        let grace = Grace::new(inner, Duration::from_secs(3600));

        assert!(grace.approve(&ctx()).await.unwrap());
        assert!(grace.approve(&ctx()).await.unwrap());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "second call must not re-prompt"
        );
    }

    #[tokio::test]
    async fn grace_reprompts_after_window_expiry() {
        let (inner, calls) = counting(true);
        // Zero window: every approval is already expired.
        let grace = Grace::new(inner, Duration::ZERO);

        assert!(grace.approve(&ctx()).await.unwrap());
        assert!(grace.approve(&ctx()).await.unwrap());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "expired window must re-prompt"
        );
    }

    #[tokio::test]
    async fn grace_approval_does_not_unlock_other_keys() {
        let (inner, calls) = counting(true);
        let grace = Grace::new(inner, Duration::from_secs(3600));

        assert!(grace.approve(&ctx()).await.unwrap());
        let other = scoped("SHA256:key-b", Some("ssh to dev"));
        assert!(grace.approve(&other).await.unwrap());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "a different key must re-prompt even inside the window"
        );
        // The original key is still within its own window.
        assert!(grace.approve(&ctx()).await.unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn grace_approval_does_not_extend_to_another_requester_scope() {
        let (inner, calls) = counting(true);
        let grace = Grace::new(inner, Duration::from_secs(3600));

        assert!(grace.approve(&ctx()).await.unwrap());
        let prod = scoped("SHA256:key-a", Some("ssh to prod"));
        assert!(grace.approve(&prod).await.unwrap());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "the same key for another scope must re-prompt inside the window"
        );
        // Each scope keeps its own window.
        assert!(grace.approve(&ctx()).await.unwrap());
        assert!(grace.approve(&prod).await.unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_request_without_a_scope_always_prompts_and_opens_no_window() {
        let (inner, calls) = counting(true);
        let grace = Grace::new(inner, Duration::from_secs(3600));
        let unscoped = || scoped("SHA256:key-a", None);

        assert!(grace.approve(&ctx()).await.unwrap());
        assert!(grace.approve(&unscoped()).await.unwrap());
        assert!(grace.approve(&unscoped()).await.unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn expired_approvals_are_dropped_when_a_new_one_is_recorded() {
        let (inner, _calls) = counting(true);
        let grace = Grace::new(inner, Duration::ZERO);
        for scope in ["a", "b", "c"] {
            assert!(
                grace
                    .approve(&scoped("SHA256:key-a", Some(scope)))
                    .await
                    .unwrap()
            );
        }
        // A zero window expires everything at once: only the newest is kept.
        assert_eq!(grace.last.lock().unwrap().len(), 1);
    }

    #[test]
    fn approval_expires_when_wall_clock_advances_past_window() {
        // Simulates waking from sleep: Instant barely moved (it pauses during
        // suspend) but wall-clock time is far past the window.
        let approval = Approval {
            instant: Instant::now(),
            wall: SystemTime::now() - Duration::from_secs(120),
        };
        assert!(!approval.within(Duration::from_secs(60)));
    }

    #[test]
    fn approval_expires_when_wall_clock_steps_backwards() {
        let approval = Approval {
            instant: Instant::now(),
            wall: SystemTime::now() + Duration::from_secs(120),
        };
        assert!(!approval.within(Duration::from_secs(60)));
    }

    #[test]
    fn an_approval_exactly_the_window_old_has_expired() {
        let window = Duration::from_secs(60);
        let inside = window - Duration::from_nanos(1);

        assert!(Approval::elapsed_within(inside, Some(inside), window));
        assert!(
            !Approval::elapsed_within(window, Some(inside), window),
            "the monotonic clock reaching the window ends it"
        );
        assert!(
            !Approval::elapsed_within(inside, Some(window), window),
            "the wall clock reaching the window ends it"
        );
        assert!(
            !Approval::elapsed_within(inside, None, window),
            "a backwards wall-clock step expires the approval"
        );
    }

    #[tokio::test]
    async fn grace_window_from_a_signature_never_unlocks_credentials() {
        let (inner, calls) = counting(true);
        let grace = Grace::new(inner, Duration::from_secs(3600));

        // A signature opens a fresh grace window...
        assert!(grace.approve(&ctx()).await.unwrap());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // ...but a credential unlock must still reach the real prompt.
        assert!(grace.approve(&unlock_ctx()).await.unwrap());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "credential unlock must never ride a signature's grace window"
        );
    }

    #[tokio::test]
    async fn credential_unlock_approval_is_never_cached() {
        let (inner, calls) = counting(true);
        let grace = Grace::new(inner, Duration::from_secs(3600));

        assert!(grace.approve(&unlock_ctx()).await.unwrap());
        assert!(grace.approve(&unlock_ctx()).await.unwrap());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "every credential unlock must prompt"
        );
    }

    #[tokio::test]
    async fn grace_does_not_cache_denial() {
        let (inner, calls) = counting(false);
        let grace = Grace::new(inner, Duration::from_secs(3600));

        assert!(!grace.approve(&ctx()).await.unwrap());
        assert!(!grace.approve(&ctx()).await.unwrap());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "a denial must never start the grace window"
        );
    }

    /// M0 PoC: does an *unsigned* test binary raise Touch ID at all?
    /// Run manually: `cargo test touch_id_prompt_manual -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn touch_id_prompt_manual() {
        let result = Biometric
            .approve(&AuthContext::Sign {
                key_comment: "m0-poc@tapwarden",
                key_fingerprint: "SHA256:m0-poc",
                requester: Some("the touch_id_prompt_manual test"),
                grace_scope: None,
            })
            .await;
        println!("Biometric::approve returned: {result:?}");
        result.expect("platform error raising the Touch ID / LocalAuthentication prompt");
    }

    #[test]
    fn assertion_credential_id_must_match_or_be_omitted() {
        let registered = b"registered-credential";
        assert!(yubikey_credential_matches(registered, registered));
        // CTAP may omit the descriptor when the allow-list has one entry.
        assert!(yubikey_credential_matches(registered, b""));
        assert!(
            !yubikey_credential_matches(registered, b"some-other-credential"),
            "an assertion from a different credential must never be accepted"
        );
    }

    #[test]
    fn assertion_without_user_presence_is_rejected() {
        use ctap_hid_fido2::fidokey::get_assertion::get_assertion_params::Assertion;
        let key = ctap_hid_fido2::public_key::PublicKey::with_der(
            &[0x04; 65],
            ctap_hid_fido2::public_key::PublicKeyType::Ecdsa256,
        );
        let mut assertion = Assertion {
            credential_id: b"registered".to_vec(),
            ..Default::default()
        };
        assert!(
            !assertion.flags.user_present_result,
            "an assertion starts without the presence bit"
        );
        assert!(
            !yubikey_assertion_is_valid(b"registered", &key, b"challenge", &assertion),
            "no physical touch means no approval"
        );

        // Even with presence set, an unsigned assertion must not verify.
        assertion.flags.user_present_result = true;
        assert!(!yubikey_assertion_is_valid(
            b"registered",
            &key,
            b"challenge",
            &assertion
        ));
    }

    /// The accepting path, without a security key: a CTAP2 Ed25519 assertion
    /// signs `auth_data || SHA256(challenge)`, so a throwaway Ed25519 key can
    /// produce one the verifier accepts. Everything the gate insists on is
    /// then flipped one at a time.
    #[test]
    fn a_signed_assertion_with_presence_is_the_only_thing_accepted() {
        use ctap_hid_fido2::fidokey::get_assertion::get_assertion_params::Assertion;
        use ctap_hid_fido2::public_key::{PublicKey, PublicKeyType};
        use sha2::{Digest, Sha256};
        use signature::Signer as _;

        let signer = ssh_key::PrivateKey::from_openssh(crate::test_support::TEST_ED25519_KEY)
            .expect("the test key parses");
        let public_key = PublicKey::with_der(
            signer
                .public_key()
                .key_data()
                .ed25519()
                .expect("the test key is Ed25519")
                .as_ref(),
            PublicKeyType::Ed25519,
        );
        let credential_id = b"registered-credential";
        let challenge = [7u8; 32];
        let auth_data = b"authenticator-data".to_vec();

        let mut message = auth_data.clone();
        message.extend_from_slice(&Sha256::digest(challenge));
        let signature = signer
            .try_sign(&message)
            .expect("signing the assertion message")
            .as_bytes()
            .to_vec();

        let valid = Assertion {
            rpid_hash: Sha256::digest(YUBIKEY_RP_ID.as_bytes()).to_vec(),
            credential_id: credential_id.to_vec(),
            auth_data,
            signature,
            flags: ctap_hid_fido2::auth_data::Flags {
                user_present_result: true,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            yubikey_assertion_is_valid(credential_id, &public_key, &challenge, &valid),
            "a touched, correctly signed assertion from the registered key is an approval"
        );

        let mut attested = valid.clone();
        attested.flags.attested_credential_data_included = true;
        assert!(
            !yubikey_assertion_is_valid(credential_id, &public_key, &challenge, &attested),
            "an assertion carrying attested credential data is not a plain assertion"
        );

        let mut untouched = valid.clone();
        untouched.flags.user_present_result = false;
        assert!(!yubikey_assertion_is_valid(
            credential_id,
            &public_key,
            &challenge,
            &untouched
        ));

        let mut other_credential = valid.clone();
        other_credential.credential_id = b"some-other-credential".to_vec();
        assert!(!yubikey_assertion_is_valid(
            credential_id,
            &public_key,
            &challenge,
            &other_credential
        ));

        assert!(
            !yubikey_assertion_is_valid(credential_id, &public_key, &[0u8; 32], &valid),
            "the signature must bind the challenge this process generated"
        );

        let mut other_rp = valid.clone();
        other_rp.rpid_hash = Sha256::digest(b"evil.example.com").to_vec();
        assert!(
            !yubikey_assertion_is_valid(credential_id, &public_key, &challenge, &other_rp),
            "an assertion for another relying party is not ours"
        );
    }
}
