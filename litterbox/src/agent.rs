use anyhow::{Context, Result, anyhow, bail};
use russh::keys::*;
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::Path;
#[cfg(any(feature = "gui", test))]
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use strum_macros::{Display, EnumString};
use tokio::process::Command;
use tokio::task::JoinHandle;

#[cfg(feature = "gui")]
use crate::commands::confirm;
use crate::env::has_graphical_display;
#[cfg(feature = "gui")]
use crate::env::litterbox_binary_path;
use crate::files::{ConfirmFifo, SocketFileGuard};
use crate::utils::{extract_stdout, trace_arguments};

#[derive(PartialEq, Eq, Hash, Display, Clone, Copy, Debug, EnumString)]
pub enum UserRequest {
    RequestKeys,
    AddKeys,
    RemoveKeys,
    RemoveAllKeys,
    Sign,
    Lock,
    Unlock,
}

impl UserRequest {
    pub fn supports_extended_approvals(self) -> bool {
        matches!(self, UserRequest::RequestKeys | UserRequest::Sign)
    }
}

/// Decrypted SSH key ready to be registered with the Litterbox SSH agent.
pub struct AgentKey {
    pub name: String,
    pub private_key: PrivateKey,
    pub require_confirm: bool,
}

impl From<agent::server::MessageType> for UserRequest {
    fn from(value: agent::server::MessageType) -> Self {
        use agent::server::MessageType;

        match value {
            MessageType::RequestKeys => UserRequest::RequestKeys,
            MessageType::AddKeys => UserRequest::AddKeys,
            MessageType::RemoveKeys => UserRequest::RemoveKeys,
            MessageType::RemoveAllKeys => UserRequest::RemoveAllKeys,
            MessageType::Sign => UserRequest::Sign,
            MessageType::Lock => UserRequest::Lock,
            MessageType::Unlock => UserRequest::Unlock,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, EnumString, Display)]
#[strum(ascii_case_insensitive)]
pub enum UserResponse {
    Approved,
    Declined,
    ApprovedForSession,
    ApprovedFor10s,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approval {
    Until(Instant),
    Session,
}

impl Approval {
    fn is_active(self) -> bool {
        match self {
            Approval::Session => true,
            Approval::Until(deadline) => Instant::now() < deadline,
        }
    }

    fn from_response(response: UserResponse) -> Option<Self> {
        match response {
            UserResponse::ApprovedForSession => Some(Approval::Session),
            UserResponse::ApprovedFor10s => {
                Some(Approval::Until(Instant::now() + Duration::from_secs(10)))
            }
            UserResponse::Approved | UserResponse::Declined => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApprovalScope<'a> {
    RequestKeys,
    Sign(&'a str),
}

pub fn key_fingerprint(key: &PrivateKey) -> String {
    key.public_key().fingerprint(HashAlg::Sha256).to_string()
}

#[derive(Default)]
struct AgentInner {
    /// When the agent is locked, users will need to approve requests
    locked: bool,

    /// Approval state for listing keys (`RequestKeys`)
    request_keys_approval: Option<Approval>,

    /// Map from key SHA-256 fingerprint to human-readable key name
    key_names: HashMap<String, String>,

    /// Per-key approval state for signing requests (keyed by SHA-256 fingerprint)
    sign_approvals: HashMap<String, Approval>,
}

#[derive(Default)]
struct AgentState {
    inner: Mutex<AgentInner>,
}

impl AgentState {
    fn lock_inner(&self) -> MutexGuard<'_, AgentInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lock(&self) {
        self.lock_inner().locked = true;
    }

    fn approve_request_keys_for_session(&self) {
        self.lock_inner().request_keys_approval = Some(Approval::Session);
    }

    fn register_key_name(&self, key: &PrivateKey, name: String) {
        self.lock_inner()
            .key_names
            .insert(key_fingerprint(key), name);
    }

    fn key_name(&self, key_id: &str) -> Option<String> {
        self.lock_inner().key_names.get(key_id).cloned()
    }

    fn is_auto_approved(&self, request: UserRequest, scope: Option<ApprovalScope<'_>>) -> bool {
        let inner = self.lock_inner();

        if !inner.locked {
            log::debug!("Agent not locked, request automatically approved: {request}");
            return true;
        }

        let approval = match scope {
            Some(ApprovalScope::RequestKeys) => inner.request_keys_approval,
            Some(ApprovalScope::Sign(key_id)) => inner.sign_approvals.get(key_id).copied(),
            None => None,
        };

        if approval.is_some_and(Approval::is_active) {
            log::info!("{request} already approved, not prompting.");
            return true;
        }

        false
    }

    fn apply_response(&self, scope: Option<ApprovalScope<'_>>, response: UserResponse) -> bool {
        if let Some(approval) = Approval::from_response(response) {
            let mut inner = self.lock_inner();
            match scope {
                Some(ApprovalScope::RequestKeys) => inner.request_keys_approval = Some(approval),
                Some(ApprovalScope::Sign(key_id)) => {
                    inner.sign_approvals.insert(key_id.to_owned(), approval);
                }
                None => {}
            }
        }

        response != UserResponse::Declined
    }
}

#[cfg(test)]
type TestConfirmCallback =
    Arc<dyn Fn(UserRequest, Option<&str>) -> UserResponse + Send + Sync + 'static>;

#[derive(Clone)]
pub enum Confirmer {
    /// Built-in eframe GUI confirmation dialog (`litterbox confirm`).
    #[cfg(feature = "gui")]
    Dialog { litterbox_path: PathBuf },

    /// User-supplied external confirmation hook.
    Command {
        program: OsString,
        args: Vec<OsString>,
    },

    /// Headless fallback when no GUI display and no hook are available.
    Disabled,

    #[cfg(test)]
    Callback(TestConfirmCallback),
}

impl Confirmer {
    pub fn from_command_str(raw: &str) -> Result<Self> {
        let tokens = shlex::split(raw).ok_or_else(|| {
            anyhow!("Invalid confirmation command syntax (unmatched quotes): {raw}")
        })?;
        let mut iter = tokens.into_iter();
        let Some(program) = iter.next() else {
            bail!("Confirmation command cannot be empty");
        };
        let args = iter.map(OsString::from).collect();

        Ok(Confirmer::Command {
            program: OsString::from(program),
            args,
        })
    }

    async fn prompt(
        &self,
        request: UserRequest,
        lbx_name: &str,
        key_name: Option<&str>,
    ) -> Option<UserResponse> {
        match self {
            #[cfg(feature = "gui")]
            Confirmer::Dialog { litterbox_path } => {
                let mut cmd = Command::new(litterbox_path);
                cmd.args(confirm::cli_args(request, lbx_name, key_name))
                    .stdin(Stdio::null())
                    .kill_on_drop(true);
                trace_arguments(cmd.as_std());
                run_confirmation_command(cmd, "built-in confirmation dialog", None).await
            }
            Confirmer::Command { program, args } => {
                let mut fifo = match ConfirmFifo::new() {
                    Ok(fifo) => fifo,
                    Err(err) => {
                        log::error!("Failed to create confirmation response FIFO: {err}");
                        return None;
                    }
                };
                let mut cmd = Command::new(program);
                cmd.args(args)
                    .stdin(Stdio::null())
                    .kill_on_drop(true)
                    .env("LITTERBOX_NAME", lbx_name)
                    .env("LITTERBOX_REQUEST", request.to_string())
                    .env(
                        "LITTERBOX_EXTENDED_APPROVALS",
                        if request.supports_extended_approvals() {
                            "1"
                        } else {
                            "0"
                        },
                    )
                    .env("LITTERBOX_RESPONSE_FIFO", fifo.path());
                if let Some(key_name) = key_name {
                    cmd.env("LITTERBOX_KEY_NAME", key_name);
                } else {
                    cmd.env_remove("LITTERBOX_KEY_NAME");
                }
                trace_arguments(cmd.as_std());
                run_confirmation_command(cmd, "confirmation hook", Some(&mut fifo)).await
            }
            Confirmer::Disabled => {
                log::warn!(
                    "Declining SSH {request} request for '{lbx_name}': no graphical display or confirmation hook is available."
                );
                None
            }
            #[cfg(test)]
            Confirmer::Callback(callback) => Some(callback(request, key_name)),
        }
    }
}

async fn run_confirmation_command(
    mut cmd: Command,
    label: &str,
    fifo: Option<&mut ConfirmFifo>,
) -> Option<UserResponse> {
    let output = match cmd.output().await {
        Ok(output) => output,
        Err(err) => {
            log::error!("Failed to run {label}: {err}");
            return None;
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        log::error!(
            "{label} exited with status {}: {}",
            output.status,
            stderr.trim()
        );
        return None;
    }

    if let Some(fifo) = fifo {
        match fifo.read_available() {
            Ok(Some(response)) => {
                return parse_confirmation_response(&response, label);
            }
            Ok(None) => {}
            Err(err) => {
                log::error!("Failed to read response FIFO from {label}: {err}");
                return None;
            }
        }
    }

    let stdout = match extract_stdout(&output) {
        Ok(stdout) => stdout,
        Err(err) => {
            log::error!("Failed to read UTF-8 output from {label}: {err}");
            return None;
        }
    };

    parse_confirmation_response(stdout.trim(), label)
}

fn parse_confirmation_response(response: &str, label: &str) -> Option<UserResponse> {
    match response.parse() {
        Ok(parsed) => Some(parsed),
        Err(_) => {
            log::error!("Unexpected response from {label}: '{response}'");
            None
        }
    }
}

/// Resolve the active SSH confirmation strategy.
///
/// Precedence:
/// 1. Explicit external hook command (`LITTERBOX_CONFIRM_COMMAND` or `confirm_command` in `definitions/<name>.ron`)
/// 2. Built-in `eframe` GUI dialog (when compiled with `gui` and a graphical display is present)
/// 3. Disabled (fail-closed headless fallback)
pub fn resolve_confirmer(hook_command: Option<&str>) -> Result<Confirmer> {
    resolve_confirmer_with(
        hook_command,
        has_graphical_display(),
        #[cfg(feature = "gui")]
        litterbox_binary_path,
    )
}

fn resolve_confirmer_with(
    hook_command: Option<&str>,
    graphical_display: bool,
    #[cfg(feature = "gui")] binary_path: impl FnOnce() -> PathBuf,
) -> Result<Confirmer> {
    if let Some(raw) = hook_command.map(str::trim).filter(|s| !s.is_empty()) {
        return Confirmer::from_command_str(raw);
    }

    #[cfg(feature = "gui")]
    if graphical_display {
        return Ok(Confirmer::Dialog {
            litterbox_path: binary_path(),
        });
    }

    #[cfg(not(feature = "gui"))]
    let _ = graphical_display;

    Ok(Confirmer::Disabled)
}

#[derive(Clone)]
struct AskAgent {
    lbx_name: String,
    confirmer: Confirmer,
    agent_state: Arc<AgentState>,
}

impl AskAgent {
    async fn authorize(
        &self,
        request: UserRequest,
        scope: Option<ApprovalScope<'_>>,
        key_name: Option<&str>,
    ) -> bool {
        if self.agent_state.is_auto_approved(request, scope) {
            return true;
        }

        match self
            .confirmer
            .prompt(request, &self.lbx_name, key_name)
            .await
        {
            Some(response) => self.agent_state.apply_response(scope, response),
            None => false,
        }
    }

    async fn confirm_sign(&self, pk: &PrivateKey) -> bool {
        let key_id = key_fingerprint(pk);
        let key_name = self.agent_state.key_name(&key_id);
        self.authorize(
            UserRequest::Sign,
            Some(ApprovalScope::Sign(&key_id)),
            key_name.as_deref(),
        )
        .await
    }
}

impl agent::server::Agent for AskAgent {
    fn confirm(self, pk: Arc<PrivateKey>) -> Box<dyn Future<Output = (Self, bool)> + Send + Unpin> {
        Box::new(Box::pin(async move {
            let approved = self.confirm_sign(&pk).await;
            (self, approved)
        }))
    }

    async fn confirm_request(&self, msg: agent::server::MessageType) -> bool {
        let request: UserRequest = msg.into();

        // Signing authorization is enforced per key in `confirm(pk)` for keys
        // registered with `Constraint::Confirm`; keys registered without it
        // (`--no-confirm`) are auto-approved.
        if request == UserRequest::Sign {
            return true;
        }

        let scope = (request == UserRequest::RequestKeys).then_some(ApprovalScope::RequestKeys);
        self.authorize(request, scope, None).await
    }
}

fn spawn_agent_server(
    listener: tokio::net::UnixListener,
    lbx_name: String,
    confirmer: Confirmer,
    agent_state: Arc<AgentState>,
    ssh_sock: Option<SocketFileGuard>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        log::debug!("Starting SSH agent server task");

        // Keep the socket guard alive so the file is not removed while serving.
        let _ssh_sock = ssh_sock;

        if let Err(err) = russh::keys::agent::server::serve(
            tokio_stream::wrappers::UnixListenerStream::new(listener),
            AskAgent {
                lbx_name,
                confirmer,
                agent_state,
            },
        )
        .await
        {
            log::error!("SSH agent server stopped with error: {err}");
        }
    })
}

/// Handle to a running SSH agent background task.
///
/// Aborts the server task on drop so failed startup or unexpected exits never
/// leave an unlocked agent listening in the background.
pub struct AgentServer {
    task: Option<JoinHandle<()>>,
}

impl AgentServer {
    /// Abort the server task and wait for it to finish dropping its socket file.
    pub async fn shutdown(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for AgentServer {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

async fn register_identities(
    agent_path: &Path,
    agent_state: &AgentState,
    keys: &[AgentKey],
) -> Result<()> {
    let stream = tokio::net::UnixStream::connect(agent_path)
        .await
        .context("Failed to connect to SSH agent socket")?;
    let mut client = agent::client::AgentClient::connect(stream);

    log::debug!("Registering keys to SSH agent.");
    let auto_approve_request_keys = keys.iter().any(|key| !key.require_confirm);

    for key in keys {
        agent_state.register_key_name(&key.private_key, key.name.clone());

        let constraints: &[agent::Constraint] = if key.require_confirm {
            log::info!("Registering key into agent: {}", key.name);
            &[agent::Constraint::Confirm]
        } else {
            log::info!(
                "Registering key into agent without confirmation: {}",
                key.name
            );
            &[]
        };

        client
            .add_identity(&key.private_key, constraints)
            .await
            .context("Failed to register SSH key")?;
    }

    if auto_approve_request_keys {
        agent_state.approve_request_keys_for_session();
    }

    // Ensure the agent will now start prompting for authorization
    agent_state.lock();

    Ok(())
}

pub async fn start_ssh_agent(
    lbx_name: &str,
    keys: &[AgentKey],
    confirmer: Confirmer,
) -> Result<AgentServer> {
    use std::os::unix::fs::PermissionsExt;

    let agent_state = Arc::new(AgentState::default());

    let ssh_sock = SocketFileGuard::for_ssh(lbx_name)?;
    let agent_path = ssh_sock.path().to_owned();

    log::debug!("Binding SSH socket: {agent_path:#?}");
    let listener =
        tokio::net::UnixListener::bind(&agent_path).context("Failed to bind SSH agent socket")?;
    std::fs::set_permissions(&agent_path, std::fs::Permissions::from_mode(0o600))
        .context("Failed to set permissions on SSH agent socket")?;

    let server = AgentServer {
        task: Some(spawn_agent_server(
            listener,
            lbx_name.to_owned(),
            confirmer,
            agent_state.clone(),
            Some(ssh_sock),
        )),
    };

    log::debug!("agent_path: {agent_path:#?}");
    register_identities(&agent_path, &agent_state, keys).await?;

    Ok(server)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("Tokio runtime should build")
            .block_on(future)
    }

    struct TempSocketGuard(PathBuf);

    impl Drop for TempSocketGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn unlocked_agent_auto_approves_all_requests() {
        let state = AgentState::default();
        assert!(state.is_auto_approved(UserRequest::RequestKeys, Some(ApprovalScope::RequestKeys)));
        assert!(state.is_auto_approved(UserRequest::Sign, Some(ApprovalScope::Sign("key-a"))));
        assert!(state.is_auto_approved(UserRequest::AddKeys, None));
    }

    #[test]
    fn locked_agent_requires_confirmation_initially() {
        let state = AgentState::default();
        state.lock();

        assert!(
            !state.is_auto_approved(UserRequest::RequestKeys, Some(ApprovalScope::RequestKeys))
        );
        assert!(!state.is_auto_approved(UserRequest::Sign, Some(ApprovalScope::Sign("key-a"))));
    }

    #[test]
    fn single_approve_and_decline_do_not_persist() {
        let state = AgentState::default();
        state.lock();
        let scope = Some(ApprovalScope::Sign("key-a"));

        assert!(state.apply_response(scope, UserResponse::Approved));
        assert!(!state.is_auto_approved(UserRequest::Sign, scope));

        assert!(!state.apply_response(scope, UserResponse::Declined));
        assert!(!state.is_auto_approved(UserRequest::Sign, scope));
    }

    #[test]
    fn per_key_sign_approvals_are_isolated() {
        let state = AgentState::default();
        state.lock();

        assert!(state.apply_response(
            Some(ApprovalScope::Sign("key-a")),
            UserResponse::ApprovedFor10s
        ));
        assert!(state.is_auto_approved(UserRequest::Sign, Some(ApprovalScope::Sign("key-a"))));
        assert!(!state.is_auto_approved(UserRequest::Sign, Some(ApprovalScope::Sign("key-b"))));
        assert!(
            !state.is_auto_approved(UserRequest::RequestKeys, Some(ApprovalScope::RequestKeys))
        );

        assert!(state.apply_response(
            Some(ApprovalScope::Sign("key-b")),
            UserResponse::ApprovedForSession
        ));
        assert!(state.is_auto_approved(UserRequest::Sign, Some(ApprovalScope::Sign("key-b"))));
        assert!(!state.is_auto_approved(UserRequest::Sign, Some(ApprovalScope::Sign("key-c"))));
    }

    #[test]
    fn approve_request_keys_for_10s_auto_approves_request_keys_only() {
        let state = AgentState::default();
        state.lock();

        assert!(state.apply_response(
            Some(ApprovalScope::RequestKeys),
            UserResponse::ApprovedFor10s
        ));
        assert!(state.is_auto_approved(UserRequest::RequestKeys, Some(ApprovalScope::RequestKeys)));
        assert!(!state.is_auto_approved(UserRequest::AddKeys, None));
        assert!(!state.is_auto_approved(UserRequest::Sign, Some(ApprovalScope::Sign("key-a"))));

        // Expired deadline stops auto-approving
        state.lock_inner().request_keys_approval =
            Some(Approval::Until(Instant::now() - Duration::from_secs(1)));
        assert!(
            !state.is_auto_approved(UserRequest::RequestKeys, Some(ApprovalScope::RequestKeys))
        );
    }

    #[test]
    fn approve_request_keys_for_session_does_not_auto_approve_sign() {
        let state = AgentState::default();
        state.lock();

        assert!(state.apply_response(
            Some(ApprovalScope::RequestKeys),
            UserResponse::ApprovedForSession
        ));
        assert!(state.is_auto_approved(UserRequest::RequestKeys, Some(ApprovalScope::RequestKeys)));
        assert!(!state.is_auto_approved(UserRequest::Sign, Some(ApprovalScope::Sign("key-a"))));
    }

    #[test]
    fn russh_agent_enforces_per_key_confirm_constraint() {
        block_on(async {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let sock_path = std::env::temp_dir().join(format!(
                "litterbox-agent-test-{}-{}.sock",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::SeqCst)
            ));
            let _guard = TempSocketGuard(sock_path.clone());

            let listener =
                tokio::net::UnixListener::bind(&sock_path).expect("test socket should bind");

            type RecordedPrompts = Arc<Mutex<Vec<(UserRequest, Option<String>)>>>;

            let agent_state = Arc::new(AgentState::default());
            let prompts: RecordedPrompts = Arc::new(Mutex::new(Vec::new()));
            let next_response = Arc::new(Mutex::new(UserResponse::Declined));

            let prompts_clone = prompts.clone();
            let next_response_clone = next_response.clone();
            let callback: TestConfirmCallback = Arc::new(move |req, key_name| {
                prompts_clone
                    .lock()
                    .unwrap()
                    .push((req, key_name.map(str::to_owned)));
                *next_response_clone.lock().unwrap()
            });

            let server_task = spawn_agent_server(
                listener,
                "test-box".to_owned(),
                Confirmer::Callback(callback),
                agent_state.clone(),
                None,
            );

            let auto_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
                .expect("Ed25519 key should generate");
            let confirm_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
                .expect("Ed25519 key should generate");

            register_identities(
                &sock_path,
                &agent_state,
                &[
                    AgentKey {
                        name: "auto-key".to_string(),
                        private_key: auto_key.clone(),
                        require_confirm: false,
                    },
                    AgentKey {
                        name: "confirm-key".to_string(),
                        private_key: confirm_key.clone(),
                        require_confirm: true,
                    },
                ],
            )
            .await
            .expect("identities should register");

            let stream = tokio::net::UnixStream::connect(&sock_path)
                .await
                .expect("client should connect");
            let mut client = russh::keys::agent::client::AgentClient::connect(stream);

            // Listing keys succeeds without prompting
            let identities = client
                .request_identities()
                .await
                .expect("request_identities should succeed");
            assert_eq!(identities.len(), 2);
            assert!(prompts.lock().unwrap().is_empty());

            // Signing with --no-confirm key succeeds without prompting
            client
                .sign_request(&auto_key.public_key().clone().into(), None, b"msg".to_vec())
                .await
                .expect("auto_key should sign without prompting");
            assert!(prompts.lock().unwrap().is_empty());

            // Signing with constrained key prompts with key name; Declined fails
            let declined = client
                .sign_request(
                    &confirm_key.public_key().clone().into(),
                    None,
                    b"msg".to_vec(),
                )
                .await;
            assert!(declined.is_err());
            assert_eq!(
                *prompts.lock().unwrap(),
                vec![(UserRequest::Sign, Some("confirm-key".to_string()))]
            );

            // Approving confirm_key for session succeeds and caches approval
            *next_response.lock().unwrap() = UserResponse::ApprovedForSession;
            client
                .sign_request(
                    &confirm_key.public_key().clone().into(),
                    None,
                    b"msg".to_vec(),
                )
                .await
                .expect("confirm_key should sign when approved");
            assert_eq!(prompts.lock().unwrap().len(), 2);

            // Subsequent sign with confirm_key succeeds without prompting again
            client
                .sign_request(
                    &confirm_key.public_key().clone().into(),
                    None,
                    b"msg".to_vec(),
                )
                .await
                .expect("confirm_key should be auto-approved for session");
            assert_eq!(prompts.lock().unwrap().len(), 2);

            server_task.abort();
        });
    }

    #[test]
    fn confirmer_from_command_str_parses_and_validates() {
        let parsed =
            Confirmer::from_command_str(r#"/usr/local/bin/lbx-confirm --mode "tmux popup""#)
                .unwrap();
        match parsed {
            Confirmer::Command { program, args } => {
                assert_eq!(program, OsString::from("/usr/local/bin/lbx-confirm"));
                assert_eq!(
                    args,
                    vec![OsString::from("--mode"), OsString::from("tmux popup")]
                );
            }
            _ => panic!("expected Confirmer::Command"),
        }

        assert!(Confirmer::from_command_str("").is_err());
        assert!(Confirmer::from_command_str("   ").is_err());
        assert!(Confirmer::from_command_str(r#"/bin/echo "unterminated"#).is_err());
    }

    #[test]
    fn resolve_confirmer_respects_precedence() {
        let hook = resolve_confirmer_with(
            Some("/bin/my-hook --flag"),
            true,
            #[cfg(feature = "gui")]
            || PathBuf::from("/bin/litterbox"),
        )
        .unwrap();
        assert!(matches!(hook, Confirmer::Command { .. }));

        let no_display = resolve_confirmer_with(
            None,
            false,
            #[cfg(feature = "gui")]
            || PathBuf::from("/bin/litterbox"),
        )
        .unwrap();
        assert!(matches!(no_display, Confirmer::Disabled));

        let with_display = resolve_confirmer_with(
            None,
            true,
            #[cfg(feature = "gui")]
            || PathBuf::from("/bin/litterbox"),
        )
        .unwrap();
        #[cfg(feature = "gui")]
        assert!(matches!(with_display, Confirmer::Dialog { .. }));
        #[cfg(not(feature = "gui"))]
        assert!(matches!(with_display, Confirmer::Disabled));
    }

    #[test]
    fn disabled_confirmer_declines() {
        block_on(async {
            let response = Confirmer::Disabled
                .prompt(UserRequest::Sign, "dev", Some("id_ed25519"))
                .await;
            assert_eq!(response, None);
        });
    }

    #[test]
    fn command_confirmer_passes_env_and_parses_responses() {
        use crate::env::test_env::EnvGuard;
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "litterbox-confirm-hook-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let runtime_dir = dir.join("runtime");
        std::fs::create_dir_all(&runtime_dir).unwrap();
        let _env_guard = EnvGuard::set(&[("XDG_RUNTIME_DIR", Some(runtime_dir.to_str().unwrap()))]);

        let script = dir.join("hook.sh");
        let env_dump = dir.join("env.txt");
        let fifo_dump = dir.join("fifo_path.txt");

        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\n\
                 printf '%s|%s|%s|%s' \"$LITTERBOX_NAME\" \"$LITTERBOX_REQUEST\" \"${{LITTERBOX_KEY_NAME-UNSET}}\" \"$LITTERBOX_EXTENDED_APPROVALS\" > '{}'\n\
                 printf '%s' \"$LITTERBOX_RESPONSE_FIFO\" > '{}'\n\
                 case \"$1\" in\n\
                   fail)\n\
                     echo 'hook error' >&2\n\
                     exit 1\n\
                     ;;\n\
                   fifo)\n\
                     printf '%s\\n' \"$2\" > \"$LITTERBOX_RESPONSE_FIFO\"\n\
                     ;;\n\
                   fifo-no-nl)\n\
                     printf '%s' \"$2\" > \"$LITTERBOX_RESPONSE_FIFO\"\n\
                     ;;\n\
                   fifo-and-stdout)\n\
                     printf '%s\\n' \"$2\" > \"$LITTERBOX_RESPONSE_FIFO\"\n\
                     echo 'Declined'\n\
                     ;;\n\
                   fifo-fail)\n\
                     printf 'Approved\\n' > \"$LITTERBOX_RESPONSE_FIFO\"\n\
                     exit 1\n\
                     ;;\n\
                   empty)\n\
                     ;;\n\
                   *)\n\
                     printf '%s\\n' \"$1\"\n\
                     ;;\n\
                 esac\n",
                env_dump.display(),
                fifo_dump.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        block_on(async {
            // Sign with key name + case-insensitive response via stdout
            let confirmer = Confirmer::Command {
                program: script.as_os_str().to_owned(),
                args: vec![OsString::from("  approvedFor10s  ")],
            };
            let res = confirmer
                .prompt(UserRequest::Sign, "devbox", Some("work-key"))
                .await;
            assert_eq!(res, Some(UserResponse::ApprovedFor10s));
            assert_eq!(
                std::fs::read_to_string(&env_dump).unwrap(),
                "devbox|Sign|work-key|1"
            );
            let fifo_path = PathBuf::from(std::fs::read_to_string(&fifo_dump).unwrap());
            assert!(fifo_path.starts_with(runtime_dir.join("litterbox/confirm")));
            assert!(!fifo_path.exists(), "FIFO should be cleaned up on drop");

            // Response via LITTERBOX_RESPONSE_FIFO with empty stdout
            let confirmer = Confirmer::Command {
                program: script.as_os_str().to_owned(),
                args: vec![OsString::from("fifo"), OsString::from("approvedForSession")],
            };
            assert_eq!(
                confirmer
                    .prompt(UserRequest::RequestKeys, "devbox", None)
                    .await,
                Some(UserResponse::ApprovedForSession)
            );

            // Response via FIFO without trailing newline
            let confirmer = Confirmer::Command {
                program: script.as_os_str().to_owned(),
                args: vec![OsString::from("fifo-no-nl"), OsString::from("Approved")],
            };
            assert_eq!(
                confirmer.prompt(UserRequest::Sign, "devbox", None).await,
                Some(UserResponse::Approved)
            );

            // FIFO takes precedence over incidental stdout
            let confirmer = Confirmer::Command {
                program: script.as_os_str().to_owned(),
                args: vec![
                    OsString::from("fifo-and-stdout"),
                    OsString::from("Approved"),
                ],
            };
            assert_eq!(
                confirmer.prompt(UserRequest::Sign, "devbox", None).await,
                Some(UserResponse::Approved)
            );

            // Non-zero exit fails closed even if Approved was written to FIFO
            let confirmer = Confirmer::Command {
                program: script.as_os_str().to_owned(),
                args: vec![OsString::from("fifo-fail")],
            };
            assert_eq!(
                confirmer.prompt(UserRequest::Sign, "devbox", None).await,
                None
            );

            // Cancelled hook (neither FIFO nor stdout written) fails closed without hanging
            let confirmer = Confirmer::Command {
                program: script.as_os_str().to_owned(),
                args: vec![OsString::from("empty")],
            };
            assert_eq!(
                confirmer.prompt(UserRequest::Sign, "devbox", None).await,
                None
            );

            // Lock without key name + extended approvals disabled
            let confirmer = Confirmer::Command {
                program: script.as_os_str().to_owned(),
                args: vec![OsString::from("Approved")],
            };
            let res = confirmer.prompt(UserRequest::Lock, "devbox", None).await;
            assert_eq!(res, Some(UserResponse::Approved));
            assert_eq!(
                std::fs::read_to_string(&env_dump).unwrap(),
                "devbox|Lock|UNSET|0"
            );

            // Declined via stdout
            let confirmer = Confirmer::Command {
                program: script.as_os_str().to_owned(),
                args: vec![OsString::from("Declined")],
            };
            assert_eq!(
                confirmer.prompt(UserRequest::Sign, "devbox", None).await,
                Some(UserResponse::Declined)
            );

            // Non-zero exit fails closed
            let confirmer = Confirmer::Command {
                program: script.as_os_str().to_owned(),
                args: vec![OsString::from("fail")],
            };
            assert_eq!(
                confirmer.prompt(UserRequest::Sign, "devbox", None).await,
                None
            );

            // Invalid stdout fails closed
            let confirmer = Confirmer::Command {
                program: script.as_os_str().to_owned(),
                args: vec![OsString::from("YesPlease")],
            };
            assert_eq!(
                confirmer.prompt(UserRequest::Sign, "devbox", None).await,
                None
            );

            // Missing binary fails closed without panicking
            let confirmer = Confirmer::Command {
                program: OsString::from("/nonexistent/litterbox-confirm-binary"),
                args: Vec::new(),
            };
            assert_eq!(
                confirmer.prompt(UserRequest::Sign, "devbox", None).await,
                None
            );
        });

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn start_ssh_agent_sets_0600_socket_and_cleans_up_on_shutdown() {
        use crate::env::test_env::EnvGuard;
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "litterbox-agent-lifecycle-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let _env_guard = EnvGuard::set(&[("XDG_RUNTIME_DIR", Some(dir.to_str().unwrap()))]);

        let sock_path = crate::files::ssh_sock_path("devbox").unwrap();

        block_on(async {
            let server = start_ssh_agent("devbox", &[], Confirmer::Disabled)
                .await
                .expect("agent should start");

            let mode = std::fs::metadata(&sock_path)
                .expect("socket should exist")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            server.shutdown().await;
            assert!(
                !sock_path.exists(),
                "SSH socket should be removed after shutdown"
            );
        });

        let _ = std::fs::remove_dir_all(&dir);
    }
}
