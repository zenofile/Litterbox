use anyhow::{Context, Result};
use russh::keys::*;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use strum_macros::{Display, EnumString};
use tokio::process::Command;
use tokio::task::JoinHandle;

use crate::commands::confirm;
use crate::files::SshSockFile;
use crate::{
    env::litterbox_binary_path,
    utils::{extract_stdout, trace_arguments},
};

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
enum Confirmer {
    Dialog {
        litterbox_path: PathBuf,
    },
    #[cfg(test)]
    Callback(TestConfirmCallback),
}

impl Confirmer {
    async fn prompt(
        &self,
        request: UserRequest,
        lbx_name: &str,
        key_name: Option<&str>,
    ) -> Option<UserResponse> {
        match self {
            Confirmer::Dialog { litterbox_path } => {
                let mut cmd = Command::new(litterbox_path);
                cmd.args(confirm::cli_args(request, lbx_name, key_name));
                trace_arguments(cmd.as_std());
                let output = cmd
                    .output()
                    .await
                    .expect("Litterbox should return valid output to itself.");

                let stdout = extract_stdout(&output)
                    .expect("Litterbox should return valid output to itself.");

                // STDOUT might contain a newline
                let response = stdout.trim();
                match response.parse() {
                    Ok(parsed) => Some(parsed),
                    Err(_) => {
                        log::error!("Unexpected confirmation response '{response}'");
                        None
                    }
                }
            }
            #[cfg(test)]
            Confirmer::Callback(callback) => Some(callback(request, key_name)),
        }
    }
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
    ssh_sock: Option<SshSockFile>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        log::debug!("Starting SSH agent server task");

        // Keep the socket guard alive so the file is not removed while serving.
        let _ssh_sock = ssh_sock;

        let _ = russh::keys::agent::server::serve(
            tokio_stream::wrappers::UnixListenerStream::new(listener),
            AskAgent {
                lbx_name,
                confirmer,
                agent_state,
            },
        )
        .await;
    })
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

pub async fn start_ssh_agent(lbx_name: &str, keys: &[AgentKey]) -> Result<PathBuf> {
    let litterbox_path = litterbox_binary_path();
    let agent_state = Arc::new(AgentState::default());

    let ssh_sock = SshSockFile::new(lbx_name)?;
    let agent_path = ssh_sock.path().to_owned();

    log::debug!("Binding SSH socket: {agent_path:#?}");
    let listener =
        tokio::net::UnixListener::bind(&agent_path).context("Failed to bind SSH agent socket")?;

    spawn_agent_server(
        listener,
        lbx_name.to_owned(),
        Confirmer::Dialog { litterbox_path },
        agent_state.clone(),
        Some(ssh_sock),
    );

    log::debug!("agent_path: {agent_path:#?}");
    register_identities(&agent_path, &agent_state, keys).await?;

    Ok(agent_path)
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
}
