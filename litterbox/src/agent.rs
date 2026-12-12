use anyhow::Result;
use futures::Future;
use russh::keys::*;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use strum_macros::{Display, EnumString};
use tokio::process::Command;
use tokio::sync::Mutex;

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

pub fn key_fingerprint(key: &PrivateKey) -> String {
    key.public_key().fingerprint(HashAlg::Sha256).to_string()
}

pub struct AgentState {
    /// When the agent is locked, users will need to approve requests
    pub locked: AtomicBool,

    /// Approval state for listing keys (`RequestKeys`)
    request_keys_approval: Mutex<Option<Approval>>,

    /// Map from key SHA-256 fingerprint to human-readable key name
    key_names: Mutex<HashMap<String, String>>,

    /// Per-key approval state for signing requests (keyed by SHA-256 fingerprint)
    sign_approvals: Mutex<HashMap<String, Approval>>,
}

impl Default for AgentState {
    fn default() -> Self {
        Self {
            locked: AtomicBool::new(false),
            request_keys_approval: Mutex::new(None),
            key_names: Mutex::new(HashMap::new()),
            sign_approvals: Mutex::new(HashMap::new()),
        }
    }
}

impl AgentState {
    pub async fn approve_request_keys_for_session(&self) {
        *self.request_keys_approval.lock().await = Some(Approval::Session);
    }

    pub async fn register_key_name(&self, key: &PrivateKey, name: String) {
        self.key_names
            .lock()
            .await
            .insert(key_fingerprint(key), name);
    }

    pub async fn key_name(&self, key_id: &str) -> Option<String> {
        self.key_names.lock().await.get(key_id).cloned()
    }

    pub async fn is_auto_approved(&self, request: UserRequest) -> bool {
        if !self.locked.load(Ordering::SeqCst) {
            log::debug!(
                "Agent not locked, request automatically approved: {}",
                request
            );
            return true;
        }

        if request == UserRequest::RequestKeys
            && self
                .request_keys_approval
                .lock()
                .await
                .is_some_and(Approval::is_active)
        {
            log::info!("RequestKeys already approved, not prompting.");
            return true;
        }

        false
    }

    pub async fn apply_response(&self, request: UserRequest, response: UserResponse) -> bool {
        if request == UserRequest::RequestKeys
            && let Some(approval) = Approval::from_response(response)
        {
            *self.request_keys_approval.lock().await = Some(approval);
        }

        response != UserResponse::Declined
    }

    pub async fn is_sign_auto_approved(&self, key_id: &str) -> bool {
        if !self.locked.load(Ordering::SeqCst) {
            log::debug!("Agent not locked, sign request automatically approved.");
            return true;
        }

        if self
            .sign_approvals
            .lock()
            .await
            .get(key_id)
            .copied()
            .is_some_and(Approval::is_active)
        {
            log::info!("Sign request already approved, not prompting.");
            return true;
        }

        false
    }

    pub async fn apply_sign_response(&self, key_id: &str, response: UserResponse) -> bool {
        if let Some(approval) = Approval::from_response(response) {
            self.sign_approvals
                .lock()
                .await
                .insert(key_id.to_owned(), approval);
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
                cmd.args([
                    "confirm",
                    "--request",
                    &request.to_string(),
                    "--lbx-name",
                    lbx_name,
                ]);
                if let Some(key_name) = key_name {
                    cmd.args(["--key-name", key_name]);
                }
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
    async fn confirm_sign(&self, pk: &PrivateKey) -> bool {
        let key_id = key_fingerprint(pk);

        if self.agent_state.is_sign_auto_approved(&key_id).await {
            return true;
        }

        let key_name = self.agent_state.key_name(&key_id).await;
        match self
            .confirmer
            .prompt(UserRequest::Sign, &self.lbx_name, key_name.as_deref())
            .await
        {
            Some(response) => {
                self.agent_state
                    .apply_sign_response(&key_id, response)
                    .await
            }
            None => false,
        }
    }
}

impl agent::server::Agent for AskAgent {
    fn confirm(
        self,
        pk: std::sync::Arc<PrivateKey>,
    ) -> Box<dyn Future<Output = (Self, bool)> + Send + Unpin> {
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

        if self.agent_state.is_auto_approved(request).await {
            return true;
        }

        match self.confirmer.prompt(request, &self.lbx_name, None).await {
            Some(response) => self.agent_state.apply_response(request, response).await,
            None => false,
        }
    }
}

pub async fn start_ssh_agent(lbx_name: &str, agent_state: Arc<AgentState>) -> Result<PathBuf> {
    let litterbox_path = litterbox_binary_path();

    let ssh_sock = SshSockFile::new(lbx_name, false)?;
    let agent_path = ssh_sock.path().to_owned();

    let ssh_sock_path = ssh_sock.path();
    log::debug!("Binding SSH socket: {:#?}", ssh_sock_path);
    let listener =
        tokio::net::UnixListener::bind(ssh_sock_path).expect("SSH socket should be bindable");

    let lbx_name = lbx_name.to_string();
    tokio::spawn(async move {
        log::debug!("Starting SSH agent server task");

        // We need to keep the socket object alive to prevent the file from getting deleted
        let _ssh_sock = ssh_sock;

        russh::keys::agent::server::serve(
            tokio_stream::wrappers::UnixListenerStream::new(listener),
            AskAgent {
                lbx_name,
                confirmer: Confirmer::Dialog { litterbox_path },
                agent_state,
            },
        )
        .await
    });

    Ok(agent_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::AtomicUsize;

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
        block_on(async {
            let state = AgentState::default();
            assert!(state.is_auto_approved(UserRequest::RequestKeys).await);
            assert!(state.is_sign_auto_approved("key-a").await);
            assert!(state.is_auto_approved(UserRequest::AddKeys).await);
        });
    }

    #[test]
    fn locked_agent_requires_confirmation_initially() {
        block_on(async {
            let state = AgentState::default();
            state.locked.store(true, Ordering::SeqCst);

            assert!(!state.is_auto_approved(UserRequest::RequestKeys).await);
            assert!(!state.is_sign_auto_approved("key-a").await);
        });
    }

    #[test]
    fn single_approve_and_decline_do_not_persist() {
        block_on(async {
            let state = AgentState::default();
            state.locked.store(true, Ordering::SeqCst);

            assert!(
                state
                    .apply_sign_response("key-a", UserResponse::Approved)
                    .await
            );
            assert!(!state.is_sign_auto_approved("key-a").await);

            assert!(
                !state
                    .apply_sign_response("key-a", UserResponse::Declined)
                    .await
            );
            assert!(!state.is_sign_auto_approved("key-a").await);
        });
    }

    #[test]
    fn per_key_sign_approvals_are_isolated() {
        block_on(async {
            let state = AgentState::default();
            state.locked.store(true, Ordering::SeqCst);

            assert!(
                state
                    .apply_sign_response("key-a", UserResponse::ApprovedFor10s)
                    .await
            );
            assert!(state.is_sign_auto_approved("key-a").await);
            assert!(!state.is_sign_auto_approved("key-b").await);
            assert!(!state.is_auto_approved(UserRequest::RequestKeys).await);

            assert!(
                state
                    .apply_sign_response("key-b", UserResponse::ApprovedForSession)
                    .await
            );
            assert!(state.is_sign_auto_approved("key-b").await);
            assert!(!state.is_sign_auto_approved("key-c").await);
        });
    }

    #[test]
    fn approve_request_keys_for_10s_auto_approves_request_keys_only() {
        block_on(async {
            let state = AgentState::default();
            state.locked.store(true, Ordering::SeqCst);

            assert!(
                state
                    .apply_response(UserRequest::RequestKeys, UserResponse::ApprovedFor10s)
                    .await
            );
            assert!(state.is_auto_approved(UserRequest::RequestKeys).await);
            assert!(!state.is_auto_approved(UserRequest::AddKeys).await);
            assert!(!state.is_sign_auto_approved("key-a").await);

            // Expired deadline stops auto-approving
            *state.request_keys_approval.lock().await =
                Some(Approval::Until(Instant::now() - Duration::from_secs(1)));
            assert!(!state.is_auto_approved(UserRequest::RequestKeys).await);
        });
    }

    #[test]
    fn approve_request_keys_for_session_does_not_auto_approve_sign() {
        block_on(async {
            let state = AgentState::default();
            state.locked.store(true, Ordering::SeqCst);

            assert!(
                state
                    .apply_response(UserRequest::RequestKeys, UserResponse::ApprovedForSession)
                    .await
            );
            assert!(state.is_auto_approved(UserRequest::RequestKeys).await);
            assert!(!state.is_sign_auto_approved("key-a").await);
        });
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

            let agent_state = Arc::new(AgentState::default());
            let prompts: Arc<StdMutex<Vec<(UserRequest, Option<String>)>>> =
                Arc::new(StdMutex::new(Vec::new()));
            let next_response = Arc::new(StdMutex::new(UserResponse::Declined));

            let prompts_clone = prompts.clone();
            let next_response_clone = next_response.clone();
            let callback: TestConfirmCallback = Arc::new(move |req, key_name| {
                prompts_clone
                    .lock()
                    .unwrap()
                    .push((req, key_name.map(str::to_owned)));
                match *next_response_clone.lock().unwrap() {
                    UserResponse::Approved => UserResponse::Approved,
                    UserResponse::Declined => UserResponse::Declined,
                    UserResponse::ApprovedForSession => UserResponse::ApprovedForSession,
                    UserResponse::ApprovedFor10s => UserResponse::ApprovedFor10s,
                }
            });

            let server_state = agent_state.clone();
            let server_task = tokio::spawn(async move {
                let _ = russh::keys::agent::server::serve(
                    tokio_stream::wrappers::UnixListenerStream::new(listener),
                    AskAgent {
                        lbx_name: "test-box".to_string(),
                        confirmer: Confirmer::Callback(callback),
                        agent_state: server_state,
                    },
                )
                .await;
            });

            let auto_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
                .expect("Ed25519 key should generate");
            let confirm_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
                .expect("Ed25519 key should generate");

            agent_state
                .register_key_name(&auto_key, "auto-key".to_string())
                .await;
            agent_state
                .register_key_name(&confirm_key, "confirm-key".to_string())
                .await;

            let stream = tokio::net::UnixStream::connect(&sock_path)
                .await
                .expect("client should connect");
            let mut client = russh::keys::agent::client::AgentClient::connect(stream);

            client
                .add_identity(&auto_key, &[])
                .await
                .expect("auto_key should register");
            client
                .add_identity(&confirm_key, &[agent::Constraint::Confirm])
                .await
                .expect("confirm_key should register");

            // Mirror start_ssh_server when at least one key is --no-confirm
            agent_state.approve_request_keys_for_session().await;
            agent_state.locked.store(true, Ordering::SeqCst);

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
