use anyhow::Result;
use futures::Future;
use russh::keys::*;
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

#[derive(PartialEq, Eq, Hash, Display, Clone, Copy, EnumString)]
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

#[derive(Debug, PartialEq, Eq, EnumString, Display)]
pub enum UserResponse {
    Approved,
    Declined,
    ApprovedForSession,
    ApprovedFor10s,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignApproval {
    Prompt,
    Until(Instant),
    Session,
}

pub struct AgentState {
    /// When the agent is locked, users will need to approve requests
    pub locked: AtomicBool,

    /// When set, users no longer need to approve requests to list keys
    pub approved_for_session: AtomicBool,

    /// Current approval state for signing requests
    pub sign_approval: Mutex<SignApproval>,
}

impl Default for AgentState {
    fn default() -> Self {
        Self {
            locked: AtomicBool::new(false),
            approved_for_session: AtomicBool::new(false),
            sign_approval: Mutex::new(SignApproval::Prompt),
        }
    }
}

impl AgentState {
    pub async fn is_auto_approved(&self, request: UserRequest) -> bool {
        if !self.locked.load(Ordering::SeqCst) {
            log::debug!(
                "Agent not locked, request automatically approved: {}",
                request
            );
            return true;
        }

        if request == UserRequest::RequestKeys && self.approved_for_session.load(Ordering::SeqCst) {
            log::info!("RequestKeys approved for session, not prompting.");
            return true;
        }

        if request == UserRequest::Sign {
            let approval = *self.sign_approval.lock().await;
            match approval {
                SignApproval::Session => {
                    log::info!("Sign request approved for session, not prompting.");
                    return true;
                }
                SignApproval::Until(deadline) if Instant::now() < deadline => {
                    log::info!("Sign request approved within 10s window, not prompting.");
                    return true;
                }
                SignApproval::Until(_) | SignApproval::Prompt => {}
            }
        }

        false
    }

    pub async fn apply_response(&self, request: UserRequest, response: UserResponse) -> bool {
        match response {
            UserResponse::Approved => true,
            UserResponse::Declined => false,
            UserResponse::ApprovedForSession => {
                match request {
                    UserRequest::RequestKeys => {
                        self.approved_for_session.store(true, Ordering::SeqCst);
                    }
                    UserRequest::Sign => {
                        *self.sign_approval.lock().await = SignApproval::Session;
                    }
                    _ => {}
                }

                true
            }
            UserResponse::ApprovedFor10s => {
                if request == UserRequest::Sign {
                    let deadline = Instant::now() + Duration::from_secs(10);
                    *self.sign_approval.lock().await = SignApproval::Until(deadline);
                }

                true
            }
        }
    }
}

#[derive(Clone)]
struct AskAgent {
    lbx_name: String,
    litterbox_path: PathBuf,
    agent_state: Arc<AgentState>,
}

impl agent::server::Agent for AskAgent {
    fn confirm(
        self,
        _: std::sync::Arc<PrivateKey>,
    ) -> Box<dyn Future<Output = (Self, bool)> + Send + Unpin> {
        todo!("Confirm private key")
    }

    async fn confirm_request(&self, msg: agent::server::MessageType) -> bool {
        let request: UserRequest = msg.into();

        if self.agent_state.is_auto_approved(request).await {
            return true;
        }

        let mut cmd = Command::new(&self.litterbox_path);
        cmd.args([
            "confirm",
            "--request",
            &request.to_string(),
            "--lbx-name",
            &self.lbx_name,
        ]);
        trace_arguments(cmd.as_std());
        let output = cmd
            .output()
            .await
            .expect("Litterbox should return valid output to itself.");

        let stdout =
            extract_stdout(&output).expect("Litterbox should return valid output to itself.");

        // STDOUT might contain a newline
        let response = stdout.trim();

        if let Ok(response) = response.parse() {
            self.agent_state.apply_response(request, response).await
        } else {
            log::error!("Unexpected confirmation response '{response}'");

            false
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
                litterbox_path,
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

    fn block_on<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("Tokio runtime should build")
            .block_on(future)
    }

    #[test]
    fn unlocked_agent_auto_approves_all_requests() {
        block_on(async {
            let state = AgentState::default();
            assert!(state.is_auto_approved(UserRequest::RequestKeys).await);
            assert!(state.is_auto_approved(UserRequest::Sign).await);
            assert!(state.is_auto_approved(UserRequest::AddKeys).await);
        });
    }

    #[test]
    fn locked_agent_requires_confirmation_initially() {
        block_on(async {
            let state = AgentState::default();
            state.locked.store(true, Ordering::SeqCst);

            assert!(!state.is_auto_approved(UserRequest::RequestKeys).await);
            assert!(!state.is_auto_approved(UserRequest::Sign).await);
        });
    }

    #[test]
    fn single_approve_and_decline_do_not_persist() {
        block_on(async {
            let state = AgentState::default();
            state.locked.store(true, Ordering::SeqCst);

            assert!(
                state
                    .apply_response(UserRequest::Sign, UserResponse::Approved)
                    .await
            );
            assert!(!state.is_auto_approved(UserRequest::Sign).await);

            assert!(
                !state
                    .apply_response(UserRequest::Sign, UserResponse::Declined)
                    .await
            );
            assert!(!state.is_auto_approved(UserRequest::Sign).await);
        });
    }

    #[test]
    fn approve_sign_for_10s_auto_approves_sign_only() {
        block_on(async {
            let state = AgentState::default();
            state.locked.store(true, Ordering::SeqCst);

            assert!(
                state
                    .apply_response(UserRequest::Sign, UserResponse::ApprovedFor10s)
                    .await
            );
            assert!(state.is_auto_approved(UserRequest::Sign).await);
            assert!(!state.is_auto_approved(UserRequest::RequestKeys).await);
        });
    }

    #[test]
    fn approve_sign_for_session_auto_approves_sign_only() {
        block_on(async {
            let state = AgentState::default();
            state.locked.store(true, Ordering::SeqCst);

            assert!(
                state
                    .apply_response(UserRequest::Sign, UserResponse::ApprovedForSession)
                    .await
            );
            assert!(state.is_auto_approved(UserRequest::Sign).await);
            assert!(!state.is_auto_approved(UserRequest::RequestKeys).await);
            assert!(!state.is_auto_approved(UserRequest::AddKeys).await);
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
            assert!(!state.is_auto_approved(UserRequest::Sign).await);
        });
    }
}
