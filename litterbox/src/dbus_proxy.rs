//! Filtered session D-Bus proxy that exposes only the desktop OpenURI portal.
//!
//! A private `dbus-daemon` provides normal session-bus semantics inside the
//! container while this module's bridge owns
//! `org.freedesktop.portal.Desktop` on that private bus and forwards only
//! validated `OpenURI` requests to the real host desktop portal.

#[cfg(not(feature = "dbus-url-opening"))]
mod imp {
    pub struct DbusProxy;

    impl DbusProxy {
        pub async fn start(_lbx_name: &str) -> anyhow::Result<Self> {
            anyhow::bail!("D-Bus URL opening support was not compiled in")
        }

        pub async fn shutdown(self) {}
    }
}

#[cfg(feature = "dbus-url-opening")]
mod imp {
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::Arc;

    use anyhow::{Context, Result, bail};
    use log::{debug, info, warn};
    use tokio::process::{Child, Command};
    use tokio_stream::StreamExt;
    use zbus::message::Header;
    use zbus::object_server::{ObjectServer, ResponseDispatchNotifier, SignalEmitter};
    use zbus::proxy::SignalStream;
    use zbus::zvariant::{OwnedObjectPath, OwnedValue, Str};
    use zbus::{Connection, Proxy, fdo};

    use crate::files::{self, SocketFileGuard};

    const PORTAL_DEST: &str = "org.freedesktop.portal.Desktop";
    const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";
    const OPENURI_IFACE: &str = "org.freedesktop.portal.OpenURI";
    const REQUEST_IFACE: &str = "org.freedesktop.portal.Request";
    const PORTAL_VERSION: u32 = 5;
    const MAX_URI_LEN: usize = 8192;
    const MAX_TOKEN_LEN: usize = 64;
    const START_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
    const REQUEST_TTL: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

    pub struct DbusProxy {
        child: Child,
        _private_conn: Connection,
        _host_conn: Option<Connection>,
        config_path: std::path::PathBuf,
        _sock_guard: SocketFileGuard,
    }

    impl DbusProxy {
        pub async fn start(lbx_name: &str) -> Result<Self> {
            let sock_guard = SocketFileGuard::for_dbus(lbx_name)?;
            let sock_path = sock_guard.path().to_path_buf();
            let config_path = files::dbus_config_path(lbx_name)?;

            files::write_private_file(&config_path, &private_bus_config(&sock_path))
                .context("Failed to write private D-Bus configuration")?;

            let mut child = Command::new("dbus-daemon")
                .args(["--nofork", "--nopidfile", "--config-file"])
                .arg(&config_path)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::inherit())
                .kill_on_drop(true)
                .spawn()
                .context("Failed to spawn dbus-daemon")?;

            let host_conn = match Connection::session().await {
                Ok(conn) => Some(conn),
                Err(err) => {
                    warn!(
                        "Host session bus is unavailable; D-Bus URL opening will fail closed: {err}"
                    );
                    None
                }
            };

            let address = format!("unix:path={}", sock_path.display());
            let deadline = tokio::time::Instant::now() + START_TIMEOUT;

            let private_conn = loop {
                match zbus::connection::Builder::address(address.as_str())
                    .context("Invalid private D-Bus address")?
                    .name(PORTAL_DEST)
                    .context("Invalid portal bus name")?
                    .serve_at(
                        PORTAL_PATH,
                        OpenUriIface {
                            host_conn: host_conn.clone(),
                            lbx_name: lbx_name.to_owned(),
                        },
                    )
                    .context("Failed to register portal interface")?
                    .build()
                    .await
                {
                    Ok(conn) => break conn,
                    Err(err) => {
                        if let Some(status) = child
                            .try_wait()
                            .context("Failed to inspect dbus-daemon status")?
                        {
                            bail!("dbus-daemon exited before the proxy was ready ({status})");
                        }
                        if tokio::time::Instant::now() >= deadline {
                            bail!("Timed out waiting for private dbus-daemon: {err}");
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                }
            };

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(err) =
                    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
                {
                    warn!("Failed to restrict permissions on D-Bus proxy socket: {err}");
                }
            }

            info!("Started filtered D-Bus OpenURI proxy for '{lbx_name}'.");

            Ok(Self {
                child,
                _private_conn: private_conn,
                _host_conn: host_conn,
                config_path,
                _sock_guard: sock_guard,
            })
        }

        pub async fn shutdown(mut self) {
            let _ = self.child.kill().await;
            let _ = self.child.wait().await;
            let _ = files::remove_file_if_exists(&self.config_path);
            // Dropping the private connection and socket guard cleans up the
            // socket file.
        }
    }

    fn private_bus_config(sock_path: &Path) -> String {
        let listen = xml_escape(&sock_path.to_string_lossy());
        format!(
            r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={listen}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="false"/>
    <allow receive_sender="*" eavesdrop="false"/>
    <allow own="*"/>
  </policy>
  <limit name="max_message_size">262144</limit>
</busconfig>
"#
        )
    }

    fn xml_escape(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    }

    #[derive(Clone)]
    struct OpenUriIface {
        host_conn: Option<Connection>,
        lbx_name: String,
    }

    #[zbus::interface(name = "org.freedesktop.portal.OpenURI")]
    impl OpenUriIface {
        #[zbus(property)]
        fn version(&self) -> u32 {
            PORTAL_VERSION
        }

        #[zbus(name = "OpenURI")]
        async fn open_uri(
            &self,
            _parent_window: &str,
            uri: &str,
            options: HashMap<String, OwnedValue>,
            #[zbus(header)] header: Header<'_>,
            #[zbus(connection)] conn: &Connection,
            #[zbus(object_server)] object_server: &ObjectServer,
        ) -> fdo::Result<ResponseDispatchNotifier<OwnedObjectPath>> {
            let uri = validate_uri(uri).map_err(fdo::Error::InvalidArgs)?;
            let sender = header
                .sender()
                .ok_or_else(|| fdo::Error::InvalidArgs("Missing message sender".into()))?;
            let sanitized = sanitize_options(&options).map_err(fdo::Error::InvalidArgs)?;
            let local_path = request_path(sender.as_str(), &sanitized.handle_token);

            let host_conn = self
                .host_conn
                .as_ref()
                .ok_or_else(|| fdo::Error::Failed("Host session bus is not available".into()))?;
            let host_unique = host_conn
                .unique_name()
                .ok_or_else(|| fdo::Error::Failed("Host bus connection has no name".into()))?;

            let host_token = random_token();
            let predicted_host_path = request_path(host_unique.as_str(), &host_token);

            // Subscribe to the host portal's Response signal before making the
            // call so a fast response cannot be missed.
            let predicted_proxy = Proxy::new(
                host_conn,
                PORTAL_DEST,
                predicted_host_path.as_str(),
                REQUEST_IFACE,
            )
            .await
            .map_err(map_host_error)?;
            let predicted_signals = predicted_proxy
                .receive_signal("Response")
                .await
                .map_err(map_host_error)?;

            let mut host_options: HashMap<String, OwnedValue> = HashMap::new();
            host_options.insert(
                "handle_token".to_string(),
                OwnedValue::from(Str::from(host_token.as_str())),
            );
            if let Some(ask) = sanitized.ask {
                host_options.insert("ask".to_string(), OwnedValue::from(ask));
            }

            let portal_proxy = Proxy::new(host_conn, PORTAL_DEST, PORTAL_PATH, OPENURI_IFACE)
                .await
                .map_err(map_host_error)?;
            let host_handle: OwnedObjectPath = portal_proxy
                .call("OpenURI", &("", uri.as_str(), host_options))
                .await
                .map_err(map_host_error)?;

            let (host_signals, host_path) = if host_handle.as_str() == predicted_host_path {
                (predicted_signals, predicted_host_path)
            } else {
                let host_path = host_handle.as_str().to_owned();
                let proxy =
                    match Proxy::new(host_conn, PORTAL_DEST, host_path.as_str(), REQUEST_IFACE)
                        .await
                    {
                        Ok(proxy) => proxy,
                        Err(err) => {
                            close_host_request(host_conn, &host_path).await;
                            return Err(map_host_error(err));
                        }
                    };
                let signals = match proxy.receive_signal("Response").await {
                    Ok(signals) => signals,
                    Err(err) => {
                        close_host_request(host_conn, &host_path).await;
                        return Err(map_host_error(err));
                    }
                };
                (signals, host_path)
            };

            let local_obj_path = match OwnedObjectPath::try_from(local_path.clone()) {
                Ok(path) => path,
                Err(err) => {
                    close_host_request(host_conn, &host_path).await;
                    return Err(fdo::Error::Failed(format!(
                        "Invalid local portal request path: {err}"
                    )));
                }
            };
            let cancel = Arc::new(tokio::sync::Notify::new());
            let request_iface = RequestIface {
                host_conn: Some(host_conn.clone()),
                host_path: host_path.clone(),
                local_path: local_path.clone(),
                cancel: cancel.clone(),
            };

            match object_server.at(local_path.as_str(), request_iface).await {
                Ok(true) => {}
                Ok(false) => {
                    close_host_request(host_conn, &host_path).await;
                    return Err(fdo::Error::Failed(
                        "Portal request path is already in use".into(),
                    ));
                }
                Err(err) => {
                    close_host_request(host_conn, &host_path).await;
                    return Err(fdo::Error::Failed(format!(
                        "Failed to register request: {err}"
                    )));
                }
            }

            let (notifier, listener) = ResponseDispatchNotifier::new(local_obj_path);
            let private_conn = conn.clone();
            let host_conn = host_conn.clone();
            let sender = sender.as_str().to_owned();
            tokio::spawn(async move {
                listener.await;
                forward_response(
                    private_conn,
                    host_conn,
                    local_path,
                    host_path,
                    sender,
                    host_signals,
                    cancel,
                    REQUEST_TTL,
                )
                .await;
            });

            info!(
                "Allowing URL open request from Litterbox '{}': {}",
                self.lbx_name, uri
            );
            Ok(notifier)
        }

        async fn scheme_supported(
            &self,
            scheme: &str,
            _options: HashMap<String, OwnedValue>,
        ) -> fdo::Result<bool> {
            Ok(is_allowed_scheme(scheme))
        }
    }

    async fn close_host_request(host_conn: &Connection, host_path: &str) {
        if let Err(err) = host_conn
            .call_method(
                Some(PORTAL_DEST),
                host_path,
                Some(REQUEST_IFACE),
                "Close",
                &(),
            )
            .await
        {
            debug!("Host portal Request.Close failed for {host_path}: {err}");
        }
    }

    struct RequestIface {
        host_conn: Option<Connection>,
        host_path: String,
        local_path: String,
        cancel: Arc<tokio::sync::Notify>,
    }

    #[zbus::interface(name = "org.freedesktop.portal.Request")]
    impl RequestIface {
        async fn close(&self, #[zbus(connection)] conn: &Connection) -> fdo::Result<()> {
            if let Some(host_conn) = &self.host_conn {
                close_host_request(host_conn, self.host_path.as_str()).await;
            }

            self.cancel.notify_one();
            let conn = conn.clone();
            let local_path = self.local_path.clone();
            tokio::spawn(async move {
                let _ = conn
                    .object_server()
                    .remove::<RequestIface, _>(local_path.as_str())
                    .await;
            });
            Ok(())
        }

        #[zbus(signal)]
        async fn response(
            emitter: &SignalEmitter<'_>,
            response: u32,
            results: HashMap<String, OwnedValue>,
        ) -> zbus::Result<()>;
    }

    enum ForwardOutcome {
        Cancelled,
        ClientDisconnected,
        TimedOut,
        StreamEnded,
        Delivered(zbus::Message),
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward_response(
        conn: Connection,
        host_conn: Connection,
        local_path: String,
        host_path: String,
        sender: String,
        mut host_signals: SignalStream<'static>,
        cancel: Arc<tokio::sync::Notify>,
        request_ttl: std::time::Duration,
    ) {
        let mut owner_changes = match zbus::fdo::DBusProxy::new(&conn).await {
            Ok(dbus) => dbus
                .receive_name_owner_changed_with_args(&[(0, sender.as_str())])
                .await
                .ok(),
            Err(_) => None,
        };
        let owner_gone = async {
            let Some(stream) = owner_changes.as_mut() else {
                std::future::pending::<()>().await;
                return;
            };
            while let Some(signal) = stream.next().await {
                let Ok(args) = signal.args() else {
                    continue;
                };
                if args.name().as_str() == sender
                    && Option::<zbus::names::UniqueName<'_>>::from(args.new_owner().clone())
                        .is_none()
                {
                    return;
                }
            }
        };

        let outcome = tokio::select! {
            _ = cancel.notified() => ForwardOutcome::Cancelled,
            _ = owner_gone => {
                debug!("Portal request client {sender} disconnected; closing host request");
                ForwardOutcome::ClientDisconnected
            }
            result = tokio::time::timeout(request_ttl, host_signals.next()) => {
                match result {
                    Ok(Some(msg)) => ForwardOutcome::Delivered(msg),
                    Ok(None) => ForwardOutcome::StreamEnded,
                    Err(_) => {
                        debug!("Timed out waiting for host portal response; closing host request");
                        ForwardOutcome::TimedOut
                    }
                }
            }
        };

        match outcome {
            ForwardOutcome::Delivered(msg) => {
                let (response, results): (u32, HashMap<String, OwnedValue>) =
                    match msg.body().deserialize() {
                        Ok(body) => body,
                        Err(err) => {
                            warn!("Failed to decode host portal response: {err}");
                            (2, HashMap::new())
                        }
                    };

                if let Ok(emitter) = SignalEmitter::new(&conn, local_path.as_str())
                    && let Err(err) = RequestIface::response(&emitter, response, results).await
                {
                    warn!("Failed to relay portal response: {err}");
                }
            }
            ForwardOutcome::ClientDisconnected => {
                close_host_request(&host_conn, &host_path).await;
            }
            ForwardOutcome::TimedOut | ForwardOutcome::StreamEnded => {
                close_host_request(&host_conn, &host_path).await;
                if let Ok(emitter) = SignalEmitter::new(&conn, local_path.as_str()) {
                    let _ = RequestIface::response(&emitter, 2, HashMap::new()).await;
                }
            }
            ForwardOutcome::Cancelled => {
                // `RequestIface::close` already forwarded `Close` to the host.
            }
        }

        let _ = conn
            .object_server()
            .remove::<RequestIface, _>(local_path.as_str())
            .await;
    }

    struct SanitizedOptions {
        handle_token: String,
        ask: Option<bool>,
    }

    fn sanitize_options(options: &HashMap<String, OwnedValue>) -> Result<SanitizedOptions, String> {
        let mut handle_token = None;
        if let Some(value) = options.get("handle_token") {
            let token: String = value
                .try_clone()
                .map_err(|err| format!("Invalid handle_token: {err}"))?
                .try_into()
                .map_err(|err| format!("Invalid handle_token: {err}"))?;
            handle_token = Some(if is_valid_token(&token) {
                token
            } else {
                random_token()
            });
        }

        let ask = if let Some(value) = options.get("ask") {
            let ask: bool = value
                .try_clone()
                .map_err(|err| format!("Invalid ask option: {err}"))?
                .try_into()
                .map_err(|err| format!("Invalid ask option: {err}"))?;
            Some(ask)
        } else {
            None
        };

        Ok(SanitizedOptions {
            handle_token: handle_token.unwrap_or_else(random_token),
            ask,
        })
    }

    fn is_valid_token(token: &str) -> bool {
        !token.is_empty()
            && token.len() <= MAX_TOKEN_LEN
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    }

    fn random_token() -> String {
        format!("lbx_{:x}_{:x}", std::process::id(), rand::random::<u64>())
    }

    fn request_path(sender: &str, token: &str) -> String {
        let sender = sender.trim_start_matches(':').replace('.', "_");
        format!("{PORTAL_PATH}/request/{sender}/{token}")
    }

    fn is_allowed_scheme(scheme: &str) -> bool {
        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
    }

    fn validate_uri(uri: &str) -> Result<String, String> {
        if uri.is_empty() {
            return Err("URI must not be empty".into());
        }
        if uri.len() > MAX_URI_LEN {
            return Err("URI is too long".into());
        }
        if uri.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("URI must not contain whitespace or control characters".into());
        }

        let (scheme, rest) = uri
            .split_once(':')
            .ok_or_else(|| "URI is missing a scheme".to_string())?;
        if !is_allowed_scheme(scheme) {
            return Err(format!(
                "URI scheme '{scheme}' is not allowed; only http and https are supported"
            ));
        }
        if !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Err("URI has an invalid scheme".into());
        }

        let rest = rest
            .strip_prefix("//")
            .ok_or_else(|| "http(s) URI must include an authority/host".to_string())?;
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if authority.is_empty() {
            return Err("URI host must not be empty".into());
        }
        let host_port = authority.rsplit('@').next().unwrap_or(authority);
        if let Some(bracketed) = host_port.strip_prefix('[') {
            let Some(end) = bracketed.find(']') else {
                return Err("URI has an invalid IPv6 host".into());
            };
            if end == 0 {
                return Err("URI host must not be empty".into());
            }
        } else {
            let host = host_port.split(':').next().unwrap_or("");
            if host.is_empty() {
                return Err("URI host must not be empty".into());
            }
        }

        Ok(uri.to_owned())
    }

    fn map_host_error(err: zbus::Error) -> fdo::Error {
        match err {
            zbus::Error::MethodError(name, description, _) => fdo::Error::Failed(format!(
                "{name}: {}",
                description.unwrap_or_else(|| "portal request failed".into())
            )),
            other => fdo::Error::Failed(format!("Host portal unavailable: {other}")),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn string_value(s: &str) -> OwnedValue {
            OwnedValue::from(Str::from(s))
        }

        #[test]
        fn uri_validation_accepts_http_and_https_and_rejects_other_schemes() {
            assert_eq!(
                validate_uri("https://example.com/path?q=1").unwrap(),
                "https://example.com/path?q=1"
            );
            assert_eq!(
                validate_uri("HTTP://example.com").unwrap(),
                "HTTP://example.com"
            );
            assert_eq!(
                validate_uri("http://[::1]:8080/").unwrap(),
                "http://[::1]:8080/"
            );

            for bad in [
                "",
                "example.com",
                "file:///etc/passwd",
                "mailto:user@example.com",
                "javascript:alert(1)",
                "https://",
                "https:///path",
                "https://exa mple.com",
                "https://example.com/\nnext",
                "ftp://example.com",
            ] {
                assert!(validate_uri(bad).is_err(), "should reject {bad:?}");
            }
            let too_long = format!("https://example.com/{}", "a".repeat(MAX_URI_LEN));
            assert!(validate_uri(&too_long).is_err());
        }

        #[test]
        fn option_sanitizer_whitelists_handle_token_and_ask() {
            let mut options = HashMap::new();
            options.insert("handle_token".into(), string_value("token_1"));
            options.insert("ask".into(), OwnedValue::from(true));
            options.insert("activation_token".into(), string_value("host-token"));
            let sanitized = sanitize_options(&options).unwrap();
            assert_eq!(sanitized.handle_token, "token_1");
            assert_eq!(sanitized.ask, Some(true));

            let mut invalid = HashMap::new();
            invalid.insert("handle_token".into(), string_value("bad-token/../x"));
            let sanitized = sanitize_options(&invalid).unwrap();
            assert!(is_valid_token(&sanitized.handle_token));
            assert_ne!(sanitized.handle_token, "bad-token/../x");
            assert_eq!(sanitized.ask, None);

            let mut wrong_type = HashMap::new();
            wrong_type.insert("ask".into(), string_value("yes"));
            assert!(sanitize_options(&wrong_type).is_err());
        }

        #[test]
        fn request_path_follows_portal_naming_convention() {
            assert_eq!(
                request_path(":1.42", "abc"),
                "/org/freedesktop/portal/desktop/request/1_42/abc"
            );
            assert!(is_valid_token(&random_token()));
            assert!(!is_valid_token(""));
            assert!(!is_valid_token("a-b"));
            assert!(!is_valid_token(&"a".repeat(MAX_TOKEN_LEN + 1)));
        }

        #[test]
        fn scheme_supported_only_reports_http_and_https() {
            assert!(is_allowed_scheme("http"));
            assert!(is_allowed_scheme("HTTPS"));
            assert!(!is_allowed_scheme("file"));
            assert!(!is_allowed_scheme("mailto"));
        }

        #[test]
        fn generated_bus_config_escapes_path_and_restricts_policy() {
            let config = private_bus_config(Path::new("/tmp/a&b<bus"));
            assert!(config.contains("unix:path=/tmp/a&amp;b&lt;bus"));
            assert!(config.contains("eavesdrop=\"false\""));
            assert!(config.contains("max_message_size"));
        }

        type RecordedOpenUriCall = (String, String, HashMap<String, OwnedValue>);

        #[derive(Clone)]
        struct StubPortal {
            calls: Arc<std::sync::Mutex<Vec<RecordedOpenUriCall>>>,
            closed: Arc<std::sync::Mutex<Vec<String>>>,
            auto_respond: bool,
        }

        #[zbus::interface(name = "org.freedesktop.portal.OpenURI")]
        impl StubPortal {
            #[zbus(property)]
            fn version(&self) -> u32 {
                5
            }

            #[zbus(name = "OpenURI")]
            async fn open_uri(
                &self,
                parent_window: &str,
                uri: &str,
                options: HashMap<String, OwnedValue>,
                #[zbus(header)] header: Header<'_>,
                #[zbus(connection)] conn: &Connection,
                #[zbus(object_server)] server: &ObjectServer,
            ) -> fdo::Result<OwnedObjectPath> {
                self.calls.lock().unwrap().push((
                    parent_window.to_owned(),
                    uri.to_owned(),
                    options.clone(),
                ));
                let sender = header.sender().unwrap();
                let token: String =
                    String::try_from(options.get("handle_token").unwrap().try_clone().unwrap())
                        .unwrap();
                let path = request_path(sender.as_str(), &token);
                assert!(
                    server
                        .at(
                            path.as_str(),
                            StubRequest {
                                path: path.clone(),
                                closed: self.closed.clone(),
                            },
                        )
                        .await
                        .map_err(|err| fdo::Error::Failed(err.to_string()))?
                );
                let obj_path = OwnedObjectPath::try_from(path.clone()).unwrap();
                if self.auto_respond {
                    let conn = conn.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                        if let Ok(emitter) = SignalEmitter::new(&conn, path.as_str()) {
                            let _ = StubRequest::response(&emitter, 0, HashMap::new()).await;
                        }
                        let _ = conn
                            .object_server()
                            .remove::<StubRequest, _>(path.as_str())
                            .await;
                    });
                }
                Ok(obj_path)
            }
        }

        struct StubRequest {
            path: String,
            closed: Arc<std::sync::Mutex<Vec<String>>>,
        }

        #[zbus::interface(name = "org.freedesktop.portal.Request")]
        impl StubRequest {
            async fn close(&self, #[zbus(connection)] conn: &Connection) -> fdo::Result<()> {
                self.closed.lock().unwrap().push(self.path.clone());
                let conn = conn.clone();
                let path = self.path.clone();
                tokio::spawn(async move {
                    let _ = conn
                        .object_server()
                        .remove::<StubRequest, _>(path.as_str())
                        .await;
                });
                Ok(())
            }

            #[zbus(signal)]
            async fn response(
                emitter: &SignalEmitter<'_>,
                response: u32,
                results: HashMap<String, OwnedValue>,
            ) -> zbus::Result<()>;
        }

        async fn spawn_bus(sock_path: &Path) -> Child {
            let config_path = sock_path.with_extension("conf");
            std::fs::write(&config_path, private_bus_config(sock_path)).unwrap();
            Command::new("dbus-daemon")
                .args(["--nofork", "--nopidfile", "--config-file"])
                .arg(&config_path)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .expect("dbus-daemon should spawn")
        }

        async fn connect_service(address: &str, iface: StubPortal) -> Connection {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                match zbus::connection::Builder::address(address)
                    .unwrap()
                    .name(PORTAL_DEST)
                    .unwrap()
                    .serve_at(PORTAL_PATH, iface.clone())
                    .unwrap()
                    .build()
                    .await
                {
                    Ok(conn) => return conn,
                    Err(err) => {
                        if tokio::time::Instant::now() >= deadline {
                            panic!("timed out connecting to stub host bus: {err}");
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                }
            }
        }

        #[test]
        fn proxy_relays_open_uri_and_filters_options_and_schemes() {
            use crate::env::test_env::EnvGuard;
            use crate::utils::block_on;

            let dir = std::env::temp_dir()
                .join(format!("litterbox-dbus-proxy-test-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let host_sock = dir.join("host-bus.sock");
            let host_address = format!("unix:path={}", host_sock.display());
            let _env_guard = EnvGuard::set(&[
                ("XDG_RUNTIME_DIR", Some(dir.to_str().unwrap())),
                ("DBUS_SESSION_BUS_ADDRESS", Some(host_address.as_str())),
            ]);

            block_on(async {
                let mut host_bus = spawn_bus(&host_sock).await;
                let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
                let closed = Arc::new(std::sync::Mutex::new(Vec::new()));
                let _stub_conn = connect_service(
                    &host_address,
                    StubPortal {
                        calls: calls.clone(),
                        closed: closed.clone(),
                        auto_respond: true,
                    },
                )
                .await;

                let proxy = DbusProxy::start("dev").await.expect("proxy should start");
                let private_sock = files::dbus_sock_path("dev").unwrap();
                let private_address = format!("unix:path={}", private_sock.display());
                let client = zbus::connection::Builder::address(private_address.as_str())
                    .unwrap()
                    .build()
                    .await
                    .expect("client should connect to private bus");

                let portal = Proxy::new(&client, PORTAL_DEST, PORTAL_PATH, OPENURI_IFACE)
                    .await
                    .unwrap();

                let supported: bool = portal
                    .call(
                        "SchemeSupported",
                        &("HTTPS", HashMap::<String, OwnedValue>::new()),
                    )
                    .await
                    .unwrap();
                assert!(supported);
                let unsupported: bool = portal
                    .call(
                        "SchemeSupported",
                        &("file", HashMap::<String, OwnedValue>::new()),
                    )
                    .await
                    .unwrap();
                assert!(!unsupported);

                let unique = client.unique_name().unwrap().as_str().to_owned();
                let local_path = request_path(&unique, "client_token");
                let request_proxy =
                    Proxy::new(&client, PORTAL_DEST, local_path.as_str(), REQUEST_IFACE)
                        .await
                        .unwrap();
                let mut responses = request_proxy.receive_signal("Response").await.unwrap();

                let mut options: HashMap<String, OwnedValue> = HashMap::new();
                options.insert("handle_token".into(), string_value("client_token"));
                options.insert("ask".into(), OwnedValue::from(true));
                options.insert("activation_token".into(), string_value("host-only-token"));

                let handle: OwnedObjectPath = portal
                    .call(
                        "OpenURI",
                        &("wayland:123", "https://example.com/a?b=1", options),
                    )
                    .await
                    .unwrap();
                assert_eq!(handle.as_str(), local_path);

                let msg = tokio::time::timeout(std::time::Duration::from_secs(2), responses.next())
                    .await
                    .unwrap()
                    .unwrap();
                let (response, _results): (u32, HashMap<String, OwnedValue>) =
                    msg.body().deserialize().unwrap();
                assert_eq!(response, 0);

                {
                    let seen = calls.lock().unwrap();
                    assert_eq!(seen.len(), 1);
                    assert_eq!(seen[0].0, "");
                    assert_eq!(seen[0].1, "https://example.com/a?b=1");
                    assert!(seen[0].2.contains_key("handle_token"));
                    assert!(seen[0].2.contains_key("ask"));
                    assert!(!seen[0].2.contains_key("activation_token"));
                    let ask: bool = seen[0].2["ask"].try_clone().unwrap().try_into().unwrap();
                    assert!(ask);
                }

                let rejected: zbus::Result<OwnedObjectPath> = portal
                    .call(
                        "OpenURI",
                        &(
                            "",
                            "file:///etc/passwd",
                            HashMap::<String, OwnedValue>::new(),
                        ),
                    )
                    .await;
                assert!(rejected.is_err());

                proxy.shutdown().await;
                assert!(
                    !private_sock.exists(),
                    "proxy socket should be removed on shutdown"
                );
                let _ = host_bus.kill().await;
                let _ = host_bus.wait().await;
            });

            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn proxy_closes_host_request_on_duplicate_token_and_client_disconnect() {
            use crate::env::test_env::EnvGuard;
            use crate::utils::block_on;

            let dir = std::env::temp_dir().join(format!(
                "litterbox-dbus-proxy-close-test-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let host_sock = dir.join("host-bus.sock");
            let host_address = format!("unix:path={}", host_sock.display());
            let _env_guard = EnvGuard::set(&[
                ("XDG_RUNTIME_DIR", Some(dir.to_str().unwrap())),
                ("DBUS_SESSION_BUS_ADDRESS", Some(host_address.as_str())),
            ]);

            block_on(async {
                let mut host_bus = spawn_bus(&host_sock).await;
                let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
                let closed = Arc::new(std::sync::Mutex::new(Vec::new()));
                let _stub_conn = connect_service(
                    &host_address,
                    StubPortal {
                        calls: calls.clone(),
                        closed: closed.clone(),
                        auto_respond: false,
                    },
                )
                .await;

                let proxy = DbusProxy::start("dev").await.expect("proxy should start");
                let private_sock = files::dbus_sock_path("dev").unwrap();
                let private_address = format!("unix:path={}", private_sock.display());
                let client = zbus::connection::Builder::address(private_address.as_str())
                    .unwrap()
                    .build()
                    .await
                    .expect("client should connect to private bus");

                let portal = Proxy::new(&client, PORTAL_DEST, PORTAL_PATH, OPENURI_IFACE)
                    .await
                    .unwrap();

                let mut options: HashMap<String, OwnedValue> = HashMap::new();
                options.insert("handle_token".into(), string_value("dup_tok"));
                let _handle: OwnedObjectPath = portal
                    .call("OpenURI", &("", "https://example.com/1", options.clone()))
                    .await
                    .unwrap();

                // Second call reusing the same active handle_token fails local
                // registration and must close the newly opened host request.
                let dup: zbus::Result<OwnedObjectPath> = portal
                    .call("OpenURI", &("", "https://example.com/2", options))
                    .await;
                assert!(dup.is_err());

                // Wait briefly for the duplicate close to arrive.
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
                while closed.lock().unwrap().is_empty() && tokio::time::Instant::now() < deadline {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                assert_eq!(
                    closed.lock().unwrap().len(),
                    1,
                    "duplicate local registration failure must close host request"
                );

                // Disconnecting the client must close the first pending host request too.
                drop(portal);
                drop(client);
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
                while closed.lock().unwrap().len() < 2 && tokio::time::Instant::now() < deadline {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                assert_eq!(
                    closed.lock().unwrap().len(),
                    2,
                    "client disconnect must close abandoned host request"
                );

                proxy.shutdown().await;
                let _ = host_bus.kill().await;
                let _ = host_bus.wait().await;
            });

            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(feature = "dbus-url-opening")]
pub use imp::DbusProxy;
#[cfg(not(feature = "dbus-url-opening"))]
pub use imp::DbusProxy;
