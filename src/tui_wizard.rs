use crate::audit::{AuditEvent, AuditLog, request_digest};
use crate::broker::{BrokerClient, RpcPayload, RpcRequest};
use crate::config::{
    AppPaths, ApprovalMode, AuthMode, Host, Platform, RawMode, ShellKind, TransportKind,
};
use crate::error::{AppError, Result};
use crate::text_input::{TextInput, display_width};
use crate::transport::openssh::OpensshTransport;
use crate::transport::{ExecutionRequest, Transport as _, check_agent_available};
use crate::tui_theme::Theme;
use chrono::Utc;
use crossterm::cursor::Show;
use crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout, Rect};
#[cfg(test)]
use ratatui::style::Color;
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use std::cell::{Cell, RefCell};
use std::io::{Stdout, stdout};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectionMode {
    OpenSshAlias,
    DirectSsh,
    Telnet,
}

impl ConnectionMode {
    fn next(self, direction: i32) -> Self {
        match (self, direction) {
            (Self::OpenSshAlias, 1) | (Self::Telnet, -1) => Self::DirectSsh,
            (Self::DirectSsh, 1) | (Self::OpenSshAlias, -1) => Self::Telnet,
            (Self::Telnet, 1) | (Self::DirectSsh, -1) => Self::OpenSshAlias,
            _ => self,
        }
    }

    fn transport(self) -> TransportKind {
        match self {
            Self::OpenSshAlias | Self::DirectSsh => TransportKind::Ssh,
            Self::Telnet => TransportKind::Telnet,
        }
    }

    fn label(self, language: crate::config::UiLanguage) -> &'static str {
        match self {
            Self::OpenSshAlias => language.text("OpenSSH Host alias", "OpenSSH 主机别名"),
            Self::DirectSsh => language.text("Direct hostname / IP", "直接主机名 / IP"),
            Self::Telnet => language.text("Telnet (INSECURE)", "Telnet（不安全）"),
        }
    }
}

const ACTION_FETCH_HOST_KEY: usize = 15;
const ACTION_TRUST_HOST_KEY: usize = 16;
const ACTION_TEST_OR_SAVE_TEST: usize = 17;
const ACTION_SAVE: usize = 18;
const ACTION_SAVE_EXIT: usize = 19;
const ACTION_EXIT: usize = 20;
const LAST_FOCUS: usize = ACTION_EXIT;

#[derive(Debug, Clone)]
struct Draft {
    host_key_connection_changed: bool,
    alias: TextInput,
    mode: ConnectionMode,
    address: TextInput,
    username: TextInput,
    port: TextInput,
    number: TextInput,
    auth: AuthMode,
    ssh_password: Option<TextInput>,
    private_key_path: TextInput,
    environment: TextInput,
    tags: Vec<String>,
    platform: Platform,
    raw_mode: RawMode,
    approval: ApprovalMode,
    configure_sudo: bool,
    insecure_acknowledged: bool,
    editing: bool,
    original_auth: Option<AuthMode>,
    original_credential: Option<String>,
    original_sudo_credential: Option<String>,
    replace_credentials: bool,
    rotation_id: uuid::Uuid,
}

impl Draft {
    fn new(
        alias: Option<String>,
        initial: Option<Host>,
        config: &crate::config::Config,
        editing: bool,
    ) -> Result<Self> {
        fn input(value: String, max_chars: usize) -> Result<TextInput> {
            TextInput::with_value(&value, max_chars).map_err(|error| {
                AppError::invalid_argument(format!("invalid initial host form value: {error}"))
            })
        }
        let next_number = config
            .hosts
            .values()
            .filter_map(|host| host.number)
            .max()
            .unwrap_or(0)
            .saturating_add(1)
            .max(1);
        let initial = initial.unwrap_or_default();
        let tags = initial.tags.clone();
        let original_auth = editing.then_some(initial.auth);
        let original_credential = editing.then(|| initial.credential.clone()).flatten();
        let original_sudo_credential = editing.then(|| initial.sudo_credential.clone()).flatten();
        let mode = match initial.transport {
            TransportKind::Ssh if initial.ssh_alias.is_some() => ConnectionMode::OpenSshAlias,
            TransportKind::Ssh => ConnectionMode::DirectSsh,
            TransportKind::Telnet => ConnectionMode::Telnet,
        };
        Ok(Self {
            host_key_connection_changed: false,
            alias: input(alias.unwrap_or_else(|| "prod-01".into()), 256)?,
            mode,
            address: input(
                initial.ssh_alias.or(initial.hostname).unwrap_or_default(),
                256,
            )?,
            username: input(initial.username.unwrap_or_default(), 256)?,
            port: input(initial.port.to_string(), 5)?,
            number: input(initial.number.unwrap_or(next_number).to_string(), 10)?,
            auth: initial.auth,
            ssh_password: None,
            private_key_path: TextInput::new(512),
            environment: input(
                if initial.environment.is_empty() {
                    "development".into()
                } else {
                    initial.environment
                },
                256,
            )?,
            tags,
            platform: initial.platform,
            raw_mode: initial.raw_mode,
            approval: initial.approval,
            configure_sudo: !editing && initial.sudo_credential.is_some(),
            insecure_acknowledged: initial.insecure_acknowledged,
            editing,
            original_auth,
            original_credential,
            original_sudo_credential,
            replace_credentials: false,
            rotation_id: uuid::Uuid::new_v4(),
        })
    }

    fn reuse_credentials(&self) -> bool {
        self.editing && self.original_auth == Some(self.auth) && !self.replace_credentials
    }

    fn observe_host_key_endpoint_edit(&mut self, index: usize, changed: bool) {
        if changed && matches!(index, 1 | 2 | 4) {
            self.host_key_connection_changed = true;
        }
    }

    fn private_key_path(&self) -> String {
        let value = self.private_key_path.value().trim();
        if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            return value[1..value.len() - 1].to_string();
        }
        value.to_string()
    }

    fn host(&self) -> Result<(String, Host)> {
        let alias = self.alias.value().trim();
        if alias.is_empty() {
            return Err(AppError::invalid_argument("alias is required"));
        }
        if self.address.value().trim().is_empty() {
            return Err(AppError::invalid_argument(
                "an OpenSSH alias or hostname is required before testing or saving",
            ));
        }
        match self.auth {
            AuthMode::VaultPassword => {
                if !self.reuse_credentials()
                    && self
                        .ssh_password
                        .as_ref()
                        .is_none_or(|value| value.is_empty())
                {
                    return Err(AppError::invalid_argument(
                        "selecting Vault SSH password requires a non-empty password entered through the hidden field",
                    ));
                }
            }
            AuthMode::VaultKey => {
                if !self.reuse_credentials() && self.private_key_path.value().trim().is_empty() {
                    return Err(AppError::invalid_argument(
                        "selecting Vault private key requires a private key file path (not the .pub file)",
                    ));
                }
            }
            AuthMode::OpensshConfig | AuthMode::ExternalAgent => {
                if self.ssh_password.is_some() || !self.private_key_path.value().trim().is_empty() {
                    return Err(AppError::invalid_argument(
                        "choose Vault SSH password or Vault private key before importing credentials; no secret was saved",
                    ));
                }
            }
        }
        if self.mode == ConnectionMode::Telnet
            && (self.ssh_password.is_some() || !self.private_key_path.value().trim().is_empty())
        {
            return Err(AppError::invalid_argument(
                "SSH password/private-key import is available only for SSH hosts, not Telnet",
            ));
        }
        let port =
            self.port.value().parse::<u16>().map_err(|_| {
                AppError::invalid_argument("port must be an integer from 1 to 65535")
            })?;
        let number =
            self.number.value().parse::<u32>().map_err(|_| {
                AppError::invalid_argument("host number must be a positive integer")
            })?;
        let (ssh_alias, hostname, shell) = match self.mode {
            ConnectionMode::OpenSshAlias => (
                Some(self.address.value().trim().to_string()),
                None,
                self.shell(),
            ),
            ConnectionMode::DirectSsh | ConnectionMode::Telnet => (
                None,
                Some(self.address.value().trim().to_string()),
                self.shell(),
            ),
        };
        let host = Host {
            number: Some(number),
            transport: self.mode.transport(),
            ssh_alias,
            hostname,
            port,
            username: (!self.username.value().trim().is_empty())
                .then(|| self.username.value().trim().to_string()),
            platform: self.platform,
            shell,
            auth: self.auth,
            environment: self.environment.value().trim().to_string(),
            tags: self.tags.clone(),
            raw_mode: self.raw_mode,
            approval: self.approval,
            insecure_acknowledged: self.insecure_acknowledged,
            sudo_credential: if self.configure_sudo {
                Some(crate::credential::sudo_credential_name(alias))
            } else {
                self.original_sudo_credential.clone()
            },
            credential: match self.auth {
                AuthMode::VaultPassword | AuthMode::VaultKey if !self.editing => {
                    Some(alias.to_string())
                }
                AuthMode::VaultPassword | AuthMode::VaultKey if self.reuse_credentials() => self
                    .original_credential
                    .clone()
                    .or_else(|| Some(alias.to_string())),
                AuthMode::VaultPassword | AuthMode::VaultKey => {
                    Some(format!("{alias}:rotation:{}", self.rotation_id.simple()))
                }
                AuthMode::OpensshConfig | AuthMode::ExternalAgent => None,
            },
            prompt: None,
        };
        host.validate(alias)?;
        if host.transport == TransportKind::Telnet && !host.insecure_acknowledged {
            return Err(AppError::invalid_argument(
                "Telnet sends credentials and commands without encryption. Enable 'Acknowledge insecure Telnet' only if you accept that risk",
            ));
        }
        Ok((alias.to_string(), host))
    }

    fn shell(&self) -> ShellKind {
        match self.platform {
            Platform::Windows => ShellKind::Powershell,
            Platform::Other => ShellKind::Custom,
            _ => ShellKind::Posix,
        }
    }

    fn value(&self, index: usize, language: crate::config::UiLanguage) -> String {
        match index {
            0 => self.alias.value().to_string(),
            1 => self.mode.label(language).into(),
            2 => self.address.value().to_string(),
            3 => self.username.value().to_string(),
            4 => self.port.value().to_string(),
            5 => match self.auth {
                AuthMode::OpensshConfig => language
                    .text(
                        "OpenSSH config / interactive login",
                        "OpenSSH 配置 / 交互登录",
                    )
                    .into(),
                AuthMode::ExternalAgent => {
                    language.text("External SSH agent", "外部 SSH Agent").into()
                }
                AuthMode::VaultPassword => {
                    language.text("Vault SSH password", "Vault SSH 密码").into()
                }
                AuthMode::VaultKey => language
                    .text("Vault-managed private key", "Vault 管理的私钥")
                    .into(),
            },
            6 => self.number.value().to_string(),
            7 => self.environment.value().to_string(),
            8 => format!("{:?}", self.platform).to_ascii_lowercase(),
            9 => match self.raw_mode {
                RawMode::Allow => language.text("allow raw commands", "允许原始命令").into(),
                RawMode::ReadOnly => language.text("read-only profiles", "只读配置").into(),
                RawMode::Deny => language.text("deny execution", "拒绝执行").into(),
            },
            10 => match self.approval {
                ApprovalMode::Never => language.text("never", "从不").into(),
                ApprovalMode::Writes => language
                    .text("writes and unknown commands", "写入及未知命令")
                    .into(),
                ApprovalMode::Always => language.text("always", "总是").into(),
            },
            11 => yes_no(self.configure_sudo, language),
            12 => yes_no(self.insecure_acknowledged, language),
            13 => {
                if self.reuse_credentials() {
                    language
                        .text(
                            "keep current (type to replace)",
                            "保留当前凭据（输入即更换）",
                        )
                        .into()
                } else {
                    self.ssh_password
                        .as_ref()
                        .filter(|password| !password.is_empty())
                        .map(|password| password.masked_value('*'))
                        .unwrap_or_else(|| language.text("not set", "未输入").into())
                }
            }
            14 => {
                if self.reuse_credentials() && self.auth == AuthMode::VaultKey {
                    language
                        .text(
                            "keep current key (enter a path to replace)",
                            "保留当前私钥（输入路径即更换）",
                        )
                        .into()
                } else {
                    self.private_key_path.value().to_string()
                }
            }
            _ => String::new(),
        }
    }

    fn change(&mut self, index: usize, direction: i32) {
        match index {
            1 => self.mode = self.mode.next(direction),
            5 => {
                self.auth = match self.auth {
                    AuthMode::OpensshConfig => AuthMode::ExternalAgent,
                    AuthMode::ExternalAgent => AuthMode::VaultPassword,
                    AuthMode::VaultPassword => AuthMode::VaultKey,
                    AuthMode::VaultKey => AuthMode::OpensshConfig,
                };
            }
            8 => {
                self.platform = match (self.platform, direction) {
                    (Platform::Linux, 1) | (Platform::Windows, -1) => Platform::Macos,
                    (Platform::Macos, 1) | (Platform::Linux, -1) => Platform::Windows,
                    (Platform::Windows, 1) | (Platform::Macos, -1) => Platform::Linux,
                    _ => Platform::Linux,
                }
            }
            9 => {
                self.raw_mode = match (self.raw_mode, direction) {
                    (RawMode::Allow, 1) | (RawMode::Deny, -1) => RawMode::ReadOnly,
                    (RawMode::ReadOnly, 1) | (RawMode::Allow, -1) => RawMode::Deny,
                    (RawMode::Deny, 1) | (RawMode::ReadOnly, -1) => RawMode::Allow,
                    _ => RawMode::Allow,
                }
            }
            10 => {
                self.approval = match (self.approval, direction) {
                    (ApprovalMode::Never, 1) | (ApprovalMode::Always, -1) => ApprovalMode::Writes,
                    (ApprovalMode::Writes, 1) | (ApprovalMode::Never, -1) => ApprovalMode::Always,
                    (ApprovalMode::Always, 1) | (ApprovalMode::Writes, -1) => ApprovalMode::Never,
                    _ => ApprovalMode::Never,
                }
            }
            11 => self.configure_sudo = !self.configure_sudo,
            12 => self.insecure_acknowledged = !self.insecure_acknowledged,
            _ => {}
        }
        self.observe_host_key_endpoint_edit(index, true);
    }

    fn input(&self, index: usize) -> Option<&TextInput> {
        if self.editing && index == 0 {
            return None;
        }
        match index {
            0 => Some(&self.alias),
            2 => Some(&self.address),
            3 => Some(&self.username),
            4 => Some(&self.port),
            6 => Some(&self.number),
            7 => Some(&self.environment),
            13 => self.ssh_password.as_ref(),
            14 => Some(&self.private_key_path),
            _ => None,
        }
    }

    fn input_mut(&mut self, index: usize) -> Option<&mut TextInput> {
        if self.editing && index == 0 {
            return None;
        }
        match index {
            0 => Some(&mut self.alias),
            2 => Some(&mut self.address),
            3 => Some(&mut self.username),
            4 => Some(&mut self.port),
            6 => Some(&mut self.number),
            7 => Some(&mut self.environment),
            13 => self.ssh_password.as_mut(),
            14 => Some(&mut self.private_key_path),
            _ => None,
        }
    }

    fn type_character(&mut self, index: usize, character: char) {
        if matches!(index, 4 | 6) && !character.is_ascii_digit() {
            return;
        }
        if index == 13 && self.ssh_password.is_none() {
            self.ssh_password = Some(TextInput::new(4096));
        }
        let changed = if let Some(input) = self.input_mut(index) {
            input.insert_char(character).is_ok()
        } else {
            false
        };
        if changed && self.editing && matches!(index, 13 | 14) {
            self.replace_credentials = true;
        }
        self.observe_host_key_endpoint_edit(index, changed);
    }

    fn paste(&mut self, index: usize, text: &str) {
        if matches!(index, 4 | 6) && !text.chars().all(|character| character.is_ascii_digit()) {
            return;
        }
        if index == 13 && self.ssh_password.is_none() {
            self.ssh_password = Some(TextInput::new(4096));
        }
        let changed = if let Some(input) = self.input_mut(index) {
            input.paste(text).is_ok()
        } else {
            false
        };
        if changed && self.editing && matches!(index, 13 | 14) {
            self.replace_credentials = true;
        }
        self.observe_host_key_endpoint_edit(index, changed);
    }

    fn move_left(&mut self, index: usize) {
        if let Some(input) = self.input_mut(index) {
            input.move_left();
        }
    }

    fn move_right(&mut self, index: usize) {
        if let Some(input) = self.input_mut(index) {
            input.move_right();
        }
    }

    fn move_home(&mut self, index: usize) {
        if let Some(input) = self.input_mut(index) {
            input.move_home();
        }
    }

    fn move_end(&mut self, index: usize) {
        if let Some(input) = self.input_mut(index) {
            input.move_end();
        }
    }

    fn backspace(&mut self, index: usize) {
        let changed = if let Some(input) = self.input_mut(index) {
            input.backspace()
        } else {
            false
        };
        self.observe_host_key_endpoint_edit(index, changed);
    }

    fn delete(&mut self, index: usize) {
        let changed = if let Some(input) = self.input_mut(index) {
            input.delete()
        } else {
            false
        };
        self.observe_host_key_endpoint_edit(index, changed);
    }

    fn delete_word_before(&mut self, index: usize) {
        if let Some(input) = self.input_mut(index) {
            input.delete_word_before();
        }
        self.observe_host_key_endpoint_edit(index, true);
    }

    fn delete_to_start(&mut self, index: usize) {
        if let Some(input) = self.input_mut(index) {
            input.delete_to_start();
        }
        self.observe_host_key_endpoint_edit(index, true);
    }

    fn clear(&mut self, index: usize) {
        let changed = self
            .input(index)
            .is_some_and(|input| !input.value().is_empty());
        if self.editing && matches!(index, 13 | 14) {
            self.replace_credentials = true;
        }
        if let Some(input) = self.input_mut(index) {
            input.clear();
        }
        self.observe_host_key_endpoint_edit(index, changed);
    }
}

fn yes_no(value: bool, language: crate::config::UiLanguage) -> String {
    language
        .text(
            if value { "yes" } else { "no" },
            if value { "是" } else { "否" },
        )
        .into()
}

#[derive(Debug)]
pub struct WizardResult {
    pub saved_alias: Option<String>,
    pub message: String,
}

struct Wizard {
    draft: Draft,
    focused: usize,
    paths: AppPaths,
    message: String,
    failed: bool,
    tested: bool,
    no_color: bool,
    language: crate::config::UiLanguage,
    result: Option<WizardResult>,
    exit_prompt: bool,
    host_keys: Vec<crate::hostkey::FetchedHostKey>,
    host_key_trusted: bool,
    host_key_confirm_pending: bool,
    host_key_job: Option<HostKeyJob>,
    action_job: Option<ActionJob>,
    pending_sudo: Option<(ActionJobKind, String, Host)>,
    retry_attempts: u32,
    client: BrokerClient,
    original: Option<Host>,
    mouse_hits: RefCell<Vec<WizardHit>>,
    drawn_area: Cell<Rect>,
    form_area: Cell<Rect>,
    form_offset: Cell<usize>,
    trust_confirmation_visible: Cell<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WizardMouseAction {
    Focus(usize),
    Input { index: usize, width: usize },
    Cycle(usize),
    Activate(usize),
    ExitSave,
    ExitDiscard,
    Cancel,
    ConfirmTrust,
}

#[derive(Clone, Copy, Debug)]
struct WizardHit {
    area: Rect,
    action: WizardMouseAction,
}

impl Wizard {
    #[cfg(test)]
    fn new(
        paths: &AppPaths,
        alias: Option<String>,
        initial: Option<Host>,
        no_color: bool,
    ) -> Result<Self> {
        Self::with_original(paths, alias, initial, None, no_color)
    }

    fn with_original(
        paths: &AppPaths,
        alias: Option<String>,
        initial: Option<Host>,
        original: Option<Host>,
        no_color: bool,
    ) -> Result<Self> {
        let config = crate::config::Config::load(&paths.config)?;
        let language = config.settings.language;
        let editing = original.is_some();
        let draft = Draft::new(alias, initial, &config, editing)?;
        Ok(Self {
            client: BrokerClient::new(paths.clone()),
            draft,
            focused: 0,
            paths: paths.clone(),
            message: if editing {
                language.text(
                    "Edit connection fields; unchanged credentials are preserved. Enter moves to save or save-and-test.",
                    "编辑连接字段；未更换的凭据会保留。Enter 前往保存或保存并测试。",
                )
            } else {
                language.text(
                    "Complete fields. Enter moves through Connection → Policy → Review; Esc discards changes.",
                    "请填写字段。Enter 依次进入连接、策略和复核；Esc 放弃更改。",
                )
            }
            .into(),
            failed: false,
            tested: false,
            no_color,
            language,
            result: None,
            exit_prompt: false,
            host_keys: Vec::new(),
            host_key_trusted: false,
            host_key_confirm_pending: false,
            host_key_job: None,
            action_job: None,
            pending_sudo: None,
            retry_attempts: config.settings.retry_attempts.clamp(1, 10),
            original,
            mouse_hits: RefCell::new(Vec::new()),
            drawn_area: Cell::new(Rect::default()),
            form_area: Cell::new(Rect::default()),
            form_offset: Cell::new(0),
            trust_confirmation_visible: Cell::new(false),
        })
    }

    fn handle_mouse(&mut self, mouse: MouseEvent, area: Rect) -> Option<KeyEvent> {
        if self.drawn_area.get() != area || self.host_key_job.is_some() || self.action_job.is_some()
        {
            self.mouse_hits.borrow_mut().clear();
            return None;
        }
        let modal = self.exit_prompt || self.host_key_confirm_pending;
        if !modal
            && self
                .form_area
                .get()
                .contains((mouse.column, mouse.row).into())
        {
            match mouse.kind {
                MouseEventKind::ScrollDown => {
                    self.focused = (self.focused + 3).min(LAST_FOCUS);
                    return None;
                }
                MouseEventKind::ScrollUp => {
                    self.focused = self.focused.saturating_sub(3);
                    return None;
                }
                _ => {}
            }
        }
        if mouse.kind != MouseEventKind::Down(MouseButton::Left) {
            return None;
        }
        let hit = self
            .mouse_hits
            .borrow()
            .iter()
            .rev()
            .find(|hit| hit.area.contains((mouse.column, mouse.row).into()))
            .copied()?;
        let code = match hit.action {
            WizardMouseAction::Focus(index) if !modal => {
                self.focused = index;
                return None;
            }
            WizardMouseAction::Input { index, width } if !modal => {
                self.focused = index;
                if let Some(input) = self.draft.input_mut(index) {
                    let cursor = input.cursor_at_column(
                        width,
                        (index == 13).then_some('*'),
                        mouse.column.saturating_sub(hit.area.x) as usize,
                    );
                    input.set_cursor(cursor);
                }
                return None;
            }
            WizardMouseAction::Cycle(index) if !modal => {
                self.focused = index;
                self.draft.change(index, 1);
                self.refresh_host_key_confirmation();
                return None;
            }
            WizardMouseAction::Activate(index) if !modal => {
                self.focused = index;
                KeyCode::Enter
            }
            WizardMouseAction::ExitSave if self.exit_prompt => KeyCode::Char('s'),
            WizardMouseAction::ExitDiscard if self.exit_prompt => KeyCode::Enter,
            WizardMouseAction::Cancel if modal => KeyCode::Esc,
            WizardMouseAction::ConfirmTrust
                if self.host_key_confirm_pending && self.trust_confirmation_visible.get() =>
            {
                self.focused = ACTION_TRUST_HOST_KEY;
                KeyCode::Enter
            }
            _ => return None,
        };
        Some(KeyEvent::new(code, KeyModifiers::NONE))
    }

    #[cfg(test)]
    fn handle_key(&mut self, code: KeyCode) {
        self.handle_key_event(KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn refresh_host_key_confirmation(&mut self) {
        if !self.draft.host_key_connection_changed {
            return;
        }
        self.draft.host_key_connection_changed = false;
        self.host_keys.clear();
        self.host_key_trusted = false;
        self.host_key_confirm_pending = false;
        self.message = self
            .language
            .text(
                "Connection changed. Fetch and verify the host key again before trusting.",
                "连接地址、端口或类型已改变，请重新获取并核对主机密钥后再信任。",
            )
            .into();
    }

    fn handle_key_event(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('u') => self.draft.delete_to_start(self.focused),
                KeyCode::Char('w') => self.draft.delete_word_before(self.focused),
                KeyCode::Char('l') => self.draft.clear(self.focused),
                KeyCode::Left | KeyCode::Home => self.draft.move_home(self.focused),
                KeyCode::Right | KeyCode::End => self.draft.move_end(self.focused),
                _ => {}
            }
            self.refresh_host_key_confirmation();
            return;
        }
        match key.code {
            KeyCode::Esc if self.host_key_confirm_pending => {
                self.host_key_confirm_pending = false;
                self.failed = false;
                self.tested = false;
                self.message = self
                    .language
                    .text(
                        "Host key trust cancelled. Continue editing or choose another action.",
                        "已取消信任主机密钥。可继续编辑或选择其他操作。",
                    )
                    .into();
            }
            KeyCode::Esc => {
                self.exit_prompt = true;
                self.failed = false;
                self.tested = false;
                self.message = self
                    .language
                    .text(
                        "Exit: press S to save & exit, Enter to exit without saving, Esc to cancel.",
                        "退出：按 S 保存并退出，Enter 不保存退出，Esc 取消。",
                    )
                    .into();
            }
            KeyCode::Up => self.focused = self.focused.saturating_sub(1),
            KeyCode::Down => self.focused = (self.focused + 1).min(LAST_FOCUS),
            KeyCode::Left if self.draft.input(self.focused).is_some() => {
                self.draft.move_left(self.focused)
            }
            KeyCode::Right if self.draft.input(self.focused).is_some() => {
                self.draft.move_right(self.focused)
            }
            KeyCode::Left => self.draft.change(self.focused, -1),
            KeyCode::Right => self.draft.change(self.focused, 1),
            KeyCode::Home | KeyCode::PageUp => self.draft.move_home(self.focused),
            KeyCode::End | KeyCode::PageDown => self.draft.move_end(self.focused),
            KeyCode::Char(' ') if matches!(self.focused, 1 | 5 | 8 | 9 | 10 | 11 | 12) => {
                self.draft.change(self.focused, 1)
            }
            KeyCode::Backspace => self.draft.backspace(self.focused),
            KeyCode::Delete => self.draft.delete(self.focused),
            KeyCode::Char(character) => self.draft.type_character(self.focused, character),
            KeyCode::Tab => self.focused = (self.focused + 1).min(LAST_FOCUS),
            KeyCode::BackTab => self.focused = self.focused.saturating_sub(1),
            KeyCode::Enter => {
                if self.focused < 6 {
                    self.focused = 6;
                } else if self.focused < ACTION_FETCH_HOST_KEY {
                    self.focused = ACTION_FETCH_HOST_KEY;
                }
            }
            _ => {}
        }
        self.refresh_host_key_confirmation();
    }

    fn action(&mut self) -> Action {
        match self.focused {
            ACTION_FETCH_HOST_KEY => Action::FetchHostKey,
            ACTION_TRUST_HOST_KEY => Action::TrustHostKey,
            ACTION_TEST_OR_SAVE_TEST if self.original.is_some() => Action::SaveTest,
            ACTION_TEST_OR_SAVE_TEST => Action::Test,
            ACTION_SAVE => Action::Save,
            ACTION_SAVE_EXIT => Action::SaveExit,
            ACTION_EXIT => Action::Exit,
            _ => Action::None,
        }
    }
}

enum Action {
    None,
    Test,
    Save,
    SaveTest,
    SaveExit,
    Exit,
    FetchHostKey,
    TrustHostKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostKeyJobKind {
    Fetch,
    Trust,
}

enum HostKeyJobOutput {
    Keys {
        keys: Vec<crate::hostkey::FetchedHostKey>,
        host: Host,
    },
    Trusted(crate::hostkey::HostKeyTrustResult),
}

struct HostKeyJob {
    kind: HostKeyJobKind,
    alias: String,
    host: Host,
    confirmed: Vec<crate::hostkey::FetchedHostKey>,
    started: Instant,
    attempt: u32,
    retries: u32,
    retry_at: Option<Instant>,
    receiver: Option<oneshot::Receiver<Result<HostKeyJobOutput>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActionJobKind {
    Test,
    Save,
    SaveTest,
    SaveExit,
}

struct ActionJob {
    kind: ActionJobKind,
    paths: AppPaths,
    alias: String,
    host: Host,
    original: Option<Host>,
    draft: Draft,
    language: crate::config::UiLanguage,
    pending: bool,
    started: Instant,
    attempt: u32,
    retries: u32,
    retry_at: Option<Instant>,
    receiver: Option<oneshot::Receiver<Result<ActionJobOutput>>>,
}

enum ActionJobOutput {
    Tested((String, bool)),
    Saved,
}

fn action_retryable(error: &AppError) -> bool {
    matches!(
        error.code,
        crate::error::ErrorCode::ConnectionFailed | crate::error::ErrorCode::Timeout
    )
}

fn host_key_spinner(elapsed: Duration) -> &'static str {
    match (elapsed.as_millis() / 150) % 4 {
        0 => "|",
        1 => "/",
        2 => "-",
        _ => "\\",
    }
}

fn saved_message(wizard: &Wizard, alias: &str) -> String {
    match wizard.language {
        crate::config::UiLanguage::ZhCn => {
            format!("主机 '{alias}' 已覆盖保存。可继续修改，或选择“保存并退出”。")
        }
        crate::config::UiLanguage::En => {
            format!(
                "Host '{alias}' overwritten in config. Continue editing, or choose Save & exit."
            )
        }
    }
}

fn combine_message(warning: Option<String>, message: String) -> String {
    match warning {
        Some(warning) if !warning.trim().is_empty() => format!("{warning} {message}"),
        _ => message,
    }
}

impl Wizard {
    fn host_key_busy_message(
        &self,
        kind: HostKeyJobKind,
        started: Instant,
        attempt: u32,
        retries: u32,
    ) -> String {
        let elapsed = started.elapsed().as_secs_f32();
        let label = match kind {
            HostKeyJobKind::Fetch => self.language.text("获取主机密钥", "Fetch host key"),
            HostKeyJobKind::Trust => self.language.text("信任主机密钥", "Trust host key"),
        };
        match self.language {
            crate::config::UiLanguage::ZhCn => format!(
                "{} {} 正在{}... {:.1}s 第 {}/{} 次",
                host_key_spinner(started.elapsed()),
                label,
                label,
                elapsed,
                attempt,
                retries
            ),
            crate::config::UiLanguage::En => format!(
                "{} {}... {:.1}s attempt {}/{}",
                host_key_spinner(started.elapsed()),
                label,
                elapsed,
                attempt,
                retries
            ),
        }
    }

    fn spawn_host_key_attempt(&mut self) {
        let Some(job) = self.host_key_job.as_mut() else {
            return;
        };
        let (sender, receiver) = oneshot::channel();
        let kind = job.kind;
        let alias = job.alias.clone();
        let host = job.host.clone();
        let confirmed = job.confirmed.clone();
        tokio::spawn(async move {
            let result = match kind {
                HostKeyJobKind::Fetch => crate::hostkey::fetch_once(&host)
                    .map(|keys| HostKeyJobOutput::Keys { keys, host }),
                HostKeyJobKind::Trust => {
                    crate::hostkey::trust_confirmed(&alias, &host, &confirmed, None, 1)
                        .map(HostKeyJobOutput::Trusted)
                }
            };
            let _ = sender.send(result);
        });
        job.receiver = Some(receiver);
        job.retry_at = None;
    }

    fn start_host_key_job(&mut self, kind: HostKeyJobKind, alias: String, host: Host) {
        let retries = self.retry_attempts.max(1);
        self.host_key_job = Some(HostKeyJob {
            kind,
            alias,
            host,
            confirmed: if kind == HostKeyJobKind::Trust {
                self.host_keys.clone()
            } else {
                Vec::new()
            },
            started: Instant::now(),
            attempt: 1,
            retries,
            retry_at: None,
            receiver: None,
        });
        self.spawn_host_key_attempt();
        if let Some(job) = self.host_key_job.as_ref() {
            self.message =
                self.host_key_busy_message(job.kind, job.started, job.attempt, job.retries);
        }
        self.failed = false;
        self.tested = false;
    }

    fn update_host_key_job(&mut self) {
        let Some(job) = self.host_key_job.as_mut() else {
            return;
        };
        if job.receiver.is_none() {
            if let Some(retry_at) = job.retry_at
                && Instant::now() >= retry_at
            {
                let attempt = job.attempt;
                let retries = job.retries;
                self.spawn_host_key_attempt();
                self.message = match self.language {
                    crate::config::UiLanguage::ZhCn => {
                        format!("正在重试 第 {attempt}/{retries} 次...")
                    }
                    crate::config::UiLanguage::En => {
                        format!("Retrying attempt {attempt}/{retries}...")
                    }
                };
            }
            return;
        }
        let received = job
            .receiver
            .as_mut()
            .map(|receiver| receiver.try_recv())
            .unwrap_or(Err(oneshot::error::TryRecvError::Closed));
        match received {
            Ok(Ok(output)) => {
                self.host_key_job = None;
                match output {
                    HostKeyJobOutput::Keys { keys, host } => {
                        let current_matches = self.draft.host().is_ok_and(|(_, current)| {
                            current.transport == host.transport
                                && current.ssh_alias == host.ssh_alias
                                && current.hostname == host.hostname
                                && current.port == host.port
                        });
                        if !current_matches {
                            self.host_keys.clear();
                            self.host_key_trusted = false;
                            self.host_key_confirm_pending = false;
                            self.message = self
                                .language
                                .text(
                                    "Discarded host keys fetched before the connection changed. Fetch and verify again before trusting.",
                                    "连接已改变，已丢弃先前获取的主机密钥。请重新获取并核对后再信任。",
                                )
                                .into();
                            self.failed = true;
                            self.tested = false;
                            return;
                        }
                        self.host_keys = keys.clone();
                        self.host_key_trusted = false;
                        self.host_key_confirm_pending = false;
                        let fingerprints = keys
                            .iter()
                            .map(|key| format!("{} {}", key.key_type, key.fingerprint))
                            .collect::<Vec<_>>()
                            .join("\n  ");
                        self.message = match self.language {
                            crate::config::UiLanguage::ZhCn => format!(
                                "服务器主机密钥指纹：\n  {fingerprints}\n请人工核对。确认后选择“信任主机密钥”，并再次按 Enter。"
                            ),
                            crate::config::UiLanguage::En => format!(
                                "Server host key fingerprints:\n  {fingerprints}\nVerify manually. Then choose Trust host key and press Enter again."
                            ),
                        };
                        self.failed = false;
                        self.tested = false;
                    }
                    HostKeyJobOutput::Trusted(result) => {
                        self.host_key_trusted = true;
                        self.host_key_confirm_pending = false;
                        self.message = match self.language {
                            crate::config::UiLanguage::ZhCn => {
                                if result.added.is_empty() {
                                    format!(
                                        "主机 '{}' 的主机密钥已在 known_hosts 中。",
                                        result.host
                                    )
                                } else {
                                    format!("主机 '{}' 的主机密钥已信任。", result.host)
                                }
                            }
                            crate::config::UiLanguage::En => {
                                if result.added.is_empty() {
                                    format!("Host '{}' key is already in known_hosts.", result.host)
                                } else {
                                    format!("Host '{}' key trusted.", result.host)
                                }
                            }
                        };
                        self.failed = false;
                        self.tested = false;
                    }
                }
            }
            Ok(Err(error)) => {
                let kind = job.kind;
                let attempt = job.attempt;
                let retries = job.retries;
                if attempt < retries
                    && !(kind == HostKeyJobKind::Trust
                        && matches!(
                            error.code,
                            crate::error::ErrorCode::HostKeyFailed
                                | crate::error::ErrorCode::InvalidArgument
                                | crate::error::ErrorCode::InvalidConfig
                        ))
                {
                    job.attempt = attempt + 1;
                    job.receiver = None;
                    job.retry_at = Some(Instant::now() + Duration::from_millis(250));
                    let detail = crate::i18n::error_message(&error, self.language);
                    self.message = match self.language {
                        crate::config::UiLanguage::ZhCn => {
                            format!("第 {attempt}/{retries} 次失败：{detail}\n正在重试...")
                        }
                        crate::config::UiLanguage::En => {
                            format!("Attempt {attempt}/{retries} failed: {detail}\nRetrying...")
                        }
                    };
                    self.failed = true;
                    self.tested = false;
                } else {
                    self.host_key_job = None;
                    self.message = match self.language {
                        crate::config::UiLanguage::ZhCn if error.code == crate::error::ErrorCode::HostKeyFailed => {
                            "信任密钥已改变；请选择获取密钥，重新核对新的指纹。".to_string()
                        }
                        crate::config::UiLanguage::ZhCn => format!(
                            "主机密钥操作在 {retries} 次尝试后仍失败：{}",
                            crate::i18n::error_message(&error, self.language)
                        ),
                        crate::config::UiLanguage::En if error.code == crate::error::ErrorCode::HostKeyFailed => {
                            "Trust rejected a changed host key. Fetch and verify the new fingerprints.".to_string()
                        }
                        crate::config::UiLanguage::En => format!(
                            "Host key operation failed after {retries} attempts: {}",
                            crate::i18n::error_message(&error, self.language)
                        ),
                    };
                    self.failed = true;
                    self.tested = false;
                }
            }
            Err(oneshot::error::TryRecvError::Empty) => {
                if let Some(job) = self.host_key_job.as_ref() {
                    self.message =
                        self.host_key_busy_message(job.kind, job.started, job.attempt, job.retries);
                }
            }
            Err(oneshot::error::TryRecvError::Closed) => {
                self.host_key_job = None;
                self.message = self
                    .language
                    .text(
                        "Host key worker stopped unexpectedly.",
                        "主机密钥后台工作意外停止。",
                    )
                    .into();
                self.failed = true;
                self.tested = false;
            }
        }
    }
    fn action_busy_message(&self, job: &ActionJob) -> String {
        let elapsed = job.started.elapsed().as_secs_f32();
        let label = match job.kind {
            ActionJobKind::Test => self.language.text("测试连接", "Test connection"),
            ActionJobKind::Save => self.language.text("保存主机", "Save host"),
            ActionJobKind::SaveTest => self.language.text("保存并测试", "Save & test"),
            ActionJobKind::SaveExit => self.language.text("保存并退出", "Save & exit"),
        };
        match self.language {
            crate::config::UiLanguage::ZhCn => format!(
                "{} 正在{}... {:.1}s 第 {}/{} 次",
                host_key_spinner(job.started.elapsed()),
                label,
                elapsed,
                job.attempt,
                job.retries
            ),
            crate::config::UiLanguage::En => format!(
                "{} {}... {:.1}s attempt {}/{}",
                host_key_spinner(job.started.elapsed()),
                label,
                elapsed,
                job.attempt,
                job.retries
            ),
        }
    }

    fn spawn_action_attempt(&mut self) {
        let Some(job) = self.action_job.as_ref() else {
            return;
        };
        let (sender, receiver) = oneshot::channel();
        let kind = job.kind;
        let paths = job.paths.clone();
        let alias = job.alias.clone();
        let host = job.host.clone();
        let original = job.original.clone();
        let draft = job.draft.clone();
        let language = job.language;
        let pending = job.pending;
        tokio::task::spawn_blocking(move || {
            let handle = tokio::runtime::Handle::current();
            let result = match kind {
                ActionJobKind::Test => {
                    if pending {
                        if let Err(error) = handle.block_on(configure_ssh_credentials_data(
                            &paths, &alias, &host, &draft,
                        )) {
                            Err(error)
                        } else {
                            handle
                                .block_on(test_connection(&paths, &alias, &host, language, pending))
                                .map(ActionJobOutput::Tested)
                        }
                    } else {
                        handle
                            .block_on(test_connection(&paths, &alias, &host, language, pending))
                            .map(ActionJobOutput::Tested)
                    }
                }
                ActionJobKind::Save | ActionJobKind::SaveExit | ActionJobKind::SaveTest => handle
                    .block_on(persist_host_data(
                        &paths,
                        &alias,
                        &host,
                        original.as_ref(),
                        &draft,
                    ))
                    .map(|()| ActionJobOutput::Saved),
            };
            let _ = sender.send(result);
        });
        if let Some(job) = self.action_job.as_mut() {
            job.receiver = Some(receiver);
            job.retry_at = None;
        }
    }

    fn start_action_job(&mut self, kind: ActionJobKind, alias: String, host: Host) {
        let retries = if matches!(kind, ActionJobKind::Test) {
            self.retry_attempts.max(1)
        } else {
            1
        };
        self.action_job = Some(ActionJob {
            kind,
            paths: self.self_action_paths(),
            alias,
            host,
            original: self.original.clone(),
            draft: self.draft.clone(),
            language: self.language,
            pending: self.original.is_none(),
            started: Instant::now(),
            attempt: 1,
            retries,
            retry_at: None,
            receiver: None,
        });
        self.spawn_action_attempt();
        if let Some(job) = self.action_job.as_ref() {
            self.message = self.action_busy_message(job);
        }
        self.failed = false;
        self.tested = false;
    }

    fn self_action_paths(&self) -> AppPaths {
        self.paths.clone()
    }

    fn finish_saved(&mut self, kind: ActionJobKind, alias: String, warning: Option<String>) {
        match kind {
            ActionJobKind::Save => {
                let default_message = saved_message(self, &alias);
                self.message = combine_message(warning, default_message);
                self.failed = false;
                self.tested = false;
            }
            ActionJobKind::SaveExit => {
                let default_message = match self.language {
                    crate::config::UiLanguage::ZhCn => {
                        format!("主机 '{alias}' 已覆盖保存并退出。")
                    }
                    crate::config::UiLanguage::En => {
                        format!("Host '{alias}' overwritten and exited.")
                    }
                };
                let message = combine_message(warning, default_message);
                self.result = Some(WizardResult {
                    saved_alias: Some(alias),
                    message,
                });
            }
            ActionJobKind::SaveTest => {
                let default_message = match self.language {
                    crate::config::UiLanguage::ZhCn => {
                        format!("主机 '{alias}' 已覆盖保存，正在测试连接...", alias = alias)
                    }
                    crate::config::UiLanguage::En => {
                        format!(
                            "Host '{alias}' overwritten; testing connection...",
                            alias = alias
                        )
                    }
                };
                self.message = combine_message(warning, default_message);
                self.start_action_job(
                    ActionJobKind::Test,
                    alias,
                    self.draft.host().map(|(_, host)| host).unwrap_or_default(),
                );
            }
            ActionJobKind::Test => {}
        }
    }

    fn update_action_job(&mut self) {
        let Some(job) = self.action_job.as_mut() else {
            return;
        };
        if job.receiver.is_none() {
            if let Some(retry_at) = job.retry_at
                && Instant::now() >= retry_at
            {
                let attempt = job.attempt;
                let retries = job.retries;
                self.spawn_action_attempt();
                self.message = match self.language {
                    crate::config::UiLanguage::ZhCn => {
                        format!("正在重试 第 {attempt}/{retries} 次...")
                    }
                    crate::config::UiLanguage::En => {
                        format!("Retrying attempt {attempt}/{retries}...")
                    }
                };
            }
            return;
        }
        let received = job
            .receiver
            .as_mut()
            .map(|receiver| receiver.try_recv())
            .unwrap_or(Err(oneshot::error::TryRecvError::Closed));
        match received {
            Ok(Ok(output)) => match output {
                ActionJobOutput::Tested((message, passed)) => {
                    self.action_job = None;
                    self.message = message;
                    self.failed = !passed;
                    self.tested = passed;
                }
                ActionJobOutput::Saved => {
                    let kind = job.kind;
                    let alias = job.alias.clone();
                    let host = job.host.clone();
                    self.action_job = None;
                    if self.draft.configure_sudo {
                        self.pending_sudo = Some((kind, alias, host));
                        self.message = match self.language {
                            crate::config::UiLanguage::ZhCn => {
                                "主机已保存，正在准备 sudo 配置...".to_string()
                            }
                            crate::config::UiLanguage::En => {
                                "Host saved; preparing sudo configuration...".to_string()
                            }
                        };
                        self.failed = false;
                        self.tested = false;
                    } else {
                        self.finish_saved(kind, alias, None);
                    }
                }
            },
            Ok(Err(error)) => {
                let attempt = job.attempt;
                let retries = job.retries;
                let kind = job.kind;
                if attempt < retries && action_retryable(&error) {
                    job.attempt = attempt + 1;
                    job.receiver = None;
                    job.retry_at = Some(Instant::now() + Duration::from_millis(250));
                    let detail = crate::i18n::error_message(&error, self.language);
                    self.message = match self.language {
                        crate::config::UiLanguage::ZhCn => {
                            format!("第 {attempt}/{retries} 次失败：{detail}\n正在重试...")
                        }
                        crate::config::UiLanguage::En => {
                            format!("Attempt {attempt}/{retries} failed: {detail}\nRetrying...")
                        }
                    };
                    self.failed = true;
                    self.tested = false;
                } else {
                    self.action_job = None;
                    self.message = match self.language {
                        crate::config::UiLanguage::ZhCn => format!(
                            "操作失败：{}",
                            crate::i18n::error_message(&error, self.language)
                        ),
                        crate::config::UiLanguage::En => format!(
                            "Operation failed: {}",
                            crate::i18n::error_message(&error, self.language)
                        ),
                    };
                    self.failed = true;
                    self.tested = false;
                    let _ = kind;
                }
            }
            Err(oneshot::error::TryRecvError::Empty) => {
                if let Some(job) = self.action_job.as_ref() {
                    self.message = self.action_busy_message(job);
                }
            }
            Err(oneshot::error::TryRecvError::Closed) => {
                self.action_job = None;
                self.message = self
                    .language
                    .text(
                        "Background worker stopped unexpectedly.",
                        "后台工作意外停止。",
                    )
                    .into();
                self.failed = true;
                self.tested = false;
            }
        }
    }
}

async fn persist_host_data(
    paths: &AppPaths,
    alias: &str,
    host: &Host,
    original: Option<&Host>,
    draft: &Draft,
) -> Result<()> {
    if let Some(original) = original {
        crate::host::check_can_edit(paths, alias, original, host)?;
    } else {
        crate::host::check_can_add(paths, alias, host)?;
    }
    configure_ssh_credentials_data(paths, alias, host, draft).await?;
    if let Some(original) = original {
        crate::host::edit_host(paths, alias, original, host.clone())
    } else {
        crate::host::add_host(paths, alias, host.clone())
    }
}

async fn configure_ssh_credentials_data(
    paths: &AppPaths,
    alias: &str,
    host: &Host,
    draft: &Draft,
) -> Result<()> {
    if draft.reuse_credentials()
        || (host.auth != AuthMode::VaultPassword && host.auth != AuthMode::VaultKey)
    {
        return Ok(());
    }
    let client = BrokerClient::new(paths.clone());
    if !client.ping().await.is_ok() {
        client.ensure_running().await?;
    }
    let stem = host.credential.as_deref().unwrap_or(alias);
    if host.auth == AuthMode::VaultPassword {
        let password = draft.ssh_password.as_ref().ok_or_else(|| {
            AppError::invalid_argument("an SSH password is required for this authentication mode")
        })?;
        expect_secret_ack(
            client
                .call(RpcRequest::SetCredential {
                    name: crate::credential::ssh_credential_name(stem),
                    kind: "ssh-password".into(),
                    value: password.value().to_string(),
                })
                .await?,
        )?;
    } else {
        let name = crate::credential::key_credential_name(stem);
        let path = std::path::absolute(draft.private_key_path())
            .map_err(|error| AppError::io("resolve private key import path", error))?;
        expect_secret_ack(
            client
                .call(RpcRequest::ImportPrivateKey { name, path })
                .await?,
        )?;
        if let Some(password) = draft
            .ssh_password
            .as_ref()
            .filter(|value| !value.is_empty())
        {
            expect_secret_ack(
                client
                    .call(RpcRequest::SetCredential {
                        name: crate::credential::ssh_credential_name(stem),
                        kind: "ssh-password".into(),
                        value: password.value().to_string(),
                    })
                    .await?,
            )?;
        }
    }
    Ok(())
}

/// Run the wizard inside an existing TUI. The caller restores its terminal mode afterwards.
pub async fn attach(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    paths: &AppPaths,
    alias: Option<String>,
    initial: Option<Host>,
    no_color: bool,
    original: Option<Host>,
) -> Result<WizardResult> {
    let mut wizard = Wizard::with_original(paths, alias, initial, original, no_color)?;
    loop {
        wizard.update_host_key_job();
        wizard.update_action_job();
        if let Some((kind, alias, host)) = wizard.pending_sudo.take() {
            match configure_sudo_if_requested(&mut wizard, terminal, &alias, &host).await {
                Ok(warning) => wizard.finish_saved(kind, alias, warning),
                Err(error) => {
                    wizard.message = crate::i18n::error_message(&error, wizard.language);
                    wizard.failed = true;
                    wizard.tested = false;
                }
            }
        }
        if let Some(result) = wizard.result.take() {
            return Ok(result);
        }
        terminal
            .draw(|frame| draw(frame, &wizard))
            .map_err(|error| AppError::io("draw host wizard", error))?;
        if !event::poll(Duration::from_millis(200))
            .map_err(|error| AppError::io("poll host wizard input", error))?
        {
            continue;
        }
        let incoming =
            event::read().map_err(|error| AppError::io("read host wizard input", error))?;
        let incoming = match incoming {
            Event::Resize(_, _) => {
                wizard.mouse_hits.borrow_mut().clear();
                continue;
            }
            Event::Mouse(mouse) => {
                let size = terminal
                    .size()
                    .map_err(|error| AppError::io("read wizard size", error))?;
                let area = Rect::new(0, 0, size.width, size.height);
                match wizard.handle_mouse(mouse, area) {
                    Some(key) => Event::Key(key),
                    None => continue,
                }
            }
            event => event,
        };
        if let Event::Paste(text) = incoming {
            if wizard.exit_prompt
                || wizard.host_key_confirm_pending
                || wizard.host_key_job.is_some()
                || wizard.action_job.is_some()
            {
                continue;
            }
            wizard.draft.paste(wizard.focused, &text);
            wizard.refresh_host_key_confirmation();
            continue;
        }
        let Event::Key(key) = incoming else {
            continue;
        };
        if wizard.host_key_job.is_some() || wizard.action_job.is_some() {
            continue;
        }
        if key.kind != KeyEventKind::Press {
            continue;
        }
        if wizard.exit_prompt {
            match key.code {
                KeyCode::Char('s') | KeyCode::Char('S') => {
                    wizard.exit_prompt = false;
                    match wizard.draft.host() {
                        Ok((alias, host)) => {
                            wizard.start_action_job(ActionJobKind::SaveExit, alias, host);
                        }
                        Err(error) => {
                            wizard.message = crate::i18n::error_message(&error, wizard.language);
                            wizard.failed = true;
                        }
                    }
                }
                KeyCode::Enter => {
                    return Ok(WizardResult {
                        saved_alias: None,
                        message: wizard
                            .language
                            .text(
                                "Exited without saving. Credentials imported during testing or saving remain encrypted in Vault.",
                                "已退出，未保存主机配置；测试或保存过程中已导入的凭据仍以密文保留在 Vault 中。",
                            )
                            .into(),
                    });
                }
                KeyCode::Esc => {
                    wizard.exit_prompt = false;
                    wizard.failed = false;
                    wizard.tested = false;
                    wizard.message = wizard
                        .language
                        .text(
                            "Exit cancelled. Continue editing or choose an action.",
                            "已取消退出。可继续编辑或选择操作。",
                        )
                        .into();
                }
                _ => {}
            }
            continue;
        }
        if wizard.host_key_confirm_pending && key.code == KeyCode::Enter {
            if !wizard.trust_confirmation_visible.get() {
                continue;
            }
            wizard.focused = ACTION_TRUST_HOST_KEY;
        }
        if wizard.host_key_confirm_pending && !matches!(key.code, KeyCode::Enter | KeyCode::Esc) {
            continue;
        }
        match key.code {
            KeyCode::Enter if wizard.focused >= ACTION_FETCH_HOST_KEY => match wizard.action() {
                Action::FetchHostKey => match wizard.draft.host() {
                    Ok((alias, host)) => {
                        wizard.start_host_key_job(HostKeyJobKind::Fetch, alias, host);
                    }
                    Err(error) => {
                        wizard.message = crate::i18n::error_message(&error, wizard.language);
                        wizard.failed = true;
                        wizard.tested = false;
                    }
                },
                Action::TrustHostKey => {
                    wizard.refresh_host_key_confirmation();
                    match wizard.draft.host() {
                        Ok((alias, host)) => {
                            if wizard.host_keys.is_empty() {
                                wizard.message = match wizard.language {
                                    crate::config::UiLanguage::ZhCn => {
                                        "请先选择“获取主机密钥”。".to_string()
                                    }
                                    crate::config::UiLanguage::En => {
                                        "Choose Fetch host key first.".to_string()
                                    }
                                };
                                wizard.failed = true;
                                wizard.tested = false;
                                continue;
                            }
                            if !wizard.host_key_confirm_pending {
                                wizard.host_key_confirm_pending = true;
                                let fingerprints = wizard
                                    .host_keys
                                    .iter()
                                    .map(|key| format!("{} {}", key.key_type, key.fingerprint))
                                    .collect::<Vec<_>>()
                                    .join("\n  ");
                                wizard.message = match wizard.language {
                                    crate::config::UiLanguage::ZhCn => format!(
                                        "请确认你已人工核对以下主机密钥：\n  {fingerprints}\n再次按 Enter 信任，Esc 取消。"
                                    ),
                                    crate::config::UiLanguage::En => format!(
                                        "Confirm you manually verified these host keys:\n  {fingerprints}\nPress Enter again to trust, Esc to cancel."
                                    ),
                                };
                                wizard.failed = false;
                                wizard.tested = false;
                                continue;
                            }
                            wizard.start_host_key_job(HostKeyJobKind::Trust, alias, host);
                        }
                        Err(error) => {
                            wizard.message = crate::i18n::error_message(&error, wizard.language);
                            wizard.failed = true;
                            wizard.tested = false;
                        }
                    }
                }
                Action::Test => match wizard.draft.host() {
                    Ok((alias, host)) => {
                        let precondition = crate::host::check_can_add(paths, &alias, &host);
                        if let Err(error) = precondition {
                            wizard.message = crate::i18n::error_message(&error, wizard.language);
                            wizard.failed = true;
                            continue;
                        }
                        wizard.start_action_job(ActionJobKind::Test, alias, host);
                    }
                    Err(error) => {
                        wizard.message = crate::i18n::error_message(&error, wizard.language);
                        wizard.failed = true;
                    }
                },
                Action::Save => match wizard.draft.host() {
                    Ok((alias, host)) => {
                        wizard.start_action_job(ActionJobKind::Save, alias, host);
                    }
                    Err(error) => {
                        wizard.message = crate::i18n::error_message(&error, wizard.language);
                        wizard.failed = true;
                    }
                },
                Action::SaveTest => match wizard.draft.host() {
                    Ok((alias, host)) => {
                        wizard.start_action_job(ActionJobKind::SaveTest, alias, host);
                    }
                    Err(error) => {
                        wizard.message = crate::i18n::error_message(&error, wizard.language);
                        wizard.failed = true;
                    }
                },
                Action::SaveExit => match wizard.draft.host() {
                    Ok((alias, host)) => {
                        wizard.start_action_job(ActionJobKind::SaveExit, alias, host);
                    }
                    Err(error) => {
                        wizard.message = crate::i18n::error_message(&error, wizard.language);
                        wizard.failed = true;
                    }
                },
                Action::Exit => {
                    wizard.exit_prompt = true;
                    wizard.failed = false;
                    wizard.tested = false;
                    wizard.message = wizard
                            .language
                            .text(
                                "Exit: press S to save & exit, Enter to exit without saving, Esc to cancel.",
                                "退出：按 S 保存并退出，Enter 不保存退出，Esc 取消。",
                            )
                            .into();
                }
                Action::None => {}
            },
            other => wizard.handle_key_event(KeyEvent::new(other, key.modifiers)),
        }
        if wizard.result.is_some() {
            return Ok(wizard.result.take().unwrap_or_else(|| WizardResult {
                saved_alias: None,
                message: "Host wizard closed.".into(),
            }));
        }
    }
}

/// Standalone host wizard for `remxo host add [alias]`.
pub async fn run(
    paths: &AppPaths,
    alias: Option<String>,
    initial: Option<Host>,
    no_color: bool,
) -> Result<WizardResult> {
    run_inner(paths, alias, initial, no_color, None).await
}

/// Edit an existing registered Host without silently changing its credentials.
pub async fn run_edit(paths: &AppPaths, alias: String, no_color: bool) -> Result<WizardResult> {
    let config = crate::config::Config::load(&paths.config)?;
    let original = config.hosts.get(&alias).cloned().ok_or_else(|| {
        AppError::new(
            crate::error::ErrorCode::NotFound,
            format!("host '{alias}' was not found"),
        )
    })?;
    run_inner(
        paths,
        Some(alias),
        Some(original.clone()),
        no_color,
        Some(original),
    )
    .await
}

async fn run_inner(
    paths: &AppPaths,
    alias: Option<String>,
    initial: Option<Host>,
    no_color: bool,
    original: Option<Host>,
) -> Result<WizardResult> {
    enable_raw_mode().map_err(|error| AppError::io("enable wizard terminal", error))?;
    if let Err(error) = execute!(
        stdout(),
        EnableBracketedPaste,
        EnableMouseCapture,
        EnterAlternateScreen
    ) {
        let _ = disable_raw_mode();
        let _ = execute!(
            stdout(),
            DisableMouseCapture,
            DisableBracketedPaste,
            LeaveAlternateScreen,
            Show
        );
        return Err(AppError::io("enter host wizard", error));
    }
    let backend = CrosstermBackend::new(stdout());
    let result = match Terminal::new(backend) {
        Ok(mut terminal) => attach(&mut terminal, paths, alias, initial, no_color, original).await,
        Err(error) => Err(AppError::io("create wizard terminal", error)),
    };
    let _ = disable_raw_mode();
    let _ = execute!(
        stdout(),
        DisableMouseCapture,
        DisableBracketedPaste,
        LeaveAlternateScreen,
        Show
    );
    result
}

pub(crate) async fn test_registered_connection(
    paths: &AppPaths,
    alias: &str,
    host: &Host,
    language: crate::config::UiLanguage,
) -> Result<(String, bool)> {
    test_connection(paths, alias, host, language, false).await
}

async fn test_connection(
    paths: &AppPaths,
    alias: &str,
    host: &Host,
    language: crate::config::UiLanguage,
    pending: bool,
) -> Result<(String, bool)> {
    if host.raw_mode != RawMode::Allow {
        return Err(AppError::new(
            crate::error::ErrorCode::PolicyDenied,
            "connection test requires raw_mode=allow for a POSIX true handshake probe; other modes were not executed",
        ));
    }
    if host.shell != ShellKind::Posix {
        return Err(AppError::new(
            crate::error::ErrorCode::UnsupportedShell,
            "connection testing currently requires a POSIX shell; no unsupported command was attempted",
        ));
    }
    if host.transport == TransportKind::Telnet {
        return Err(AppError::new(
            crate::error::ErrorCode::UnsupportedOperation,
            "Telnet has no encrypted connection test in this version. Its plaintext automation is not implemented.",
        ));
    }
    let auth_context = if pending {
        crate::transport::AuthenticationContext::pending(paths.clone(), alias, host)
    } else {
        crate::transport::AuthenticationContext::registered(paths.clone(), alias, host)
    };
    if auth_context.is_some() {
        let client = BrokerClient::new(paths.clone());
        if client.ping().await.is_err() {
            client.ensure_running().await?;
        }
    }
    let started = std::time::Instant::now();
    let outcome = OpensshTransport::default()
        .exec(ExecutionRequest {
            host: host.clone(),
            script: "true".into(),
            timeout: Duration::from_secs(8),
            max_output: 2048,
            sudo_password: None,
            auth_context,
        })
        .await;
    let digest = request_digest(&[alias, "connection_test", &host.destination()]);
    let (status, exit_code, error, message) = match outcome {
        Ok(outcome) => {
            let message = if outcome.exit_code == Some(0) {
                if language == crate::config::UiLanguage::ZhCn {
                    format!(
                        "主机 '{alias}' 连接测试通过。主机密钥检查保持启用，未执行写入命令或自动重试。"
                    )
                } else {
                    format!(
                        "Connection test passed for '{alias}'. Host key checks remained enabled; no write command was executed or retried."
                    )
                }
            } else {
                format!(
                    "Connection test reached the remote process but exited: {:?}",
                    outcome.exit_code
                )
            };
            (
                if outcome.exit_code == Some(0) {
                    "success"
                } else {
                    "failed"
                },
                outcome.exit_code,
                if outcome.exit_code == Some(0) {
                    None
                } else {
                    Some("remote_exit_code".into())
                },
                message,
            )
        }
        Err(error) => (
            "failed",
            None,
            Some(format!("{:?}", error.code)),
            crate::i18n::error_message(&error, language),
        ),
    };
    if let Ok(log) = AuditLog::new(&paths.audit()) {
        let event = AuditEvent {
            time: Utc::now(),
            request_id: uuid::Uuid::new_v4().to_string(),
            host: alias.into(),
            operation: "connection_test".into(),
            request_digest: digest,
            decision: "allowed".into(),
            approval_id: None,
            status: status.into(),
            exit_code,
            duration_ms: started.elapsed().as_millis() as u64,
            truncated: false,
            error,
            transport: format!("{:?}", host.transport).to_ascii_lowercase(),
        };
        let _ = log.append(&event);
    }
    Ok((message, status == "success"))
}

fn expect_secret_ack(payload: RpcPayload) -> Result<()> {
    if matches!(payload, RpcPayload::Ack) {
        Ok(())
    } else {
        Err(AppError::internal(
            "unexpected credential write acknowledgement",
        ))
    }
}

async fn configure_sudo_if_requested(
    wizard: &mut Wizard,
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    alias: &str,
    host: &Host,
) -> Result<Option<String>> {
    if !wizard.draft.configure_sudo {
        return Ok(None);
    }
    if !wizard.client.ping().await.is_ok() {
        wizard.client.ensure_running().await?;
    }
    let status = match wizard.client.call(RpcRequest::Status).await {
        Ok(RpcPayload::Status(status)) => status,
        _ => return Err(AppError::internal("unexpected Vault status")),
    };
    if status.vault_locked {
        return Ok(Some(match wizard.language {
            crate::config::UiLanguage::ZhCn => format!(
                "主机 '{alias}' 已保存，但 Vault 处于锁定状态，尚未配置 sudo。请解锁后运行 'remxo vault set-sudo {alias}'，无需重新创建主机。"
            ),
            crate::config::UiLanguage::En => format!(
                "Host '{alias}' saved, but sudo was NOT configured because Vault is locked. Unlock and run 'remxo vault set-sudo {alias}' to finish without recreating the host."
            ),
        }));
    }
    crate::tui::suspend(terminal)?;
    let password = crate::masked_prompt::prompt(wizard.language.text(
        "Independent sudo password (masked with *): ",
        "独立的 sudo 密码（以 * 掩码）：",
    ));
    crate::tui::resume(terminal)?;
    let value = password?;
    if host.auth == AuthMode::ExternalAgent && !check_agent_available(host) {
        // Agent state is informational here; no unsupported automatic privilege path is attempted.
    }
    wizard
        .client
        .call(RpcRequest::SetCredential {
            name: host
                .sudo_credential
                .clone()
                .unwrap_or_else(|| alias.to_string()),
            kind: "sudo-password".into(),
            value: value.to_string(),
        })
        .await?;
    Ok(None)
}

fn label(index: usize, language: crate::config::UiLanguage) -> &'static str {
    match index {
        0 => language.text("Alias", "主机别名"),
        1 => language.text("Connection", "连接方式"),
        2 => language.text("OpenSSH alias / hostname", "OpenSSH 别名 / 主机名"),
        3 => language.text("Username (optional)", "用户名（可选）"),
        4 => language.text("Port", "端口"),
        5 => language.text("Authentication", "认证方式"),
        6 => language.text("Host number", "主机编号"),
        7 => language.text("Environment", "环境"),
        8 => language.text("Platform", "平台"),
        9 => language.text("Raw commands", "原始命令"),
        10 => language.text("Approval", "审批策略"),
        11 => language.text("Configure sudo in Vault", "在 Vault 中配置 sudo"),
        12 => language.text("Acknowledge insecure Telnet", "确认 Telnet 不加密风险"),
        13 => language.text("SSH password / key passphrase", "SSH 密码 / 私钥口令"),
        14 => language.text("Private key file (not .pub)", "私钥文件（不是 .pub）"),
        15 => language.text("[ Fetch host key ]", "[ 获取主机密钥 ]"),
        16 => language.text("[ Trust host key ]", "[ 信任主机密钥 ]"),
        17 => language.text("[ Test connection ]", "[ 测试连接 ]"),
        18 => language.text("[ Save ]", "[ 保存 ]"),
        19 => language.text("[ Save & exit ]", "[ 保存并退出 ]"),
        20 => language.text("[ Exit ]", "[ 退出 ]"),
        _ => "",
    }
}

fn field_label(wizard: &Wizard, index: usize) -> &'static str {
    match (wizard.original.is_some(), index, wizard.language) {
        (true, 0, crate::config::UiLanguage::En) => "Alias (fixed)",
        (true, 0, crate::config::UiLanguage::ZhCn) => "主机别名（固定）",
        (true, 17, crate::config::UiLanguage::En) => "[ Save & test ]",
        (true, 17, crate::config::UiLanguage::ZhCn) => "[ 保存并测试 ]",
        _ => label(index, wizard.language),
    }
}

fn pad_display(value: &str, width: usize) -> String {
    let mut text = String::new();
    let truncated = display_width(value) > width;
    let limit = width.saturating_sub(usize::from(truncated));
    for character in value.chars() {
        if display_width(&text) + display_width(character.encode_utf8(&mut [0; 4])) > limit {
            break;
        }
        text.push(character);
    }
    if truncated && width > 0 {
        text.push('…');
    }
    text.push_str(&" ".repeat(width.saturating_sub(display_width(&text))));
    text
}

fn field_hint(wizard: &Wizard) -> &'static str {
    let language = wizard.language;
    match wizard.focused {
        0 if wizard.draft.editing => language.text(
            "The saved alias stays fixed when editing.",
            "编辑时保留已登记的主机别名。",
        ),
        0 => language.text(
            "Choose a unique name, for example prod-01.",
            "输入唯一的主机别名，例如 prod-01。",
        ),
        1 => language.text(
            "Use an OpenSSH Host alias or connect directly to a hostname/IP.",
            "选择复用 OpenSSH Host 别名，或直接连接主机名/IP。",
        ),
        2 => language.text(
            "Enter the OpenSSH alias or hostname/IP for the selected connection mode.",
            "按连接方式填写 OpenSSH 别名或主机名/IP。",
        ),
        3 => language.text(
            "Leave empty to use the OpenSSH default user.",
            "留空使用 OpenSSH 默认用户。",
        ),
        4 => language.text(
            "SSH port: 1–65535. Changing it invalidates host-key confirmation.",
            "SSH 端口范围为 1–65535；修改后需重新确认主机密钥。",
        ),
        5 => language.text(
            "Use ←/→ to select OpenSSH config, external agent, or a Vault credential.",
            "用 ←/→ 选择 OpenSSH 配置、外部 Agent 或 Vault 凭据。",
        ),
        6 => language.text(
            "A unique positive number lets you connect with remxo <number>.",
            "填写唯一的正整数，以便使用 remxo <编号> 连接。",
        ),
        7 => language.text(
            "Group hosts by environment, for example development or production.",
            "按环境区分主机，例如 development 或 production。",
        ),
        8 => language.text(
            "Select the remote platform; automated commands currently require POSIX.",
            "选择远端平台；当前自动化命令需要 POSIX。",
        ),
        9 => language.text(
            "Raw-command policy is checked before execution; profiles remain available.",
            "执行前检查原始命令策略；仍可使用命令模板。",
        ),
        10 => language.text(
            "Use ←/→ to choose when a one-time human approval is required.",
            "用 ←/→ 选择何时需要人工一次性审批。",
        ),
        11 => language.text(
            "When enabled, an independent sudo password is requested after saving the host.",
            "启用后，在保存主机后另行输入独立的 sudo 密码。",
        ),
        12 => language.text(
            "Telnet is unencrypted. Continue only after explicitly accepting that risk.",
            "Telnet 不加密；仅在明确接受风险后继续。",
        ),
        13 => language.text(
            "Masked input. Existing credentials are kept unless you explicitly replace them.",
            "输入仅显示掩码；未明确更换时保留已有凭据。",
        ),
        14 => language.text(
            "Path to a regular private-key file, not .pub; quotes around paths are accepted.",
            "填写常规私钥文件路径，不是 .pub；支持带引号的路径。",
        ),
        ACTION_FETCH_HOST_KEY => language.text(
            "Fetch fingerprints for inspection. This does not trust the key.",
            "获取指纹供核对；此操作不会信任密钥。",
        ),
        ACTION_TRUST_HOST_KEY => language.text(
            "Verify fingerprints out of band before explicitly trusting the displayed keys.",
            "通过独立渠道核对指纹，再明确信任显示的密钥。",
        ),
        ACTION_TEST_OR_SAVE_TEST if wizard.draft.editing => language.text(
            "Save the edited host, then test its registered connection.",
            "先保存编辑后的主机，再测试已登记的连接。",
        ),
        ACTION_TEST_OR_SAVE_TEST => language.text(
            "Test without saving the host; imported credentials remain encrypted in Vault.",
            "测试不保存主机；已导入的凭据仍以密文留在 Vault。",
        ),
        ACTION_SAVE => language.text(
            "Save and stay here. A successful test is not required before saving.",
            "保存后留在此处；保存前不要求测试成功。",
        ),
        ACTION_SAVE_EXIT => language.text(
            "Save the host and return to the previous screen.",
            "保存主机并返回上一界面。",
        ),
        _ => language.text(
            "Leave setup; you will be asked whether to save changes.",
            "离开配置；退出前会询问是否保存更改。",
        ),
    }
}

fn form_row(index: usize) -> usize {
    index + 1 + usize::from(index >= 7) + usize::from(index >= 15)
}

fn wizard_inset(area: Rect, horizontal: u16, vertical: u16) -> Rect {
    Rect::new(
        area.x + horizontal.min(area.width),
        area.y + vertical.min(area.height),
        area.width.saturating_sub(horizontal.saturating_mul(2)),
        area.height.saturating_sub(vertical.saturating_mul(2)),
    )
}

fn add_wizard_hit(wizard: &Wizard, area: Rect, action: WizardMouseAction) {
    if area.width > 0 && area.height > 0 {
        wizard
            .mouse_hits
            .borrow_mut()
            .push(WizardHit { area, action });
    }
}

fn draw(frame: &mut ratatui::Frame, wizard: &Wizard) {
    let area = frame.area();
    let theme = Theme::new(wizard.no_color);
    wizard.mouse_hits.borrow_mut().clear();
    wizard.drawn_area.set(area);
    wizard.form_area.set(Rect::default());
    wizard.trust_confirmation_visible.set(false);
    frame.render_widget(Block::default().style(theme.background()), area);
    if area.width < 48 || area.height < 14 {
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(crate::redact::sanitize(&wizard.message)),
                Line::from(wizard.language.text(
                    "Enlarge the terminal to at least 48 × 14 to edit this host. Esc: exit options.",
                    "请将终端放大至至少 48 × 14 以编辑主机。Esc：退出选项。",
                )),
            ])
            .style(theme.muted())
            .wrap(Wrap { trim: true }),
            area,
        );
        if wizard.exit_prompt || wizard.host_key_confirm_pending {
            draw_wizard_modal(frame, wizard);
        }
        return;
    }
    let content = wizard_inset(area, 2, 0);
    let sections = Layout::vertical([
        Constraint::Length(4),
        Constraint::Min(5),
        Constraint::Length(if area.height >= 26 { 5 } else { 4 }),
    ])
    .split(content);
    let title = wizard.language.text(
        if wizard.original.is_some() {
            "Edit host"
        } else {
            "Add host"
        },
        if wizard.original.is_some() {
            "编辑主机"
        } else {
            "添加主机"
        },
    );
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("remxo", theme.accent()),
            Span::styled(format!("  /  {title}"), theme.text()),
            Span::styled(
                format!("    {:02} / {}", wizard.focused + 1, LAST_FOCUS + 1),
                theme.subtle(),
            ),
        ])),
        Rect::new(content.x, content.y, content.width, 1),
    );
    let current = if wizard.focused < 7 {
        0
    } else if wizard.focused < 15 {
        1
    } else {
        2
    };
    let mut step_x = content.x;
    for (index, (target, en, zh)) in [
        (0, "01 Connection", "01 连接"),
        (7, "02 Policy & credentials", "02 策略与凭据"),
        (15, "03 Review & save", "03 复核与保存"),
    ]
    .into_iter()
    .enumerate()
    {
        let text = format!(" {} ", wizard.language.text(en, zh));
        let width = (display_width(&text) as u16).min(content.right().saturating_sub(step_x));
        let region = Rect::new(step_x, content.y + 2, width, 1);
        frame.render_widget(
            Paragraph::new(text).style(if index == current {
                theme.selected()
            } else {
                theme.muted()
            }),
            region,
        );
        add_wizard_hit(wizard, region, WizardMouseAction::Focus(target));
        step_x = step_x.saturating_add(width + 2);
    }
    let body = sections[1];
    let (form, preview) = if area.width >= 100 {
        let width = (body.width * 63 / 100).max(48);
        (
            Rect::new(body.x, body.y, width, body.height),
            Some(Rect::new(
                body.x + width + 1,
                body.y,
                body.width.saturating_sub(width + 1),
                body.height,
            )),
        )
    } else {
        (body, None)
    };
    frame.render_widget(Block::default().style(theme.panel()), form);
    let fields = wizard_inset(form, 1, 1);
    wizard.form_area.set(form);
    let visible = fields.height as usize;
    let focused_row = form_row(wizard.focused);
    let mut offset = wizard
        .form_offset
        .get()
        .min(24usize.saturating_sub(visible));
    if focused_row < offset {
        offset = focused_row;
    }
    if focused_row >= offset + visible {
        offset = focused_row.saturating_sub(visible.saturating_sub(1));
    }
    wizard.form_offset.set(offset);
    let label_width = fields.width.saturating_sub(16).min(27) as usize;
    let value_x = fields.x + label_width as u16 + 4;
    let value_width = fields.right().saturating_sub(value_x).max(1) as usize;
    let mut cursor = None;
    for row in offset..(offset + visible).min(24) {
        let y = fields.y + (row - offset) as u16;
        let region = Rect::new(fields.x, y, fields.width, 1);
        let heading = match row {
            0 => Some(wizard.language.text("CONNECTION", "连接")),
            8 => Some(wizard.language.text("POLICY & CREDENTIALS", "策略与凭据")),
            17 => Some(wizard.language.text("REVIEW & SAVE", "复核与保存")),
            _ => None,
        };
        if let Some(heading) = heading {
            frame.render_widget(Paragraph::new(heading).style(theme.subtle()), region);
            continue;
        }
        let Some(index) = (0..=LAST_FOCUS).find(|index| form_row(*index) == row) else {
            continue;
        };
        let selected = index == wizard.focused;
        if index >= ACTION_FETCH_HOST_KEY {
            let label = field_label(wizard, index)
                .trim_matches(|character| character == '[' || character == ']')
                .trim();
            let width = (display_width(label) as u16 + 4).min(region.width);
            let button = Rect::new(region.x + 2, region.y, width.saturating_sub(2), 1);
            frame.render_widget(
                Paragraph::new(format!(" {label} ")).style(if selected {
                    theme.selected()
                } else {
                    theme.raised()
                }),
                button,
            );
            add_wizard_hit(wizard, button, WizardMouseAction::Activate(index));
            continue;
        }
        let marker = if selected { "▎ " } else { "  " };
        frame.render_widget(
            Paragraph::new(format!(
                "{marker}{}",
                pad_display(field_label(wizard, index), label_width)
            ))
            .style(if selected {
                theme.accent()
            } else {
                theme.muted()
            }),
            region,
        );
        add_wizard_hit(wizard, region, WizardMouseAction::Focus(index));
        let value_area = Rect::new(value_x, y, value_width as u16, 1);
        let mut value = wizard.draft.value(index, wizard.language);
        if let Some(input) = wizard.draft.input(index) {
            let (window, column) = input.window(value_width, (index == 13).then_some('*'));
            value = window;
            if selected {
                cursor = Some((value_x + column.min(value_width - 1) as u16, y));
            }
            add_wizard_hit(
                wizard,
                value_area,
                WizardMouseAction::Input {
                    index,
                    width: value_width,
                },
            );
        } else if matches!(index, 1 | 5 | 8 | 9 | 10 | 11 | 12) {
            value = format!("‹ {} ›", value);
            add_wizard_hit(wizard, value_area, WizardMouseAction::Cycle(index));
        }
        frame.render_widget(
            Paragraph::new(crate::redact::escape_controls(&value)).style(if selected {
                theme.selected()
            } else {
                theme.raised()
            }),
            value_area,
        );
    }
    if let Some(preview) = preview {
        draw_preview(frame, wizard, preview);
    }
    let footer = sections[2];
    let status_style = if wizard.failed {
        theme.error()
    } else if wizard.tested {
        theme.success()
    } else {
        theme.muted()
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(field_hint(wizard), theme.accent())),
            Line::from(Span::styled(crate::redact::sanitize(&wizard.message), status_style)),
            Line::from(Span::styled(wizard.language.text(
                "Click to edit · scroll fields · Tab/↑↓ navigate · Enter action · Esc exit options",
                "点击编辑 · 滚轮切换字段 · Tab/↑↓ 导航 · Enter 执行 · Esc 退出选项",
            ), theme.subtle())),
        ])
        .wrap(Wrap { trim: true }),
        Rect::new(
            footer.x,
            footer.y + 1,
            footer.width,
            footer.height.saturating_sub(1),
        ),
    );
    if wizard.exit_prompt || wizard.host_key_confirm_pending {
        draw_wizard_modal(frame, wizard);
    } else if let Some(position) = cursor {
        frame.set_cursor_position(position);
    }
}

fn draw_preview(frame: &mut ratatui::Frame, wizard: &Wizard, area: Rect) {
    let theme = Theme::new(wizard.no_color);
    frame.render_widget(Block::default().style(theme.panel()), area);
    let error = wizard.draft.host().err();
    let ready = error.is_none();
    let mut lines = vec![
        Line::from(Span::styled(
            wizard.language.text("Connection preview", "连接预览"),
            theme.accent(),
        )),
        Line::from(""),
        Line::from(Span::styled(
            crate::redact::escape_controls(wizard.draft.alias.value()),
            theme.text().add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            wizard.draft.mode.label(wizard.language),
            theme.muted(),
        )),
        Line::from(Span::styled(
            crate::redact::escape_controls(wizard.draft.address.value()),
            theme.text(),
        )),
        Line::from(format!(
            "{} {}  ·  #{}",
            wizard.language.text("Port", "端口"),
            wizard.draft.port.value(),
            wizard.draft.number.value()
        )),
        Line::from(""),
        Line::from(Span::styled(
            wizard.language.text("Authentication", "认证方式"),
            theme.subtle(),
        )),
        Line::from(Span::styled(
            wizard.draft.value(5, wizard.language),
            theme.text(),
        )),
        Line::from(Span::styled(
            if wizard.host_key_trusted {
                wizard.language.text("Host key verified", "主机密钥已核对")
            } else if wizard.host_keys.is_empty() {
                wizard
                    .language
                    .text("Host key not fetched", "尚未获取主机密钥")
            } else {
                wizard
                    .language
                    .text("Verify fingerprints before trusting", "信任前请核对指纹")
            },
            if wizard.host_key_trusted {
                theme.success()
            } else {
                theme.warning()
            },
        )),
        Line::from(""),
        Line::from(Span::styled(
            wizard.language.text("Policy", "策略"),
            theme.subtle(),
        )),
        Line::from(format!(
            "{} · {:?}",
            crate::redact::escape_controls(wizard.draft.environment.value()),
            wizard.draft.platform
        )),
        Line::from(format!(
            "{}: {}",
            wizard.language.text("Raw commands", "原始命令"),
            wizard.draft.value(9, wizard.language)
        )),
        Line::from(format!(
            "{}: {}",
            wizard.language.text("Approval", "审批策略"),
            wizard.draft.value(10, wizard.language)
        )),
        Line::from(""),
    ];
    let message = error
        .map(|error| crate::i18n::error_message(&error, wizard.language))
        .unwrap_or_else(|| wizard.language.text("Ready to save", "可以保存").into());
    lines.push(Line::from(Span::styled(
        crate::redact::sanitize(&message),
        if ready {
            theme.success()
        } else {
            theme.warning()
        },
    )));
    if wizard.draft.platform == Platform::Windows {
        lines.push(Line::from(Span::styled(
            wizard.language.text(
                "Non-interactive PowerShell is not implemented.",
                "尚未实现非交互 PowerShell。",
            ),
            theme.warning(),
        )));
    }
    if wizard.draft.mode == ConnectionMode::Telnet {
        lines.push(Line::from(Span::styled(
            wizard.language.text(
                "INSECURE: Telnet is unencrypted.",
                "不安全：Telnet 未加密。",
            ),
            theme.error(),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        wizard.language.text(
            "Secrets stay hidden. Saving does not require a successful test.",
            "秘密保持隐藏；保存前不要求测试成功。",
        ),
        theme.subtle(),
    )));
    frame.render_widget(
        Paragraph::new(lines)
            .style(theme.text())
            .wrap(Wrap { trim: true }),
        wizard_inset(area, 2, 1),
    );
}

fn draw_wizard_modal(frame: &mut ratatui::Frame, wizard: &Wizard) {
    let theme = Theme::new(wizard.no_color);
    wizard.mouse_hits.borrow_mut().clear();
    let area = frame.area();
    let width = area.width.saturating_sub(4).clamp(1, 78).min(area.width);
    let inner_width = width.saturating_sub(4).max(1) as usize;
    let message = crate::redact::sanitize(&wizard.message);
    let mut message_lines = Vec::new();
    for line in message.lines() {
        let mut current = String::new();
        let mut cells = 0;
        for character in line.chars() {
            let width = display_width(&character.to_string());
            if cells + width > inner_width && !current.is_empty() {
                message_lines.push(Line::from(std::mem::take(&mut current)));
                cells = 0;
            }
            current.push(character);
            cells += width;
        }
        message_lines.push(Line::from(current));
    }
    let text_rows = message_lines.len();
    let height = (text_rows as u16 + 6).max(9).min(area.height);
    let modal = Rect::new(
        area.x + area.width.saturating_sub(width) / 2,
        area.y + area.height.saturating_sub(height) / 2,
        width,
        height,
    );
    frame.render_widget(Clear, modal);
    frame.render_widget(
        Block::default()
            .borders(Borders::ALL)
            .border_style(theme.border())
            .style(theme.panel())
            .title(wizard.language.text(
                if wizard.exit_prompt {
                    " Leave host setup "
                } else {
                    " Verify host keys "
                },
                if wizard.exit_prompt {
                    " 离开主机配置 "
                } else {
                    " 核对主机密钥 "
                },
            )),
        modal,
    );
    let inner = wizard_inset(modal, 2, 1);
    let message_area = Rect::new(
        inner.x,
        inner.y,
        inner.width,
        inner.height.saturating_sub(3),
    );
    frame.render_widget(
        Paragraph::new(message_lines).style(theme.text()),
        message_area,
    );
    let trust_visible = text_rows <= message_area.height as usize;
    wizard.trust_confirmation_visible.set(trust_visible);
    let button_y = inner.bottom().saturating_sub(1);
    let controls = if wizard.exit_prompt {
        vec![
            (
                wizard.language.text(" Save & exit ", " 保存并退出 "),
                WizardMouseAction::ExitSave,
            ),
            (
                wizard.language.text(" Discard ", " 不保存退出 "),
                WizardMouseAction::ExitDiscard,
            ),
            (
                wizard.language.text(" Cancel ", " 取消 "),
                WizardMouseAction::Cancel,
            ),
        ]
    } else if trust_visible {
        vec![
            (
                wizard
                    .language
                    .text(" Trust displayed keys ", " 信任显示的密钥 "),
                WizardMouseAction::ConfirmTrust,
            ),
            (
                wizard.language.text(" Cancel ", " 取消 "),
                WizardMouseAction::Cancel,
            ),
        ]
    } else {
        frame.render_widget(
            Paragraph::new(wizard.language.text(
                "Enlarge the terminal to inspect all fingerprints.",
                "请放大终端以核对全部指纹。",
            ))
            .style(theme.warning()),
            Rect::new(inner.x, button_y.saturating_sub(1), inner.width, 1),
        );
        vec![(
            wizard.language.text(" Cancel ", " 取消 "),
            WizardMouseAction::Cancel,
        )]
    };
    let mut x = inner.x;
    for (label, action) in controls {
        let width = (display_width(label) as u16).min(inner.right().saturating_sub(x));
        let button = Rect::new(x, button_y, width, u16::from(inner.height > 0));
        frame.render_widget(
            Paragraph::new(label).style(if action == WizardMouseAction::Cancel {
                theme.raised()
            } else {
                theme.selected()
            }),
            button,
        );
        add_wizard_hit(wizard, button, action);
        x = x.saturating_add(width + 2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn mouse_wizard() -> (tempfile::TempDir, Wizard) {
        let directory = tempfile::tempdir().expect("test directory");
        let paths = AppPaths::new(Some(directory.path().join("config.toml"))).expect("test paths");
        Config::initialize(&paths.config).expect("test configuration");
        let wizard =
            Wizard::new(&paths, Some("test-only-host".into()), None, true).expect("test wizard");
        (directory, wizard)
    }

    fn render_mouse_wizard(wizard: &Wizard, width: u16, height: u16) {
        let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(width, height))
            .expect("test terminal");
        terminal
            .draw(|frame| draw(frame, wizard))
            .expect("test render");
    }

    fn left_click(x: u16, y: u16) -> MouseEvent {
        MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: x,
            row: y,
            modifiers: KeyModifiers::NONE,
        }
    }

    fn wizard_hit(wizard: &Wizard, action: WizardMouseAction) -> Rect {
        wizard
            .mouse_hits
            .borrow()
            .iter()
            .find(|hit| hit.action == action)
            .expect("visible mouse target")
            .area
    }

    #[test]
    fn mouse_fields_map_unicode_and_masked_horizontal_windows_to_real_cursors() {
        let (_directory, mut wizard) = mouse_wizard();
        wizard.draft.address = TextInput::with_value("主机-very-long-test-only-地址.invalid", 256)
            .expect("public test input");
        wizard.draft.ssh_password = Some(
            TextInput::with_value("test-only-masked-密码-long-value", 4096)
                .expect("masked test input"),
        );
        for language in [
            crate::config::UiLanguage::En,
            crate::config::UiLanguage::ZhCn,
        ] {
            wizard.language = language;
            for index in [2, 13] {
                wizard.focused = index;
                wizard.draft.input_mut(index).unwrap().move_end();
                render_mouse_wizard(&wizard, 48, 18);
                let hit = wizard.mouse_hits.borrow().iter().find(|hit| {
                    matches!(hit.action, WizardMouseAction::Input { index: target, .. } if target == index)
                }).copied().expect("input target");
                let WizardMouseAction::Input { width, .. } = hit.action else {
                    unreachable!()
                };
                let expected = wizard.draft.input(index).unwrap().cursor_at_column(
                    width,
                    (index == 13).then_some('*'),
                    2,
                );
                assert!(
                    expected > 0,
                    "test must exercise a horizontally scrolled window"
                );
                assert!(
                    wizard
                        .handle_mouse(
                            left_click(hit.area.x + 2, hit.area.y),
                            Rect::new(0, 0, 48, 18)
                        )
                        .is_none()
                );
                assert_eq!(wizard.focused, index);
                assert_eq!(wizard.draft.input(index).unwrap().cursor(), expected);
            }
        }
    }

    #[test]
    fn mouse_actions_reuse_keyboard_routes_and_modals_consume_underlying_clicks() {
        let (_directory, mut wizard) = mouse_wizard();
        let area = Rect::new(0, 0, 120, 36);
        render_mouse_wizard(&wizard, area.width, area.height);
        let save = wizard_hit(&wizard, WizardMouseAction::Activate(ACTION_SAVE));
        let key = wizard
            .handle_mouse(left_click(save.x, save.y), area)
            .expect("save key route");
        assert_eq!(key.code, KeyCode::Enter);
        assert!(matches!(wizard.action(), Action::Save));
        assert!(
            wizard.result.is_none(),
            "a pointer handler must not persist data"
        );
        for kind in [
            MouseEventKind::Up(MouseButton::Left),
            MouseEventKind::Drag(MouseButton::Left),
        ] {
            let mut mouse = left_click(save.x, save.y);
            mouse.kind = kind;
            assert!(
                wizard.handle_mouse(mouse, area).is_none(),
                "release/drag must not repeat actions"
            );
        }
        wizard.handle_key(KeyCode::Esc);
        render_mouse_wizard(&wizard, area.width, area.height);
        assert!(
            wizard
                .handle_mouse(left_click(save.x, save.y), area)
                .is_none()
        );
        let cancel = wizard_hit(&wizard, WizardMouseAction::Cancel);
        let key = wizard
            .handle_mouse(left_click(cancel.x, cancel.y), area)
            .expect("cancel key route");
        assert_eq!(key.code, KeyCode::Esc);
        assert!(
            wizard.exit_prompt,
            "the shared key dispatcher owns the modal result"
        );
        wizard.exit_prompt = false;
        wizard.host_key_confirm_pending = true;
        wizard.message = "Verify the displayed test-only fingerprint before trusting.".into();
        render_mouse_wizard(&wizard, area.width, area.height);
        assert!(
            wizard
                .handle_mouse(left_click(save.x, save.y), area)
                .is_none()
        );
        let confirm = wizard_hit(&wizard, WizardMouseAction::ConfirmTrust);
        let key = wizard
            .handle_mouse(left_click(confirm.x, confirm.y), area)
            .expect("trust key route");
        assert_eq!(key.code, KeyCode::Enter);
        assert_eq!(wizard.focused, ACTION_TRUST_HOST_KEY);
        assert!(matches!(wizard.action(), Action::TrustHostKey));
    }

    #[test]
    fn mouse_scroll_and_choice_controls_follow_the_rendered_form_and_resize() {
        let (_directory, mut wizard) = mouse_wizard();
        let area = Rect::new(0, 0, 80, 18);
        render_mouse_wizard(&wizard, area.width, area.height);
        let choice = wizard_hit(&wizard, WizardMouseAction::Cycle(1));
        let original = wizard.draft.mode;
        let label = wizard_hit(&wizard, WizardMouseAction::Focus(1));
        wizard.handle_mouse(left_click(label.x, label.y), area);
        assert_eq!(wizard.draft.mode, original, "field labels only focus");
        wizard.handle_mouse(left_click(choice.x, choice.y), area);
        assert_eq!(wizard.draft.mode, original.next(1));
        for _ in 0..4 {
            let form = wizard.form_area.get();
            wizard.handle_mouse(
                MouseEvent {
                    kind: MouseEventKind::ScrollDown,
                    column: form.x,
                    row: form.y,
                    modifiers: KeyModifiers::NONE,
                },
                area,
            );
            render_mouse_wizard(&wizard, area.width, area.height);
        }
        assert!(wizard.form_offset.get() > 0);
        assert!(
            wizard
                .mouse_hits
                .borrow()
                .iter()
                .any(|hit| hit.action == WizardMouseAction::Focus(wizard.focused))
        );
        let old_focus = wizard.focused;
        assert!(
            wizard
                .handle_mouse(left_click(choice.x, choice.y), Rect::new(0, 0, 81, 18))
                .is_none()
        );
        assert_eq!(wizard.focused, old_focus);
        assert!(
            wizard.mouse_hits.borrow().is_empty(),
            "resize invalidates old coordinates"
        );
        render_mouse_wizard(&wizard, 1, 1);
        assert!(wizard.mouse_hits.borrow().is_empty());
    }

    #[test]
    fn clipped_host_key_modal_never_exposes_a_confirmation_hit() {
        let (_directory, mut wizard) = mouse_wizard();
        wizard.host_key_confirm_pending = true;
        wizard.message = "test-only fingerprint requiring explicit inspection\n".repeat(15);
        render_mouse_wizard(&wizard, 48, 14);
        assert!(!wizard.trust_confirmation_visible.get());
        assert!(
            !wizard
                .mouse_hits
                .borrow()
                .iter()
                .any(|hit| hit.action == WizardMouseAction::ConfirmTrust)
        );
        assert!(
            wizard
                .mouse_hits
                .borrow()
                .iter()
                .all(|hit| hit.action == WizardMouseAction::Cancel)
        );
    }

    #[test]
    fn busy_wizard_ignores_clicks_and_wheel_without_launching_another_action() {
        let (_directory, mut wizard) = mouse_wizard();
        let area = Rect::new(0, 0, 120, 36);
        render_mouse_wizard(&wizard, area.width, area.height);
        let save = wizard_hit(&wizard, WizardMouseAction::Activate(ACTION_SAVE));
        wizard.host_key_job = Some(HostKeyJob {
            kind: HostKeyJobKind::Fetch,
            alias: "test-only-host".into(),
            host: Host::default(),
            confirmed: Vec::new(),
            started: Instant::now(),
            attempt: 1,
            retries: 1,
            retry_at: None,
            receiver: None,
        });
        let original_focus = wizard.focused;
        assert!(
            wizard
                .handle_mouse(left_click(save.x, save.y), area)
                .is_none()
        );
        let mut wheel = left_click(save.x, save.y);
        wheel.kind = MouseEventKind::ScrollDown;
        assert!(wizard.handle_mouse(wheel, area).is_none());
        assert_eq!(wizard.focused, original_focus);
        assert!(wizard.action_job.is_none());
    }

    #[test]
    fn export_fixture_wizard_previews_when_requested() {
        let Some(output) = std::env::var_os("REMXO_TUI_PREVIEW_DIR") else {
            return;
        };
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(&output).expect("preview output directory");
        let (_directory, mut wizard) = mouse_wizard();
        wizard.no_color = false;
        wizard.draft.address =
            TextInput::with_value("prod.example.invalid", 256).expect("test address");
        wizard.draft.username = TextInput::with_value("deploy", 256).expect("test username");
        wizard.draft.environment =
            TextInput::with_value("production", 256).expect("test environment");
        wizard.draft.auth = AuthMode::VaultPassword;
        wizard.draft.ssh_password = Some(
            TextInput::with_value("test-only-preview-masked-value", 4096).expect("masked input"),
        );
        for (language, name) in [
            (crate::config::UiLanguage::En, "en"),
            (crate::config::UiLanguage::ZhCn, "zh-CN"),
        ] {
            wizard.language = language;
            wizard.message = language.text(
                "Complete fields. Enter moves through Connection → Policy → Review; Esc opens exit options.",
                "填写字段，Enter 依次进入连接、策略和复核；Esc 打开退出选项。",
            ).into();
            for (width, height) in [(120, 36), (80, 28)] {
                wizard.focused = 5;
                let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(width, height))
                    .expect("preview terminal");
                terminal
                    .draw(|frame| draw(frame, &wizard))
                    .expect("preview render");
                let color = |value: Color| match value {
                    Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
                    value => format!("{value:?}"),
                };
                let cells: Vec<_> = terminal.backend().buffer().content().iter().map(|cell| serde_json::json!({
                    "symbol": cell.symbol(), "fg": color(cell.fg), "bg": color(cell.bg), "modifier": format!("{:?}", cell.modifier),
                })).collect();
                let data = serde_json::to_vec(
                    &serde_json::json!({"width": width, "height": height, "cells": cells}),
                )
                .expect("preview JSON");
                assert!(
                    !String::from_utf8_lossy(&data)
                        .contains(wizard.draft.ssh_password.as_ref().unwrap().value()),
                    "secret rendered"
                );
                std::fs::write(
                    output.join(format!("wizard-{name}-{width}x{height}.json")),
                    data,
                )
                .expect("preview file");
            }
        }
    }

    #[test]
    fn field_labels_fit_their_display_columns() {
        for width in 0..35 {
            for label in [
                "SSH password / key passphrase",
                "确认 Telnet 不加密风险",
                "é主机",
            ] {
                let padded = pad_display(label, width);
                assert_eq!(display_width(&padded), width);
            }
        }
        assert_eq!(pad_display("Port", 6), "Port  ");
        assert_eq!(pad_display("主机别名", 5), "主机…");
    }

    #[test]
    fn exit_choices_stay_visible_on_a_small_terminal() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let paths = AppPaths::new(Some(directory.path().join("config.toml")))
            .unwrap_or_else(|error| panic!("paths: {error}"));
        Config::initialize(&paths.config).unwrap_or_else(|error| panic!("config: {error}"));
        let mut wizard =
            Wizard::new(&paths, None, None, true).unwrap_or_else(|error| panic!("wizard: {error}"));
        for language in [
            crate::config::UiLanguage::En,
            crate::config::UiLanguage::ZhCn,
        ] {
            wizard.language = language;
            wizard.handle_key(KeyCode::Esc);
            let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(47, 13))
                .unwrap_or_else(|error| panic!("terminal: {error}"));
            terminal
                .draw(|frame| draw(frame, &wizard))
                .unwrap_or_else(|error| panic!("draw: {error}"));
            let buffer = terminal.backend().buffer();
            let content = buffer
                .content()
                .iter()
                .map(|cell| cell.symbol())
                .collect::<String>();
            let compact = content.replace(' ', "");
            assert!(compact.contains(language.text("Entertoexitwithoutsaving", "Enter不保存退出")));
            assert!(compact.contains(language.text("Esctocancel", "Esc取消")));
        }
    }

    #[test]
    fn wizard_resizes_with_masked_credentials_and_monochrome_styles() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let paths = AppPaths::new(Some(directory.path().join("config.toml")))
            .unwrap_or_else(|error| panic!("paths: {error}"));
        Config::initialize(&paths.config).unwrap_or_else(|error| panic!("config: {error}"));
        let mut wizard = Wizard::new(&paths, Some("test-only-host".into()), None, true)
            .unwrap_or_else(|error| panic!("wizard: {error}"));
        wizard.draft.auth = AuthMode::VaultPassword;
        wizard.draft.ssh_password = Some(
            TextInput::with_value("test-only-hidden-wizard-value", 4096)
                .unwrap_or_else(|error| panic!("test input: {error}")),
        );
        wizard.focused = 13;
        for language in [
            crate::config::UiLanguage::En,
            crate::config::UiLanguage::ZhCn,
        ] {
            wizard.language = language;
            for (width, height) in [(1, 1), (47, 13), (48, 14), (60, 18), (120, 36)] {
                let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(width, height))
                    .unwrap_or_else(|error| panic!("terminal: {error}"));
                terminal
                    .draw(|frame| draw(frame, &wizard))
                    .unwrap_or_else(|error| panic!("draw: {error}"));
                let buffer = terminal.backend().buffer();
                let content = buffer
                    .content()
                    .iter()
                    .map(|cell| cell.symbol())
                    .collect::<String>();
                // Never include the secret in an assertion failure message.
                assert!(
                    !content.contains(wizard.draft.ssh_password.as_ref().unwrap().value()),
                    "secret rendered"
                );
                assert!(
                    buffer
                        .content()
                        .iter()
                        .all(|cell| cell.fg == Color::Reset && cell.bg == Color::Reset)
                );
                if width >= 48 && height >= 14 {
                    assert!(
                        content.contains("***"),
                        "focused secret must remain masked after resize"
                    );
                    let cursor = terminal
                        .get_cursor_position()
                        .unwrap_or_else(|error| panic!("cursor: {error}"));
                    assert!(cursor.x < width && cursor.y < height);
                }
            }
        }
    }

    #[test]
    fn editing_endpoint_invalidates_fetched_and_trusted_host_keys() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let paths = AppPaths::new(Some(directory.path().join("config.toml")))
            .unwrap_or_else(|error| panic!("paths: {error}"));
        Config::initialize(&paths.config).unwrap_or_else(|error| panic!("config: {error}"));
        let mut wizard = Wizard::new(&paths, None, None, false)
            .unwrap_or_else(|error| panic!("wizard: {error}"));
        wizard.draft.mode = ConnectionMode::DirectSsh;
        wizard.draft.address = TextInput::with_value("192.0.2.20", 256)
            .unwrap_or_else(|error| panic!("address: {error}"));
        wizard.draft.port =
            TextInput::with_value("2222", 5).unwrap_or_else(|error| panic!("port: {error}"));
        wizard.host_keys = vec![crate::hostkey::FetchedHostKey {
            key_type: "ED25519".into(),
            protocol_key_type: "ssh-ed25519".into(),
            key_blob: "AAAAC3NzaC1lZDI1NTE5AAAAINMQ87JJskPp8Dx9BOCQgB/o/QEfIbo20d6/qzHHWDrP".into(),
            fingerprint: "SHA256:do-not-trust-after-edit".into(),
            line: "[192.0.2.20]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINMQ87JJskPp8Dx9BOCQgB/o/QEfIbo20d6/qzHHWDrP".into(),
        }];
        wizard.host_key_trusted = true;
        wizard.host_key_confirm_pending = true;

        wizard.focused = 4;
        wizard.draft.port =
            TextInput::with_value("2222", 5).unwrap_or_else(|error| panic!("port: {error}"));
        wizard.handle_key(KeyCode::Backspace);
        assert!(
            wizard.host_keys.is_empty(),
            "port={} changed={} pending={}",
            wizard.draft.port.value(),
            wizard.draft.host_key_connection_changed,
            wizard.host_key_confirm_pending
        );
        assert!(!wizard.host_key_trusted);
        assert!(!wizard.host_key_confirm_pending);
        assert!(wizard.message.contains("Fetch and verify"));
    }

    #[test]
    fn stale_fetched_host_keys_are_discarded_after_connection_edits() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let paths = AppPaths::new(Some(directory.path().join("config.toml")))
            .unwrap_or_else(|error| panic!("paths: {error}"));
        Config::initialize(&paths.config).unwrap_or_else(|error| panic!("config: {error}"));
        let mut wizard = Wizard::new(&paths, None, None, false)
            .unwrap_or_else(|error| panic!("wizard: {error}"));
        let mut host = Host {
            hostname: Some("192.0.2.20".into()),
            ..Host::default()
        };
        wizard.draft.mode = ConnectionMode::DirectSsh;
        wizard.draft.address = TextInput::with_value("192.0.2.20", 256)
            .unwrap_or_else(|error| panic!("address: {error}"));
        let (sender, receiver) = oneshot::channel();
        wizard.host_key_job = Some(HostKeyJob {
            kind: HostKeyJobKind::Fetch,
            alias: "isolated".into(),
            host: host.clone(),
            confirmed: Vec::new(),
            started: Instant::now(),
            attempt: 1,
            retries: 1,
            retry_at: None,
            receiver: Some(receiver),
        });
        host.hostname = Some(("192.0.2.21").into());
        wizard.draft.address = TextInput::with_value("192.0.2.21", 256)
            .unwrap_or_else(|error| panic!("address: {error}"));
        let _ = sender.send(Ok(HostKeyJobOutput::Keys {
            keys: Vec::new(),
            host: Host {
                hostname: Some("192.0.2.20".into()),
                ..host
            },
        }));
        wizard.update_host_key_job();
        assert!(wizard.host_key_job.is_none());
        assert!(wizard.host_keys.is_empty());
        assert!(wizard.failed);
        assert!(wizard.message.contains("Discarded host keys"));
    }

    #[test]
    fn choices_preserve_posix_and_security_defaults() {
        let mut config = Config::default();
        config.hosts.insert(
            "existing".into(),
            Host {
                number: Some(4),
                hostname: Some("192.0.2.1".into()),
                ..Host::default()
            },
        );
        let mut draft = Draft::new(Some("prod".into()), None, &config, false)
            .unwrap_or_else(|error| panic!("draft: {error}"));
        draft.address = TextInput::with_value("real-prod", 256)
            .unwrap_or_else(|error| panic!("address: {error}"));
        let (alias, host) = draft
            .host()
            .unwrap_or_else(|error| panic!("draft: {error}"));
        assert_eq!(alias, "prod");
        assert_eq!(host.number, Some(5));
        assert_eq!(host.approval, ApprovalMode::Writes);
        assert_eq!(host.shell, ShellKind::Posix);
        assert!(!host.insecure_acknowledged);
        assert!(!draft.configure_sudo);
        draft.mode = ConnectionMode::Telnet;
        draft.insecure_acknowledged = false;
        assert!(draft.host().is_err());
    }

    #[test]
    fn text_editing_keeps_numeric_fields_bounded_and_not_secret() {
        let mut draft = Draft::new(None, None, &Config::default(), false)
            .unwrap_or_else(|error| panic!("draft: {error}"));
        draft.type_character(4, '2');
        draft.type_character(4, '2');
        draft.type_character(4, 'x');
        assert_eq!(draft.port.value(), "2222");
        draft.backspace(4);
        assert_eq!(draft.port.value(), "222");
        draft.clear(2);
        assert!(draft.host().is_err());
    }

    #[test]
    fn text_fields_accept_spaces_without_changing_choices() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let paths = AppPaths::new(Some(directory.path().join("config.toml")))
            .unwrap_or_else(|error| panic!("paths: {error}"));
        crate::config::Config::initialize(&paths.config)
            .unwrap_or_else(|error| panic!("config: {error}"));
        let mut wizard = Wizard::new(&paths, None, None, false)
            .unwrap_or_else(|error| panic!("wizard: {error}"));
        wizard.focused = 13;
        wizard.draft.ssh_password = Some(
            TextInput::with_value("two", 4096).unwrap_or_else(|error| panic!("secret: {error}")),
        );
        let auth = wizard.draft.auth;
        wizard.handle_key(KeyCode::Char(' '));
        wizard.handle_key(KeyCode::Char('x'));
        assert_eq!(
            wizard
                .draft
                .ssh_password
                .as_ref()
                .map(|value| value.value()),
            Some("two x"),
            "space must stay in a password rather than cycling authentication"
        );
        assert_eq!(wizard.draft.auth, auth);
        wizard.focused = 14;
        wizard.draft.private_key_path =
            TextInput::with_value("with", 512).unwrap_or_else(|error| panic!("path: {error}"));
        wizard.handle_key(KeyCode::Char(' '));
        wizard.handle_key(KeyCode::Char('k'));
        assert_eq!(wizard.draft.private_key_path.value(), "with k");
    }

    #[test]
    fn secret_values_are_never_rendered() {
        let mut draft = Draft::new(None, None, &Config::default(), false)
            .unwrap_or_else(|error| panic!("draft: {error}"));
        draft.auth = AuthMode::VaultPassword;
        draft.ssh_password = Some(
            TextInput::with_value("test-only-never-render-this", 4096)
                .unwrap_or_else(|error| panic!("secret: {error}")),
        );
        let expected_mask = "*".repeat(
            draft
                .ssh_password
                .as_ref()
                .map(TextInput::len_chars)
                .unwrap_or_default(),
        );
        assert_eq!(
            draft.value(13, crate::config::UiLanguage::En),
            expected_mask
        );
        assert_eq!(
            draft.value(13, crate::config::UiLanguage::ZhCn),
            expected_mask
        );
        assert!(
            !draft
                .value(13, crate::config::UiLanguage::En)
                .contains("test-only-never-render-this")
        );
    }

    #[test]
    fn edit_reuses_credentials_and_rotates_only_when_explicitly_replaced() {
        let original = Host {
            hostname: Some("oracle.example".into()),
            username: Some("ubuntu".into()),
            auth: AuthMode::VaultKey,
            credential: Some("oracle-production".into()),
            ..Host::default()
        };
        let mut draft = Draft::new(
            Some("oracle".into()),
            Some(original.clone()),
            &Config::default(),
            true,
        )
        .unwrap_or_else(|error| panic!("draft: {error}"));
        let (_, unchanged) = draft
            .host()
            .unwrap_or_else(|error| panic!("unchanged: {error}"));
        assert_eq!(unchanged.credential, original.credential);
        assert!(draft.reuse_credentials());

        draft.move_home(0);
        draft.delete(0);
        assert_eq!(draft.alias.value(), "oracle");
        draft.paste(14, "\"C:\\test\\id_ed25519\"");
        let (_, rotated) = draft
            .host()
            .unwrap_or_else(|error| panic!("rotated: {error}"));
        assert_eq!(draft.private_key_path(), "C:\\test\\id_ed25519");
        assert!(!draft.reuse_credentials());
        assert_ne!(rotated.credential, original.credential);
        assert!(
            rotated
                .credential
                .as_deref()
                .is_some_and(|stem| stem.starts_with("oracle:rotation:"))
        );
    }

    #[tokio::test]
    async fn nonsecret_edit_does_not_require_a_running_broker_or_secret_reentry() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let paths = AppPaths::new(Some(directory.path().join("config.toml")))
            .unwrap_or_else(|error| panic!("paths: {error}"));
        crate::config::Config::initialize(&paths.config)
            .unwrap_or_else(|error| panic!("config: {error}"));
        let original = Host {
            hostname: Some("192.0.2.40".into()),
            username: Some("ubuntu".into()),
            auth: AuthMode::VaultPassword,
            credential: Some("oracle-original".into()),
            ..Host::default()
        };
        crate::host::add_host(&paths, "oracle", original.clone())
            .unwrap_or_else(|error| panic!("add: {error}"));
        let mut wizard = Wizard::with_original(
            &paths,
            Some("oracle".into()),
            Some(original.clone()),
            Some(original),
            true,
        )
        .unwrap_or_else(|error| panic!("wizard: {error}"));
        wizard.draft.clear(3);
        wizard.draft.paste(3, "opc");
        let (alias, host) = wizard
            .draft
            .host()
            .unwrap_or_else(|error| panic!("draft host: {error}"));
        persist_host_data(
            &paths,
            &alias,
            &host,
            wizard.original.as_ref(),
            &wizard.draft,
        )
        .await
        .unwrap_or_else(|error| panic!("persist: {error}"));
        let after = Config::load(&paths.config).unwrap_or_else(|error| panic!("load: {error}"));
        assert_eq!(after.hosts.get("oracle"), Some(&host));
        assert_eq!(host.username.as_deref(), Some("opc"));
        assert_eq!(host.credential.as_deref(), Some("oracle-original"));
    }

    #[test]
    fn chinese_language_changes_wizard_controls() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let paths = AppPaths::new(Some(directory.path().join("config.toml")))
            .unwrap_or_else(|error| panic!("paths: {error}"));
        crate::config::Config::initialize_with_language(
            &paths.config,
            crate::config::UiLanguage::ZhCn,
        )
        .unwrap_or_else(|error| panic!("config: {error}"));
        let mut wizard = Wizard::new(&paths, Some("prod-01".into()), None, false)
            .unwrap_or_else(|error| panic!("wizard: {error}"));
        wizard.focused = 19;
        let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(120, 36))
            .unwrap_or_else(|error| panic!("terminal: {error}"));
        terminal
            .draw(|frame| draw(frame, &wizard))
            .unwrap_or_else(|error| panic!("draw: {error}"));
        let content = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>();
        let compact = content.replace(' ', "");
        assert!(compact.contains("获取主机密钥"));
        assert!(compact.contains("信任主机密钥"));
        assert!(compact.contains("测试连接"));
        assert!(compact.contains("保存"));
        assert!(compact.contains("保存并退出"));
        assert!(compact.contains("退出"));
        assert!(compact.contains("认证方式"));
    }

    #[test]
    fn edit_actions_are_bios_style_and_save_test_stays_in_the_wizard() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let paths = AppPaths::new(Some(directory.path().join("config.toml")))
            .unwrap_or_else(|error| panic!("paths: {error}"));
        crate::config::Config::initialize(&paths.config)
            .unwrap_or_else(|error| panic!("config: {error}"));
        let host = Host {
            hostname: Some("192.0.2.10".into()),
            ..Host::default()
        };
        let mut wizard = Wizard::with_original(
            &paths,
            Some("prod-01".into()),
            Some(host.clone()),
            Some(host),
            false,
        )
        .unwrap_or_else(|error| panic!("wizard: {error}"));
        assert_eq!(field_label(&wizard, 15), "[ Fetch host key ]");
        assert_eq!(field_label(&wizard, 16), "[ Trust host key ]");
        assert_eq!(field_label(&wizard, 17), "[ Save & test ]");
        assert_eq!(field_label(&wizard, 18), "[ Save ]");
        assert_eq!(field_label(&wizard, 19), "[ Save & exit ]");
        assert_eq!(field_label(&wizard, 20), "[ Exit ]");

        wizard.focused = 15;
        assert!(matches!(wizard.action(), Action::FetchHostKey));
        wizard.focused = 16;
        assert!(matches!(wizard.action(), Action::TrustHostKey));
        wizard.focused = 17;
        assert!(matches!(wizard.action(), Action::SaveTest));
        wizard.focused = 18;
        assert!(matches!(wizard.action(), Action::Save));
        wizard.focused = 19;
        assert!(matches!(wizard.action(), Action::SaveExit));
        wizard.focused = 20;
        assert!(matches!(wizard.action(), Action::Exit));

        wizard.handle_key_event(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
        assert!(wizard.exit_prompt);
        assert!(wizard.result.is_none());
    }

    #[test]
    fn wizard_renders_fields_and_review_actions_inside_the_viewport() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let paths = AppPaths::new(Some(directory.path().join("config.toml")))
            .unwrap_or_else(|error| panic!("paths: {error}"));
        crate::config::Config::initialize(&paths.config)
            .unwrap_or_else(|error| panic!("config: {error}"));
        let mut wizard = Wizard::new(&paths, Some("prod-01".into()), None, false)
            .unwrap_or_else(|error| panic!("wizard: {error}"));
        wizard.draft.address = TextInput::with_value("example.invalid", 256)
            .unwrap_or_else(|error| panic!("address: {error}"));
        wizard.focused = 19;
        let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(96, 36))
            .unwrap_or_else(|error| panic!("terminal: {error}"));
        terminal
            .draw(|frame| draw(frame, &wizard))
            .unwrap_or_else(|error| panic!("draw: {error}"));
        let content = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>();
        assert!(content.contains("prod-01"));
        assert!(content.contains("Connection"));
        assert!(content.contains("Fetch host key"));
        assert!(content.contains("Trust host key"));
        assert!(content.contains("Test connection"));
        assert!(content.contains("Save"));
        assert!(content.contains("Save & exit"));
        assert!(content.contains("Exit"));
        assert!(!content.contains('\u{1b}'));
    }
}
