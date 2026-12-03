use crate::approval::Approval;
use crate::audit::{AuditEvent, AuditLog};
use crate::broker::{BrokerClient, RpcPayload, RpcRequest};
use crate::config::{AppPaths, AuthMode, Config, Host, TransportKind};
use crate::error::{AppError, Result};
use crate::task::TaskSummary;
use crate::transport::openssh::OpensshTransport;
use crate::tui_theme::Theme;
use crate::tunnel::TunnelSummary;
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
use ratatui::layout::{Constraint, Layout, Margin, Position, Rect};
#[cfg(test)]
use ratatui::style::Color;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use std::io::{Stdout, stdout};
use std::time::Duration;

const PAGES_EN: [&str; 7] = [
    "Hosts",
    "Sessions",
    "Tasks",
    "Approvals",
    "Audit",
    "Backup",
    "Settings",
];
const PAGES_ZH: [&str; 7] = ["主机", "会话", "任务", "审批", "审计", "备份", "设置"];

fn pages(language: crate::config::UiLanguage) -> &'static [&'static str; 7] {
    match language {
        crate::config::UiLanguage::En => &PAGES_EN,
        crate::config::UiLanguage::ZhCn => &PAGES_ZH,
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Focus {
    #[default]
    Navigation,
    Content,
}

struct App {
    page: usize,
    focus: Focus,
    selected: usize,
    help: bool,
    search: crate::text_input::TextInput,
    searching: bool,
    message: String,
    tasks: Vec<TaskSummary>,
    approvals: Vec<Approval>,
    tunnels: Vec<TunnelSummary>,
    audit: Vec<AuditEvent>,
    vault_locked: bool,
    broker_available: bool,
    no_color: bool,
    language: crate::config::UiLanguage,
    viewport_offsets: [std::cell::Cell<usize>; 7],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HitAction {
    Page(usize),
    Select(usize),
    Key(KeyCode),
    Filter { start: u16, width: u16 },
    ClearFilter,
    CloseHelp,
}

#[derive(Default)]
struct HitMap {
    area: Rect,
    page: usize,
    query: String,
    modal: bool,
    list: Option<Rect>,
    targets: Vec<(Rect, HitAction)>,
}

impl HitMap {
    fn add(&mut self, area: Rect, action: HitAction) {
        if area.width > 0 && area.height > 0 {
            self.targets.push((area, action));
        }
    }
}

fn mouse_input(
    app: &mut App,
    hits: &HitMap,
    mouse: MouseEvent,
    area: Rect,
    count: usize,
) -> Option<KeyCode> {
    if hits.area != area
        || hits.page != app.page
        || hits.query != app.search.value()
        || hits.modal != app.help
    {
        return None;
    }
    let position = Position::new(mouse.column, mouse.row);
    if let MouseEventKind::ScrollDown | MouseEventKind::ScrollUp = mouse.kind {
        if !app.help && hits.list.is_some_and(|area| area.contains(position)) {
            app.focus = Focus::Content;
            let code = if mouse.kind == MouseEventKind::ScrollDown {
                KeyCode::PageDown
            } else {
                KeyCode::PageUp
            };
            navigate(app, code, count, 3);
        }
        return None;
    }
    if mouse.kind != MouseEventKind::Down(MouseButton::Left) {
        return None;
    }
    let action = hits
        .targets
        .iter()
        .rev()
        .find(|(area, _)| area.contains(position))
        .map(|(_, action)| *action)?;
    if app.help {
        if action == HitAction::CloseHelp {
            app.help = false;
        }
        return None;
    }
    match action {
        HitAction::Page(page) => {
            app.searching = false;
            app.focus = if area.width >= 100 {
                Focus::Navigation
            } else {
                Focus::Content
            };
            switch_page(app, page);
        }
        HitAction::Select(index) => {
            app.searching = false;
            app.focus = Focus::Content;
            app.selected = index.min(count.saturating_sub(1));
        }
        HitAction::Filter { start, width } => {
            app.searching = true;
            app.focus = Focus::Content;
            let cursor = app.search.cursor_at_column(
                width as usize,
                None,
                mouse.column.saturating_sub(start) as usize,
            );
            app.search.set_cursor(cursor);
        }
        HitAction::ClearFilter => {
            app.focus = Focus::Content;
            app.search.clear();
            app.selected = 0;
            app.searching = false;
        }
        HitAction::Key(code) => {
            app.searching = false;
            app.focus = Focus::Content;
            return Some(code);
        }
        HitAction::CloseHelp => {}
    }
    None
}

impl Default for App {
    fn default() -> Self {
        Self {
            page: 0,
            focus: Focus::Navigation,
            selected: 0,
            help: false,
            search: crate::text_input::TextInput::new(256),
            searching: false,
            message: "Ready".into(),
            tasks: Vec::new(),
            approvals: Vec::new(),
            tunnels: Vec::new(),
            audit: Vec::new(),
            vault_locked: true,
            broker_available: false,
            no_color: false,
            language: crate::config::UiLanguage::En,
            viewport_offsets: std::array::from_fn(|_| std::cell::Cell::new(0)),
        }
    }
}

enum SettingsAction {
    Language,
    Timeout(i64),
    MaxOutput(i64),
}

fn switch_page(app: &mut App, page: usize) {
    let page = page.min(PAGES_EN.len() - 1);
    if page == app.page {
        return;
    }
    app.page = page;
    app.selected = 0;
    app.viewport_offsets[app.page].set(0);
}

/// Returns true when navigation consumed the key, before any page action runs.
fn navigation_input(app: &mut App, code: KeyCode, sidebar: bool) -> bool {
    if !sidebar {
        app.focus = Focus::Content;
    }
    match code {
        KeyCode::Tab | KeyCode::Right if code == KeyCode::Tab || !sidebar => {
            switch_page(app, (app.page + 1) % PAGES_EN.len());
        }
        KeyCode::BackTab | KeyCode::Left if code == KeyCode::BackTab || !sidebar => {
            switch_page(app, (app.page + PAGES_EN.len() - 1) % PAGES_EN.len());
        }
        KeyCode::Left => app.focus = Focus::Navigation,
        KeyCode::Right => app.focus = Focus::Content,
        KeyCode::Enter if app.focus == Focus::Navigation => app.focus = Focus::Content,
        KeyCode::Up | KeyCode::Char('k') if app.focus == Focus::Navigation => {
            switch_page(app, app.page.saturating_sub(1));
        }
        KeyCode::Down | KeyCode::Char('j') if app.focus == Focus::Navigation => {
            switch_page(app, app.page + 1);
        }
        KeyCode::Home | KeyCode::PageUp if app.focus == Focus::Navigation => switch_page(app, 0),
        KeyCode::End | KeyCode::PageDown if app.focus == Focus::Navigation => {
            switch_page(app, PAGES_EN.len() - 1);
        }
        _ => return false,
    }
    true
}

fn content_selection(app: &App, area: Rect) -> Style {
    let theme = Theme::new(app.no_color);
    if app.focus == Focus::Content || area.width < 100 {
        theme.selected()
    } else {
        theme.raised()
    }
}

fn item_count(app: &App, config: Option<&Config>) -> usize {
    match app.page {
        0 => config.map_or(0, |config| filtered_hosts(config, app.search.value()).len()),
        1 => app.tunnels.len(),
        2 => app.tasks.len(),
        3 => app.approvals.len(),
        4 => app.audit.len(),
        5 => 3,
        6 => 6,
        _ => 0,
    }
}

fn navigate(app: &mut App, code: KeyCode, count: usize, step: usize) {
    app.selected = match code {
        KeyCode::Home => 0,
        KeyCode::End => count.saturating_sub(1),
        KeyCode::Down | KeyCode::Char('j') => app.selected.saturating_add(1),
        KeyCode::Up | KeyCode::Char('k') => app.selected.saturating_sub(1),
        KeyCode::PageDown => app.selected.saturating_add(step),
        KeyCode::PageUp => app.selected.saturating_sub(step),
        _ => app.selected,
    }
    .min(count.saturating_sub(1));
}

fn change_settings(paths: &AppPaths, app: &mut App, action: SettingsAction) -> Result<String> {
    let mut config = Config::load(&paths.config)?;
    match action {
        SettingsAction::Language => {
            config.settings.language = match config.settings.language {
                crate::config::UiLanguage::En => crate::config::UiLanguage::ZhCn,
                crate::config::UiLanguage::ZhCn => crate::config::UiLanguage::En,
            };
        }
        SettingsAction::Timeout(delta) => {
            let current = config.settings.timeout_seconds.min(i64::MAX as u64) as i64;
            config.settings.timeout_seconds = current.saturating_add(delta).clamp(5, 3600) as u64;
        }
        SettingsAction::MaxOutput(delta) => {
            let current = config.settings.max_output.min(i64::MAX as usize) as i64;
            config.settings.max_output =
                current.saturating_add(delta).clamp(1024, 64 * 1024 * 1024) as usize;
        }
    }
    config.save(&paths.config)?;
    app.language = config.settings.language;
    Ok(match config.settings.language {
        crate::config::UiLanguage::ZhCn => format!(
            "设置已保存：语言 {}，超时 {} 秒，输出上限 {} 字节。",
            "zh-CN", config.settings.timeout_seconds, config.settings.max_output
        ),
        crate::config::UiLanguage::En => format!(
            "Settings saved: language {}, timeout {}s, max output {} bytes.",
            "en", config.settings.timeout_seconds, config.settings.max_output
        ),
    })
}

pub async fn run(paths: AppPaths) -> Result<()> {
    run_with_options(paths, false).await
}

pub async fn run_with_options(paths: AppPaths, no_color: bool) -> Result<()> {
    let no_color = no_color || std::env::var_os("NO_COLOR").is_some();
    enable_raw_mode().map_err(|e| AppError::io("enable TUI raw mode", e))?;
    if let Err(error) = execute!(
        stdout(),
        EnterAlternateScreen,
        EnableBracketedPaste,
        EnableMouseCapture
    ) {
        let _ = execute!(
            stdout(),
            DisableMouseCapture,
            DisableBracketedPaste,
            LeaveAlternateScreen,
            Show
        );
        let _ = disable_raw_mode();
        return Err(AppError::io("enter alternate screen", error));
    }
    let backend = CrosstermBackend::new(stdout());
    let result = match Terminal::new(backend) {
        Ok(terminal) => run_loop(terminal, paths, no_color).await,
        Err(error) => Err(AppError::io("create TUI terminal", error)),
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

async fn run_loop(
    mut terminal: Terminal<CrosstermBackend<Stdout>>,
    paths: AppPaths,
    no_color: bool,
) -> Result<()> {
    let language = Config::load(&paths.config)
        .map(|config| config.settings.language)
        .unwrap_or_default();
    let mut app = App {
        no_color,
        language,
        message: language.text("Ready", "就绪").into(),
        ..App::default()
    };
    let client = BrokerClient::new(paths.clone());
    let _ = client.ensure_running().await;
    let mut last_refresh = std::time::Instant::now() - Duration::from_secs(3);
    loop {
        if last_refresh.elapsed() >= Duration::from_secs(2) {
            refresh(&client, &mut app).await;
            if let Ok(log) = AuditLog::new(&paths.audit()) {
                app.audit = log.recent(50).unwrap_or_default();
            }
            last_refresh = std::time::Instant::now();
        }
        let config = Config::load(&paths.config);
        app.selected = app
            .selected
            .min(item_count(&app, config.as_ref().ok()).saturating_sub(1));
        let mut hits = HitMap::default();
        terminal
            .draw(|frame| hits = draw(frame, &app, config.as_ref().ok()))
            .map_err(|e| AppError::io("draw TUI", e))?;
        if !event::poll(Duration::from_millis(250))
            .map_err(|e| AppError::io("poll TUI input", e))?
        {
            continue;
        }
        let incoming = event::read().map_err(|e| AppError::io("read TUI input", e))?;
        if app.searching
            && let Event::Paste(text) = incoming
        {
            let _ = app.search.paste(&text);
            app.selected = 0;
            continue;
        }
        let incoming = match incoming {
            Event::Resize(width, _) => {
                if width < 100 {
                    app.focus = Focus::Content;
                }
                continue;
            }
            Event::Mouse(mouse) => {
                let size = terminal
                    .size()
                    .map_err(|error| AppError::io("check mouse viewport", error))?;
                let count = item_count(&app, config.as_ref().ok());
                match mouse_input(
                    &mut app,
                    &hits,
                    mouse,
                    Rect::new(0, 0, size.width, size.height),
                    count,
                ) {
                    Some(code) => Event::Key(KeyEvent::new(code, KeyModifiers::NONE)),
                    None => continue,
                }
            }
            incoming => incoming,
        };
        let Event::Key(key) = incoming else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Ok(());
        }
        if app.help {
            if matches!(
                key.code,
                KeyCode::Esc | KeyCode::Char('?' | 'q') | KeyCode::Enter
            ) {
                app.help = false;
            }
            continue;
        }
        if app.searching {
            match key.code {
                KeyCode::Esc => {
                    app.searching = false;
                    app.search.clear();
                    app.selected = 0;
                }
                KeyCode::Enter => app.searching = false,
                KeyCode::Backspace => {
                    app.search.backspace();
                    app.selected = 0;
                }
                KeyCode::Delete => {
                    app.search.delete();
                    app.selected = 0;
                }
                KeyCode::Left => {
                    app.search.move_left();
                }
                KeyCode::Right => {
                    app.search.move_right();
                }
                KeyCode::Home => app.search.move_home(),
                KeyCode::End => app.search.move_end(),
                KeyCode::Char(character) => {
                    let _ = app.search.insert_char(character);
                    app.selected = 0;
                }
                _ => {}
            }
            continue;
        }
        let size = terminal
            .size()
            .map_err(|error| AppError::io("read navigation layout", error))?;
        if navigation_input(&mut app, key.code, size.width >= 100) {
            continue;
        }
        match key.code {
            KeyCode::Char('q') => return Ok(()),
            KeyCode::Esc if app.page == 0 && !app.search.value().is_empty() => {
                app.search.clear();
                app.selected = 0;
            }
            KeyCode::Esc => return Ok(()),
            KeyCode::Char('?') => app.help = true,
            KeyCode::Char('r') => last_refresh = std::time::Instant::now() - Duration::from_secs(3),
            code @ (KeyCode::Down
            | KeyCode::Up
            | KeyCode::Home
            | KeyCode::End
            | KeyCode::PageUp
            | KeyCode::PageDown
            | KeyCode::Char('j' | 'k')) => {
                let count = item_count(&app, config.as_ref().ok());
                let height = terminal
                    .size()
                    .map_or(10, |size| size.height.saturating_sub(12).max(1));
                navigate(&mut app, code, count, height as usize);
            }
            KeyCode::Char('a') if app.page == 0 => {
                suspend(&mut terminal)?;
                let result = crate::tui_wizard::run(&paths, None, None, app.no_color).await;
                resume(&mut terminal)?;
                match result {
                    Ok(result) => app.message = result.message,
                    Err(error) => app.message = crate::i18n::error_message(&error, app.language),
                }
            }
            KeyCode::Char('e') if app.page == 0 => {
                if let Ok(config) = &config {
                    let aliases = filtered_hosts(config, app.search.value());
                    if let Some(alias) = aliases.get(app.selected).copied() {
                        suspend(&mut terminal)?;
                        let result =
                            crate::tui_wizard::run_edit(&paths, alias.to_string(), app.no_color)
                                .await;
                        resume(&mut terminal)?;
                        match result {
                            Ok(result) => app.message = result.message,
                            Err(error) => {
                                app.message = crate::i18n::error_message(&error, app.language)
                            }
                        }
                    }
                }
            }
            KeyCode::Char(page @ '1'..='7') => {
                switch_page(&mut app, page as usize - '1' as usize);
            }
            KeyCode::Char('t') if app.page == 0 => {
                if let Ok(config) = &config {
                    let aliases = filtered_hosts(config, app.search.value());
                    if let Some(alias) = aliases.get(app.selected).copied()
                        && let Some(host) = config.hosts.get(alias)
                    {
                        app.message = app
                            .language
                            .text(
                                "Testing the saved connection; no write command will run.",
                                "正在测试已保存的连接，不会执行写入命令。",
                            )
                            .into();
                        terminal
                            .draw(|frame| {
                                let _ = draw(frame, &app, Some(config));
                            })
                            .map_err(|error| AppError::io("draw connection test status", error))?;
                        app.message = match crate::tui_wizard::test_registered_connection(
                            &paths,
                            alias,
                            host,
                            app.language,
                        )
                        .await
                        {
                            Ok((message, _)) => message,
                            Err(error) => crate::i18n::error_message(&error, app.language),
                        };
                    }
                }
            }
            KeyCode::Char('e' | '+') if app.page == 6 => {
                let action = if key.code == KeyCode::Char('e') {
                    SettingsAction::Language
                } else {
                    SettingsAction::Timeout(5)
                };
                match change_settings(&paths, &mut app, action) {
                    Ok(message) => app.message = message,
                    Err(error) => app.message = crate::i18n::error_message(&error, app.language),
                }
            }
            KeyCode::Char('-') if app.page == 6 => {
                match change_settings(&paths, &mut app, SettingsAction::Timeout(-5)) {
                    Ok(message) => app.message = message,
                    Err(error) => app.message = crate::i18n::error_message(&error, app.language),
                }
            }
            KeyCode::Char(']') if app.page == 6 => {
                match change_settings(&paths, &mut app, SettingsAction::MaxOutput(4096)) {
                    Ok(message) => app.message = message,
                    Err(error) => app.message = crate::i18n::error_message(&error, app.language),
                }
            }
            KeyCode::Char('[') if app.page == 6 => {
                match change_settings(&paths, &mut app, SettingsAction::MaxOutput(-4096)) {
                    Ok(message) => app.message = message,
                    Err(error) => app.message = crate::i18n::error_message(&error, app.language),
                }
            }
            KeyCode::Enter if app.page == 6 => {
                match change_settings(&paths, &mut app, SettingsAction::Language) {
                    Ok(message) => app.message = message,
                    Err(error) => app.message = crate::i18n::error_message(&error, app.language),
                }
            }
            KeyCode::Char('/') => {
                if app.page == 0 {
                    app.focus = Focus::Content;
                    app.searching = true;
                }
            }
            KeyCode::Char('l') => match client.call(RpcRequest::Lock).await {
                Ok(_) => {
                    app.vault_locked = true;
                    app.message = app.language.text("Vault locked", "Vault 已锁定").into();
                }
                Err(error) => app.message = error.message,
            },
            KeyCode::Char('u') => {
                unlock_prompt(&mut terminal, &client, &mut app).await?;
            }
            KeyCode::Enter if app.page == 0 => {
                if let Ok(config) = &config {
                    let aliases = filtered_hosts(config, app.search.value());
                    if let Some(alias) = aliases.get(app.selected).copied() {
                        interactive_ssh(&mut terminal, &paths, config, alias, &mut app).await?;
                    }
                }
            }
            _ => {}
        }
    }
}

async fn refresh(client: &BrokerClient, app: &mut App) {
    match client.call(RpcRequest::Status).await {
        Ok(RpcPayload::Status(status)) => {
            app.vault_locked = status.vault_locked;
            app.broker_available = true;
        }
        Ok(_) => {
            broker_unavailable(app);
            app.message = app
                .language
                .text("Unexpected Broker status response", "Broker 状态响应无效")
                .into();
            return;
        }
        Err(error) => {
            broker_unavailable(app);
            app.message = format!(
                "{}: {}",
                app.language.text("Broker unavailable", "Broker 不可用"),
                error.message
            );
            return;
        }
    }
    app.tasks = match client.call(RpcRequest::TaskList).await {
        Ok(RpcPayload::Tasks(tasks)) => tasks,
        _ => Vec::new(),
    };
    app.approvals = match client.call(RpcRequest::ApprovalList).await {
        Ok(RpcPayload::Approvals(approvals)) => approvals,
        _ => Vec::new(),
    };
    app.tunnels = match client.call(RpcRequest::TunnelList).await {
        Ok(RpcPayload::Tunnels(tunnels)) => tunnels,
        _ => Vec::new(),
    };
}

fn broker_unavailable(app: &mut App) {
    app.broker_available = false;
    app.vault_locked = true;
    app.tasks.clear();
    app.approvals.clear();
    app.tunnels.clear();
}

async fn unlock_prompt(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    client: &BrokerClient,
    app: &mut App,
) -> Result<()> {
    suspend(terminal)?;
    let password = crate::masked_prompt::prompt(app.language.text("Master password: ", "主密码："));
    resume(terminal)?;
    match password {
        Ok(password) => match client
            .call(RpcRequest::Unlock {
                password: password.to_string(),
            })
            .await
        {
            Ok(_) => {
                refresh(client, app).await;
                if app.broker_available {
                    app.message = app.language.text("Vault unlocked", "Vault 已解锁").into();
                }
            }
            Err(error) => app.message = error.message,
        },
        Err(error) => app.message = format!("Password input failed: {error}"),
    }
    Ok(())
}

async fn interactive_ssh(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    paths: &AppPaths,
    config: &Config,
    alias: &str,
    app: &mut App,
) -> Result<()> {
    let Some(host) = config.hosts.get(alias) else {
        return Ok(());
    };
    suspend(terminal)?;
    let context = crate::transport::AuthenticationContext::registered(paths.clone(), alias, host);
    let result = OpensshTransport::default()
        .interactive_authenticated(host, context.as_ref())
        .await;
    resume(terminal)?;
    app.message = match result {
        Ok(code) => match app.language {
            crate::config::UiLanguage::ZhCn => format!("交互式 SSH 已退出，退出码 {code}"),
            crate::config::UiLanguage::En => format!("Interactive SSH exited with code {code}"),
        },
        Err(error) => error.message,
    };
    Ok(())
}

pub(crate) fn suspend(terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> Result<()> {
    disable_raw_mode().map_err(|e| AppError::io("suspend TUI", e))?;
    execute!(
        terminal.backend_mut(),
        DisableMouseCapture,
        DisableBracketedPaste,
        LeaveAlternateScreen,
        Show
    )
    .map_err(|e| AppError::io("leave TUI", e))
}

pub(crate) fn resume(terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> Result<()> {
    enable_raw_mode().map_err(|e| AppError::io("resume TUI", e))?;
    if let Err(error) = execute!(
        terminal.backend_mut(),
        EnableBracketedPaste,
        EnterAlternateScreen,
        EnableMouseCapture
    ) {
        let _ = execute!(
            terminal.backend_mut(),
            DisableMouseCapture,
            DisableBracketedPaste,
            LeaveAlternateScreen,
            Show
        );
        let _ = disable_raw_mode();
        return Err(AppError::io("restore TUI", error));
    }
    terminal.clear().map_err(|e| AppError::io("clear TUI", e))
}

fn filtered_hosts<'a>(config: &'a Config, search: &str) -> Vec<&'a str> {
    let query = search.trim().to_lowercase();
    config
        .hosts
        .iter()
        .filter(|(alias, host)| {
            query.is_empty()
                || [
                    alias.as_str(),
                    host.hostname.as_deref().unwrap_or_default(),
                    host.ssh_alias.as_deref().unwrap_or_default(),
                    host.username.as_deref().unwrap_or_default(),
                    host.environment.as_str(),
                ]
                .iter()
                .any(|value| value.to_lowercase().contains(&query))
                || host
                    .number
                    .is_some_and(|number| number.to_string().contains(&query))
                || host
                    .tags
                    .iter()
                    .any(|tag| tag.to_lowercase().contains(&query))
        })
        .map(|(alias, _)| alias.as_str())
        .collect()
}

fn inset(area: Rect, horizontal: u16, vertical: u16) -> Rect {
    area.inner(Margin::new(
        horizontal.min(area.width / 2),
        vertical.min(area.height / 2),
    ))
}

fn paint(frame: &mut ratatui::Frame, area: Rect, style: Style) {
    frame.render_widget(Block::default().style(style), area);
}

fn label(frame: &mut ratatui::Frame, text: impl Into<String>, area: Rect, style: Style) {
    frame.render_widget(
        Paragraph::new(ellipsize(&text.into(), area.width as usize)).style(style),
        area,
    );
}

struct ButtonSpec<'a> {
    text: &'a str,
    key: KeyCode,
    style: Style,
    enabled: bool,
}

fn button(
    frame: &mut ratatui::Frame,
    hits: &mut HitMap,
    cursor: &mut u16,
    y: u16,
    end: u16,
    spec: ButtonSpec<'_>,
) {
    let ButtonSpec {
        text,
        key,
        style,
        enabled,
    } = spec;
    let width = crate::text_input::display_width(text) as u16 + 2;
    if cursor.saturating_add(width) > end {
        return;
    }
    let area = Rect::new(*cursor, y, width, 1);
    label(frame, format!(" {text} "), area, style);
    if enabled {
        hits.add(area, HitAction::Key(key));
    }
    *cursor += width + 1;
}

fn draw(frame: &mut ratatui::Frame, app: &App, config: Option<&Config>) -> HitMap {
    let area = frame.area();
    let theme = Theme::new(app.no_color);
    let mut hits = HitMap {
        area,
        page: app.page,
        query: app.search.value().into(),
        modal: app.help,
        ..HitMap::default()
    };
    paint(frame, area, theme.background());
    if area.width < 40 || area.height < 14 {
        frame.render_widget(
            Paragraph::new(app.language.text(
                "Remxo: enlarge terminal to 40 x 14. q quits.",
                "Remxo：请将终端放大至 40 x 14；q 退出。",
            ))
            .style(theme.muted())
            .wrap(Wrap { trim: false }),
            area,
        );
        return hits;
    }
    let wide = area.width >= 100;
    let canvas = if wide {
        let parts = Layout::horizontal([Constraint::Length(24), Constraint::Min(1)]).split(area);
        draw_sidebar(frame, app, config, parts[0], &mut hits);
        inset(parts[1], 3, 1)
    } else {
        inset(area, 1, 0)
    };
    let sections = Layout::vertical([
        Constraint::Length(if wide { 3 } else { 4 }),
        Constraint::Min(1),
        Constraint::Length(3),
    ])
    .split(canvas);
    draw_header(frame, app, sections[0], wide, &mut hits);
    match app.page {
        0 => draw_hosts(frame, app, config, sections[1], &mut hits),
        1 => draw_lines(frame, app, app.language.text("Tunnels", "隧道"),
            app.tunnels.iter().map(|item| format!("{}  {:?}  {}\n{}", visible(&item.host), item.kind, visible(&item.argument), visible(&item.id))).collect(), sections[1], &mut hits),
        2 => draw_lines(frame, app, app.language.text("Tasks", "任务"),
            app.tasks.iter().map(|item| format!("{}  {:?}  {}\n{}  {}", visible(&item.host), item.state, visible(&item.operation), visible(&item.id), visible(item.error.as_deref().unwrap_or_default()))).collect(), sections[1], &mut hits),
        3 => draw_lines(frame, app, app.language.text("One-time approvals", "一次性审批"),
            app.approvals.iter().map(|item| format!("{}  {}  {}\n{}  {} {}", visible(&item.host), visible(&item.operation),
                if item.approved { app.language.text("Approved", "已批准") } else { app.language.text("Pending", "待批准") }, visible(&item.id), app.language.text("expires", "过期"), item.expires_at)).collect(), sections[1], &mut hits),
        4 => draw_lines(frame, app, app.language.text("Audit metadata", "审计元数据"),
            app.audit.iter().map(|item| format!("{}  {}  {}  {}\n{}  exit={:?}  {}", item.time.format("%m-%d %H:%M:%S"), visible(&item.host), visible(&item.operation), visible(&item.decision), visible(&item.request_digest), item.exit_code, visible(&item.status))).collect(), sections[1], &mut hits),
        5 => draw_lines(frame, app, app.language.text("Encrypted backup", "加密备份"), vec![
            app.language.text("Create: remxo backup create <file>", "创建：remxo backup create <file>").into(),
            app.language.text("Verify / restore: remxo backup verify|restore <file>", "验证 / 恢复：remxo backup verify|restore <file>").into(),
            app.language.text("Use the CLI's hidden password prompt. Backups exclude sessions, approvals, logs and plaintext keys.", "通过 CLI 隐藏提示输入密码。备份不包含会话、审批、日志及明文密钥。").into(),
        ], sections[1], &mut hits),
        6 => {
            let lines = config.map(|config| vec![
                format!("{}: {}", app.language.text("Language", "语言"), if config.settings.language == crate::config::UiLanguage::ZhCn { "zh-CN" } else { "en" }),
                format!("{}: {}s", app.language.text("Timeout", "超时"), config.settings.timeout_seconds),
                format!("{}: {} bytes", app.language.text("Output limit", "输出上限"), config.settings.max_output),
                format!("{}: {}", app.language.text("Ad hoc hosts", "临时主机"), config.settings.allow_ad_hoc),
                app.language.text("Security level: L1 (same-user Broker)", "安全级别：L1（同用户 Broker）").into(),
                app.language.text("Changes save immediately; the previous config is backed up.", "更改立即保存，并备份原配置。").into(),
            ]).unwrap_or_else(|| vec![app.language.text("Config unavailable", "配置不可用").into()]);
            draw_lines(frame, app, app.language.text("Settings", "设置"), lines, sections[1], &mut hits);
        }
        _ => {}
    }
    let footer = sections[2];
    label(
        frame,
        visible(&app.message),
        Rect::new(footer.x, footer.y + 1, footer.width, 1),
        theme.muted(),
    );
    let hint = if app.searching {
        app.language.text(
            "Enter apply · Esc clear · click a host to select",
            "Enter 应用 · Esc 清除 · 点击主机选择",
        )
    } else if wide && app.focus == Focus::Navigation {
        app.language.text(
            "Navigation: ↑↓ pages  →/Enter content  Tab/1-7 pages  ? help",
            "导航焦点：↑↓ 切换页面  →/Enter 进入内容  Tab/1-7 页面  ? 帮助",
        )
    } else if !wide {
        app.language
            .text("←→ pages  ↑↓ select  ? help", "←→ 页面  ↑↓ 选择  ? 帮助")
    } else if app.page == 0 {
        app.language.text(
            "↑↓ select  ← navigation  / search  Enter SSH  ? help",
            "↑↓ 选择  ← 导航  / 搜索  Enter SSH  ? 帮助",
        )
    } else if app.page == 6 {
        app.language.text(
            "← navigation  e language  +/- timeout  [/] output  ? help",
            "← 导航  e 语言  +/- 超时  [/] 输出  ? 帮助",
        )
    } else {
        app.language.text(
            "↑↓ select  ← navigation  PgUp/PgDn scroll  ? help",
            "↑↓ 选择  ← 导航  PgUp/PgDn 翻页  ? 帮助",
        )
    };
    let quit_text = app.language.text("q Quit", "q 退出");
    let quit_width = crate::text_input::display_width(quit_text) as u16 + 2;
    let mut quit_x = footer.right().saturating_sub(quit_width);
    label(
        frame,
        hint,
        Rect::new(
            footer.x,
            footer.y + 2,
            footer.width.saturating_sub(quit_width + 1),
            1,
        ),
        theme.subtle(),
    );
    button(
        frame,
        &mut hits,
        &mut quit_x,
        footer.y + 2,
        footer.right(),
        ButtonSpec {
            text: quit_text,
            key: KeyCode::Char('q'),
            style: theme.panel(),
            enabled: true,
        },
    );
    if app.help {
        hits.targets.clear();
        hits.list = None;
        draw_help(frame, app, &mut hits);
    }
    hits
}

fn draw_sidebar(
    frame: &mut ratatui::Frame,
    app: &App,
    config: Option<&Config>,
    area: Rect,
    hits: &mut HitMap,
) {
    let theme = Theme::new(app.no_color);
    paint(frame, area, theme.panel());
    let inner = inset(area, 2, 0);
    label(
        frame,
        "Remxo",
        Rect::new(inner.x, area.y + 2, inner.width, 1),
        theme.accent().add_modifier(Modifier::BOLD),
    );
    label(
        frame,
        app.language.text("REMOTE WORKSPACE", "远程工作空间"),
        Rect::new(inner.x, area.y + 3, inner.width, 1),
        theme.subtle(),
    );
    let spacious = area.height >= 26;
    let start = if spacious {
        7
    } else if area.height < 16 {
        4
    } else {
        5
    };
    if spacious {
        label(
            frame,
            if app.focus == Focus::Navigation {
                app.language.text("NAVIGATION · focused", "导航 · 当前焦点")
            } else {
                app.language.text("NAVIGATION", "导航")
            },
            Rect::new(inner.x, area.y + 5, inner.width, 1),
            if app.focus == Focus::Navigation {
                theme.accent()
            } else {
                theme.subtle()
            },
        );
    }
    for (index, name) in pages(app.language).iter().enumerate() {
        let y = area.y + start + index as u16 * if spacious { 2 } else { 1 };
        if y >= area.bottom().saturating_sub(3) {
            break;
        }
        let rect = Rect::new(inner.x.saturating_sub(1), y, inner.width + 1, 1);
        label(
            frame,
            format!(
                " {} {:<2} {name}",
                if app.page == index { "▎" } else { " " },
                index + 1
            ),
            rect,
            if app.page == index {
                if app.focus == Focus::Navigation {
                    theme.selected()
                } else {
                    theme.raised()
                }
            } else {
                theme.muted()
            },
        );
        hits.add(rect, HitAction::Page(index));
    }
    if area.height >= 26 {
        label(
            frame,
            if app.focus == Focus::Navigation {
                app.language.text("↑↓ pages  → content", "↑↓ 页面  → 内容")
            } else {
                app.language.text("← focus navigation", "← 聚焦导航")
            },
            Rect::new(inner.x, area.bottom() - 6, inner.width, 1),
            theme.muted(),
        );
    }
    if area.height >= 20 {
        label(
            frame,
            format!(
                "{} {}",
                config.map_or(0, |config| config.hosts.len()),
                app.language.text("saved hosts", "个已保存主机")
            ),
            Rect::new(inner.x, area.bottom() - 4, inner.width, 1),
            theme.subtle(),
        );
    }
    let status = if !app.broker_available {
        app.language.text("○ Broker unavailable", "○ Broker 不可用")
    } else if app.vault_locked {
        app.language.text("● Vault locked", "● Vault 已锁定")
    } else {
        app.language.text("● Vault unlocked", "● Vault 已解锁")
    };
    label(
        frame,
        status,
        Rect::new(inner.x, area.bottom() - 2, inner.width, 1),
        if !app.broker_available {
            theme.error()
        } else if app.vault_locked {
            theme.warning()
        } else {
            theme.success()
        },
    );
}

fn draw_header(frame: &mut ratatui::Frame, app: &App, area: Rect, wide: bool, hits: &mut HitMap) {
    let theme = Theme::new(app.no_color);
    let compact = area.width < 70;
    let vault_key = if app.vault_locked || !app.broker_available {
        KeyCode::Char('u')
    } else {
        KeyCode::Char('l')
    };
    let vault_text = if vault_key == KeyCode::Char('u') {
        app.language.text("Unlock", "解锁")
    } else {
        app.language.text("Lock", "锁定")
    };
    let refresh = if compact {
        "r"
    } else {
        app.language.text("Refresh", "刷新")
    };
    let help = if compact {
        "?"
    } else {
        app.language.text("Help", "帮助")
    };
    let controls_width = [vault_text, refresh, help]
        .iter()
        .map(|text| crate::text_input::display_width(text) as u16 + 3)
        .sum::<u16>();
    let mut x = area.right().saturating_sub(controls_width);
    let title = if wide {
        if app.focus == Focus::Content {
            format!(
                "{} · {}",
                pages(app.language)[app.page],
                app.language.text("content", "内容焦点")
            )
        } else {
            pages(app.language)[app.page].to_string()
        }
    } else {
        format!("Remxo / {}", pages(app.language)[app.page])
    };
    label(
        frame,
        title,
        Rect::new(area.x, area.y, x.saturating_sub(area.x + 1), 1),
        theme.text().add_modifier(Modifier::BOLD),
    );
    for (text, key) in [
        (vault_text, vault_key),
        (refresh, KeyCode::Char('r')),
        (help, KeyCode::Char('?')),
    ] {
        button(
            frame,
            hits,
            &mut x,
            area.y,
            area.right(),
            ButtonSpec {
                text,
                key,
                style: theme.raised(),
                enabled: true,
            },
        );
    }
    let subtitle = match app.page {
        0 => app.language.text(
            "Your infrastructure, one place.",
            "将每一处基础设施，连接到一起。",
        ),
        1 => app.language.text(
            "Active SSH forwarding sessions.",
            "查看活动中的 SSH 转发会话。",
        ),
        2 => app.language.text(
            "Follow the work running on your hosts.",
            "追踪主机上的执行任务。",
        ),
        3 => app.language.text(
            "Requests awaiting a human decision.",
            "等待人工确认的操作请求。",
        ),
        4 => app.language.text(
            "A record of operations and decisions.",
            "操作与决策的元数据记录。",
        ),
        5 => app.language.text(
            "Keep an encrypted copy of your configuration.",
            "保留配置的加密副本。",
        ),
        _ => app
            .language
            .text("Make this workspace yours.", "调整你的工作空间。"),
    };
    label(
        frame,
        subtitle,
        Rect::new(area.x, area.y + 1, area.width, 1),
        theme.subtle(),
    );
    if !wide {
        let full_labels = pages(app.language)
            .iter()
            .enumerate()
            .map(|(index, name)| format!(" {} {name} ", index + 1))
            .collect::<Vec<_>>();
        let full_width = full_labels
            .iter()
            .map(|text| crate::text_input::display_width(text))
            .sum::<usize>();
        let (labels, gap) = if full_width + PAGES_EN.len() - 1 <= area.width as usize {
            (full_labels, 1)
        } else if full_width <= area.width as usize {
            (full_labels, 0)
        } else {
            (
                (1..=PAGES_EN.len())
                    .map(|number| format!(" {number} "))
                    .collect(),
                1,
            )
        };
        let mut x = area.x;
        for (index, text) in labels.into_iter().enumerate() {
            let width = crate::text_input::display_width(&text) as u16;
            let rect = Rect::new(x, area.y + 3, width, 1);
            label(
                frame,
                text,
                rect,
                if index == app.page {
                    theme.selected()
                } else {
                    theme.muted()
                },
            );
            hits.add(rect, HitAction::Page(index));
            x += width + gap;
        }
    }
}

fn visible(value: &str) -> String {
    crate::redact::sanitize(value)
        .replace('\n', "\\n")
        .replace('\t', "\\t")
}

fn ellipsize(value: &str, width: usize) -> String {
    if crate::text_input::display_width(value) <= width {
        return value.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut shortened = String::new();
    let mut used = 0;
    for character in value.chars() {
        let next = crate::text_input::display_width(character.encode_utf8(&mut [0; 4]));
        if used + next > width - 1 {
            break;
        }
        shortened.push(character);
        used += next;
    }
    shortened.push('…');
    shortened
}

fn auth_label(host: &Host, app: &App) -> &'static str {
    if host.transport == TransportKind::Telnet {
        return app.language.text("INSECURE", "不安全");
    }
    match host.auth {
        AuthMode::OpensshConfig => app.language.text("OpenSSH config", "OpenSSH 配置"),
        AuthMode::ExternalAgent => app.language.text("SSH agent", "SSH Agent"),
        AuthMode::VaultPassword => app.language.text("Vault password", "Vault 密码"),
        AuthMode::VaultKey => app.language.text("Vault key", "Vault 私钥"),
    }
}

fn host_state(host: &Host, app: &App) -> &'static str {
    if host.transport == TransportKind::Telnet {
        app.language.text("INSECURE", "不安全")
    } else if matches!(host.auth, AuthMode::VaultPassword | AuthMode::VaultKey) {
        if !app.broker_available {
            app.language.text("Vault unavailable", "Vault 不可用")
        } else if app.vault_locked {
            app.language.text("Vault locked", "Vault 已锁定")
        } else {
            app.language.text("Vault unlocked", "Vault 已解锁")
        }
    } else if host.auth == AuthMode::ExternalAgent {
        if crate::transport::check_agent_available(host) {
            app.language.text("Agent available", "Agent 可用")
        } else {
            app.language.text("Agent unavailable", "Agent 不可用")
        }
    } else {
        app.language.text("OpenSSH config", "OpenSSH 配置")
    }
}

fn endpoint(host: &Host) -> String {
    if host.ssh_alias.is_some() {
        visible(&host.destination())
    } else {
        format!("{}:{}", visible(&host.destination()), host.port)
    }
}

fn draw_hosts(
    frame: &mut ratatui::Frame,
    app: &App,
    config: Option<&Config>,
    area: Rect,
    hits: &mut HitMap,
) {
    let theme = Theme::new(app.no_color);
    let Some(config) = config else {
        draw_empty(
            frame,
            app,
            app.language.text("Hosts", "主机"),
            app.language.text(
                "Configuration missing or invalid. Run remxo init or repair config.toml.",
                "配置缺失或无效。请运行 remxo init 或修复 config.toml。",
            ),
            area,
        );
        return;
    };
    let aliases = filtered_hosts(config, app.search.value());
    let spacious = area.height >= 14;
    let parts = Layout::vertical([
        Constraint::Length(if spacious { 3 } else { 2 }),
        Constraint::Length(2),
        Constraint::Min(1),
    ])
    .split(area);
    let filter_area = Rect::new(
        parts[0].x,
        parts[0].y,
        parts[0].width,
        if spacious { 2 } else { 1 },
    );
    paint(frame, filter_area, theme.raised());
    let prefix = app.language.text(" / Search  ", " / 搜索  ");
    let start = filter_area.x + crate::text_input::display_width(prefix) as u16;
    let clear_width = if app.search.value().is_empty() {
        0
    } else {
        crate::text_input::display_width(app.language.text(" Clear ", " 清除 ")) as u16 + 1
    };
    let width = filter_area
        .right()
        .saturating_sub(start + clear_width + 1)
        .max(1);
    label(
        frame,
        prefix,
        Rect::new(filter_area.x, filter_area.y, start - filter_area.x, 1),
        if app.searching {
            theme.accent()
        } else {
            theme.muted()
        },
    );
    let (filter, cursor) = app.search.window(width as usize, None);
    let placeholder = app
        .language
        .text("Hosts, tags, environment or user", "主机、标签、环境或用户");
    label(
        frame,
        if filter.is_empty() && !app.searching {
            placeholder.into()
        } else {
            visible(&filter)
        },
        Rect::new(start, filter_area.y, width, 1),
        if app.searching {
            theme.text()
        } else {
            theme.subtle()
        },
    );
    hits.add(filter_area, HitAction::Filter { start, width });
    if clear_width > 0 {
        let rect = Rect::new(
            filter_area.right() - clear_width,
            filter_area.y,
            clear_width,
            1,
        );
        label(
            frame,
            app.language.text(" Clear ", " 清除 "),
            rect,
            theme.muted(),
        );
        hits.add(rect, HitAction::ClearFilter);
    }
    if app.searching {
        frame.set_cursor_position((
            start
                .saturating_add(cursor as u16)
                .min(filter_area.right().saturating_sub(clear_width + 1)),
            filter_area.y,
        ));
    }
    let mut x = parts[1].x;
    let has_host = !aliases.is_empty();
    let compact = area.width < 65;
    for (text, key, primary, enabled) in [
        (
            if compact {
                app.language.text("+ Add", "+ 添加")
            } else {
                app.language.text("+ Add host", "+ 添加主机")
            },
            KeyCode::Char('a'),
            true,
            true,
        ),
        (
            app.language.text("Connect", "连接"),
            KeyCode::Enter,
            false,
            has_host,
        ),
        (
            app.language.text("Edit", "编辑"),
            KeyCode::Char('e'),
            false,
            has_host,
        ),
        (
            app.language.text("Test", "测试"),
            KeyCode::Char('t'),
            false,
            has_host,
        ),
    ] {
        let style = if !enabled {
            theme.subtle()
        } else if primary {
            theme.selected()
        } else {
            theme.raised()
        };
        button(
            frame,
            hits,
            &mut x,
            parts[1].y,
            parts[1].right(),
            ButtonSpec {
                text,
                key,
                style,
                enabled,
            },
        );
    }
    if aliases.is_empty() {
        draw_empty(
            frame,
            app,
            app.language.text("Hosts", "主机"),
            if config.hosts.is_empty() {
                app.language.text(
                    "No hosts yet. Press a or click Add host to create your first connection.",
                    "还没有主机。按 a 或点击添加主机，创建第一个连接。",
                )
            } else {
                app.language.text(
                    "No matching hosts. Change Search or click Clear to reset the filter.",
                    "没有匹配的主机。修改搜索，或点击清除重置筛选。",
                )
            },
            parts[2],
        );
        return;
    }
    let panels = if area.width >= 90 {
        Layout::horizontal([
            Constraint::Percentage(61),
            Constraint::Length(2),
            Constraint::Fill(1),
        ])
        .split(parts[2])
        .to_vec()
    } else {
        vec![parts[2]]
    };
    let list_panel = panels[0];
    paint(frame, list_panel, theme.panel());
    let count_label = format!(
        " {}  ·  {}/{}",
        app.language.text("CONNECTIONS", "连接"),
        aliases.len(),
        config.hosts.len()
    );
    label(
        frame,
        count_label,
        Rect::new(
            list_panel.x + 1,
            list_panel.y + 1.min(list_panel.height.saturating_sub(1)),
            list_panel.width.saturating_sub(2),
            1,
        ),
        theme.subtle(),
    );
    let list_area = Rect::new(
        list_panel.x + 1,
        list_panel.y + if list_panel.height >= 6 { 3 } else { 1 },
        list_panel.width.saturating_sub(2),
        list_panel
            .height
            .saturating_sub(if list_panel.height >= 6 { 4 } else { 1 }),
    );
    let row_height = if list_area.height >= 6 { 3 } else { 2 };
    let selected = app.selected.min(aliases.len() - 1);
    let items = aliases
        .iter()
        .map(|alias| {
            let host = &config.hosts[*alias];
            let name = host.number.map_or_else(
                || visible(alias),
                |number| format!("{}  #{number}", visible(alias)),
            );
            let width = list_area.width.saturating_sub(3) as usize;
            let mut lines = vec![
                Line::from(Span::styled(
                    ellipsize(&name, width),
                    theme.text().add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(
                    ellipsize(&endpoint(host), width),
                    theme.muted(),
                )),
            ];
            if row_height == 3 {
                lines.push(Line::from(""));
            }
            ListItem::new(lines)
        })
        .collect::<Vec<_>>();
    let mut state = ListState::default()
        .with_offset(app.viewport_offsets[0].get())
        .with_selected(Some(selected));
    frame.render_stateful_widget(
        List::new(items)
            .style(theme.panel())
            .highlight_style(content_selection(app, frame.area()))
            .highlight_symbol("▎ "),
        list_area,
        &mut state,
    );
    app.viewport_offsets[0].set(state.offset());
    hits.list = Some(list_area);
    for (visible_index, index) in (state.offset()..aliases.len()).enumerate() {
        let y = list_area
            .y
            .saturating_add(visible_index as u16 * row_height);
        if y >= list_area.bottom() {
            break;
        }
        hits.add(
            Rect::new(
                list_area.x,
                y,
                list_area.width,
                2.min(list_area.bottom() - y),
            ),
            HitAction::Select(index),
        );
    }
    if panels.len() > 1 {
        draw_host_details(
            frame,
            app,
            &config.hosts[aliases[selected]],
            aliases[selected],
            panels[2],
        );
    }
}

fn draw_host_details(frame: &mut ratatui::Frame, app: &App, host: &Host, alias: &str, area: Rect) {
    let theme = Theme::new(app.no_color);
    paint(frame, area, theme.panel());
    let inner = inset(area, 2, 1);
    let state_style = if host.transport == TransportKind::Telnet {
        theme.error()
    } else if matches!(host.auth, AuthMode::VaultKey | AuthMode::VaultPassword) && app.vault_locked
    {
        theme.warning()
    } else {
        theme.success()
    };
    let lines = vec![
        Line::from(Span::styled(
            app.language.text("HOST DETAILS", "主机详情"),
            theme.subtle(),
        )),
        Line::from(""),
        Line::from(Span::styled(visible(alias), theme.accent())),
        Line::from(Span::styled(endpoint(host), theme.text())),
        Line::from(""),
        Line::from(Span::styled(host_state(host, app), state_style)),
        Line::from(""),
        Line::from(Span::styled(
            app.language.text("AUTHENTICATION", "认证方式"),
            theme.subtle(),
        )),
        Line::from(Span::styled(auth_label(host, app), theme.text())),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "{}: {}",
                app.language.text("Environment", "环境"),
                visible(&host.environment)
            ),
            theme.muted(),
        )),
        Line::from(Span::styled(
            format!(
                "{}: {}",
                app.language.text("Tags", "标签"),
                visible(&host.tags.join(", "))
            ),
            theme.muted(),
        )),
        Line::from(Span::styled(
            format!("{}: {:?}", app.language.text("Shell", "Shell"), host.shell),
            theme.muted(),
        )),
        Line::from(Span::styled(
            format!(
                "{}: {:?}",
                app.language.text("Approval", "审批"),
                host.approval
            ),
            theme.muted(),
        )),
        Line::from(Span::styled(
            format!(
                "{}: {:?}",
                app.language.text("Raw commands", "原始命令"),
                host.raw_mode
            ),
            theme.muted(),
        )),
    ];
    frame.render_widget(
        Paragraph::new(lines)
            .style(theme.panel())
            .wrap(Wrap { trim: false }),
        inner,
    );
}

fn draw_empty(frame: &mut ratatui::Frame, app: &App, title: &str, message: &str, area: Rect) {
    let theme = Theme::new(app.no_color);
    paint(frame, area, theme.panel());
    let inner = inset(area, 2, if area.height > 6 { 2 } else { 0 });
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                title,
                theme.text().add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(Span::styled(message, theme.muted())),
        ])
        .wrap(Wrap { trim: true }),
        inner,
    );
}

fn draw_lines(
    frame: &mut ratatui::Frame,
    app: &App,
    title: &str,
    lines: Vec<String>,
    area: Rect,
    hits: &mut HitMap,
) {
    let theme = Theme::new(app.no_color);
    if lines.is_empty() {
        let message = if !app.broker_available && (1..=3).contains(&app.page) {
            app.language.text(
                "Broker unavailable. Click Refresh or unlock the Vault.",
                "Broker 不可用。点击刷新或解锁 Vault。",
            )
        } else {
            match app.page {
                1 => app.language.text(
                    "No active tunnels. Manage them with remxo tunnel.",
                    "没有活动隧道。使用 remxo tunnel 管理。",
                ),
                2 => app.language.text(
                    "No tasks yet. Start a long-running command with remxo task start.",
                    "还没有任务。使用 remxo task start 启动长任务。",
                ),
                3 => app.language.text(
                    "No pending approvals. Requests requiring human approval appear here.",
                    "没有待处理的审批。需要人工确认的请求会显示在这里。",
                ),
                4 => app.language.text(
                    "No audit events yet. Operation metadata will appear here.",
                    "还没有审计记录。执行操作后会在这里显示元数据。",
                ),
                _ => app.language.text("No entries", "暂无记录"),
            }
        };
        draw_empty(frame, app, title, message, area);
        return;
    }
    paint(frame, area, theme.panel());
    label(
        frame,
        format!("{title}  ·  {}", lines.len()),
        Rect::new(area.x + 2, area.y + 1, area.width.saturating_sub(4), 1),
        theme.subtle(),
    );
    let list_area = Rect::new(
        area.x + 1,
        area.y + 3.min(area.height),
        area.width.saturating_sub(2),
        area.height.saturating_sub(4),
    );
    let heights = lines
        .iter()
        .map(|line| line.lines().count().max(1) as u16 + 1)
        .collect::<Vec<_>>();
    let width = list_area.width.saturating_sub(3) as usize;
    let items = lines
        .into_iter()
        .map(|line| {
            let lines = crate::redact::sanitize(&line)
                .lines()
                .map(|line| Line::from(ellipsize(line, width)))
                .chain(std::iter::once(Line::from("")))
                .collect::<Vec<_>>();
            ListItem::new(lines)
        })
        .collect::<Vec<_>>();
    let mut state = ListState::default()
        .with_offset(app.viewport_offsets[app.page].get())
        .with_selected(Some(app.selected.min(items.len() - 1)));
    frame.render_stateful_widget(
        List::new(items)
            .style(theme.panel())
            .highlight_style(content_selection(app, frame.area()))
            .highlight_symbol("▎ "),
        list_area,
        &mut state,
    );
    app.viewport_offsets[app.page].set(state.offset());
    hits.list = Some(list_area);
    let mut y = list_area.y;
    for (index, height) in heights.iter().enumerate().skip(state.offset()) {
        if y >= list_area.bottom() {
            break;
        }
        hits.add(
            Rect::new(
                list_area.x,
                y,
                list_area.width,
                height.saturating_sub(1).min(list_area.bottom() - y),
            ),
            HitAction::Select(index),
        );
        y = y.saturating_add(*height);
    }
    if app.page == 6 && area.height > 12 {
        let mut x = area.x + 2;
        let y = area.bottom() - 2;
        for (text, code) in [
            (app.language.text("Language", "语言"), KeyCode::Char('e')),
            ("- 5s", KeyCode::Char('-')),
            ("+ 5s", KeyCode::Char('+')),
            ("- 4KiB", KeyCode::Char('[')),
            ("+ 4KiB", KeyCode::Char(']')),
        ] {
            button(
                frame,
                hits,
                &mut x,
                y,
                area.right().saturating_sub(2),
                ButtonSpec {
                    text,
                    key: code,
                    style: theme.raised(),
                    enabled: true,
                },
            );
        }
    }
}

fn draw_help(frame: &mut ratatui::Frame, app: &App, hits: &mut HitMap) {
    let theme = Theme::new(app.no_color);
    let area = frame.area();
    let width = area.width.saturating_sub(4).min(86);
    let height = area.height.saturating_sub(2).min(22);
    let modal = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    );
    frame.render_widget(Clear, modal);
    paint(frame, modal, theme.raised());
    frame.render_widget(
        Block::default()
            .borders(Borders::LEFT)
            .border_style(theme.accent()),
        modal,
    );
    let inner = inset(modal, 2, 1);
    label(
        frame,
        app.language.text("Keyboard shortcuts", "键盘快捷键"),
        Rect::new(inner.x, inner.y, inner.width, 1),
        theme.accent(),
    );
    let compact = inner.height < 16 || inner.width < 60;
    let navigation = if frame.area().width >= 100 {
        app.language.text(
            "Nav: Up/Down pages; Right/Enter content",
            "导航：↑↓ 页面；→/Enter 内容",
        )
    } else {
        app.language
            .text("Left/Right / Tab / 1-7: pages", "←→ / Tab / 1-7：页面")
    };
    let selection = if frame.area().width >= 100 {
        app.language.text(
            "Content: Up/Down select; Left navigation",
            "内容：↑↓ 选择；← 导航",
        )
    } else {
        app.language.text(
            "Up/Down / j k select; PgUp/PgDn scroll",
            "↑↓ / jk 选择；PgUp/PgDn 翻页",
        )
    };
    let lines = if compact {
        if app.language == crate::config::UiLanguage::ZhCn {
            vec![
                navigation,
                selection,
                "内容区 a添加 e编辑 t测试 Enter SSH",
                "/ 搜索 · u 解锁 · l 锁定 · r 刷新",
                "点击主机只选择；点击连接启动 SSH。",
                "Esc 关闭帮助 · Ctrl+C 退出",
            ]
        } else {
            vec![
                navigation,
                selection,
                "Content: a add e edit t test Enter SSH",
                "/ search · u unlock · l lock · r refresh",
                "Click a row to select; Connect starts SSH.",
                "Esc closes help · Ctrl+C quits",
            ]
        }
    } else if app.language == crate::config::UiLanguage::ZhCn {
        vec![
            "导航",
            "1-7 / Tab / Shift+Tab   切换页面",
            navigation,
            selection,
            "PgUp / PgDn 或鼠标滚轮   滚动列表",
            "",
            "主机",
            "内容区 a 添加 · e 编辑 · t 测试 · Enter SSH · / 搜索",
            "点击主机只选择；点击连接按钮才启动 SSH。",
            "搜索别名、编号、目标、用户、环境或标签。",
            "",
            "工作空间",
            "u 解锁 · l 锁定 · r 刷新 · q 退出",
            "设置：e 语言 · +/- 超时 · [/] 输出上限",
            "审批和备份通过 CLI 管理。远程输出不可信。",
        ]
    } else {
        vec![
            "NAVIGATE",
            "1-7 / Tab / Shift+Tab   Switch pages",
            navigation,
            selection,
            "PgUp / PgDn or mouse wheel   Scroll lists",
            "",
            "HOSTS",
            "Content: a Add · e Edit · t Test · Enter SSH · / Search",
            "A row click selects. Click Connect to start SSH.",
            "Search alias, number, destination, user, environment or tag.",
            "",
            "WORKSPACE",
            "u Unlock · l Lock · r Refresh · q Quit",
            "Settings: e language · +/- timeout · [/] output limit",
            "Manage approvals and backups through the CLI.",
        ]
    };
    let content = Rect::new(
        inner.x,
        inner.y + 2,
        inner.width,
        inner.height.saturating_sub(4),
    );
    frame.render_widget(
        Paragraph::new(lines.into_iter().map(Line::from).collect::<Vec<_>>())
            .style(theme.muted())
            .wrap(Wrap { trim: false }),
        content,
    );
    let close_text = app.language.text("Close help", "关闭帮助");
    let width = crate::text_input::display_width(close_text) as u16 + 2;
    let close = Rect::new(
        inner.right().saturating_sub(width),
        inner.bottom().saturating_sub(1),
        width.min(inner.width),
        1,
    );
    label(frame, format!(" {close_text} "), close, theme.selected());
    hits.add(close, HitAction::CloseHelp);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vertical_navigation_routes_arrows_and_enter_by_focus() {
        let mut app = App::default();
        assert!(navigation_input(&mut app, KeyCode::Down, true));
        assert_eq!(app.page, 1);
        assert_eq!(app.focus, Focus::Navigation);
        assert!(navigation_input(&mut app, KeyCode::Up, true));
        assert_eq!(app.page, 0);
        app.selected = 1;
        assert!(navigation_input(&mut app, KeyCode::Left, true));
        assert_eq!(app.page, 0);
        assert!(navigation_input(&mut app, KeyCode::Up, true));
        assert_eq!(
            app.selected, 1,
            "navigation boundary must not reset content selection"
        );
        assert!(navigation_input(&mut app, KeyCode::Enter, true));
        assert_eq!(app.focus, Focus::Content);
        assert_eq!(app.selected, 1);
        assert!(
            !navigation_input(&mut app, KeyCode::Enter, true),
            "content Enter reaches its explicit action"
        );
        assert!(!navigation_input(&mut app, KeyCode::Down, true));
        navigate(&mut app, KeyCode::Down, 8, 3);
        assert_eq!(app.page, 0);
        assert_eq!(app.selected, 2);
        assert!(navigation_input(&mut app, KeyCode::Right, true));
        assert_eq!(app.page, 0, "right in content must not switch pages");
        assert!(navigation_input(&mut app, KeyCode::Left, true));
        assert_eq!(app.focus, Focus::Navigation);
        assert_eq!(app.selected, 2);
        switch_page(&mut app, 6);
        assert!(
            navigation_input(&mut app, KeyCode::Enter, true),
            "navigation Enter on Settings never saves"
        );
        assert_eq!(app.focus, Focus::Content);
        assert_eq!(app.page, 6);
    }

    #[test]
    fn compact_navigation_and_page_shortcuts_preserve_consistent_focus() {
        let mut app = App::default();
        assert!(navigation_input(&mut app, KeyCode::Right, false));
        assert_eq!((app.page, app.focus), (1, Focus::Content));
        assert!(navigation_input(&mut app, KeyCode::Left, false));
        assert_eq!(app.page, 0);
        assert!(!navigation_input(&mut app, KeyCode::Down, false));
        for focus in [Focus::Content, Focus::Navigation] {
            app.focus = focus;
            assert!(navigation_input(&mut app, KeyCode::Tab, true));
            assert_eq!(app.focus, focus);
            assert!(navigation_input(&mut app, KeyCode::BackTab, true));
            assert_eq!(app.focus, focus);
        }
    }

    #[test]
    fn mouse_and_keyboard_share_visible_focus_without_activating_rows() {
        let config = fixture();
        let mut app = App::default();
        let area = Rect::new(0, 0, 140, 36);
        let hits = hit_map(&app, &config, area.width, area.height);
        let host_row = target(&hits, HitAction::Select(1));
        assert_eq!(
            mouse_input(
                &mut app,
                &hits,
                mouse(MouseEventKind::Down(MouseButton::Left), host_row),
                area,
                2
            ),
            None
        );
        assert_eq!((app.focus, app.selected), (Focus::Content, 1));
        let content = screen(&render(&app, &config, area.width, area.height));
        assert!(content.contains("Hosts · content"));
        let hosts_tab = target(&hits, HitAction::Page(0));
        assert_eq!(
            mouse_input(
                &mut app,
                &hits,
                mouse(MouseEventKind::Down(MouseButton::Left), hosts_tab),
                area,
                2
            ),
            None
        );
        assert_eq!((app.focus, app.selected), (Focus::Navigation, 1));
        assert!(screen(&render(&app, &config, area.width, area.height)).contains("Navigation:"));
        let connect = target(&hits, HitAction::Key(KeyCode::Enter));
        assert_eq!(
            mouse_input(
                &mut app,
                &hits,
                mouse(MouseEventKind::Down(MouseButton::Left), connect),
                area,
                2
            ),
            Some(KeyCode::Enter)
        );
        assert_eq!(app.focus, Focus::Content);
        assert!(
            !navigation_input(&mut app, KeyCode::Enter, true),
            "explicit Connect must not be swallowed as focus movement"
        );
    }
    use ratatui::backend::TestBackend;

    fn export_preview(name: &str, buffer: &ratatui::buffer::Buffer) {
        let Some(directory) = std::env::var_os("REMXO_TUI_PREVIEW_DIR") else {
            return;
        };
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory).expect("preview directory");
        let color = |color| match color {
            Color::Reset => serde_json::Value::Null,
            Color::Rgb(r, g, b) => serde_json::Value::String(format!("#{r:02x}{g:02x}{b:02x}")),
            color => serde_json::Value::String(format!("{color:?}")),
        };
        let cells = buffer
            .content()
            .iter()
            .map(|cell| {
                serde_json::json!({
                    "symbol": cell.symbol(), "fg": color(cell.fg), "bg": color(cell.bg),
                    "modifier": format!("{:?}", cell.modifier),
                })
            })
            .collect::<Vec<_>>();
        let document = serde_json::json!({"width": buffer.area.width, "height": buffer.area.height, "cells": cells});
        std::fs::write(
            directory.join(format!("{name}.json")),
            serde_json::to_vec(&document).expect("preview JSON"),
        )
        .expect("JSON preview");
        std::fs::write(directory.join(format!("{name}.txt")), screen(buffer))
            .expect("text preview");
    }

    fn hit_map(app: &App, config: &Config, width: u16, height: u16) -> HitMap {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("test terminal");
        let mut hits = HitMap::default();
        terminal
            .draw(|frame| hits = draw(frame, app, Some(config)))
            .expect("render hit geometry");
        hits
    }

    fn mouse(kind: MouseEventKind, rect: Rect) -> MouseEvent {
        MouseEvent {
            kind,
            column: rect.x,
            row: rect.y,
            modifiers: KeyModifiers::NONE,
        }
    }

    fn target(hits: &HitMap, action: HitAction) -> Rect {
        hits.targets
            .iter()
            .find(|(_, candidate)| *candidate == action)
            .map(|(area, _)| *area)
            .expect("visible control")
    }

    #[test]
    fn compact_navigation_keeps_every_page_clickable_in_both_languages() {
        let config = fixture();
        for language in [
            crate::config::UiLanguage::En,
            crate::config::UiLanguage::ZhCn,
        ] {
            for width in [40, 64, 80, 99] {
                for page in 0..PAGES_EN.len() {
                    let mut app = App {
                        language,
                        page,
                        ..App::default()
                    };
                    let area = Rect::new(0, 0, width, 14);
                    let hits = hit_map(&app, &config, width, area.height);
                    for destination in 0..PAGES_EN.len() {
                        let rect = target(&hits, HitAction::Page(destination));
                        assert!(
                            rect.right() <= width && rect.bottom() <= area.height,
                            "page {destination} must fit at width {width}, {language:?}"
                        );
                    }
                    let settings = target(&hits, HitAction::Page(6));
                    let count = item_count(&app, Some(&config));
                    assert_eq!(
                        mouse_input(
                            &mut app,
                            &hits,
                            mouse(MouseEventKind::Down(MouseButton::Left), settings),
                            area,
                            count
                        ),
                        None
                    );
                    assert_eq!(app.page, 6);
                }
            }
        }
    }

    #[test]
    fn mouse_selects_the_rendered_row_after_keyboard_and_wheel_scrolling() {
        let mut config = Config::default();
        for index in 0..40 {
            config.hosts.insert(
                format!("host-{index:02}"),
                Host {
                    hostname: Some("192.0.2.20".into()),
                    ..Host::default()
                },
            );
        }
        let mut app = App {
            selected: 39,
            ..App::default()
        };
        let area = Rect::new(0, 0, 140, 36);
        let hits = hit_map(&app, &config, area.width, area.height);
        let (row, index) = hits
            .targets
            .iter()
            .find_map(|(rect, action)| match action {
                HitAction::Select(index) => Some((*rect, *index)),
                _ => None,
            })
            .expect("scrolled row");
        assert!(index > 0);
        assert_eq!(
            mouse_input(
                &mut app,
                &hits,
                mouse(MouseEventKind::Down(MouseButton::Left), row),
                area,
                40
            ),
            None
        );
        assert_eq!(app.selected, index);
        let hits = hit_map(&app, &config, area.width, area.height);
        let first_after_click = hits
            .targets
            .iter()
            .find_map(|(_, action)| match action {
                HitAction::Select(index) => Some(*index),
                _ => None,
            })
            .expect("first row after selection");
        assert_eq!(
            first_after_click, index,
            "clicking the first visible row preserves its viewport"
        );
        let list = hits.list.expect("list viewport");
        mouse_input(
            &mut app,
            &hits,
            mouse(MouseEventKind::ScrollDown, list),
            area,
            40,
        );
        assert_eq!(app.selected, (index + 3).min(39));
        let hits = hit_map(&app, &config, area.width, area.height);
        let last = hits
            .targets
            .iter()
            .rev()
            .find_map(|(rect, action)| match action {
                HitAction::Select(index) => Some((*rect, *index)),
                _ => None,
            })
            .expect("row after wheel");
        mouse_input(
            &mut app,
            &hits,
            mouse(MouseEventKind::Down(MouseButton::Left), last.0),
            area,
            40,
        );
        assert_eq!(app.selected, last.1);
    }

    #[test]
    fn mouse_buttons_use_existing_keys_and_search_cursor_is_unicode_aware() {
        let config = fixture();
        let mut app = App::default();
        let area = Rect::new(0, 0, 140, 36);
        for code in [
            KeyCode::Char('a'),
            KeyCode::Char('e'),
            KeyCode::Char('t'),
            KeyCode::Enter,
            KeyCode::Char('u'),
            KeyCode::Char('r'),
            KeyCode::Char('?'),
        ] {
            let hits = hit_map(&app, &config, area.width, area.height);
            let rect = target(&hits, HitAction::Key(code));
            app.searching = true;
            assert_eq!(
                mouse_input(
                    &mut app,
                    &hits,
                    mouse(MouseEventKind::Down(MouseButton::Left), rect),
                    area,
                    2
                ),
                Some(code)
            );
            assert!(!app.searching);
            assert!(app.search.value().is_empty());
        }
        app.search.paste("A界B").expect("Unicode search");
        let hits = hit_map(&app, &config, area.width, area.height);
        let (rect, start) = hits
            .targets
            .iter()
            .find_map(|(rect, action)| match action {
                HitAction::Filter { start, .. } => Some((*rect, *start)),
                _ => None,
            })
            .expect("search control");
        let mut event = mouse(MouseEventKind::Down(MouseButton::Left), rect);
        event.column = start + 2;
        mouse_input(&mut app, &hits, event, area, 0);
        assert!(app.searching);
        assert_eq!(app.search.cursor(), 1);
        let clear = target(&hits, HitAction::ClearFilter);
        mouse_input(
            &mut app,
            &hits,
            mouse(MouseEventKind::Down(MouseButton::Left), clear),
            area,
            0,
        );
        assert!(app.search.value().is_empty());
    }

    #[test]
    fn mouse_ignores_stale_resize_filter_and_modal_geometry_and_empty_space() {
        let config = fixture();
        let mut app = App::default();
        let area = Rect::new(0, 0, 140, 36);
        let hits = hit_map(&app, &config, area.width, area.height);
        let add = target(&hits, HitAction::Key(KeyCode::Char('a')));
        assert_eq!(
            mouse_input(
                &mut app,
                &hits,
                mouse(MouseEventKind::Down(MouseButton::Left), add),
                Rect::new(0, 0, 100, 25),
                2
            ),
            None
        );
        app.search.paste("production").expect("new filter");
        assert_eq!(
            mouse_input(
                &mut app,
                &hits,
                mouse(MouseEventKind::Down(MouseButton::Left), add),
                area,
                1
            ),
            None
        );
        let hits = hit_map(&app, &config, area.width, area.height);
        let row = target(&hits, HitAction::Select(0));
        assert_eq!(
            mouse_input(
                &mut app,
                &hits,
                mouse(MouseEventKind::Down(MouseButton::Left), row),
                area,
                1
            ),
            None
        );
        assert_eq!(app.selected, 0);
        let blank = Rect::new(
            hits.list.expect("list").x,
            hits.list.expect("list").bottom() - 1,
            1,
            1,
        );
        assert_eq!(
            mouse_input(
                &mut app,
                &hits,
                mouse(MouseEventKind::Down(MouseButton::Left), blank),
                area,
                1
            ),
            None
        );
        assert_eq!(
            mouse_input(
                &mut app,
                &hits,
                mouse(MouseEventKind::Up(MouseButton::Left), add),
                area,
                1
            ),
            None
        );
        app.help = true;
        let modal = hit_map(&app, &config, area.width, area.height);
        assert!(modal.list.is_none());
        assert!(
            modal
                .targets
                .iter()
                .all(|(_, action)| *action == HitAction::CloseHelp)
        );
        assert_eq!(
            mouse_input(
                &mut app,
                &modal,
                mouse(MouseEventKind::Down(MouseButton::Left), add),
                area,
                1
            ),
            None
        );
        assert!(app.help);
        let close = target(&modal, HitAction::CloseHelp);
        mouse_input(
            &mut app,
            &modal,
            mouse(MouseEventKind::Down(MouseButton::Left), close),
            area,
            1,
        );
        assert!(!app.help);
        let nav = hit_map(&app, &config, area.width, area.height);
        let tasks = target(&nav, HitAction::Page(2));
        mouse_input(
            &mut app,
            &nav,
            mouse(MouseEventKind::Down(MouseButton::Left), tasks),
            area,
            1,
        );
        assert_eq!(app.page, 2);
        assert_eq!(app.selected, 0);
    }

    fn fixture() -> Config {
        let mut config = Config::default();
        config.hosts.insert(
            "build".into(),
            Host {
                number: Some(42),
                hostname: Some("build.example.test".into()),
                username: Some("DeployUser".into()),
                port: 2222,
                environment: "Staging".into(),
                tags: vec!["Rust".into(), "北京".into()],
                auth: AuthMode::VaultKey,
                ..Host::default()
            },
        );
        config.hosts.insert(
            "production".into(),
            Host {
                ssh_alias: Some("ProdAlias".into()),
                environment: "Production".into(),
                ..Host::default()
            },
        );
        config
    }

    fn render(app: &App, config: &Config, width: u16, height: u16) -> ratatui::buffer::Buffer {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("test terminal");
        terminal
            .draw(|frame| {
                let _ = draw(frame, app, Some(config));
            })
            .expect("render TUI");
        terminal.backend().buffer().clone()
    }

    fn screen(buffer: &ratatui::buffer::Buffer) -> String {
        if buffer.area.width == 0 {
            return String::new();
        }
        buffer
            .content()
            .chunks(buffer.area.width as usize)
            .map(|row| {
                let mut text = String::new();
                let mut covered = 0;
                for cell in row {
                    if covered > 0 {
                        covered -= 1;
                        continue;
                    }
                    text.push_str(cell.symbol());
                    covered = crate::text_input::display_width(cell.symbol()).saturating_sub(1);
                }
                text
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn host_search_matches_connection_metadata_case_insensitively() {
        let config = fixture();
        for query in [
            "BUILD",
            "42",
            "EXAMPLE",
            "deployuser",
            "staging",
            "RUST",
            "北京",
            "  BUILD  ",
        ] {
            assert_eq!(
                filtered_hosts(&config, query),
                vec!["build"],
                "query {query}"
            );
        }
        assert_eq!(filtered_hosts(&config, "prodalias"), vec!["production"]);
        assert!(filtered_hosts(&config, "no-match").is_empty());
        assert_eq!(filtered_hosts(&config, " ").len(), 2);
    }

    #[test]
    fn host_details_show_endpoint_authentication_and_policy() {
        let config = fixture();
        let app = App {
            broker_available: true,
            ..App::default()
        };
        let wide = screen(&render(&app, &config, 140, 30));
        assert!(wide.contains("DeployUser@build.example.test:2222"));
        assert!(wide.contains("HOST DETAILS"));
        assert!(wide.contains("Vault key"));
        assert!(wide.contains("Vault locked"));
        assert!(wide.contains("Approval: Writes"));
        let narrow = screen(&render(&app, &config, 64, 24));
        assert!(!narrow.contains("HOST DETAILS"));
        assert!(narrow.contains("build.example.test"));
        assert!(narrow.contains("q Quit"));
        assert!(screen(&render(&app, &config, 40, 14)).contains("build  #42"));
        export_preview("tui-preview-wide", &render(&app, &config, 140, 36));
        export_preview("tui-preview-narrow", &render(&app, &config, 80, 28));
        let chinese = App {
            language: crate::config::UiLanguage::ZhCn,
            broker_available: true,
            message: "就绪".into(),
            ..App::default()
        };
        export_preview("tui-preview-zh", &render(&chinese, &config, 140, 36));
    }

    #[test]
    fn empty_hosts_and_unmatched_search_have_distinct_recovery_hints() {
        let empty = screen(&render(&App::default(), &Config::default(), 90, 24));
        assert!(empty.contains("Press a"));
        let mut app = App::default();
        app.search.paste("unknown-host").expect("test filter");
        let filtered = screen(&render(&app, &fixture(), 90, 24));
        assert!(filtered.contains("No matching hosts"));
        assert!(filtered.contains("Clear"));
        app.language = crate::config::UiLanguage::ZhCn;
        assert!(
            screen(&render(&app, &fixture(), 90, 24))
                .replace(' ', "")
                .contains("没有匹配的主机")
        );
    }

    #[test]
    fn selection_is_bounded_and_scrolls_to_the_last_host_and_task() {
        let mut config = Config::default();
        for index in 0..40 {
            config.hosts.insert(
                format!("host-{index:02}"),
                Host {
                    hostname: Some("192.0.2.10".into()),
                    ..Host::default()
                },
            );
        }
        let mut app = App::default();
        let count = item_count(&app, Some(&config));
        navigate(&mut app, KeyCode::End, count, 5);
        assert_eq!(app.selected, 39);
        let last = screen(&render(&app, &config, 90, 20));
        assert!(last.contains("host-39"));
        assert!(!last.contains("host-00"));
        navigate(&mut app, KeyCode::Down, 40, 5);
        assert_eq!(app.selected, 39);
        navigate(&mut app, KeyCode::PageUp, 40, 5);
        assert_eq!(app.selected, 34);
        switch_page(&mut app, 2);
        assert_eq!(app.selected, 0);
        app.tasks = (0..40)
            .map(|index| TaskSummary {
                id: format!("task-{index:02}"),
                host: "test-host".into(),
                operation: "exec".into(),
                request_digest: "test-digest".into(),
                state: crate::task::TaskState::Succeeded,
                created_at: chrono::Utc::now(),
                finished_at: None,
                remote_exit_code: Some(0),
                truncated: false,
                error: None,
            })
            .collect();
        let count = item_count(&app, Some(&config));
        navigate(&mut app, KeyCode::End, count, 5);
        let last = screen(&render(&app, &config, 90, 20));
        assert!(last.contains("task-39"));
        assert!(!last.contains("task-00"));
        navigate(&mut app, KeyCode::Home, count, 5);
        assert_eq!(app.selected, 0);
        navigate(&mut app, KeyCode::Up, count, 5);
        assert_eq!(app.selected, 0);
        navigate(&mut app, KeyCode::End, 0, 5);
        assert_eq!(app.selected, 0);
    }

    #[test]
    fn all_pages_render_both_languages_help_and_no_color_at_small_sizes() {
        let config = fixture();
        for language in [
            crate::config::UiLanguage::En,
            crate::config::UiLanguage::ZhCn,
        ] {
            for page in 0..7 {
                for (width, height) in [
                    (0, 0),
                    (1, 1),
                    (20, 5),
                    (40, 10),
                    (40, 14),
                    (64, 20),
                    (80, 24),
                    (140, 36),
                ] {
                    for help in [false, true] {
                        let app = App {
                            language,
                            page,
                            help,
                            no_color: true,
                            ..App::default()
                        };
                        let buffer = render(&app, &config, width, height);
                        assert!(
                            buffer
                                .content()
                                .iter()
                                .all(|cell| cell.fg == Color::Reset && cell.bg == Color::Reset)
                        );
                        if width >= 40 && height >= 14 {
                            let text = screen(&buffer);
                            let expected = if help {
                                language.text("Keyboard shortcuts", "键盘快捷键")
                            } else {
                                "Remxo"
                            };
                            assert!(
                                text.replace(' ', "").contains(&expected.replace(' ', "")),
                                "page {page}, {width}x{height}, {language:?}, help {help}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn broker_failure_clears_unlocked_indicator_and_runtime_data() {
        let mut app = App {
            broker_available: true,
            vault_locked: false,
            ..App::default()
        };
        app.tunnels.push(TunnelSummary {
            id: "test-tunnel".into(),
            host: "test-host".into(),
            kind: crate::tunnel::TunnelKind::Local,
            argument: "127.0.0.1:8080:localhost:80".into(),
            created_at: chrono::Utc::now(),
        });
        broker_unavailable(&mut app);
        assert!(app.vault_locked);
        assert!(!app.broker_available);
        assert!(app.tunnels.is_empty());
        let text = screen(&render(&app, &fixture(), 140, 24));
        assert!(text.contains("Vault unavailable"));
        assert!(!text.contains("unlocked"));
    }

    #[test]
    fn untrusted_metadata_is_redacted_and_terminal_controls_are_escaped() {
        let mut config = fixture();
        let host = config.hosts.get_mut("build").expect("fixture host");
        host.environment = "test\u{1b}[2J".into();
        host.tags = vec!["password=test-only-value\r\nforged-row".into()];
        let app = App {
            message: "test\u{1b}[2J".into(),
            ..App::default()
        };
        let text = screen(&render(&app, &config, 160, 32));
        assert!(text.contains("\\x1b[2J"));
        assert!(!text.contains('\u{1b}'));
        assert!(!text.contains("test-only-value"));
        assert!(text.contains("[REDACTED]"));
    }

    #[test]
    fn clipped_cells_use_an_ellipsis_without_splitting_wide_characters() {
        assert_eq!(ellipsize("server:2222", 11), "server:2222");
        assert_eq!(ellipsize("server:2222", 10), "server:22…");
        assert_eq!(ellipsize("北京主机", 5), "北京…");
        assert_eq!(ellipsize("北京", 1), "…");
        assert_eq!(ellipsize("server", 0), "");
    }

    #[test]
    fn settings_changes_are_bounded_persistent_and_preserve_hosts() {
        let directory = tempfile::tempdir().unwrap_or_else(|error| panic!("tempdir: {error}"));
        let paths = AppPaths::new(Some(directory.path().join("config.toml")))
            .unwrap_or_else(|error| panic!("paths: {error}"));
        let mut config =
            Config::initialize(&paths.config).unwrap_or_else(|error| panic!("config: {error}"));
        config.hosts.insert(
            "oracle".into(),
            crate::config::Host {
                hostname: Some("192.0.2.50".into()),
                ..crate::config::Host::default()
            },
        );
        config
            .save(&paths.config)
            .unwrap_or_else(|error| panic!("save: {error}"));
        let mut app = App::default();
        change_settings(&paths, &mut app, SettingsAction::Language)
            .unwrap_or_else(|error| panic!("language: {error}"));
        change_settings(&paths, &mut app, SettingsAction::Timeout(-20))
            .unwrap_or_else(|error| panic!("timeout floor: {error}"));
        change_settings(&paths, &mut app, SettingsAction::MaxOutput(4096))
            .unwrap_or_else(|error| panic!("max output: {error}"));
        let restored = Config::load(&paths.config).unwrap_or_else(|error| panic!("load: {error}"));
        assert_eq!(restored.settings.language, crate::config::UiLanguage::ZhCn);
        assert_eq!(restored.settings.timeout_seconds, 10);
        assert_eq!(restored.settings.max_output, 65_536 + 4096);
        assert!(restored.hosts.contains_key("oracle"));
        assert_eq!(app.language, restored.settings.language);
    }
}
