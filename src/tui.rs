use crate::approval::Approval;
use crate::audit::{AuditEvent, AuditLog};
use crate::broker::{BrokerClient, RpcPayload, RpcRequest};
use crate::config::{AppPaths, AuthMode, Config, Host, TransportKind};
use crate::error::{AppError, Result};
use crate::task::TaskSummary;
use crate::transport::openssh::OpensshTransport;
use crate::tunnel::TunnelSummary;
use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind, KeyModifiers,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Table, TableState, Wrap,
};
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

struct App {
    page: usize,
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
}

impl Default for App {
    fn default() -> Self {
        Self {
            page: 0,
            selected: 0,
            help: false,
            search: crate::text_input::TextInput::new(256),
            searching: false,
            message: "L1 development build — remote output is untrusted".into(),
            tasks: Vec::new(),
            approvals: Vec::new(),
            tunnels: Vec::new(),
            audit: Vec::new(),
            vault_locked: true,
            broker_available: false,
            no_color: false,
            language: crate::config::UiLanguage::En,
        }
    }
}

enum SettingsAction {
    Language,
    Timeout(i64),
    MaxOutput(i64),
}

fn switch_page(app: &mut App, page: usize) {
    app.page = page.min(PAGES_EN.len() - 1);
    app.selected = 0;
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
    if let Err(error) = execute!(stdout(), EnableBracketedPaste, EnterAlternateScreen) {
        let _ = disable_raw_mode();
        return Err(AppError::io("enter alternate screen", error));
    }
    let backend = CrosstermBackend::new(stdout());
    let result = match Terminal::new(backend) {
        Ok(terminal) => run_loop(terminal, paths, no_color).await,
        Err(error) => Err(AppError::io("create TUI terminal", error)),
    };
    let _ = disable_raw_mode();
    let _ = execute!(stdout(), DisableBracketedPaste, LeaveAlternateScreen);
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
        message: language
            .text(
                "L1 development build — remote output is untrusted",
                "L1 开发版本 — 远程输出不可信",
            )
            .into(),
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
        terminal
            .draw(|frame| draw(frame, &app, config.as_ref().ok()))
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
        match key.code {
            KeyCode::Char('q') => return Ok(()),
            KeyCode::Esc if app.page == 0 && !app.search.value().is_empty() => {
                app.search.clear();
                app.selected = 0;
            }
            KeyCode::Esc => return Ok(()),
            KeyCode::Char('?') => app.help = true,
            KeyCode::Char('r') => last_refresh = std::time::Instant::now() - Duration::from_secs(3),
            KeyCode::Tab | KeyCode::Right => {
                let next = (app.page + 1) % PAGES_EN.len();
                switch_page(&mut app, next);
            }
            KeyCode::BackTab | KeyCode::Left => {
                let next = (app.page + PAGES_EN.len() - 1) % PAGES_EN.len();
                switch_page(&mut app, next);
            }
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
                            .draw(|frame| draw(frame, &app, Some(config)))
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
            KeyCode::Char('/') => app.searching = app.page == 0,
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
        DisableBracketedPaste,
        LeaveAlternateScreen
    )
    .map_err(|e| AppError::io("leave TUI", e))
}

pub(crate) fn resume(terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> Result<()> {
    enable_raw_mode().map_err(|e| AppError::io("resume TUI", e))?;
    execute!(
        terminal.backend_mut(),
        EnableBracketedPaste,
        EnterAlternateScreen
    )
    .map_err(|e| AppError::io("restore TUI", e))?;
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

fn accent(app: &App) -> Style {
    let style = Style::default().add_modifier(Modifier::BOLD);
    if app.no_color {
        style
    } else {
        style.fg(Color::Cyan)
    }
}

fn highlight(app: &App) -> Style {
    if app.no_color {
        Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
    } else {
        Style::default()
            .fg(Color::White)
            .bg(Color::DarkGray)
            .add_modifier(Modifier::BOLD)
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

fn draw(frame: &mut ratatui::Frame, app: &App, config: Option<&Config>) {
    let area = frame.area();
    if area.width < 40 || area.height < 14 {
        frame.render_widget(
            Paragraph::new(app.language.text(
                "Remxo: enlarge terminal to 40 x 14. q quits.",
                "Remxo：请将终端放大至 40 x 14；q 退出。",
            ))
            .wrap(Wrap { trim: false }),
            area,
        );
        return;
    }
    let columns = Layout::vertical([
        Constraint::Length(4),
        Constraint::Min(2),
        Constraint::Length(4),
    ])
    .split(area);
    let vault = if !app.broker_available {
        app.language.text("unavailable", "不可用")
    } else if app.vault_locked {
        app.language.text("locked", "已锁定")
    } else {
        app.language.text("unlocked", "已解锁")
    };
    let page_names = pages(app.language);
    let nav = if area.width >= 90 {
        Line::from(
            page_names
                .iter()
                .enumerate()
                .flat_map(|(index, name)| {
                    [
                        Span::styled(
                            format!(" {} {name} ", index + 1),
                            if index == app.page {
                                highlight(app)
                            } else {
                                Style::default()
                            },
                        ),
                        Span::raw(" "),
                    ]
                })
                .collect::<Vec<_>>(),
        )
    } else {
        Line::from(vec![
            Span::styled(
                format!(" {} {} ", app.page + 1, page_names[app.page]),
                highlight(app),
            ),
            Span::raw(
                app.language
                    .text("  Tab / 1-7: pages  ?: help", "  Tab / 1-7：页面  ?：帮助"),
            ),
        ])
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(format!(
                " {}: {}  |  {}: {}",
                app.language.text("Page", "页面"),
                page_names[app.page],
                app.language.text("Vault", "Vault"),
                vault
            )),
            nav,
        ])
        .block(Block::default().borders(Borders::ALL).title(" Remxo · L1 ")),
        columns[0],
    );
    match app.page {
        0 => draw_hosts(frame, app, config, columns[1]),
        1 => draw_lines(frame, app, app.language.text("Tunnels", "隧道"),
            app.tunnels.iter().map(|item| format!("{}  {:?}  {}\n{}", visible(&item.host), item.kind, visible(&item.argument), visible(&item.id))).collect(), columns[1]),
        2 => draw_lines(frame, app, app.language.text("Tasks", "任务"),
            app.tasks.iter().map(|item| format!("{}  {:?}  {}\n{}  {}", visible(&item.host), item.state, visible(&item.operation), visible(&item.id),
                visible(item.error.as_deref().unwrap_or_default()))).collect(), columns[1]),
        3 => draw_lines(frame, app, app.language.text("One-time approvals", "一次性审批"),
            app.approvals.iter().map(|item| format!("{}  {}  {}\n{}  {} {}", visible(&item.host), visible(&item.operation),
                if item.approved { app.language.text("Approved", "已批准") } else { app.language.text("Pending", "待批准") },
                visible(&item.id), app.language.text("expires", "过期"), item.expires_at)).collect(), columns[1]),
        4 => draw_lines(frame, app, app.language.text("Audit metadata", "审计元数据"),
            app.audit.iter().map(|item| format!("{}  {}  {}  {}\n{}  exit={:?}  {}", item.time.format("%m-%d %H:%M:%S"),
                visible(&item.host), visible(&item.operation), visible(&item.decision), visible(&item.request_digest), item.exit_code, visible(&item.status))).collect(), columns[1]),
        5 => draw_lines(frame, app, app.language.text("Encrypted backup", "加密备份"), vec![
            app.language.text("Create: remxo backup create <file>", "创建：remxo backup create <file>").into(),
            app.language.text("Verify / restore: remxo backup verify|restore <file>", "验证 / 恢复：remxo backup verify|restore <file>").into(),
            app.language.text("Use the CLI's hidden password prompt. Backups exclude sessions, approvals, logs and plaintext keys.",
                "通过 CLI 隐藏提示输入密码。备份不包含会话、审批、日志及明文密钥。").into(),
        ], columns[1]),
        6 => {
            let lines = config.map(|config| vec![
                format!("{}: {}", app.language.text("Language", "语言"), if config.settings.language == crate::config::UiLanguage::ZhCn { "zh-CN" } else { "en" }),
                format!("{}: {}s", app.language.text("Timeout", "超时"), config.settings.timeout_seconds),
                format!("{}: {} bytes", app.language.text("Output limit", "输出上限"), config.settings.max_output),
                format!("{}: {}", app.language.text("Ad hoc hosts", "临时主机"), config.settings.allow_ad_hoc),
                app.language.text("Security level: L1 (same-user Broker)", "安全级别：L1（同用户 Broker）").into(),
                app.language.text("Changes save immediately; the previous config is backed up.", "更改立即保存，并备份原配置。").into(),
            ]).unwrap_or_else(|| vec![app.language.text("Config unavailable", "配置不可用").into()]);
            draw_lines(frame, app, app.language.text("Settings", "设置"), lines, columns[1]);
        }
        _ => {}
    }
    let hints = if app.searching {
        app.language.text(
            "Type to filter · Enter apply · Esc clear",
            "输入筛选 · Enter 应用 · Esc 清除",
        )
    } else if app.page == 0 && area.width < 60 {
        app.language.text(
            "a e t / Enter SSH · ? help · q quit",
            "a添加 e编辑 t测试 /搜索 ?帮助 q退出",
        )
    } else if app.page == 0 && area.width < 80 {
        app.language.text(
            "a add e edit t test / find Enter SSH ? help q quit",
            "a 添加 e 编辑 t 测试 / 搜索 Enter SSH ? 帮助 q 退出",
        )
    } else if app.page == 0 {
        app.language.text(
            "a add · e edit · t test · / search · Enter SSH · ? help · q quit",
            "a 添加 · e 编辑 · t 测试 · / 搜索 · Enter SSH · ? 帮助 · q 退出",
        )
    } else if app.page == 6 {
        app.language.text(
            "e/Enter language · +/- timeout · [/] output · ? help · q quit",
            "e/Enter 语言 · +/- 超时 · [/] 输出 · ? 帮助 · q 退出",
        )
    } else {
        app.language.text(
            "↑↓/j/k select · PgUp/PgDn scroll · r refresh · ? help · q quit",
            "↑↓/j/k 选择 · PgUp/PgDn 翻页 · r 刷新 · ? 帮助 · q 退出",
        )
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(visible(&app.message)),
            Line::from(Span::styled(hints, accent(app))),
        ])
        .block(Block::default().borders(Borders::ALL)),
        columns[2],
    );
    if app.help {
        draw_help(frame, app);
    }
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

fn draw_hosts(frame: &mut ratatui::Frame, app: &App, config: Option<&Config>, area: Rect) {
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
    let compact_filter = area.height < 8;
    let regions = Layout::vertical([
        Constraint::Length(if compact_filter { 1 } else { 3 }),
        Constraint::Min(1),
    ])
    .split(area);
    let prefix = app.language.text("Filter: ", "筛选：");
    let width = regions[0]
        .width
        .saturating_sub(
            if compact_filter { 0 } else { 2 } + crate::text_input::display_width(prefix) as u16,
        )
        .max(1) as usize;
    let (filter, cursor) = app.search.window(width, None);
    let filter = visible(&filter);
    let filter_widget = Paragraph::new(format!("{prefix}{filter}"));
    frame.render_widget(
        if compact_filter {
            filter_widget
        } else {
            filter_widget.block(Block::default().borders(Borders::ALL).title(format!(
                " {} · {}/{} ",
                app.language.text("Hosts", "主机"),
                aliases.len(),
                config.hosts.len()
            )))
        },
        regions[0],
    );
    if app.searching && regions[0].width > 2 && regions[0].height > 0 {
        let inset = if compact_filter { 0 } else { 1 };
        let x = (regions[0].x
            + inset
            + crate::text_input::display_width(prefix) as u16
            + cursor as u16)
            .min(regions[0].right().saturating_sub(2));
        frame.set_cursor_position((x, regions[0].y + inset));
    }
    if aliases.is_empty() {
        draw_empty(
            frame,
            app,
            app.language.text("Hosts", "主机"),
            if config.hosts.is_empty() {
                app.language.text(
                    "No hosts yet. Press a to add your first connection.",
                    "还没有主机。按 a 添加第一个连接。",
                )
            } else {
                app.language.text(
                    "No matching hosts. Press / to change the filter or Esc to clear it.",
                    "没有匹配的主机。按 / 修改筛选，或按 Esc 清除。",
                )
            },
            regions[1],
        );
        return;
    }
    let panels = if area.width >= 110 {
        Layout::horizontal([Constraint::Percentage(62), Constraint::Percentage(38)])
            .split(regions[1])
            .to_vec()
    } else {
        vec![regions[1]]
    };
    let compact = panels[0].width < 65;
    // Reserve the borders, the selection marker and the one-cell column gaps.
    let available = panels[0].width.saturating_sub(if compact { 5 } else { 6 });
    let widths = if compact {
        let alias = (u32::from(available) * 35 / 100) as u16;
        vec![alias, available - alias]
    } else {
        let alias = (u32::from(available) * 27 / 100) as u16;
        let destination = (u32::from(available) * 42 / 100) as u16;
        vec![alias, destination, available - alias - destination]
    };
    let rows = aliases.iter().filter_map(|alias| {
        config.hosts.get(*alias).map(|host| {
            let alias = host.number.map_or_else(
                || visible(alias),
                |number| format!("{} #{number}", visible(alias)),
            );
            let values = if compact {
                vec![alias, endpoint(host)]
            } else {
                vec![alias, endpoint(host), auth_label(host, app).into()]
            };
            let cells = values
                .into_iter()
                .zip(&widths)
                .map(|(value, width)| Cell::from(ellipsize(&value, *width as usize)));
            Row::new(cells)
        })
    });
    let headers = if compact {
        vec![
            app.language.text("Alias", "别名"),
            app.language.text("Destination", "目标"),
        ]
    } else {
        vec![
            app.language.text("Alias", "别名"),
            app.language.text("Destination", "目标"),
            app.language.text("Authentication", "认证"),
        ]
    };
    let selected = app.selected.min(aliases.len() - 1);
    let table = Table::new(rows, widths.iter().copied().map(Constraint::Length))
        .header(Row::new(headers).style(accent(app)))
        .block(Block::default().borders(Borders::ALL).title(format!(
            " {} · {}/{} ",
            app.language.text("Connections", "连接"),
            selected + 1,
            aliases.len()
        )))
        .row_highlight_style(highlight(app))
        .highlight_symbol("› ");
    let mut state = TableState::default().with_selected(Some(selected));
    frame.render_stateful_widget(table, panels[0], &mut state);
    if panels.len() > 1
        && let Some(host) = config.hosts.get(aliases[selected])
    {
        let lines = vec![
            Line::from(Span::styled(visible(aliases[selected]), accent(app))),
            Line::from(endpoint(host)),
            Line::from(""),
            Line::from(format!(
                "{}: {}",
                app.language.text("Auth", "认证"),
                auth_label(host, app)
            )),
            Line::from(host_state(host, app)),
            Line::from(format!(
                "{}: {}",
                app.language.text("Environment", "环境"),
                visible(&host.environment)
            )),
            Line::from(format!(
                "{}: {}",
                app.language.text("Tags", "标签"),
                visible(&host.tags.join(", "))
            )),
            Line::from(format!(
                "{}: {:?}",
                app.language.text("Shell", "Shell"),
                host.shell
            )),
            Line::from(format!(
                "{}: {:?}",
                app.language.text("Approval", "审批"),
                host.approval
            )),
            Line::from(format!(
                "{}: {:?}",
                app.language.text("Raw commands", "原始命令"),
                host.raw_mode
            )),
            Line::from(""),
            Line::from(app.language.text(
                "Enter: SSH · t: test · e: edit",
                "Enter：SSH · t：测试 · e：编辑",
            )),
        ];
        frame.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: false }).block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(app.language.text(" Host details ", " 主机详情 ")),
            ),
            panels[1],
        );
    }
}

fn draw_empty(frame: &mut ratatui::Frame, _app: &App, title: &str, message: &str, area: Rect) {
    frame.render_widget(
        Paragraph::new(format!("\n {message}"))
            .wrap(Wrap { trim: true })
            .block(Block::default().borders(Borders::ALL).title(title))
            .style(Style::default()),
        area,
    );
}

fn draw_lines(frame: &mut ratatui::Frame, app: &App, title: &str, lines: Vec<String>, area: Rect) {
    if lines.is_empty() {
        let message = if !app.broker_available && (1..=3).contains(&app.page) {
            app.language.text(
                "Broker unavailable. Press r to refresh; u unlocks the Vault.",
                "Broker 不可用。按 r 刷新；u 解锁 Vault。",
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
    let selected = app.selected.min(lines.len() - 1);
    let title = format!(" {title} · {}/{} ", selected + 1, lines.len());
    let mut state = ListState::default().with_selected(Some(selected));
    frame.render_stateful_widget(
        List::new(
            lines
                .into_iter()
                .map(|line| ListItem::new(crate::redact::sanitize(&line)))
                .collect::<Vec<_>>(),
        )
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(highlight(app))
        .highlight_symbol("› "),
        area,
        &mut state,
    );
}

fn draw_help(frame: &mut ratatui::Frame, app: &App) {
    let area = frame.area();
    let width = area.width.saturating_sub(4).min(92);
    let height = area.height.saturating_sub(2).min(20);
    let modal = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    );
    let lines = if area.width < 64 || area.height < 20 {
        if app.language == crate::config::UiLanguage::ZhCn {
            vec![
                "Tab/1-7 页面 · ↑↓/jk 选择",
                "Home/End · PgUp/PgDn 翻页",
                "a 添加 e 编辑 t 测试 Enter SSH",
                "/ 搜索 · Esc 清除",
                "u 解锁 l 锁定 r 刷新",
                "?/Esc 关闭帮助 · Ctrl+C 退出",
            ]
        } else {
            vec![
                "Tab/1-7 pages · Up/Down/jk select",
                "Home/End · PgUp/PgDn scroll",
                "a add e edit t test Enter SSH",
                "/ search · Esc clear",
                "u unlock l lock r refresh",
                "?/Esc close help · Ctrl+C quit",
            ]
        }
    } else if app.language == crate::config::UiLanguage::ZhCn {
        vec![
            "1-7 / Tab / Shift+Tab   切换页面",
            "↑↓ / j k   选择   Home / End   首项 / 末项",
            "PgUp / PgDn   翻页    r   刷新",
            "",
            "主机：a 添加 · e 编辑 · t 测试 · Enter SSH",
            "/ 搜索别名、编号、目标、用户、环境或标签",
            "搜索中 Enter 应用；Esc 清除筛选",
            "",
            "u 解锁 Vault · l 锁定 Vault",
            "设置：e / Enter 切换语言；+/- 超时；[/] 输出上限",
            "审批及备份操作通过 CLI 执行。",
            "L1 同用户 Broker；远程输出不可信。",
            "",
            "? / Esc / Enter 关闭帮助；q 退出主界面；Ctrl+C 退出",
        ]
    } else {
        vec![
            "1-7 / Tab / Shift+Tab   Switch pages",
            "Up/Down / j k   Select   Home / End   First / last",
            "PgUp / PgDn   Scroll    r   Refresh",
            "",
            "Hosts: a add · e edit · t test · Enter SSH",
            "/ Search alias, number, destination, user, environment or tag",
            "Enter applies search; Esc clears the filter",
            "",
            "u Unlock Vault · l Lock Vault",
            "Settings: e / Enter language; +/- timeout; [/] output limit",
            "Manage approvals and backups through the CLI.",
            "L1 same-user Broker; remote output is untrusted.",
            "",
            "? / Esc / Enter close help; q quits main view; Ctrl+C quits",
        ]
    };
    frame.render_widget(Clear, modal);
    frame.render_widget(
        Paragraph::new(lines.into_iter().map(Line::from).collect::<Vec<_>>())
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(app.language.text(" Keyboard shortcuts ", " 键盘快捷键 "))
                    .border_style(accent(app)),
            ),
        modal,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;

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
            .draw(|frame| draw(frame, app, Some(config)))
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
        assert!(wide.contains("Host details"));
        assert!(wide.contains("Vault key"));
        assert!(wide.contains("Vault locked"));
        assert!(wide.contains("Approval: Writes"));
        let row = wide
            .lines()
            .find(|line| line.contains("build #42"))
            .expect("selected host row");
        assert!(row.contains("DeployUser@build.example.test:2222") || row.contains('…'));
        let narrow = screen(&render(&app, &config, 64, 24));
        assert!(!narrow.contains("Host details"));
        assert!(narrow.contains("Destination"));
        assert!(narrow.contains("q quit"));
        assert!(screen(&render(&app, &config, 40, 14)).contains("build #42"));
        if let Some(directory) = std::env::var_os("REMXO_TUI_PREVIEW_DIR") {
            let directory = std::path::PathBuf::from(directory);
            std::fs::create_dir_all(&directory).expect("preview directory");
            std::fs::write(directory.join("tui-preview-wide.txt"), &wide).expect("wide preview");
            std::fs::write(directory.join("tui-preview-narrow.txt"), &narrow)
                .expect("narrow preview");
        }
    }

    #[test]
    fn empty_hosts_and_unmatched_search_have_distinct_recovery_hints() {
        let empty = screen(&render(&App::default(), &Config::default(), 90, 24));
        assert!(empty.contains("Press a"));
        let mut app = App::default();
        app.search.paste("unknown-host").expect("test filter");
        let filtered = screen(&render(&app, &fixture(), 90, 24));
        assert!(filtered.contains("No matching hosts"));
        assert!(filtered.contains("Esc"));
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
