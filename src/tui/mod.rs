use std::io::{self, Stdout};
use std::time::Instant;

use anyhow::Result;
use arboard::Clipboard;
use chrono::Utc;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyModifiers,
    MouseEvent, MouseEventKind,
};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::execute;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Margin, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Block, Borders, Clear, List, ListItem, ListState, Paragraph, Scrollbar, ScrollbarOrientation,
    ScrollbarState, Tabs, Wrap,
};
use ratatui::{Frame, Terminal};

use crate::config::Config;
use crate::core::model::{
    AccessRequirement, Alert, AnalysisProblem, AudioDevice, Availability, BatteryState,
    ConnectorStatus, ConsumerAvailability, DataPoint, DataSource, DisplayMode, MissingField,
    MissingReason, NetworkMetrics, PowerSummary, ProblemCategory, Provenance, SensorKind,
    SensorReading, SensorUnit, SerialPortKind, Severity, StorageKind, SystemSnapshot,
};
use crate::core::privilege::PrivilegeContext;
use crate::diagnostics::{analysis, format_bytes, DiagnosticEngine};
use crate::logs::{LogAvailability, LogBackend, LogDescriptor, LogQuery, LogSource, Subsystem};
use crate::prompt::{build_problem_prompt, build_prompt, severity_label, PromptOptions};
use crate::providers::log_intents::LogResolver;
use crate::providers::Collector;
use crate::snapshot::{
    create_snapshot, diff_snapshots, Snapshot, SnapshotDiff, SnapshotLevel, SnapshotMetadata,
    SnapshotStore,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Dashboard,
    DashboardDetail,
    StorageDetail,
    SoftwareDashboard,
    SoftwareDetail,
    Analysis,
    Investigation,
    Alerts,
    AlertDetail,
    Snapshots,
    SnapshotDetail,
    SnapshotDiff,
    LogViewer,
    Help,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum DashboardCard {
    Cpu,
    Memory,
    Disks,
    Network,
    Sensors,
    Power,
    Gpu,
    Displays,
    AudioOutput,
    AudioInput,
    Bluetooth,
    Usb,
    Serial,
    Cameras,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SoftwareCard {
    KernelDrivers,
    Services,
    Packages,
    Sandboxes,
    Config,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StorageDetailKind {
    Logs,
    Containers,
}

struct DashboardItem {
    card: DashboardCard,
    label: String,
    value: String,
    style: Style,
    explain: ExplainMeta,
}

struct SoftwareItem {
    card: SoftwareCard,
    label: String,
    value: String,
    style: Style,
    explain: ExplainMeta,
}

struct StorageDetailItem {
    label: String,
    details: Vec<String>,
    overlay: Vec<String>,
    overlay_title: String,
}

#[derive(Clone)]
struct ExplainMeta {
    title: String,
    description: String,
    provenance: Provenance,
    value: String,
    typical: Option<String>,
    limits: Option<String>,
    diagnostics: Vec<String>,
    source_hint: Option<String>,
}

struct NetworkRate {
    rx_per_sec: f64,
    tx_per_sec: f64,
}

struct StorageOverlay {
    title: String,
    lines: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SearchContext {
    Alerts,
    Problems,
    DashboardCards,
    SoftwareCards,
    LogList,
    LogViewer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetailFocus {
    Content,
    Logs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InvestigationTab {
    Summary,
    Evidence,
    Logs,
    Actions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TriageSymptom {
    NoInternet,
    Slow,
    NoAudio,
    NoVideo,
    Peripheral,
    DiskFull,
    Battery,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TriageStart {
    Now,
    Today,
    AfterUpdate,
    AfterHardware,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TriageContinuity {
    Continuous,
    Intermittent,
}

#[derive(Debug, Clone)]
struct TriageAnswers {
    symptom: TriageSymptom,
    started: TriageStart,
    continuity: TriageContinuity,
}

#[derive(Debug, Clone)]
struct TriageState {
    step: usize,
    selections: [usize; 3],
}

struct LogViewerState {
    title: String,
    content: String,
    lines: Vec<String>,
    scroll: usize,
    wrap: bool,
    truncated: bool,
    redacted: bool,
    search_query: Option<String>,
    search_matches: Vec<usize>,
    search_index: usize,
}

#[derive(Debug, Clone, Copy)]
enum SeverityFilter {
    All,
    Warning,
    Critical,
}

impl SeverityFilter {
    fn allows(&self, severity: &Severity) -> bool {
        match self {
            SeverityFilter::All => true,
            SeverityFilter::Warning => matches!(severity, Severity::Warning | Severity::Critical),
            SeverityFilter::Critical => matches!(severity, Severity::Critical),
        }
    }
}

pub fn run(config: Config) -> Result<()> {
    let privilege = PrivilegeContext::detect();
    let mut app = App::new(config, privilege)?;
    let mut terminal = init_terminal()?;

    let mut last_tick = Instant::now();
    loop {
        terminal.draw(|frame| app.render(frame))?;
        let timeout = app
            .config
            .refresh_interval
            .saturating_sub(last_tick.elapsed());
        if event::poll(timeout)? {
            match event::read()? {
                Event::Key(key) => {
                    if app.handle_key(key) {
                        break;
                    }
                }
                Event::Mouse(mouse) => {
                    app.handle_mouse(mouse);
                }
                _ => {}
            }
        }

        if last_tick.elapsed() >= app.config.refresh_interval {
            app.refresh();
            last_tick = Instant::now();
        }
    }

    restore_terminal(&mut terminal)?;
    Ok(())
}

struct App {
    config: Config,
    privilege: PrivilegeContext,
    collector: Collector,
    log_resolver: LogResolver,
    diagnostics: DiagnosticEngine,
    log_query: LogQuery,
    snapshot_store: SnapshotStore,
    system_snapshot: SystemSnapshot,
    alerts: Vec<Alert>,
    analysis_problems: Vec<AnalysisProblem>,
    snapshots: Vec<SnapshotMetadata>,
    latest_snapshot: Option<Snapshot>,
    previous_snapshot: Option<Snapshot>,
    latest_snapshot_diff: Option<SnapshotDiff>,
    screen: Screen,
    alert_index: usize,
    analysis_index: usize,
    analysis_list_state: ListState,
    snapshot_index: usize,
    command_mode: bool,
    command_input: String,
    command_message: Option<String>,
    last_prompt: Option<String>,
    clipboard: Option<Clipboard>,
    diff_view: Option<SnapshotDiff>,
    severity_filter: SeverityFilter,
    pending_g: bool,
    search_mode: bool,
    search_input: String,
    search_query: Option<String>,
    search_context: SearchContext,
    dashboard_filter: Option<String>,
    software_filter: Option<String>,
    dashboard_card_index: usize,
    dashboard_item_index: usize,
    dashboard_scroll_row: usize,
    dashboard_visible_rows: usize,
    dashboard_detail: Option<DashboardCard>,
    software_card_index: usize,
    software_item_index: usize,
    software_scroll_row: usize,
    software_visible_rows: usize,
    software_detail: Option<SoftwareCard>,
    storage_detail: Option<StorageDetailKind>,
    storage_detail_state: ListState,
    storage_overlay: Option<StorageOverlay>,
    explain_open: bool,
    network_rate: Option<NetworkRate>,
    last_network_sample: Option<(NetworkMetrics, Instant)>,
    detail_logs: Vec<LogDescriptor>,
    detail_log_state: ListState,
    detail_list_state: ListState,
    detail_focus: DetailFocus,
    investigation_tab: InvestigationTab,
    investigation_scroll: usize,
    triage_state: Option<TriageState>,
    triage_answers: Option<TriageAnswers>,
    triage_log_window: Option<chrono::Duration>,
    log_list_query: Option<String>,
    log_viewer: Option<LogViewerState>,
    log_viewer_return: Option<Screen>,
    log_viewer_height: usize,
}

impl App {
    fn new(config: Config, privilege: PrivilegeContext) -> Result<Self> {
        let mut collector = Collector::new(privilege.clone());
        let log_resolver = LogResolver::new(privilege.clone());
        let log_query = LogQuery::default();
        let system_snapshot = collector.collect(&log_query);
        let mut diagnostics = DiagnosticEngine::new();
        let alerts = diagnostics.run(&system_snapshot);
        let snapshot_store = SnapshotStore::new();
        let snapshots = snapshot_store.list().unwrap_or_default();
        let (latest_snapshot, previous_snapshot, latest_snapshot_diff) =
            load_snapshot_cache(&snapshot_store, &snapshots);
        let analysis_problems = analysis::build_analysis_problems(
            &system_snapshot,
            &alerts,
            latest_snapshot.as_ref(),
            latest_snapshot_diff.as_ref(),
        );

        Ok(Self {
            config,
            privilege,
            collector,
            log_resolver,
            diagnostics,
            log_query,
            snapshot_store,
            system_snapshot,
            alerts,
            analysis_problems,
            snapshots,
            latest_snapshot,
            previous_snapshot,
            latest_snapshot_diff,
            screen: Screen::Dashboard,
            alert_index: 0,
            analysis_index: 0,
            analysis_list_state: ListState::default(),
            snapshot_index: 0,
            command_mode: false,
            command_input: String::new(),
            command_message: None,
            last_prompt: None,
            clipboard: Clipboard::new().ok(),
            diff_view: None,
            severity_filter: SeverityFilter::All,
            pending_g: false,
            search_mode: false,
            search_input: String::new(),
            search_query: None,
            search_context: SearchContext::Alerts,
            dashboard_filter: None,
            software_filter: None,
            dashboard_card_index: 0,
            dashboard_item_index: 0,
            dashboard_scroll_row: 0,
            dashboard_visible_rows: 0,
            dashboard_detail: None,
            software_card_index: 0,
            software_item_index: 0,
            software_scroll_row: 0,
            software_visible_rows: 0,
            software_detail: None,
            storage_detail: None,
            storage_detail_state: ListState::default(),
            storage_overlay: None,
            explain_open: false,
            network_rate: None,
            last_network_sample: None,
            detail_logs: Vec::new(),
            detail_log_state: ListState::default(),
            detail_list_state: ListState::default(),
            detail_focus: DetailFocus::Logs,
            investigation_tab: InvestigationTab::Summary,
            investigation_scroll: 0,
            triage_state: None,
            triage_answers: None,
            triage_log_window: None,
            log_list_query: None,
            log_viewer: None,
            log_viewer_return: None,
            log_viewer_height: 0,
        })
    }

    fn refresh(&mut self) {
        let now = Instant::now();
        let prev_sample = self.last_network_sample.take();
        self.system_snapshot = self.collector.collect(&self.log_query);
        self.alerts = self.diagnostics.run(&self.system_snapshot);
        self.analysis_problems = analysis::build_analysis_problems(
            &self.system_snapshot,
            &self.alerts,
            self.latest_snapshot.as_ref(),
            self.latest_snapshot_diff.as_ref(),
        );

        let current_network = self.system_snapshot.network.value.clone();
        self.network_rate = compute_network_rate(prev_sample, current_network.as_ref(), now);
        self.last_network_sample = current_network.map(|net| (net, now));

        self.normalize_dashboard_selection();
        self.normalize_software_selection();

        if self.analysis_index >= self.analysis_problems.len() {
            self.analysis_index = self.analysis_problems.len().saturating_sub(1);
        }

        self.refresh_detail_logs();
    }

    fn refresh_snapshot_cache(&mut self) {
        let (latest, previous, diff) =
            load_snapshot_cache(&self.snapshot_store, &self.snapshots);
        self.latest_snapshot = latest;
        self.previous_snapshot = previous;
        self.latest_snapshot_diff = diff;
    }

    fn render(&mut self, frame: &mut Frame) {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(2), Constraint::Length(3)].as_ref())
            .split(frame.size());

        self.render_tabs(frame, chunks[0]);
        self.render_body(frame, chunks[1]);
        self.render_status(frame, chunks[2]);

        if self.command_mode {
            self.render_command(frame);
        }
        if self.search_mode {
            self.render_search(frame);
        }
        if matches!(self.screen, Screen::Help) {
            self.render_help(frame);
        }
        if self.explain_open {
            self.render_explain(frame);
        }
        if self.storage_overlay.is_some() {
            self.render_storage_overlay(frame);
        }
        if self.triage_state.is_some() {
            self.render_triage(frame);
        }
    }

    fn render_tabs(&self, frame: &mut Frame, area: Rect) {
        let titles = [
            "1. Hardware",
            "2. Software",
            "3. Análise",
            "4. Alertas",
            "5. Snapshots",
        ]
        .iter()
        .map(|title| Line::from(*title))
        .collect::<Vec<_>>();
        let current_screen = if self.screen == Screen::LogViewer {
            self.log_viewer_return.unwrap_or(Screen::Dashboard)
        } else {
            self.screen
        };
        let filter_screen = if self.screen == Screen::LogViewer {
            Screen::LogViewer
        } else {
            self.screen
        };
        let selected = match current_screen {
            Screen::Dashboard | Screen::DashboardDetail | Screen::StorageDetail => 0,
            Screen::SoftwareDashboard | Screen::SoftwareDetail => 1,
            Screen::Analysis | Screen::Investigation => 2,
            Screen::Alerts | Screen::AlertDetail => 3,
            _ => 4,
        };
        let filter = self.active_filter_text(filter_screen);
        let block = Block::default().borders(Borders::ALL).title("rgs");
        let inner = block.inner(area);
        frame.render_widget(block, area);
        if let Some(filter) = filter {
            let filter_width = filter.chars().count().saturating_add(1) as u16;
            let filter_width = filter_width.min(inner.width.saturating_sub(8));
            let chunks = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Min(8), Constraint::Length(filter_width)].as_ref())
                .split(inner);
            let tabs = Tabs::new(titles)
                .select(selected)
                .highlight_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
            frame.render_widget(tabs, chunks[0]);
            let widget = Paragraph::new(filter)
                .alignment(Alignment::Right)
                .style(Style::default().fg(Color::DarkGray));
            frame.render_widget(widget, chunks[1]);
        } else {
            let tabs = Tabs::new(titles)
                .select(selected)
                .highlight_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
            frame.render_widget(tabs, inner);
        }
    }

    fn render_body(&mut self, frame: &mut Frame, area: Rect) {
        match self.screen {
            Screen::Dashboard => self.render_dashboard(frame, area),
            Screen::DashboardDetail => self.render_dashboard_detail(frame, area),
            Screen::StorageDetail => self.render_storage_detail(frame, area),
            Screen::SoftwareDashboard => self.render_software_dashboard(frame, area),
            Screen::SoftwareDetail => self.render_software_detail(frame, area),
            Screen::Analysis => self.render_analysis(frame, area),
            Screen::Investigation => self.render_investigation(frame, area),
            Screen::Alerts => self.render_alerts(frame, area),
            Screen::AlertDetail => self.render_alert_detail(frame, area),
            Screen::Snapshots => self.render_snapshots(frame, area),
            Screen::SnapshotDetail => self.render_snapshot_detail(frame, area),
            Screen::SnapshotDiff => self.render_snapshot_diff(frame, area),
            Screen::LogViewer => self.render_log_viewer(frame, area),
            Screen::Help => self.render_dashboard(frame, area),
        }
    }

    fn active_filter_text(&self, screen: Screen) -> Option<String> {
        let term = match screen {
            Screen::Dashboard => self.dashboard_filter.as_ref(),
            Screen::SoftwareDashboard => self.software_filter.as_ref(),
            Screen::Alerts | Screen::AlertDetail => self.search_query.as_ref(),
            Screen::Analysis => self.search_query.as_ref(),
            Screen::Investigation => {
                if self.investigation_tab == InvestigationTab::Logs {
                    self.log_list_query.as_ref()
                } else {
                    self.search_query.as_ref()
                }
            }
            Screen::DashboardDetail | Screen::SoftwareDetail => self.log_list_query.as_ref(),
            Screen::StorageDetail => None,
            Screen::LogViewer => self
                .log_viewer
                .as_ref()
                .and_then(|viewer| viewer.search_query.as_ref()),
            _ => None,
        }?;
        let trimmed = term.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(format!("Filtro: {trimmed}"))
        }
    }

    fn clear_active_filter_for_screen(&mut self, screen: Screen) -> bool {
        match screen {
            Screen::Dashboard => {
                if self.dashboard_filter.is_some() {
                    self.dashboard_filter = None;
                    self.dashboard_scroll_row = 0;
                    self.normalize_dashboard_selection();
                    self.search_input.clear();
                    self.command_message = Some("filtro removido".to_string());
                    return true;
                }
            }
            Screen::SoftwareDashboard => {
                if self.software_filter.is_some() {
                    self.software_filter = None;
                    self.software_scroll_row = 0;
                    self.normalize_software_selection();
                    self.search_input.clear();
                    self.command_message = Some("filtro removido".to_string());
                    return true;
                }
            }
            Screen::Alerts | Screen::AlertDetail | Screen::Analysis => {
                if self.search_query.is_some() {
                    self.search_query = None;
                    self.search_input.clear();
                    self.command_message = Some("filtro removido".to_string());
                    return true;
                }
            }
            Screen::Investigation => {
                if self.investigation_tab == InvestigationTab::Logs {
                    if self.log_list_query.is_some() {
                        self.log_list_query = None;
                        self.search_input.clear();
                        self.command_message = Some("filtro removido".to_string());
                        return true;
                    }
                } else if self.search_query.is_some() {
                    self.search_query = None;
                    self.search_input.clear();
                    self.command_message = Some("filtro removido".to_string());
                    return true;
                }
            }
            Screen::DashboardDetail | Screen::SoftwareDetail => {
                if self.log_list_query.is_some() {
                    self.log_list_query = None;
                    self.search_input.clear();
                    self.command_message = Some("filtro removido".to_string());
                    return true;
                }
            }
            _ => {}
        }
        false
    }

    fn render_dashboard(&mut self, frame: &mut Frame, area: Rect) {
        let items = self.dashboard_items();
        let cards = self.filtered_dashboard_card_titles(&items);
        if cards.is_empty() {
            self.dashboard_scroll_row = 0;
            self.dashboard_visible_rows = 0;
            let message = if let Some(filter) = &self.dashboard_filter {
                format!("Nenhum card corresponde ao filtro: {filter}")
            } else {
                "Nenhum card disponivel.".to_string()
            };
            let widget = Paragraph::new(message)
                .block(Block::default().borders(Borders::ALL).title("Hardware"))
                .wrap(Wrap { trim: false });
            frame.render_widget(widget, area);
            return;
        }
        let columns = dashboard_columns(area.width);
        let rows = (cards.len() + columns - 1) / columns;
        let focused_card = cards
            .get(self.dashboard_card_index)
            .map(|(card, _)| *card);
        let focus_row = self.dashboard_card_index / columns;

        let mut card_rows = Vec::new();
        let mut row_heights = vec![0usize; rows];
        for (idx, (card, title)) in cards.iter().enumerate() {
            let selected = if Some(*card) == focused_card {
                Some(self.dashboard_item_index)
            } else {
                None
            };
            let lines = self.card_lines(*card, &items, selected);
            let height = lines.len().saturating_add(2).max(6);
            row_heights[idx / columns] = row_heights[idx / columns].max(height);
            card_rows.push((*card, *title, lines, Some(*card) == focused_card));
        }

        let total_height = row_heights.iter().sum::<usize>();
        let max_scroll_row = max_dashboard_scroll_row(&row_heights, area.height);
        if self.dashboard_scroll_row > max_scroll_row {
            self.dashboard_scroll_row = max_scroll_row;
        }
        self.dashboard_scroll_row = ensure_dashboard_focus_visible(
            &row_heights,
            area.height,
            focus_row,
            self.dashboard_scroll_row,
        );
        self.dashboard_visible_rows =
            visible_dashboard_rows(&row_heights, area.height, self.dashboard_scroll_row);

        let (cards_area, scrollbar_area) = if total_height > area.height as usize {
            let chunks = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Min(0), Constraint::Length(1)].as_ref())
                .split(area);
            (chunks[0], Some(chunks[1]))
        } else {
            (area, None)
        };

        let mut y = cards_area.y;
        for row in self.dashboard_scroll_row..rows {
            if y >= cards_area.y.saturating_add(cards_area.height) {
                break;
            }
            let height = row_heights[row] as u16;
            let row_rect = Rect {
                x: cards_area.x,
                y,
                width: cards_area.width,
                height,
            };
            let col_constraints = vec![Constraint::Ratio(1, columns as u32); columns];
            let col_chunks = Layout::default()
                .direction(Direction::Horizontal)
                .constraints(col_constraints)
                .split(row_rect);
            for col in 0..columns {
                let idx = row * columns + col;
                if idx >= card_rows.len() {
                    break;
                }
                let (_card, title, lines, focused) = &card_rows[idx];
                let mut block = Block::default().borders(Borders::ALL).title(*title);
                if *focused {
                    block = block.border_style(Style::default().fg(Color::Yellow));
                }
                let widget = Paragraph::new(Text::from(lines.clone()))
                    .block(block)
                    .wrap(Wrap { trim: false });
                frame.render_widget(widget, col_chunks[col]);
            }
            y = y.saturating_add(height);
        }

        if let Some(scroll_area) = scrollbar_area {
            let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(Some("↑"))
                .end_symbol(Some("↓"));
            let mut scrollbar_state = ScrollbarState::new(row_heights.len())
                .position(self.dashboard_scroll_row);
            frame.render_stateful_widget(scrollbar, scroll_area, &mut scrollbar_state);
        }
    }

    fn render_software_dashboard(&mut self, frame: &mut Frame, area: Rect) {
        let items = self.software_items();
        let cards = self.filtered_software_card_titles(&items);
        if cards.is_empty() {
            self.software_scroll_row = 0;
            self.software_visible_rows = 0;
            let message = if let Some(filter) = &self.software_filter {
                format!("Nenhum card corresponde ao filtro: {filter}")
            } else {
                "Nenhum card disponivel.".to_string()
            };
            let widget = Paragraph::new(message)
                .block(Block::default().borders(Borders::ALL).title("Software"))
                .wrap(Wrap { trim: false });
            frame.render_widget(widget, area);
            return;
        }
        let columns = dashboard_columns(area.width);
        let rows = (cards.len() + columns - 1) / columns;
        let focused_card = cards
            .get(self.software_card_index)
            .map(|(card, _)| *card);
        let focus_row = self.software_card_index / columns;

        let mut card_rows = Vec::new();
        let mut row_heights = vec![0usize; rows];
        for (idx, (card, title)) in cards.iter().enumerate() {
            let selected = if Some(*card) == focused_card {
                Some(self.software_item_index)
            } else {
                None
            };
            let lines = self.software_card_lines(*card, &items, selected);
            let height = lines.len().saturating_add(2).max(6);
            row_heights[idx / columns] = row_heights[idx / columns].max(height);
            card_rows.push((*card, *title, lines, Some(*card) == focused_card));
        }

        let total_height = row_heights.iter().sum::<usize>();
        let max_scroll_row = max_dashboard_scroll_row(&row_heights, area.height);
        if self.software_scroll_row > max_scroll_row {
            self.software_scroll_row = max_scroll_row;
        }
        self.software_scroll_row = ensure_dashboard_focus_visible(
            &row_heights,
            area.height,
            focus_row,
            self.software_scroll_row,
        );
        self.software_visible_rows =
            visible_dashboard_rows(&row_heights, area.height, self.software_scroll_row);

        let (cards_area, scrollbar_area) = if total_height > area.height as usize {
            let chunks = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Min(0), Constraint::Length(1)].as_ref())
                .split(area);
            (chunks[0], Some(chunks[1]))
        } else {
            (area, None)
        };

        let mut y = cards_area.y;
        for row in self.software_scroll_row..rows {
            if y >= cards_area.y.saturating_add(cards_area.height) {
                break;
            }
            let height = row_heights[row] as u16;
            let row_rect = Rect {
                x: cards_area.x,
                y,
                width: cards_area.width,
                height,
            };
            let col_constraints = vec![Constraint::Ratio(1, columns as u32); columns];
            let col_chunks = Layout::default()
                .direction(Direction::Horizontal)
                .constraints(col_constraints)
                .split(row_rect);
            for col in 0..columns {
                let idx = row * columns + col;
                if idx >= card_rows.len() {
                    break;
                }
                let (_card, title, lines, focused) = &card_rows[idx];
                let mut block = Block::default().borders(Borders::ALL).title(*title);
                if *focused {
                    block = block.border_style(Style::default().fg(Color::Yellow));
                }
                let widget = Paragraph::new(Text::from(lines.clone()))
                    .block(block)
                    .wrap(Wrap { trim: false });
                frame.render_widget(widget, col_chunks[col]);
            }
            y = y.saturating_add(height);
        }

        if let Some(scroll_area) = scrollbar_area {
            let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(Some("↑"))
                .end_symbol(Some("↓"));
            let mut scrollbar_state =
                ScrollbarState::new(row_heights.len()).position(self.software_scroll_row);
            frame.render_stateful_widget(scrollbar, scroll_area, &mut scrollbar_state);
        }
    }

    fn render_dashboard_detail(&mut self, frame: &mut Frame, area: Rect) {
        let card = self.dashboard_detail.unwrap_or(DashboardCard::Cpu);
        self.ensure_detail_selection(card);

        let min_main = 6u16;
        let mut log_height = (area.height / 3).max(6);
        if area.height <= min_main + 3 {
            log_height = area.height / 2;
        }
        let log_height = log_height.min(area.height.saturating_sub(min_main));
        let main_height = area.height.saturating_sub(log_height);
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(main_height), Constraint::Length(log_height)].as_ref())
            .split(area);
        let main_area = chunks[0];
        let logs_area = chunks[1];

        if card_has_list(card) {
            self.render_detail_list_card(frame, main_area, card);
        } else {
            self.render_detail_text_card(frame, main_area, card);
        }
        self.render_log_list(frame, logs_area);
    }

    fn render_storage_detail(&mut self, frame: &mut Frame, area: Rect) {
        let kind = self.storage_detail.unwrap_or(StorageDetailKind::Logs);
        let chunks = if area.width >= 90 {
            Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(45), Constraint::Percentage(55)].as_ref())
                .split(area)
        } else {
            Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Percentage(55), Constraint::Percentage(45)].as_ref())
                .split(area)
        };
        let list_area = chunks[0];
        let detail_area = chunks[1];

        let items = self.storage_detail_items(kind);
        let mut list_items = Vec::new();
        let mut detail_lines = Vec::new();
        let list_len = items.len();

        if list_len == 0 {
            list_items.push(ListItem::new("N/A"));
            self.storage_detail_state.select(None);
        } else {
            for item in &items {
                list_items.push(ListItem::new(item.label.clone()));
            }
            let selected = self.storage_detail_state.selected().unwrap_or(0).min(list_len - 1);
            self.storage_detail_state.select(Some(selected));
            if let Some(item) = items.get(selected) {
                detail_lines.extend(item.details.iter().cloned().map(Line::from));
            }
        }

        let list_view_height = list_area.height.saturating_sub(2);
        ensure_list_state_visible(&mut self.storage_detail_state, list_len, list_view_height);

        let list_title = match kind {
            StorageDetailKind::Logs => "Logs",
            StorageDetailKind::Containers => "Containers",
        };
        let list = List::new(list_items)
            .block(Block::default().borders(Borders::ALL).title(list_title))
            .highlight_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
            .highlight_symbol(">> ");
        frame.render_stateful_widget(list, list_area, &mut self.storage_detail_state);

        if list_len > list_area.height as usize {
            let mut scrollbar_state =
                ScrollbarState::new(list_len).position(self.storage_detail_state.offset());
            let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(Some("↑"))
                .end_symbol(Some("↓"));
            frame.render_stateful_widget(
                scrollbar,
                list_area.inner(&Margin {
                    vertical: 1,
                    horizontal: 0,
                }),
                &mut scrollbar_state,
            );
        }

        append_provenance(
            &mut detail_lines,
            &self.system_snapshot.storage_consumers.provenance,
        );
        append_missing_fields(
            &mut detail_lines,
            &self.system_snapshot.storage_consumers.missing_fields,
        );

        let detail_title = match kind {
            StorageDetailKind::Logs => "Detalhe Logs",
            StorageDetailKind::Containers => "Detalhe Containers",
        };
        let detail_widget = Paragraph::new(Text::from(detail_lines))
            .block(Block::default().borders(Borders::ALL).title(detail_title))
            .wrap(Wrap { trim: false });
        frame.render_widget(detail_widget, detail_area);
    }

    fn render_software_detail(&mut self, frame: &mut Frame, area: Rect) {
        let card = self.software_detail.unwrap_or(SoftwareCard::KernelDrivers);
        self.ensure_software_detail_selection(card);

        let min_main = 6u16;
        let mut log_height = (area.height / 3).max(6);
        if area.height <= min_main + 3 {
            log_height = area.height / 2;
        }
        let log_height = log_height.min(area.height.saturating_sub(min_main));
        let main_height = area.height.saturating_sub(log_height);
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(main_height), Constraint::Length(log_height)].as_ref())
            .split(area);
        let main_area = chunks[0];
        let logs_area = chunks[1];

        if software_card_has_list(card) {
            self.render_software_detail_list_card(frame, main_area, card);
        } else {
            self.render_software_detail_text_card(frame, main_area, card);
        }
        self.render_log_list(frame, logs_area);
    }

    fn render_explain(&self, frame: &mut Frame) {
        let item = if self.screen == Screen::SoftwareDashboard {
            let Some(card) = self
                .filtered_software_cards()
                .get(self.software_card_index)
                .copied()
            else {
                return;
            };
            let items = self.software_items_for_card(card);
            items
                .get(self.software_item_index)
                .map(|item| item.explain.clone())
        } else {
            let Some(card) = self
                .filtered_dashboard_cards()
                .get(self.dashboard_card_index)
                .copied()
            else {
                return;
            };
            let items = self.dashboard_items_for_card(card);
            items
                .get(self.dashboard_item_index)
                .map(|item| item.explain.clone())
        };
        let Some(explain) = item.as_ref() else {
            return;
        };
        let mut lines = Vec::new();
        lines.push(Line::from(format!("Campo: {}", explain.title)));
        lines.push(Line::from(format!("Valor: {}", explain.value)));
        lines.push(Line::from(format!(
            "Descricao: {}",
            explain.description
        )));
        let source = format_data_source(&explain.provenance.source);
        let source = if let Some(hint) = &explain.source_hint {
            format!("{source} ({hint})")
        } else {
            source
        };
        lines.push(Line::from(format!("Fonte: {source}")));
        lines.push(Line::from(format!(
            "Coletado em: {}",
            explain.provenance.collected_at.to_rfc3339()
        )));
        if let Some(typical) = &explain.typical {
            lines.push(Line::from(format!("Faixa tipica: {typical}")));
        }
        if let Some(limits) = &explain.limits {
            lines.push(Line::from(format!("Limites: {limits}")));
        }
        if explain.diagnostics.is_empty() {
            lines.push(Line::from("Alertas/diagnosticos: nenhum"));
        } else {
            lines.push(Line::from("Alertas/diagnosticos:"));
            for entry in &explain.diagnostics {
                lines.push(Line::from(format!("- {entry}")));
            }
        }
        lines.push(Line::from("q/Esc: fechar"));

        let area = centered_rect_percent(70, 60, frame.size());
        let widget = Paragraph::new(Text::from(lines))
            .block(Block::default().borders(Borders::ALL).title("Explain"))
            .wrap(Wrap { trim: false });
        frame.render_widget(Clear, area);
        frame.render_widget(widget, area);
    }

    fn render_storage_overlay(&self, frame: &mut Frame) {
        let Some(overlay) = self.storage_overlay.as_ref() else {
            return;
        };
        let lines = overlay
            .lines
            .iter()
            .cloned()
            .map(Line::from)
            .collect::<Vec<_>>();
        let area = centered_rect_percent(70, 60, frame.size());
        let widget = Paragraph::new(Text::from(lines))
            .block(Block::default().borders(Borders::ALL).title(overlay.title.clone()))
            .wrap(Wrap { trim: false });
        frame.render_widget(Clear, area);
        frame.render_widget(widget, area);
    }

    fn ensure_detail_selection(&mut self, card: DashboardCard) {
        if !card_has_list(card) {
            self.detail_focus = DetailFocus::Logs;
            self.detail_list_state.select(None);
            return;
        }
        let len = self.detail_list_len(card);
        if len == 0 {
            self.detail_list_state.select(None);
            self.detail_focus = DetailFocus::Logs;
            return;
        }
        let selected = self.detail_list_state.selected().unwrap_or(0);
        let selected = selected.min(len - 1);
        self.detail_list_state.select(Some(selected));
    }

    fn ensure_software_detail_selection(&mut self, card: SoftwareCard) {
        if !software_card_has_list(card) {
            self.detail_focus = DetailFocus::Logs;
            self.detail_list_state.select(None);
            return;
        }
        let len = self.software_detail_list_len(card);
        if len == 0 {
            self.detail_list_state.select(None);
            self.detail_focus = DetailFocus::Logs;
            return;
        }
        let selected = self.detail_list_state.selected().unwrap_or(0);
        let selected = selected.min(len - 1);
        self.detail_list_state.select(Some(selected));
    }

    fn detail_list_len(&self, card: DashboardCard) -> usize {
        match card {
            DashboardCard::Cpu => {
                let mut count = 0;
                if let Some(cpu) = self.system_snapshot.cpu.value.as_ref() {
                    if cpu.usage_percent.is_some() {
                        count += 1;
                    }
                    if cpu.load_avg.is_some() {
                        count += 1;
                    }
                    if cpu.top_process.is_some() {
                        count += 1;
                    }
                    if cpu.frequency_mhz.is_some() {
                        count += 1;
                    }
                    if cpu.governor.is_some() {
                        count += 1;
                    }
                }
                if self
                    .system_snapshot
                    .sensors
                    .value
                    .as_ref()
                    .and_then(|data| data.summary.as_ref())
                    .is_some()
                {
                    count += 1;
                }
                count
            }
            DashboardCard::Memory => {
                let mut count = 0;
                if let Some(mem) = self.system_snapshot.memory.value.as_ref() {
                    if mem.total_bytes.is_some() && mem.used_bytes.is_some() {
                        count += 1;
                    }
                    if mem.available_bytes.is_some() {
                        count += 1;
                    }
                    if mem.cached_bytes.is_some() || mem.buffers_bytes.is_some() {
                        count += 1;
                    }
                    if mem.swap_total_bytes.is_some() && mem.swap_used_bytes.is_some() {
                        count += 1;
                    }
                    if let Some(modules) = mem.modules.as_ref() {
                        if modules.slots_total.is_some() || modules.slots_filled.is_some() {
                            count += 1;
                        }
                        count += modules.modules.len();
                    }
                }
                count
            }
            DashboardCard::Disks => self
                .system_snapshot
                .disks
                .value
                .as_ref()
                .map(|data| data.filesystems.len())
                .unwrap_or(0)
                + 2,
            DashboardCard::Network => {
                let mut count = 0;
                if let Some(network) = self.system_snapshot.network.value.as_ref() {
                    if network.active_interface.is_some() {
                        count += 1;
                    }
                    if self.network_rate.is_some() {
                        count += 1;
                    }
                    count += network.interfaces.len();
                }
                count
            }
            DashboardCard::Sensors => {
                let mut count = 0;
                if let Some(sensors) = self.system_snapshot.sensors.value.as_ref() {
                    if sensors.summary.is_some() {
                        count += 1;
                    }
                    count += sensors.readings.len();
                }
                count
            }
            DashboardCard::Power => {
                let mut count = 0;
                if let Some(power) = self.system_snapshot.power.value.as_ref() {
                    count += 1;
                    if power.summary.battery_percent.is_some() {
                        count += 1;
                    }
                    if power.summary.power_now_w.is_some() {
                        count += 1;
                    }
                    count += power.batteries.len();
                }
                count
            }
            DashboardCard::Gpu => self
                .system_snapshot
                .gpu
                .value
                .as_ref()
                .map(|data| data.gpus.len())
                .unwrap_or(0),
            DashboardCard::Displays => self
                .system_snapshot
                .displays
                .value
                .as_ref()
                .map(|data| data.connectors.len())
                .unwrap_or(0),
            DashboardCard::AudioOutput => self
                .system_snapshot
                .audio_output
                .value
                .as_ref()
                .map(|data| data.outputs.len())
                .unwrap_or(0),
            DashboardCard::AudioInput => self
                .system_snapshot
                .audio_input
                .value
                .as_ref()
                .map(|data| data.inputs.len())
                .unwrap_or(0),
            DashboardCard::Bluetooth => {
                let controllers = self
                    .system_snapshot
                    .bluetooth
                    .value
                    .as_ref()
                    .map(|data| data.controllers.len())
                    .unwrap_or(0);
                let devices = self
                    .system_snapshot
                    .bluetooth
                    .value
                    .as_ref()
                    .map(|data| data.devices.len())
                    .unwrap_or(0);
                controllers + devices
            }
            DashboardCard::Usb => self
                .system_snapshot
                .usb
                .value
                .as_ref()
                .map(|data| data.devices.len())
                .unwrap_or(0),
            DashboardCard::Serial => self
                .system_snapshot
                .serial_ports
                .value
                .as_ref()
                .map(|data| data.ports.len())
                .unwrap_or(0),
            DashboardCard::Cameras => self
                .system_snapshot
                .cameras
                .value
                .as_ref()
                .map(|data| data.cameras.len())
                .unwrap_or(0),
        }
    }

    fn disk_detail_action(&self) -> Option<StorageDetailKind> {
        let selected = self.detail_list_state.selected()?;
        let fs_count = self
            .system_snapshot
            .disks
            .value
            .as_ref()
            .map(|data| data.filesystems.len())
            .unwrap_or(0);
        if selected == fs_count {
            Some(StorageDetailKind::Logs)
        } else if selected == fs_count + 1 {
            Some(StorageDetailKind::Containers)
        } else {
            None
        }
    }

    fn storage_detail_items(&self, kind: StorageDetailKind) -> Vec<StorageDetailItem> {
        let mut items = Vec::new();
        let Some(summary) = self.system_snapshot.storage_consumers.value.as_ref() else {
            items.push(StorageDetailItem {
                label: "Dados indisponiveis".to_string(),
                details: vec!["Dados indisponiveis".to_string()],
                overlay: vec!["Dados indisponiveis".to_string()],
                overlay_title: "Detalhe".to_string(),
            });
            return items;
        };

        match kind {
            StorageDetailKind::Logs => {
                let journal = &summary.logs_journal;
                let journal_total = format_optional_bytes(journal.total_bytes);
                let journal_persist = format_optional_bytes(journal.persistent_bytes);
                let journal_vol = format_optional_bytes(journal.volatile_bytes);
                let journal_value = if journal.present {
                    if journal.availability == ConsumerAvailability::Restricted
                        && journal.total_bytes.is_none()
                    {
                        "presente (restrito)".to_string()
                    } else {
                        format_consumer_value(
                            journal.total_bytes,
                            journal.availability,
                            journal.pending,
                        )
                    }
                } else {
                    "n/a".to_string()
                };

                items.push(StorageDetailItem {
                    label: format!("Journal total: {journal_value}"),
                    details: vec![
                        "Categoria: journal".to_string(),
                        format!("Total: {journal_total}"),
                        format!("Persistente: {journal_persist}"),
                        format!("Volatil: {journal_vol}"),
                        format!(
                            "Status: {}",
                            availability_label(journal.availability)
                        ),
                        format!(
                            "Calculando: {}",
                            yes_no(journal.pending)
                        ),
                        "Paths: /var/log/journal, /run/log/journal".to_string(),
                    ],
                    overlay: vec![
                        "Categoria: journal".to_string(),
                        format!("Total: {journal_total}"),
                        format!("Persistente: {journal_persist}"),
                        format!("Volatil: {journal_vol}"),
                        format!(
                            "Status: {}",
                            availability_label(journal.availability)
                        ),
                        "Paths: /var/log/journal, /run/log/journal".to_string(),
                    ],
                    overlay_title: "Journal".to_string(),
                });

                items.push(StorageDetailItem {
                    label: format!(
                        "Journal persistente: {}",
                        format_consumer_value(
                            journal.persistent_bytes,
                            journal.availability,
                            journal.pending
                        )
                    ),
                    details: vec![
                        "Diretorio: /var/log/journal".to_string(),
                        format!("Tamanho: {journal_persist}"),
                        format!(
                            "Status: {}",
                            availability_label(journal.availability)
                        ),
                        format!(
                            "Calculando: {}",
                            yes_no(journal.pending)
                        ),
                    ],
                    overlay: vec![
                        "Diretorio: /var/log/journal".to_string(),
                        format!("Tamanho: {journal_persist}"),
                        format!(
                            "Status: {}",
                            availability_label(journal.availability)
                        ),
                    ],
                    overlay_title: "Journal persistente".to_string(),
                });

                items.push(StorageDetailItem {
                    label: format!(
                        "Journal volatil: {}",
                        format_consumer_value(
                            journal.volatile_bytes,
                            journal.availability,
                            journal.pending
                        )
                    ),
                    details: vec![
                        "Diretorio: /run/log/journal".to_string(),
                        format!("Tamanho: {journal_vol}"),
                        format!(
                            "Status: {}",
                            availability_label(journal.availability)
                        ),
                        format!(
                            "Calculando: {}",
                            yes_no(journal.pending)
                        ),
                    ],
                    overlay: vec![
                        "Diretorio: /run/log/journal".to_string(),
                        format!("Tamanho: {journal_vol}"),
                        format!(
                            "Status: {}",
                            availability_label(journal.availability)
                        ),
                    ],
                    overlay_title: "Journal volatil".to_string(),
                });

                let var_log = &summary.logs_var;
                let var_log_total = format_optional_bytes(var_log.total_bytes);
                items.push(StorageDetailItem {
                    label: format!(
                        "/var/log total: {}",
                        format_consumer_value(
                            var_log.total_bytes,
                            var_log.availability,
                            var_log.pending
                        )
                    ),
                    details: vec![
                        format!("Path: {}", var_log.path),
                        format!("Total: {var_log_total}"),
                        format!(
                            "Status: {}",
                            availability_label(var_log.availability)
                        ),
                        format!(
                            "Calculando: {}",
                            yes_no(var_log.pending)
                        ),
                        format!("Top arquivos: {}", var_log.top_files.len()),
                    ],
                    overlay: vec![
                        format!("Path: {}", var_log.path),
                        format!("Total: {var_log_total}"),
                        format!(
                            "Status: {}",
                            availability_label(var_log.availability)
                        ),
                        format!("Top arquivos: {}", var_log.top_files.len()),
                    ],
                    overlay_title: "Var log".to_string(),
                });

                if var_log.top_files.is_empty() {
                    items.push(StorageDetailItem {
                        label: "Sem arquivos em /var/log".to_string(),
                        details: vec!["Sem arquivos listados".to_string()],
                        overlay: vec!["Sem arquivos listados".to_string()],
                        overlay_title: "Var log".to_string(),
                    });
                } else {
                    for file in &var_log.top_files {
                        let size = format_bytes(file.bytes);
                        let mtime = file
                            .mtime
                            .map(|value| value.to_rfc3339())
                            .unwrap_or_else(|| "n/a".to_string());
                        items.push(StorageDetailItem {
                            label: format!("{}: {size}", file.name),
                            details: vec![
                                format!("Arquivo: {}", file.name),
                                format!("Tamanho: {size}"),
                                format!("Modificado: {mtime}"),
                            ],
                            overlay: vec![
                                format!("Arquivo: {}", file.name),
                                format!("Tamanho: {size}"),
                                format!("Modificado: {mtime}"),
                            ],
                            overlay_title: "Arquivo de log".to_string(),
                        });
                    }
                }
            }
            StorageDetailKind::Containers => {
                let containers = &summary.containers;
                if containers.runtimes_detected.is_empty() {
                    items.push(StorageDetailItem {
                        label: "Nenhum runtime detectado".to_string(),
                        details: vec!["Nenhum runtime detectado".to_string()],
                        overlay: vec!["Nenhum runtime detectado".to_string()],
                        overlay_title: "Containers".to_string(),
                    });
                } else {
                    for runtime in &containers.runtimes_detected {
                        let size = format_optional_bytes(runtime.bytes);
                        items.push(StorageDetailItem {
                            label: format!(
                                "{}: {}",
                                runtime.runtime_name,
                                format_consumer_value(
                                    runtime.bytes,
                                    runtime.availability,
                                    runtime.pending
                                )
                            ),
                            details: vec![
                                format!("Runtime: {}", runtime.runtime_name),
                                format!("Path: {}", runtime.data_root_path),
                                format!("Tamanho: {size}"),
                                format!(
                                    "Status: {}",
                                    availability_label(runtime.availability)
                                ),
                                format!(
                                    "Calculando: {}",
                                    yes_no(runtime.pending)
                                ),
                            ],
                            overlay: vec![
                                format!("Runtime: {}", runtime.runtime_name),
                                format!("Path: {}", runtime.data_root_path),
                                format!("Tamanho: {size}"),
                                format!(
                                    "Status: {}",
                                    availability_label(runtime.availability)
                                ),
                            ],
                            overlay_title: "Runtime de containers".to_string(),
                        });
                    }
                }
            }
        }

        items
    }

    fn disk_storage_detail_lines(&self, kind: StorageDetailKind) -> Vec<String> {
        let mut lines = Vec::new();
        let Some(summary) = self.system_snapshot.storage_consumers.value.as_ref() else {
            lines.push("Dados indisponiveis".to_string());
            return lines;
        };
        match kind {
            StorageDetailKind::Logs => {
                let journal = &summary.logs_journal;
                let journal_value = if journal.present {
                    format_consumer_value(
                        journal.total_bytes,
                        journal.availability,
                        journal.pending,
                    )
                } else {
                    "n/a".to_string()
                };
                let var_log = &summary.logs_var;
                let var_log_value = format_consumer_value(
                    var_log.total_bytes,
                    var_log.availability,
                    var_log.pending,
                );
                lines.push(format!("Journal: {journal_value}"));
                lines.push(format!("/var/log: {var_log_value}"));
            }
            StorageDetailKind::Containers => {
                if summary.containers.runtimes_detected.is_empty() {
                    lines.push("Nenhum runtime detectado".to_string());
                } else {
                    for runtime in &summary.containers.runtimes_detected {
                        let value = format_consumer_value(
                            runtime.bytes,
                            runtime.availability,
                            runtime.pending,
                        );
                        lines.push(format!("{}: {value}", runtime.runtime_name));
                    }
                }
            }
        }
        lines.push("Enter: abrir detalhes".to_string());
        lines
    }

    fn software_detail_list_len(&self, card: SoftwareCard) -> usize {
        let Some(software) = self.system_snapshot.software.value.as_ref() else {
            return 0;
        };
        match card {
            SoftwareCard::KernelDrivers => software.kernel.gpu.len()
                + software.kernel.network.len()
                + software.kernel.storage.len(),
            SoftwareCard::Services => software.services.len(),
            SoftwareCard::Packages => {
                if let Some(diff) = &self.latest_snapshot_diff {
                    diff.package_changes.len()
                        + diff.added_packages.len()
                        + diff.removed_packages.len()
                } else {
                    0
                }
            }
            SoftwareCard::Sandboxes => 3,
            SoftwareCard::Config => 0,
        }
    }

    fn render_detail_text_card(&self, frame: &mut Frame, area: Rect, card: DashboardCard) {
        let mut lines = Vec::new();
        match card {
            DashboardCard::Cpu => {
                if let Some(cpu) = self.system_snapshot.cpu.value.as_ref() {
                    if let Some(usage) = cpu.usage_percent {
                        lines.push(Line::from(format!("Uso: {usage:.1}%")));
                    }
                    if let Some(load) = cpu.load_avg {
                        lines.push(Line::from(format!(
                            "Load avg: {:.2} {:.2} {:.2}",
                            load.0, load.1, load.2
                        )));
                    }
                    if let Some(proc) = cpu.top_process.as_ref() {
                        lines.push(Line::from(format!(
                            "Top processo: {} (pid {}, {:.1}%)",
                            proc.name, proc.pid, proc.cpu_percent
                        )));
                    }
                    if let Some(freq) = cpu.frequency_mhz {
                        lines.push(Line::from(format!("Freq: {freq} MHz")));
                    }
                    if let Some(governor) = cpu.governor.as_ref() {
                        lines.push(Line::from(format!("Governor: {governor}")));
                    }
                    append_provenance(&mut lines, &self.system_snapshot.cpu.provenance);
                } else if let Some(line) = availability_line("CPU", &self.system_snapshot.cpu) {
                    lines.push(line);
                }
                if let Some(sensors) = self.system_snapshot.sensors.value.as_ref() {
                    if let Some(summary) = sensors.summary.as_ref() {
                        let limits = format_temp_limits(summary.high, summary.crit);
                        let suffix = if limits.is_empty() {
                            String::new()
                        } else {
                            format!(" ({limits})")
                        };
                        lines.push(Line::from(format!(
                            "Temp: {} {:.1}C{suffix}",
                            summary.label, summary.temp_c
                        )));
                    }
                }
                let mut missing = self.system_snapshot.cpu.missing_fields.clone();
                missing.extend(self.system_snapshot.sensors.missing_fields.clone());
                append_missing_fields(&mut lines, &missing);
            }
            DashboardCard::Memory => {
                if let Some(mem) = self.system_snapshot.memory.value.as_ref() {
                    if let (Some(total), Some(used)) = (mem.total_bytes, mem.used_bytes) {
                        let pct = percent_of(used, total);
                        lines.push(Line::from(format!(
                            "RAM usada: {} / {} ({pct:.0}%)",
                            format_bytes(used),
                            format_bytes(total)
                        )));
                    }
                    if let Some(avail) = mem.available_bytes {
                        lines.push(Line::from(format!("RAM disponivel: {}", format_bytes(avail))));
                    }
                    if mem.cached_bytes.is_some() || mem.buffers_bytes.is_some() {
                        let cached = mem
                            .cached_bytes
                            .map(format_bytes)
                            .unwrap_or_else(|| "n/a".to_string());
                        let buffers = mem
                            .buffers_bytes
                            .map(format_bytes)
                            .unwrap_or_else(|| "n/a".to_string());
                        lines.push(Line::from(format!("Cache/Buffers: {cached} / {buffers}")));
                    }
                    if let (Some(swap_total), Some(swap_used)) =
                        (mem.swap_total_bytes, mem.swap_used_bytes)
                    {
                        lines.push(Line::from(format!(
                            "Swap: {} / {}",
                            format_bytes(swap_used),
                            format_bytes(swap_total)
                        )));
                    }
                    if let Some(modules) = mem.modules.as_ref() {
                        let slots = modules
                            .slots_total
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "n/a".to_string());
                        let filled = modules
                            .slots_filled
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "n/a".to_string());
                        lines.push(Line::from(format!("Slots: {slots} (ocupados: {filled})")));
                        if !modules.modules.is_empty() {
                            lines.push(Line::from("Modulos:"));
                            for module in &modules.modules {
                                let locator = module
                                    .locator
                                    .clone()
                                    .unwrap_or_else(|| "slot".to_string());
                                let size = module
                                    .size_bytes
                                    .map(format_bytes)
                                    .unwrap_or_else(|| "n/a".to_string());
                                let speed = module
                                    .speed_mhz
                                    .map(|v| format!("{v} MHz"))
                                    .unwrap_or_else(|| "n/a".to_string());
                                let vendor = module
                                    .manufacturer
                                    .clone()
                                    .unwrap_or_else(|| "n/a".to_string());
                                let part = module
                                    .part_number
                                    .clone()
                                    .unwrap_or_else(|| "n/a".to_string());
                                lines.push(Line::from(format!(
                                    "- {locator}: {size}, {speed}, {vendor}, {part}"
                                )));
                            }
                        }
                    }
                    append_provenance(&mut lines, &self.system_snapshot.memory.provenance);
                } else if let Some(line) = availability_line("Memoria", &self.system_snapshot.memory) {
                    lines.push(line);
                }
                append_missing_fields(&mut lines, &self.system_snapshot.memory.missing_fields);
            }
            DashboardCard::Disks => {
                if let Some(disks) = self.system_snapshot.disks.value.as_ref() {
                    if disks.filesystems.is_empty() {
                        lines.push(Line::from("Nenhum filesystem detectado"));
                    } else {
                        for fs in &disks.filesystems {
                            let total = format_bytes(fs.total_bytes);
                            let avail = format_bytes(fs.available_bytes);
                            let fs_type = fs.fs_type.clone().unwrap_or_else(|| "n/a".to_string());
                            let storage = fs
                                .storage_kind
                                .as_ref()
                                .map(format_storage_kind)
                                .unwrap_or("n/a");
                            let crypt = fs
                                .is_crypt
                                .map(|v| if v { "LUKS" } else { "plain" })
                                .unwrap_or("n/d");
                            lines.push(Line::from(format!(
                                "{} ({}) {} usado de {}, {} disponivel | {} | {}",
                                fs.mount,
                                fs_type,
                                format_percent(fs.used_percent),
                                total,
                                avail,
                                storage,
                                crypt
                            )));
                        }
                    }
                    append_provenance(&mut lines, &self.system_snapshot.disks.provenance);
                } else if let Some(line) = availability_line("Discos", &self.system_snapshot.disks) {
                    lines.push(line);
                }
                append_missing_fields(&mut lines, &self.system_snapshot.disks.missing_fields);
            }
            DashboardCard::Network => {
                if let Some(network) = self.system_snapshot.network.value.as_ref() {
                    let active =
                        network.active_interface.clone().unwrap_or_else(|| "n/a".to_string());
                    lines.push(Line::from(format!("Interface ativa: {active}")));
                    if let Some(rate) = self.network_rate.as_ref() {
                        lines.push(Line::from(format!(
                            "Throughput: {} rx/s, {} tx/s",
                            format_rate(rate.rx_per_sec),
                            format_rate(rate.tx_per_sec)
                        )));
                    }
                    for iface in &network.interfaces {
                        let state = if iface.is_up { "up" } else { "down" };
                        let ips = if iface.ip_addresses.is_empty() {
                            "n/a".to_string()
                        } else {
                            iface.ip_addresses.join(", ")
                        };
                        lines.push(Line::from(format!(
                            "- {} ({state}) rx {}, tx {} | IPs: {ips}",
                            iface.name,
                            format_bytes(iface.rx_bytes),
                            format_bytes(iface.tx_bytes)
                        )));
                    }
                    append_provenance(&mut lines, &self.system_snapshot.network.provenance);
                } else if let Some(line) = availability_line("Rede", &self.system_snapshot.network) {
                    lines.push(line);
                }
                append_missing_fields(&mut lines, &self.system_snapshot.network.missing_fields);
            }
            DashboardCard::Sensors => {
                if let Some(sensors) = self.system_snapshot.sensors.value.as_ref() {
                    if let Some(summary) = sensors.summary.as_ref() {
                        let limits = format_temp_limits(summary.high, summary.crit);
                        let suffix = if limits.is_empty() {
                            String::new()
                        } else {
                            format!(" ({limits})")
                        };
                        lines.push(Line::from(format!(
                            "Principal: {} {:.1}C{suffix}",
                            summary.label, summary.temp_c
                        )));
                    }
                    lines.push(Line::from(format!("Sensores: {}", sensors.readings.len())));
                    for reading in sensors.readings.iter().take(30) {
                        lines.push(Line::from(format_sensor_reading(reading)));
                    }
                    if sensors.readings.len() > 30 {
                        lines.push(Line::from("... (mais sensores omitidos)"));
                    }
                    append_provenance(&mut lines, &self.system_snapshot.sensors.provenance);
                } else if let Some(line) = availability_line("Sensores", &self.system_snapshot.sensors) {
                    lines.push(line);
                }
                append_missing_fields(&mut lines, &self.system_snapshot.sensors.missing_fields);
            }
            DashboardCard::Power => {
                if let Some(power) = self.system_snapshot.power.value.as_ref() {
                    let summary = &power.summary;
                    let state = format_power_state(summary);
                    lines.push(Line::from(format!("Estado: {state}")));
                    if let Some(percent) = summary.battery_percent {
                        lines.push(Line::from(format!("Capacidade: {percent:.0}%")));
                    }
                    if let Some(power_w) = summary.power_now_w {
                        lines.push(Line::from(format!("Power now: {power_w:.2} W")));
                    }
                    for battery in &power.batteries {
                        lines.push(Line::from(format!("Bateria: {}", battery.name)));
                        lines.push(Line::from(format!(
                            "- Status: {}",
                            battery
                                .status
                                .as_ref()
                                .map(format_battery_state)
                                .unwrap_or("n/a")
                        )));
                        if let Some(cap) = battery.capacity_percent {
                            lines.push(Line::from(format!("- Capacidade: {cap:.0}%")));
                        }
                        if let Some(health) = battery.health_percent {
                            lines.push(Line::from(format!("- Saude: {health:.0}%")));
                        }
                        if let Some(power_w) = battery.power_now_w {
                            lines.push(Line::from(format!("- Power now: {power_w:.2} W")));
                        }
                        if let Some(voltage) = battery.voltage_now_v {
                            lines.push(Line::from(format!("- Voltagem: {voltage:.2} V")));
                        }
                        if let Some(cycles) = battery.cycle_count {
                            lines.push(Line::from(format!("- Ciclos: {cycles}")));
                        }
                        let design = battery
                            .energy_full_design
                            .map(format_energy_wh)
                            .unwrap_or_else(|| "n/a".to_string());
                        let full = battery
                            .energy_full
                            .map(format_energy_wh)
                            .unwrap_or_else(|| "n/a".to_string());
                        lines.push(Line::from(format!("- Full/Design: {full} / {design}")));
                    }
                    append_provenance(&mut lines, &self.system_snapshot.power.provenance);
                } else if let Some(line) = availability_line("Energia", &self.system_snapshot.power) {
                    lines.push(line);
                }
                append_missing_fields(&mut lines, &self.system_snapshot.power.missing_fields);
            }
            _ => {}
        }

        let title = format!("Detalhe {}", card_title(card));
        let widget = Paragraph::new(Text::from(lines))
            .block(Block::default().borders(Borders::ALL).title(title))
            .wrap(Wrap { trim: false });
        frame.render_widget(widget, area);
    }

    fn render_detail_list_card(&mut self, frame: &mut Frame, area: Rect, card: DashboardCard) {
        let chunks = if area.width >= 90 {
            Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(45), Constraint::Percentage(55)].as_ref())
                .split(area)
        } else {
            Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Percentage(55), Constraint::Percentage(45)].as_ref())
                .split(area)
        };
        let list_area = chunks[0];
        let detail_area = chunks[1];

        let mut list_items = Vec::new();
        let mut detail_lines = Vec::new();
        let mut list_len = 0;
        let list_title = match card {
            DashboardCard::Cpu => "CPU",
            DashboardCard::Memory => "Memoria",
            DashboardCard::Disks => "Discos",
            DashboardCard::Network => "Rede",
            DashboardCard::Sensors => "Sensores",
            DashboardCard::Power => "Energia",
            DashboardCard::Gpu => "GPUs",
            DashboardCard::Displays => "Displays",
            DashboardCard::AudioOutput => "Saidas",
            DashboardCard::AudioInput => "Entradas",
            DashboardCard::Bluetooth => "Bluetooth",
            DashboardCard::Usb => "USB",
            DashboardCard::Serial => "Portas",
            DashboardCard::Cameras => "Cameras",
        };

        match card {
            DashboardCard::Cpu => {
                let mut entries = Vec::new();
                if let Some(cpu) = self.system_snapshot.cpu.value.as_ref() {
                    if let Some(usage) = cpu.usage_percent {
                        entries.push((
                            format!("Uso: {usage:.1}%"),
                            vec![format!("Uso total: {usage:.1}%")],
                        ));
                    }
                    if let Some(load) = cpu.load_avg {
                        entries.push((
                            format!("Load avg: {:.2} {:.2} {:.2}", load.0, load.1, load.2),
                            vec![format!(
                                "Load avg (1/5/15m): {:.2} {:.2} {:.2}",
                                load.0, load.1, load.2
                            )],
                        ));
                    }
                    if let Some(proc) = cpu.top_process.as_ref() {
                        entries.push((
                            format!(
                                "Top processo: {} ({:.1}%)",
                                proc.name, proc.cpu_percent
                            ),
                            vec![
                                format!("Processo: {}", proc.name),
                                format!("PID: {}", proc.pid),
                                format!("CPU: {:.1}%", proc.cpu_percent),
                            ],
                        ));
                    }
                    if let Some(freq) = cpu.frequency_mhz {
                        entries.push((
                            format!("Freq: {freq} MHz"),
                            vec![format!("Frequencia atual: {freq} MHz")],
                        ));
                    }
                    if let Some(governor) = cpu.governor.as_ref() {
                        entries.push((
                            format!("Governor: {governor}"),
                            vec![format!("Governor: {governor}")],
                        ));
                    }
                } else if let Some(line) = availability_line("CPU", &self.system_snapshot.cpu) {
                    detail_lines.push(line);
                }
                if let Some(summary) = self
                    .system_snapshot
                    .sensors
                    .value
                    .as_ref()
                    .and_then(|data| data.summary.as_ref())
                {
                    let limits = format_temp_limits(summary.high, summary.crit);
                    let suffix = if limits.is_empty() {
                        String::new()
                    } else {
                        format!(" ({limits})")
                    };
                    entries.push((
                        format!("Temp: {} {:.1}C{suffix}", summary.label, summary.temp_c),
                        vec![format!("Temperatura: {} {:.1}C{suffix}", summary.label, summary.temp_c)],
                    ));
                }

                list_len = entries.len();
                for (label, _) in &entries {
                    list_items.push(ListItem::new(label.clone()));
                }
                if let Some(selected) = self.detail_list_state.selected() {
                    if let Some((_, detail)) = entries.get(selected) {
                        detail_lines.extend(detail.iter().map(|line| Line::from(line.clone())));
                    }
                }
                append_provenance(&mut detail_lines, &self.system_snapshot.cpu.provenance);
                let mut missing = self.system_snapshot.cpu.missing_fields.clone();
                missing.extend(self.system_snapshot.sensors.missing_fields.clone());
                append_missing_fields(&mut detail_lines, &missing);
            }
            DashboardCard::Memory => {
                let mut entries = Vec::new();
                if let Some(mem) = self.system_snapshot.memory.value.as_ref() {
                    if let (Some(total), Some(used)) = (mem.total_bytes, mem.used_bytes) {
                        let pct = percent_of(used, total);
                        let label = format!(
                            "RAM usada: {} / {} ({pct:.0}%)",
                            format_bytes(used),
                            format_bytes(total)
                        );
                        entries.push((label, vec![format!(
                            "RAM usada: {} / {} ({pct:.0}%)",
                            format_bytes(used),
                            format_bytes(total)
                        )]));
                    }
                    if let Some(avail) = mem.available_bytes {
                        entries.push((
                            format!("RAM disponivel: {}", format_bytes(avail)),
                            vec![format!("RAM disponivel: {}", format_bytes(avail))],
                        ));
                    }
                    if mem.cached_bytes.is_some() || mem.buffers_bytes.is_some() {
                        let cached = mem
                            .cached_bytes
                            .map(format_bytes)
                            .unwrap_or_else(|| "n/a".to_string());
                        let buffers = mem
                            .buffers_bytes
                            .map(format_bytes)
                            .unwrap_or_else(|| "n/a".to_string());
                        entries.push((
                            format!("Cache/Buffers: {cached} / {buffers}"),
                            vec![format!("Cache: {cached}"), format!("Buffers: {buffers}")],
                        ));
                    }
                    if let (Some(swap_total), Some(swap_used)) =
                        (mem.swap_total_bytes, mem.swap_used_bytes)
                    {
                        entries.push((
                            format!(
                                "Swap: {} / {}",
                                format_bytes(swap_used),
                                format_bytes(swap_total)
                            ),
                            vec![format!(
                                "Swap: {} / {}",
                                format_bytes(swap_used),
                                format_bytes(swap_total)
                            )],
                        ));
                    }
                    if let Some(modules) = mem.modules.as_ref() {
                        let slots = modules
                            .slots_total
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "n/a".to_string());
                        let filled = modules
                            .slots_filled
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "n/a".to_string());
                        entries.push((
                            format!("Slots: {slots} (ocupados: {filled})"),
                            vec![format!("Slots: {slots}"), format!("Ocupados: {filled}")],
                        ));
                        for module in &modules.modules {
                            let locator = module
                                .locator
                                .clone()
                                .unwrap_or_else(|| "slot".to_string());
                            let size = module
                                .size_bytes
                                .map(format_bytes)
                                .unwrap_or_else(|| "n/a".to_string());
                            let speed = module
                                .speed_mhz
                                .map(|v| format!("{v} MHz"))
                                .unwrap_or_else(|| "n/a".to_string());
                            let vendor = module
                                .manufacturer
                                .clone()
                                .unwrap_or_else(|| "n/a".to_string());
                            let part = module
                                .part_number
                                .clone()
                                .unwrap_or_else(|| "n/a".to_string());
                            let label = format!("Modulo {locator}: {size}");
                            entries.push((
                                label,
                                vec![
                                    format!("Locator: {locator}"),
                                    format!("Tamanho: {size}"),
                                    format!("Velocidade: {speed}"),
                                    format!("Fabricante: {vendor}"),
                                    format!("Part: {part}"),
                                ],
                            ));
                        }
                    }
                } else if let Some(line) = availability_line("Memoria", &self.system_snapshot.memory) {
                    detail_lines.push(line);
                }

                list_len = entries.len();
                for (label, _) in &entries {
                    list_items.push(ListItem::new(label.clone()));
                }
                if let Some(selected) = self.detail_list_state.selected() {
                    if let Some((_, detail)) = entries.get(selected) {
                        detail_lines.extend(detail.iter().map(|line| Line::from(line.clone())));
                    }
                }
                append_provenance(&mut detail_lines, &self.system_snapshot.memory.provenance);
                append_missing_fields(&mut detail_lines, &self.system_snapshot.memory.missing_fields);
            }
            DashboardCard::Disks => {
                let mut entries = Vec::new();
                if let Some(disks) = self.system_snapshot.disks.value.as_ref() {
                    for fs in &disks.filesystems {
                        let total = format_bytes(fs.total_bytes);
                        let avail = format_bytes(fs.available_bytes);
                        let label = format!(
                            "{}: {:.1}% usado",
                            fs.mount, fs.used_percent
                        );
                        let mut detail = Vec::new();
                        detail.push(format!("Dispositivo: {}", fs.device));
                        detail.push(format!("Mount: {}", fs.mount));
                        detail.push(format!("FS: {}", fs.fs_type.clone().unwrap_or_else(|| "n/a".to_string())));
                        detail.push(format!("Total: {total}"));
                        detail.push(format!("Disponivel: {avail}"));
                        detail.push(format!("Uso: {:.1}%", fs.used_percent));
                        if let Some(kind) = fs.storage_kind.as_ref() {
                            detail.push(format!("Tipo: {}", format_storage_kind(kind)));
                        }
                        if let Some(crypt) = fs.is_crypt {
                            detail.push(format!("Criptografia: {}", if crypt { "LUKS" } else { "plain" }));
                        }
                        entries.push((label, detail));
                    }
                } else if let Some(line) = availability_line("Discos", &self.system_snapshot.disks) {
                    detail_lines.push(line);
                }

                entries.push((
                    "Logs (detalhes)".to_string(),
                    self.disk_storage_detail_lines(StorageDetailKind::Logs),
                ));
                entries.push((
                    "Containers (detalhes)".to_string(),
                    self.disk_storage_detail_lines(StorageDetailKind::Containers),
                ));

                list_len = entries.len();
                for (label, _) in &entries {
                    list_items.push(ListItem::new(label.clone()));
                }
                if let Some(selected) = self.detail_list_state.selected() {
                    if let Some((_, detail)) = entries.get(selected) {
                        detail_lines.extend(detail.iter().map(|line| Line::from(line.clone())));
                    }
                }
                append_provenance(&mut detail_lines, &self.system_snapshot.disks.provenance);
                append_missing_fields(&mut detail_lines, &self.system_snapshot.disks.missing_fields);
                append_missing_fields(
                    &mut detail_lines,
                    &self.system_snapshot.storage_consumers.missing_fields,
                );
            }
            DashboardCard::Network => {
                let mut entries = Vec::new();
                if let Some(network) = self.system_snapshot.network.value.as_ref() {
                    if let Some(active) = network.active_interface.as_ref() {
                        entries.push((
                            format!("Interface ativa: {active}"),
                            vec![format!("Interface ativa: {active}")],
                        ));
                    }
                    if let Some(rate) = self.network_rate.as_ref() {
                        entries.push((
                            format!(
                                "Throughput: {} rx/s, {} tx/s",
                                format_rate(rate.rx_per_sec),
                                format_rate(rate.tx_per_sec)
                            ),
                            vec![
                                format!("RX/s: {}", format_rate(rate.rx_per_sec)),
                                format!("TX/s: {}", format_rate(rate.tx_per_sec)),
                            ],
                        ));
                    }
                    for iface in &network.interfaces {
                        let state = if iface.is_up { "up" } else { "down" };
                        let label = format!("{} ({state})", iface.name);
                        let mut detail = Vec::new();
                        detail.push(format!("Interface: {}", iface.name));
                        detail.push(format!("Estado: {state}"));
                        detail.push(format!("RX: {}", format_bytes(iface.rx_bytes)));
                        detail.push(format!("TX: {}", format_bytes(iface.tx_bytes)));
                        if iface.ip_addresses.is_empty() {
                            detail.push("IPs: n/a".to_string());
                        } else {
                            detail.push(format!("IPs: {}", iface.ip_addresses.join(", ")));
                        }
                        entries.push((label, detail));
                    }
                } else if let Some(line) = availability_line("Rede", &self.system_snapshot.network) {
                    detail_lines.push(line);
                }

                list_len = entries.len();
                for (label, _) in &entries {
                    list_items.push(ListItem::new(label.clone()));
                }
                if let Some(selected) = self.detail_list_state.selected() {
                    if let Some((_, detail)) = entries.get(selected) {
                        detail_lines.extend(detail.iter().map(|line| Line::from(line.clone())));
                    }
                }
                append_provenance(&mut detail_lines, &self.system_snapshot.network.provenance);
                append_missing_fields(&mut detail_lines, &self.system_snapshot.network.missing_fields);
            }
            DashboardCard::Sensors => {
                let mut entries = Vec::new();
                if let Some(sensors) = self.system_snapshot.sensors.value.as_ref() {
                    if let Some(summary) = sensors.summary.as_ref() {
                        let limits = format_temp_limits(summary.high, summary.crit);
                        let suffix = if limits.is_empty() {
                            String::new()
                        } else {
                            format!(" ({limits})")
                        };
                        entries.push((
                            format!("Principal: {} {:.1}C{suffix}", summary.label, summary.temp_c),
                            vec![format!("Principal: {} {:.1}C{suffix}", summary.label, summary.temp_c)],
                        ));
                    }
                    for reading in &sensors.readings {
                        entries.push((
                            format_sensor_reading(reading),
                            vec![format_sensor_reading(reading)],
                        ));
                    }
                } else if let Some(line) = availability_line("Sensores", &self.system_snapshot.sensors) {
                    detail_lines.push(line);
                }

                list_len = entries.len();
                for (label, _) in &entries {
                    list_items.push(ListItem::new(label.clone()));
                }
                if let Some(selected) = self.detail_list_state.selected() {
                    if let Some((_, detail)) = entries.get(selected) {
                        detail_lines.extend(detail.iter().map(|line| Line::from(line.clone())));
                    }
                }
                append_provenance(&mut detail_lines, &self.system_snapshot.sensors.provenance);
                append_missing_fields(&mut detail_lines, &self.system_snapshot.sensors.missing_fields);
            }
            DashboardCard::Power => {
                let mut entries = Vec::new();
                if let Some(power) = self.system_snapshot.power.value.as_ref() {
                    let state = format_power_state(&power.summary);
                    entries.push((
                        format!("Estado: {state}"),
                        vec![format!("Estado: {state}")],
                    ));
                    if let Some(percent) = power.summary.battery_percent {
                        entries.push((
                            format!("Capacidade: {percent:.0}%"),
                            vec![format!("Capacidade: {percent:.0}%")],
                        ));
                    }
                    if let Some(power_w) = power.summary.power_now_w {
                        entries.push((
                            format!("Power now: {power_w:.2} W"),
                            vec![format!("Power now: {power_w:.2} W")],
                        ));
                    }
                    for battery in &power.batteries {
                        let label = format!("Bateria: {}", battery.name);
                        let mut detail = Vec::new();
                        detail.push(format!("Bateria: {}", battery.name));
                        detail.push(format!(
                            "Status: {}",
                            battery
                                .status
                                .as_ref()
                                .map(format_battery_state)
                                .unwrap_or("n/a")
                        ));
                        if let Some(cap) = battery.capacity_percent {
                            detail.push(format!("Capacidade: {cap:.0}%"));
                        }
                        if let Some(health) = battery.health_percent {
                            detail.push(format!("Saude: {health:.0}%"));
                        }
                        if let Some(power_w) = battery.power_now_w {
                            detail.push(format!("Power now: {power_w:.2} W"));
                        }
                        if let Some(voltage) = battery.voltage_now_v {
                            detail.push(format!("Voltagem: {voltage:.2} V"));
                        }
                        if let Some(cycles) = battery.cycle_count {
                            detail.push(format!("Ciclos: {cycles}"));
                        }
                        let design = battery
                            .energy_full_design
                            .map(format_energy_wh)
                            .unwrap_or_else(|| "n/a".to_string());
                        let full = battery
                            .energy_full
                            .map(format_energy_wh)
                            .unwrap_or_else(|| "n/a".to_string());
                        detail.push(format!("Full/Design: {full} / {design}"));
                        entries.push((label, detail));
                    }
                } else if let Some(line) = availability_line("Energia", &self.system_snapshot.power) {
                    detail_lines.push(line);
                }

                list_len = entries.len();
                for (label, _) in &entries {
                    list_items.push(ListItem::new(label.clone()));
                }
                if let Some(selected) = self.detail_list_state.selected() {
                    if let Some((_, detail)) = entries.get(selected) {
                        detail_lines.extend(detail.iter().map(|line| Line::from(line.clone())));
                    }
                }
                append_provenance(&mut detail_lines, &self.system_snapshot.power.provenance);
                append_missing_fields(&mut detail_lines, &self.system_snapshot.power.missing_fields);
            }
            DashboardCard::Gpu => {
                if let Some(gpu) = self.system_snapshot.gpu.value.as_ref() {
                    list_len = gpu.gpus.len();
                    for entry in &gpu.gpus {
                        let name = entry
                            .name
                            .clone()
                            .unwrap_or_else(|| entry.id.clone());
                        let driver = entry
                            .driver
                            .clone()
                            .unwrap_or_else(|| "n/a".to_string());
                        list_items.push(ListItem::new(format!("{name} ({driver})")));
                    }
                    if let Some(selected) = self.detail_list_state.selected() {
                        if let Some(entry) = gpu.gpus.get(selected) {
                            let name = entry
                                .name
                                .clone()
                                .unwrap_or_else(|| entry.id.clone());
                            detail_lines.push(Line::from(format!("GPU: {name}")));
                            detail_lines.push(Line::from(format!("PCI: {}", entry.id)));
                            if let Some(vendor) = &entry.vendor_id {
                                detail_lines.push(Line::from(format!("Vendor: {vendor}")));
                            }
                            if let Some(device) = &entry.device_id {
                                detail_lines.push(Line::from(format!("Device: {device}")));
                            }
                            if let Some(driver) = &entry.driver {
                                detail_lines.push(Line::from(format!("Driver: {driver}")));
                            }
                            if !entry.drm_nodes.is_empty() {
                                detail_lines.push(Line::from(format!(
                                    "DRM nodes: {}",
                                    entry.drm_nodes.join(", ")
                                )));
                            }
                            detail_lines.push(Line::from(format!(
                                "Primaria: {}",
                                if entry.is_primary { "sim" } else { "nao" }
                            )));
                        }
                    }
                    if let Some(accel) = gpu.acceleration_active {
                        detail_lines.push(Line::from(format!(
                            "Aceleracao: {}",
                            if accel { "ativa" } else { "inativa" }
                        )));
                    }
                    append_provenance(&mut detail_lines, &self.system_snapshot.gpu.provenance);
                    append_missing_fields(&mut detail_lines, &self.system_snapshot.gpu.missing_fields);
                } else if let Some(line) = availability_line("GPU", &self.system_snapshot.gpu) {
                    detail_lines.push(line);
                }
            }
            DashboardCard::Displays => {
                if let Some(displays) = self.system_snapshot.displays.value.as_ref() {
                    list_len = displays.connectors.len();
                    for connector in &displays.connectors {
                        let status = format_connector_status(&connector.status);
                        let label = connector
                            .edid_name
                            .clone()
                            .unwrap_or_else(|| connector.name.clone());
                        list_items.push(ListItem::new(format!("{label} [{status}]")));
                    }
                    if let Some(selected) = self.detail_list_state.selected() {
                        if let Some(connector) = displays.connectors.get(selected) {
                            detail_lines.push(Line::from(format!(
                                "Conector: {}",
                                connector.name
                            )));
                            detail_lines.push(Line::from(format!(
                                "Status: {}",
                                format_connector_status(&connector.status)
                            )));
                            if let Some(name) = &connector.edid_name {
                                detail_lines.push(Line::from(format!("EDID: {name}")));
                            }
                            if let Some(mode) = connector.current_mode.as_ref() {
                                detail_lines.push(Line::from(format!(
                                    "Modo atual: {}",
                                    format_display_mode(mode)
                                )));
                            }
                            if !connector.modes.is_empty() {
                                detail_lines.push(Line::from(format!(
                                    "Modos: {} (exibindo 5)",
                                    connector.modes.len()
                                )));
                                for mode in connector.modes.iter().take(5) {
                                    detail_lines.push(Line::from(format!(
                                        "- {}",
                                        format_display_mode(mode)
                                    )));
                                }
                            }
                            if let Some(primary) = connector.is_primary {
                                detail_lines.push(Line::from(format!(
                                    "Primario: {}",
                                    if primary { "sim" } else { "nao" }
                                )));
                            }
                        }
                    }
                    append_provenance(&mut detail_lines, &self.system_snapshot.displays.provenance);
                    append_missing_fields(
                        &mut detail_lines,
                        &self.system_snapshot.displays.missing_fields,
                    );
                } else if let Some(line) = availability_line("Monitores", &self.system_snapshot.displays) {
                    detail_lines.push(line);
                }
            }
            DashboardCard::AudioOutput => {
                if let Some(audio) = self.system_snapshot.audio_output.value.as_ref() {
                    list_len = audio.outputs.len();
                    for output in &audio.outputs {
                        let mut label = output.name.clone();
                        if audio.default_output.as_deref() == Some(&output.id) {
                            label.push_str(" [default]");
                        }
                        list_items.push(ListItem::new(label));
                    }
                    if let Some(backend) = audio.backend.as_ref() {
                        detail_lines.push(Line::from(format!("Backend: {backend}")));
                    }
                    if let Some(selected) = self.detail_list_state.selected() {
                        if let Some(output) = audio.outputs.get(selected) {
                            detail_lines.push(Line::from(format!("ID: {}", output.id)));
                            if let Some(card) = &output.card {
                                detail_lines.push(Line::from(format!("Card: {card}")));
                            }
                            if let Some(device) = &output.device {
                                detail_lines.push(Line::from(format!("Device: {device}")));
                            }
                            detail_lines.push(Line::from(format!(
                                "Mute: {}",
                                format_option_bool(output.muted)
                            )));
                            detail_lines.push(Line::from(format!(
                                "Volume: {}",
                                format_option_percent(output.volume_percent)
                            )));
                        }
                    }
                    append_provenance(&mut detail_lines, &self.system_snapshot.audio_output.provenance);
                    append_missing_fields(
                        &mut detail_lines,
                        &self.system_snapshot.audio_output.missing_fields,
                    );
            } else if let Some(line) =
                availability_line("Audio saida", &self.system_snapshot.audio_output)
            {
                detail_lines.push(line);
            }
            }
            DashboardCard::AudioInput => {
                if let Some(audio) = self.system_snapshot.audio_input.value.as_ref() {
                    list_len = audio.inputs.len();
                    for input in &audio.inputs {
                        let mut label = input.name.clone();
                        if audio.default_input.as_deref() == Some(&input.id) {
                            label.push_str(" [default]");
                        }
                        list_items.push(ListItem::new(label));
                    }
                    if let Some(backend) = audio.backend.as_ref() {
                        detail_lines.push(Line::from(format!("Backend: {backend}")));
                    }
                    if let Some(selected) = self.detail_list_state.selected() {
                        if let Some(input) = audio.inputs.get(selected) {
                            detail_lines.push(Line::from(format!("ID: {}", input.id)));
                            if let Some(card) = &input.card {
                                detail_lines.push(Line::from(format!("Card: {card}")));
                            }
                            if let Some(device) = &input.device {
                                detail_lines.push(Line::from(format!("Device: {device}")));
                            }
                            detail_lines.push(Line::from(format!(
                                "Mute: {}",
                                format_option_bool(input.muted)
                            )));
                            detail_lines.push(Line::from(format!(
                                "Volume: {}",
                                format_option_percent(input.volume_percent)
                            )));
                        }
                    }
                    append_provenance(&mut detail_lines, &self.system_snapshot.audio_input.provenance);
                    append_missing_fields(
                        &mut detail_lines,
                        &self.system_snapshot.audio_input.missing_fields,
                    );
            } else if let Some(line) =
                availability_line("Microfones", &self.system_snapshot.audio_input)
            {
                detail_lines.push(line);
            }
            }
            DashboardCard::Bluetooth => {
                if let Some(bt) = self.system_snapshot.bluetooth.value.as_ref() {
                    let controllers_len = bt.controllers.len();
                    list_len = controllers_len + bt.devices.len();
                    for ctrl in &bt.controllers {
                        list_items.push(ListItem::new(format!("[ctrl] {}", ctrl.name)));
                    }
                    for dev in &bt.devices {
                        let label = dev
                            .name
                            .clone()
                            .unwrap_or_else(|| dev.address.clone());
                        list_items.push(ListItem::new(format!("[dev] {label}")));
                    }
                    if let Some(selected) = self.detail_list_state.selected() {
                        if selected < controllers_len {
                            if let Some(ctrl) = bt.controllers.get(selected) {
                                detail_lines.push(Line::from(format!("Controller: {}", ctrl.name)));
                                if let Some(address) = &ctrl.address {
                                    detail_lines.push(Line::from(format!("Address: {address}")));
                                }
                                detail_lines.push(Line::from(format!(
                                    "Powered: {}",
                                    format_option_bool(ctrl.powered)
                                )));
                                detail_lines.push(Line::from(format!(
                                    "Bloqueado: {}",
                                    format_option_bool(ctrl.blocked)
                                )));
                                if let Some(driver) = &ctrl.driver {
                                    detail_lines.push(Line::from(format!("Driver: {driver}")));
                                }
                            }
                        } else if let Some(dev) = bt.devices.get(selected - controllers_len) {
                            detail_lines.push(Line::from(format!("Device: {}", dev.address)));
                            if let Some(name) = &dev.name {
                                detail_lines.push(Line::from(format!("Nome: {name}")));
                            }
                            detail_lines.push(Line::from(format!(
                                "Conectado: {}",
                                format_option_bool(dev.connected)
                            )));
                            detail_lines.push(Line::from(format!(
                                "Pareado: {}",
                                format_option_bool(dev.paired)
                            )));
                        }
                    }
                    append_provenance(&mut detail_lines, &self.system_snapshot.bluetooth.provenance);
                    append_missing_fields(
                        &mut detail_lines,
                        &self.system_snapshot.bluetooth.missing_fields,
                    );
                } else if let Some(line) =
                    availability_line("Bluetooth", &self.system_snapshot.bluetooth)
                {
                    detail_lines.push(line);
                }
            }
            DashboardCard::Usb => {
                if let Some(usb) = self.system_snapshot.usb.value.as_ref() {
                    list_len = usb.devices.len();
                    for device in &usb.devices {
                        let label = device
                            .product
                            .clone()
                            .or_else(|| {
                                if let (Some(v), Some(p)) =
                                    (device.vendor_id.as_ref(), device.product_id.as_ref())
                                {
                                    Some(format!("{v}:{p}"))
                                } else {
                                    None
                                }
                            })
                            .unwrap_or_else(|| device.id.clone());
                        list_items.push(ListItem::new(format!("{} - {label}", device.id)));
                    }
                    if let Some(selected) = self.detail_list_state.selected() {
                        if let Some(device) = usb.devices.get(selected) {
                            detail_lines.push(Line::from(format!("ID: {}", device.id)));
                            if let Some(bus) = device.bus {
                                detail_lines.push(Line::from(format!("Bus: {bus}")));
                            }
                            if let Some(address) = device.address {
                                detail_lines.push(Line::from(format!("Endereco: {address}")));
                            }
                            if let Some(vendor) = &device.vendor_id {
                                detail_lines.push(Line::from(format!("Vendor: {vendor}")));
                            }
                            if let Some(product) = &device.product_id {
                                detail_lines.push(Line::from(format!("Product: {product}")));
                            }
                            if let Some(name) = &device.product {
                                detail_lines.push(Line::from(format!("Produto: {name}")));
                            }
                            if let Some(maker) = &device.manufacturer {
                                detail_lines.push(Line::from(format!("Fabricante: {maker}")));
                            }
                            if let Some(class) = &device.class {
                                detail_lines.push(Line::from(format!("Classe: {class}")));
                            }
                            if let Some(speed) = device.speed_mbps {
                                detail_lines.push(Line::from(format!(
                                    "Velocidade: {:.1} Mb/s",
                                    speed
                                )));
                            }
                            if let Some(driver) = &device.driver {
                                detail_lines.push(Line::from(format!("Driver: {driver}")));
                            }
                            if let Some(path) = &device.path {
                                detail_lines.push(Line::from(format!("Path: {path}")));
                            }
                            if let Some(power) = device.power.as_ref() {
                                if let Some(control) = &power.control {
                                    detail_lines.push(Line::from(format!(
                                        "Power control: {control}"
                                    )));
                                }
                                if let Some(status) = &power.runtime_status {
                                    detail_lines.push(Line::from(format!(
                                        "Runtime: {status}"
                                    )));
                                }
                            }
                            if !device.interfaces.is_empty() {
                                detail_lines.push(Line::from(format!(
                                    "Interfaces: {}",
                                    device.interfaces.len()
                                )));
                                for iface in device.interfaces.iter().take(5) {
                                    let label = iface
                                        .description
                                        .clone()
                                        .or_else(|| iface.class.clone())
                                        .unwrap_or_else(|| "interface".to_string());
                                    detail_lines.push(Line::from(format!("- {label}")));
                                }
                            }
                        }
                    }
                    append_provenance(&mut detail_lines, &self.system_snapshot.usb.provenance);
                    append_missing_fields(&mut detail_lines, &self.system_snapshot.usb.missing_fields);
                } else if let Some(line) = availability_line("USB", &self.system_snapshot.usb) {
                    detail_lines.push(line);
                }
            }
            DashboardCard::Serial => {
                if let Some(serial) = self.system_snapshot.serial_ports.value.as_ref() {
                    list_len = serial.ports.len();
                    for port in &serial.ports {
                        list_items.push(ListItem::new(format!(
                            "{} ({})",
                            port.name,
                            format_serial_kind(&port.kind)
                        )));
                    }
                    if let Some(selected) = self.detail_list_state.selected() {
                        if let Some(port) = serial.ports.get(selected) {
                            detail_lines.push(Line::from(format!("Porta: {}", port.name)));
                            detail_lines.push(Line::from(format!("Path: {}", port.path)));
                            detail_lines.push(Line::from(format!(
                                "Tipo: {}",
                                format_serial_kind(&port.kind)
                            )));
                            if let Some(vendor) = &port.vendor_id {
                                detail_lines.push(Line::from(format!("Vendor: {vendor}")));
                            }
                            if let Some(product) = &port.product_id {
                                detail_lines.push(Line::from(format!("Product: {product}")));
                            }
                            if let Some(driver) = &port.driver {
                                detail_lines.push(Line::from(format!("Driver: {driver}")));
                            }
                        }
                    }
                    append_provenance(
                        &mut detail_lines,
                        &self.system_snapshot.serial_ports.provenance,
                    );
                    append_missing_fields(
                        &mut detail_lines,
                        &self.system_snapshot.serial_ports.missing_fields,
                    );
            } else if let Some(line) =
                availability_line("Portas", &self.system_snapshot.serial_ports)
            {
                detail_lines.push(line);
            }
            }
            DashboardCard::Cameras => {
                if let Some(cameras) = self.system_snapshot.cameras.value.as_ref() {
                    list_len = cameras.cameras.len();
                    for cam in &cameras.cameras {
                        list_items.push(ListItem::new(cam.name.clone()));
                    }
                    if let Some(selected) = self.detail_list_state.selected() {
                        if let Some(cam) = cameras.cameras.get(selected) {
                            detail_lines.push(Line::from(format!("Camera: {}", cam.name)));
                            detail_lines.push(Line::from(format!("Path: {}", cam.path)));
                            if let Some(driver) = &cam.driver {
                                detail_lines.push(Line::from(format!("Driver: {driver}")));
                            }
                            if let Some(vendor) = &cam.vendor_id {
                                detail_lines.push(Line::from(format!("Vendor: {vendor}")));
                            }
                            if let Some(product) = &cam.product_id {
                                detail_lines.push(Line::from(format!("Product: {product}")));
                            }
                        }
                    }
                    append_provenance(&mut detail_lines, &self.system_snapshot.cameras.provenance);
                    append_missing_fields(
                        &mut detail_lines,
                        &self.system_snapshot.cameras.missing_fields,
                    );
                } else if let Some(line) = availability_line("Cameras", &self.system_snapshot.cameras) {
                    detail_lines.push(line);
                }
            }
        }

        if list_len == 0 {
            list_items.push(ListItem::new("N/A"));
            self.detail_list_state.select(None);
        }

        let list_view_height = list_area.height.saturating_sub(2);
        ensure_list_state_visible(&mut self.detail_list_state, list_len, list_view_height);

        let highlight_style = if self.detail_focus == DetailFocus::Content {
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        let list = List::new(list_items)
            .block(Block::default().borders(Borders::ALL).title(list_title))
            .highlight_style(highlight_style)
            .highlight_symbol(">> ");
        frame.render_stateful_widget(list, list_area, &mut self.detail_list_state);

        if list_len > list_area.height as usize {
            let mut scrollbar_state =
                ScrollbarState::new(list_len).position(self.detail_list_state.offset());
            let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(Some("↑"))
                .end_symbol(Some("↓"));
            frame.render_stateful_widget(
                scrollbar,
                list_area.inner(&Margin {
                    vertical: 1,
                    horizontal: 0,
                }),
                &mut scrollbar_state,
            );
        }

        let detail_title = format!("Detalhe {}", card_title(card));
        let detail_widget = Paragraph::new(Text::from(detail_lines))
            .block(Block::default().borders(Borders::ALL).title(detail_title))
            .wrap(Wrap { trim: false });
        frame.render_widget(detail_widget, detail_area);
    }

    fn render_software_detail_list_card(&mut self, frame: &mut Frame, area: Rect, card: SoftwareCard) {
        let mut list_items = Vec::new();
        let mut detail_lines = Vec::new();
        let mut list_len = 0usize;

        if let Some(software) = self.system_snapshot.software.value.as_ref() {
            struct Entry {
                label: String,
                details: Vec<Line<'static>>,
            }

            let mut entries = Vec::new();

            match card {
                SoftwareCard::KernelDrivers => {
                    for entry in &software.kernel.gpu {
                        let label = format!(
                            "GPU {}: {}",
                            entry.device,
                            entry.driver.clone().unwrap_or_else(|| "n/a".to_string())
                        );
                        let mut lines = Vec::new();
                        lines.push(Line::from("Categoria: GPU"));
                        lines.push(Line::from(format!("Dispositivo: {}", entry.device)));
                        lines.push(Line::from(format!(
                            "Driver: {}",
                            entry.driver.clone().unwrap_or_else(|| "n/a".to_string())
                        )));
                        lines.push(Line::from(format!(
                            "Modulo carregado: {}",
                            format_option_bool(entry.module_loaded)
                        )));
                        entries.push(Entry { label, details: lines });
                    }
                    for entry in &software.kernel.network {
                        let label = format!(
                            "Rede {}: {}",
                            entry.device,
                            entry.driver.clone().unwrap_or_else(|| "n/a".to_string())
                        );
                        let mut lines = Vec::new();
                        lines.push(Line::from("Categoria: Rede"));
                        lines.push(Line::from(format!("Interface: {}", entry.device)));
                        lines.push(Line::from(format!(
                            "Driver: {}",
                            entry.driver.clone().unwrap_or_else(|| "n/a".to_string())
                        )));
                        lines.push(Line::from(format!(
                            "Modulo carregado: {}",
                            format_option_bool(entry.module_loaded)
                        )));
                        entries.push(Entry { label, details: lines });
                    }
                    for entry in &software.kernel.storage {
                        let label = format!(
                            "Storage {}: {}",
                            entry.device,
                            entry.driver.clone().unwrap_or_else(|| "n/a".to_string())
                        );
                        let mut lines = Vec::new();
                        lines.push(Line::from("Categoria: Storage"));
                        lines.push(Line::from(format!("Dispositivo: {}", entry.device)));
                        lines.push(Line::from(format!(
                            "Driver: {}",
                            entry.driver.clone().unwrap_or_else(|| "n/a".to_string())
                        )));
                        lines.push(Line::from(format!(
                            "Modulo carregado: {}",
                            format_option_bool(entry.module_loaded)
                        )));
                        entries.push(Entry { label, details: lines });
                    }
                }
                SoftwareCard::Services => {
                    for service in &software.services {
                        let state = service
                            .active_state
                            .clone()
                            .unwrap_or_else(|| "n/a".to_string());
                        let label = format!("{}: {state}", service.display_name);
                        let mut lines = Vec::new();
                        lines.push(Line::from(format!("Unit: {}", service.name)));
                        lines.push(Line::from(format!("Estado: {state}")));
                        if let Some(sub) = &service.sub_state {
                            lines.push(Line::from(format!("Substate: {sub}")));
                        }
                        if let Some(uptime) = service.uptime_seconds {
                            lines.push(Line::from(format!(
                                "Uptime: {}",
                                format_duration(uptime)
                            )));
                        }
                        if let Some(restarts) = service.restarts {
                            lines.push(Line::from(format!("Reinicios: {restarts}")));
                        }
                        entries.push(Entry { label, details: lines });
                    }
                }
                SoftwareCard::Packages => {
                    if let Some(diff) = &self.latest_snapshot_diff {
                        for change in &diff.package_changes {
                            let label = format!(
                                "~ {} {} -> {}",
                                change.name, change.from, change.to
                            );
                            let mut lines = Vec::new();
                            lines.push(Line::from("Tipo: versao alterada"));
                            lines.push(Line::from(format!(
                                "Direcao: {:?}",
                                change.direction
                            )));
                            entries.push(Entry { label, details: lines });
                        }
                        for pkg in &diff.added_packages {
                            let label = format!("+ {} {}", pkg.name, pkg.version);
                            let lines = vec![Line::from("Tipo: adicionado")];
                            entries.push(Entry { label, details: lines });
                        }
                        for pkg in &diff.removed_packages {
                            let label = format!("- {} {}", pkg.name, pkg.version);
                            let lines = vec![Line::from("Tipo: removido")];
                            entries.push(Entry { label, details: lines });
                        }
                    } else {
                        detail_lines.push(Line::from("Sem snapshots suficientes para diff."));
                    }
                }
                SoftwareCard::Sandboxes => {
                    entries.push(Entry {
                        label: "Flatpak".to_string(),
                        details: sandbox_detail_lines(&software.sandboxes.flatpak),
                    });
                    entries.push(Entry {
                        label: "Snap".to_string(),
                        details: sandbox_detail_lines(&software.sandboxes.snap),
                    });
                    entries.push(Entry {
                        label: "Containers".to_string(),
                        details: sandbox_detail_lines(&software.sandboxes.containers),
                    });
                }
                SoftwareCard::Config => {}
            }

            list_len = entries.len();
            for entry in &entries {
                list_items.push(ListItem::new(entry.label.clone()));
            }
            if let Some(selected) = self.detail_list_state.selected() {
                if let Some(entry) = entries.get(selected) {
                    detail_lines.extend(entry.details.clone());
                }
            }
            append_provenance(&mut detail_lines, &self.system_snapshot.software.provenance);
            append_missing_fields(&mut detail_lines, &self.system_snapshot.software.missing_fields);
        } else if let Some(line) = self.software_availability_line() {
            detail_lines.push(line);
        }

        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(40), Constraint::Percentage(60)].as_ref())
            .split(area);
        let list_area = chunks[0];
        let detail_area = chunks[1];

        if list_items.is_empty() {
            list_items.push(ListItem::new("nenhum"));
            self.detail_list_state.select(None);
        }

        let list_view_height = list_area.height.saturating_sub(2);
        ensure_list_state_visible(&mut self.detail_list_state, list_len, list_view_height);

        let highlight_style = if self.detail_focus == DetailFocus::Content {
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        let list_title = format!("Lista {}", software_card_title(card));
        let list = List::new(list_items)
            .block(Block::default().borders(Borders::ALL).title(list_title))
            .highlight_style(highlight_style)
            .highlight_symbol(">> ");
        frame.render_stateful_widget(list, list_area, &mut self.detail_list_state);

        if list_len > list_area.height as usize {
            let mut scrollbar_state =
                ScrollbarState::new(list_len).position(self.detail_list_state.offset());
            let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(Some("↑"))
                .end_symbol(Some("↓"));
            frame.render_stateful_widget(
                scrollbar,
                list_area.inner(&Margin {
                    vertical: 1,
                    horizontal: 0,
                }),
                &mut scrollbar_state,
            );
        }

        let detail_title = format!("Detalhe {}", software_card_title(card));
        let detail_widget = Paragraph::new(Text::from(detail_lines))
            .block(Block::default().borders(Borders::ALL).title(detail_title))
            .wrap(Wrap { trim: false });
        frame.render_widget(detail_widget, detail_area);
    }

    fn render_software_detail_text_card(&self, frame: &mut Frame, area: Rect, card: SoftwareCard) {
        let mut lines = Vec::new();
        if let Some(software) = self.system_snapshot.software.value.as_ref() {
            match card {
                SoftwareCard::Config => {
                    lines.push(Line::from(format!(
                        "Hostname: {}",
                        software
                            .config
                            .hostname
                            .clone()
                            .unwrap_or_else(|| "n/a".to_string())
                    )));
                    lines.push(Line::from(format!(
                        "Timezone: {}",
                        software
                            .config
                            .timezone
                            .clone()
                            .unwrap_or_else(|| "n/a".to_string())
                    )));
                    lines.push(Line::from(format!(
                        "Locale: {}",
                        software
                            .config
                            .locale
                            .clone()
                            .unwrap_or_else(|| "n/a".to_string())
                    )));
                    lines.push(Line::from(format!(
                        "Backend grafico: {}",
                        software
                            .config
                            .display_backend
                            .clone()
                            .unwrap_or_else(|| "n/a".to_string())
                    )));
                    lines.push(Line::from(format!(
                        "Cgroup: {}",
                        software
                            .config
                            .cgroup_v2
                            .map(|value| if value { "v2" } else { "v1" })
                            .unwrap_or("n/a")
                    )));
                    if let Some(change) =
                        config_changes_since_snapshot(software, self.latest_snapshot.as_ref())
                    {
                        lines.push(Line::from(format!("Mudancas: {}", change.0)));
                    }
                    append_provenance(&mut lines, &self.system_snapshot.software.provenance);
                    append_missing_fields(&mut lines, &self.system_snapshot.software.missing_fields);
                }
                _ => {
                    lines.push(Line::from("Sem detalhes adicionais."));
                }
            }
        } else if let Some(line) = self.software_availability_line() {
            lines.push(line);
        }

        let widget = Paragraph::new(Text::from(lines))
            .block(Block::default().borders(Borders::ALL).title("Detalhe"))
            .wrap(Wrap { trim: false });
        frame.render_widget(widget, area);
    }

    fn render_log_list(&mut self, frame: &mut Frame, area: Rect) {
        let mut items = Vec::new();
        for descriptor in &self.detail_logs {
            let source = format_log_source(&descriptor.source);
            let time_range = descriptor
                .time_range
                .map(|(start, end)| format!("{}-{}", start.format("%H:%M"), end.format("%H:%M")))
                .unwrap_or_else(|| "n/a".to_string());
            let mut label = format!(
                "{} | {} | {} | {}",
                descriptor.title, descriptor.summary, source, time_range
            );
            match &descriptor.availability {
                LogAvailability::Restricted { .. } => label.push_str(" [restrito]"),
                LogAvailability::NotSupported { .. } => label.push_str(" [n/s]"),
                LogAvailability::Available => {}
            }
            items.push(ListItem::new(label));
        }
        if items.is_empty() {
            items.push(ListItem::new("nenhum"));
            self.detail_log_state.select(None);
        }
        let log_view_height = area.height.saturating_sub(2);
        ensure_list_state_visible(&mut self.detail_log_state, self.detail_logs.len(), log_view_height);
        let focused = matches!(
            self.screen,
            Screen::DashboardDetail
                | Screen::SoftwareDetail
                | Screen::AlertDetail
                | Screen::Investigation
        )
            && self.detail_focus == DetailFocus::Logs;
        let highlight_style = if focused {
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::DarkGray)
        };
        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).title("Logs relevantes"))
            .highlight_style(highlight_style)
            .highlight_symbol(">> ");
        frame.render_stateful_widget(list, area, &mut self.detail_log_state);

        let log_len = self.detail_logs.len();
        if log_len > area.height as usize {
            let mut scrollbar_state =
                ScrollbarState::new(log_len).position(self.detail_log_state.offset());
            let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(Some("↑"))
                .end_symbol(Some("↓"));
            frame.render_stateful_widget(
                scrollbar,
                area.inner(&Margin {
                    vertical: 1,
                    horizontal: 0,
                }),
                &mut scrollbar_state,
            );
        }
    }

    fn dashboard_items(&self) -> Vec<DashboardItem> {
        let mut items = Vec::new();

        if let Some(cpu) = self.system_snapshot.cpu.value.as_ref() {
            let provenance = self.system_snapshot.cpu.provenance.clone();
            if let Some(usage) = cpu.usage_percent {
                let value = format!("{usage:.1}%");
                let diagnostics = self.describe_alerts(|alert| alert.id == "cpu_high");
                items.push(DashboardItem {
                    card: DashboardCard::Cpu,
                    label: "Uso".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "CPU uso",
                        "Percentual de uso total da CPU.",
                        value,
                        &provenance,
                        Some("0-100%".to_string()),
                        Some("alerta >= 90%".to_string()),
                        diagnostics,
                        None,
                    ),
                });
            }
            if let Some(load) = cpu.load_avg {
                let value = format!("{:.2} / {:.2} / {:.2}", load.0, load.1, load.2);
                items.push(DashboardItem {
                    card: DashboardCard::Cpu,
                    label: "Load avg".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Load average",
                        "Carga media do sistema em 1/5/15 minutos.",
                        value,
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
            }
            if let Some(proc) = cpu.top_process.as_ref() {
                let value = format!("{} (pid {}, {:.1}%)", proc.name, proc.pid, proc.cpu_percent);
                items.push(DashboardItem {
                    card: DashboardCard::Cpu,
                    label: "Top processo".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Top processo CPU",
                        "Processo com maior uso de CPU no momento.",
                        value,
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
            }
            if let Some(freq) = cpu.frequency_mhz {
                let value = format!("{freq} MHz");
                items.push(DashboardItem {
                    card: DashboardCard::Cpu,
                    label: "Freq".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Frequencia CPU",
                        "Frequencia atual reportada pelo cpufreq.",
                        value,
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        Some("cpufreq".to_string()),
                    ),
                });
            }
            if let Some(governor) = cpu.governor.as_ref() {
                let value = governor.to_string();
                items.push(DashboardItem {
                    card: DashboardCard::Cpu,
                    label: "Governor".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Governor CPU",
                        "Politica de escalonamento de frequencia.",
                        value,
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        Some("cpufreq".to_string()),
                    ),
                });
            }
        }

        if let Some(sensors) = self.system_snapshot.sensors.value.as_ref() {
            if let Some(summary) = sensors.summary.as_ref() {
                if is_cpu_label(&summary.label) {
                    let provenance = self.system_snapshot.sensors.provenance.clone();
                    let value = format!("{:.1}C", summary.temp_c);
                    let limits = format_temp_limits(summary.high, summary.crit);
                    items.push(DashboardItem {
                        card: DashboardCard::Cpu,
                        label: format!("Temp {}", summary.label),
                        value: value.clone(),
                        style: Style::default(),
                        explain: self.build_explain_meta(
                            "Temperatura CPU",
                            "Temperatura principal da CPU (package).",
                            value,
                            &provenance,
                            None,
                            if limits.is_empty() { None } else { Some(limits) },
                            self.describe_alerts(|alert| alert.id == "temperature_high"),
                            Some(summary.label.clone()),
                        ),
                    });
                }
            }
        }

        if let Some(mem) = self.system_snapshot.memory.value.as_ref() {
            let provenance = self.system_snapshot.memory.provenance.clone();
            let used = mem.used_bytes.or_else(|| match (mem.total_bytes, mem.available_bytes) {
                (Some(total), Some(avail)) => Some(total.saturating_sub(avail)),
                _ => None,
            });
            if let (Some(used), Some(total)) = (used, mem.total_bytes) {
                let pct = percent_of(used, total);
                let value = format!(
                    "{} / {} ({pct:.0}%)",
                    format_bytes(used),
                    format_bytes(total)
                );
                let diagnostics = self.describe_alerts(|alert| alert.id == "memory_pressure");
                items.push(DashboardItem {
                    card: DashboardCard::Memory,
                    label: "RAM usada".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "RAM usada",
                        "Memoria RAM consumida no momento.",
                        value,
                        &provenance,
                        None,
                        Some("alerta: memoria disponivel < 10% ou swap > 20%".to_string()),
                        diagnostics,
                        None,
                    ),
                });
            }
            if mem.cached_bytes.is_some() || mem.buffers_bytes.is_some() {
                let cached = mem
                    .cached_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "n/a".to_string());
                let buffers = mem
                    .buffers_bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| "n/a".to_string());
                let value = format!("{cached} / {buffers}");
                items.push(DashboardItem {
                    card: DashboardCard::Memory,
                    label: "Cache/Buffers".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Cache e buffers",
                        "Memoria usada por cache de pagina e buffers.",
                        value,
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
            }
            if let (Some(swap_total), Some(swap_used)) =
                (mem.swap_total_bytes, mem.swap_used_bytes)
            {
                let value = format!("{}/{}", format_bytes(swap_used), format_bytes(swap_total));
                items.push(DashboardItem {
                    card: DashboardCard::Memory,
                    label: "Swap".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Swap usado",
                        "Swap em uso vs total.",
                        value,
                        &provenance,
                        None,
                        Some("alerta: swap > 20%".to_string()),
                        self.describe_alerts(|alert| alert.id == "memory_pressure"),
                        None,
                    ),
                });
            }
            if let Some(modules) = mem.modules.as_ref() {
                if let Some(slots) = modules.slots_total {
                    let filled = modules
                        .slots_filled
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "n/a".to_string());
                    let value = format!("{slots} (ocupados: {filled})");
                    items.push(DashboardItem {
                        card: DashboardCard::Memory,
                        label: "Slots".to_string(),
                        value: value.clone(),
                        style: Style::default(),
                        explain: self.build_explain_meta(
                            "Slots de memoria",
                            "Slots de memoria detectados via SMBIOS/DMI.",
                            value,
                            &provenance,
                            None,
                            None,
                            Vec::new(),
                            modules.source.clone(),
                        ),
                    });
                }
            }
        }

        if let Some(disks) = self.system_snapshot.disks.value.as_ref() {
            let provenance = self.system_snapshot.disks.provenance.clone();
            let mut filesystems = disks.filesystems.clone();
            filesystems.sort_by(|a, b| {
                b.used_percent
                    .partial_cmp(&a.used_percent)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            for fs in filesystems.iter().take(3) {
                let mut extras = Vec::new();
                if let Some(kind) = fs.storage_kind.as_ref() {
                    extras.push(format_storage_kind(kind).to_string());
                }
                if fs.is_crypt == Some(true) {
                    extras.push("LUKS".to_string());
                }
                let suffix = if extras.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", extras.join(", "))
                };
                let value = format!("{:.1}% usado{suffix}", fs.used_percent);
                let style = if fs.used_percent >= 95.0 {
                    Style::default().fg(Color::Red)
                } else if fs.used_percent >= 90.0 {
                    Style::default().fg(Color::Yellow)
                } else {
                    Style::default()
                };
                let diagnostics = self.describe_alerts(|alert| alert.id == format!("disk_full:{}", fs.mount));
                items.push(DashboardItem {
                    card: DashboardCard::Disks,
                    label: fs.mount.clone(),
                    value: value.clone(),
                    style,
                    explain: self.build_explain_meta(
                        "Uso de disco",
                        "Percentual de uso do filesystem.",
                        value,
                        &provenance,
                        Some("0-100%".to_string()),
                        Some("warning>=90%, critical>=95%".to_string()),
                        diagnostics,
                        None,
                    ),
                });
            }
        }

        if let Some(network) = self.system_snapshot.network.value.as_ref() {
            let provenance = self.system_snapshot.network.provenance.clone();
            if let Some(active) = network.active_interface.as_ref() {
                items.push(DashboardItem {
                    card: DashboardCard::Network,
                    label: "Interface".to_string(),
                    value: active.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Interface ativa",
                        "Interface de rede com trafego recente.",
                        active.clone(),
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
                if let Some(iface) = network.interfaces.iter().find(|iface| &iface.name == active) {
                    if let Some(ip) = iface.ip_addresses.first() {
                        items.push(DashboardItem {
                            card: DashboardCard::Network,
                            label: "IP".to_string(),
                            value: ip.clone(),
                            style: Style::default(),
                            explain: self.build_explain_meta(
                                "Endereco IP",
                                "Endereco IP associado a interface ativa.",
                                ip.clone(),
                                &provenance,
                                None,
                                None,
                                Vec::new(),
                                None,
                            ),
                        });
                    }
                }
            }
            if let Some(rate) = self.network_rate.as_ref() {
                let value = format!(
                    "{} rx/s | {} tx/s",
                    format_rate(rate.rx_per_sec),
                    format_rate(rate.tx_per_sec)
                );
                items.push(DashboardItem {
                    card: DashboardCard::Network,
                    label: "Throughput".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Throughput",
                        "Taxa de transferencia calculada entre amostras.",
                        value,
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
            }
        }

        if let Some(sensors) = self.system_snapshot.sensors.value.as_ref() {
            let provenance = self.system_snapshot.sensors.provenance.clone();
            if let Some(summary) = sensors.summary.as_ref() {
                let value = format!("{:.1}C", summary.temp_c);
                let limits = format_temp_limits(summary.high, summary.crit);
                items.push(DashboardItem {
                    card: DashboardCard::Sensors,
                    label: format!("Principal ({})", summary.label),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Temperatura principal",
                        "Maior temperatura relevante detectada.",
                        value,
                        &provenance,
                        None,
                        if limits.is_empty() { None } else { Some(limits) },
                        self.describe_alerts(|alert| alert.id == "temperature_high"),
                        Some(summary.label.clone()),
                    ),
                });
            }
            let total = sensors.readings.len();
            let value = format!("{total}");
            items.push(DashboardItem {
                card: DashboardCard::Sensors,
                label: "Sensores".to_string(),
                value: value.clone(),
                style: Style::default(),
                explain: self.build_explain_meta(
                    "Total de sensores",
                    "Quantidade total de sensores detectados.",
                    value,
                    &provenance,
                    None,
                    None,
                    Vec::new(),
                    None,
                ),
            });
            let fan_count = sensors
                .readings
                .iter()
                .filter(|r| r.kind == SensorKind::Fan)
                .count();
            if fan_count > 0 {
                let value = format!("{fan_count}");
                items.push(DashboardItem {
                    card: DashboardCard::Sensors,
                    label: "Fans".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Fans",
                        "Quantidade de sensores de ventoinha.",
                        value,
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
            }
        }

        if let Some(power) = self.system_snapshot.power.value.as_ref() {
            let provenance = self.system_snapshot.power.provenance.clone();
            let state = format_power_state(&power.summary);
            items.push(DashboardItem {
                card: DashboardCard::Power,
                label: "Estado".to_string(),
                value: state.clone(),
                style: Style::default(),
                explain: self.build_explain_meta(
                    "Estado de energia",
                    "Combina AC/bateria e status de carga.",
                    state,
                    &provenance,
                    None,
                    None,
                    Vec::new(),
                    None,
                ),
            });
            if let Some(percent) = power.summary.battery_percent {
                let value = format!("{percent:.0}%");
                items.push(DashboardItem {
                    card: DashboardCard::Power,
                    label: "Capacidade".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Capacidade da bateria",
                        "Percentual de carga atual da bateria.",
                        value,
                        &provenance,
                        Some("0-100%".to_string()),
                        None,
                        Vec::new(),
                        None,
                    ),
                });
            }
            if let Some(battery) = power.batteries.first() {
                if let Some(health) = battery.health_percent {
                    let value = format!("{health:.0}%");
                    items.push(DashboardItem {
                        card: DashboardCard::Power,
                        label: "Saude".to_string(),
                        value: value.clone(),
                        style: Style::default(),
                        explain: self.build_explain_meta(
                            "Saude da bateria",
                            "Relacao entre capacidade full e design.",
                            value,
                            &provenance,
                            Some("80-100%".to_string()),
                            None,
                            Vec::new(),
                            None,
                        ),
                    });
                }
                if let Some(cycles) = battery.cycle_count {
                    let value = format!("{cycles}");
                    items.push(DashboardItem {
                        card: DashboardCard::Power,
                        label: "Ciclos".to_string(),
                        value: value.clone(),
                        style: Style::default(),
                        explain: self.build_explain_meta(
                            "Ciclos de carga",
                            "Numero de ciclos registrados pela bateria.",
                            value,
                            &provenance,
                            None,
                            None,
                            Vec::new(),
                            None,
                        ),
                    });
                }
            }
            if let Some(power_w) = power.summary.power_now_w {
                let value = format!("{power_w:.2} W");
                items.push(DashboardItem {
                    card: DashboardCard::Power,
                    label: "Power now".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Consumo atual",
                        "Potencia instantanea reportada pela bateria.",
                        value,
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
            }
        }

        if let Some(gpu) = self.system_snapshot.gpu.value.as_ref() {
            let provenance = self.system_snapshot.gpu.provenance.clone();
            if !gpu.gpus.is_empty() {
                let value = gpu.gpus.len().to_string();
                items.push(DashboardItem {
                    card: DashboardCard::Gpu,
                    label: "GPUs".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "GPUs detectadas",
                        "Quantidade de GPUs detectadas via DRM/PCI.",
                        value,
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        Some("drm".to_string()),
                    ),
                });
            }
            if let Some(primary_id) = &gpu.primary {
                if let Some(primary) = gpu.gpus.iter().find(|entry| &entry.id == primary_id) {
                    let value = primary
                        .name
                        .clone()
                        .unwrap_or_else(|| primary.id.clone());
                    items.push(DashboardItem {
                        card: DashboardCard::Gpu,
                        label: "Primaria".to_string(),
                        value: value.clone(),
                        style: Style::default(),
                        explain: self.build_explain_meta(
                            "GPU primaria",
                            "GPU marcada como boot_vga ou primeira detectada.",
                            value,
                            &provenance,
                            None,
                            None,
                            Vec::new(),
                            primary.driver.clone(),
                        ),
                    });
                }
            }
            if let Some(accel) = gpu.acceleration_active {
                let value = if accel { "ativa" } else { "inativa" }.to_string();
                items.push(DashboardItem {
                    card: DashboardCard::Gpu,
                    label: "Aceleracao".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Aceleracao",
                        "Heuristica baseada em render nodes DRM.",
                        value,
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
            }
        }

        if let Some(displays) = self.system_snapshot.displays.value.as_ref() {
            let provenance = self.system_snapshot.displays.provenance.clone();
            let connected = displays
                .connectors
                .iter()
                .filter(|c| c.status == ConnectorStatus::Connected)
                .collect::<Vec<_>>();
            let value = connected.len().to_string();
            items.push(DashboardItem {
                card: DashboardCard::Displays,
                label: "Conectados".to_string(),
                value: value.clone(),
                style: Style::default(),
                explain: self.build_explain_meta(
                    "Monitores conectados",
                    "Total de conectores com status conectado.",
                    value,
                    &provenance,
                    None,
                    None,
                    Vec::new(),
                    Some("drm".to_string()),
                ),
            });
            if let Some(primary) = connected
                .iter()
                .find(|entry| entry.is_primary == Some(true))
                .or_else(|| connected.first())
            {
                let label = primary
                    .edid_name
                    .clone()
                    .unwrap_or_else(|| primary.name.clone());
                items.push(DashboardItem {
                    card: DashboardCard::Displays,
                    label: "Primario".to_string(),
                    value: label.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Display principal",
                        "Primeiro display conectado no GPU primario.",
                        label,
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
                if let Some(mode) = primary.current_mode.as_ref() {
                    let value = format_display_mode(mode);
                    items.push(DashboardItem {
                        card: DashboardCard::Displays,
                        label: "Resolucao".to_string(),
                        value: value.clone(),
                        style: Style::default(),
                        explain: self.build_explain_meta(
                            "Modo atual",
                            "Resolucao e refresh atuais (quando disponivel).",
                            value,
                            &provenance,
                            None,
                            None,
                            Vec::new(),
                            None,
                        ),
                    });
                }
            }
        }

        if let Some(audio) = self.system_snapshot.audio_output.value.as_ref() {
            let provenance = self.system_snapshot.audio_output.provenance.clone();
            if let Some(backend) = audio.backend.as_ref() {
                items.push(DashboardItem {
                    card: DashboardCard::AudioOutput,
                    label: "Backend".to_string(),
                    value: backend.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Backend audio",
                        "Stack detectado para audio de saida.",
                        backend.clone(),
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
            }
            let value = audio.outputs.len().to_string();
            items.push(DashboardItem {
                card: DashboardCard::AudioOutput,
                label: "Outputs".to_string(),
                value: value.clone(),
                style: Style::default(),
                explain: self.build_explain_meta(
                    "Dispositivos de saida",
                    "Total de dispositivos ALSA com playback.",
                    value,
                    &provenance,
                    None,
                    None,
                    Vec::new(),
                    Some("alsa".to_string()),
                ),
            });
            if let Some(default_id) = audio.default_output.as_ref() {
                let value = audio_device_label_from(&audio.outputs, default_id);
                items.push(DashboardItem {
                    card: DashboardCard::AudioOutput,
                    label: "Default".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Saida padrao",
                        "Dispositivo de saida padrao (heuristica).",
                        value,
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
            }
        }

        if let Some(audio) = self.system_snapshot.audio_input.value.as_ref() {
            let provenance = self.system_snapshot.audio_input.provenance.clone();
            if let Some(backend) = audio.backend.as_ref() {
                items.push(DashboardItem {
                    card: DashboardCard::AudioInput,
                    label: "Backend".to_string(),
                    value: backend.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Backend audio",
                        "Stack detectado para audio de entrada.",
                        backend.clone(),
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
            }
            let value = audio.inputs.len().to_string();
            items.push(DashboardItem {
                card: DashboardCard::AudioInput,
                label: "Inputs".to_string(),
                value: value.clone(),
                style: Style::default(),
                explain: self.build_explain_meta(
                    "Dispositivos de entrada",
                    "Total de dispositivos ALSA com capture.",
                    value,
                    &provenance,
                    None,
                    None,
                    Vec::new(),
                    Some("alsa".to_string()),
                ),
            });
            if let Some(default_id) = audio.default_input.as_ref() {
                let value = audio_device_label_from(&audio.inputs, default_id);
                items.push(DashboardItem {
                    card: DashboardCard::AudioInput,
                    label: "Default".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Entrada padrao",
                        "Dispositivo de entrada padrao (heuristica).",
                        value,
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
            }
        }

        if let Some(bluetooth) = self.system_snapshot.bluetooth.value.as_ref() {
            let provenance = self.system_snapshot.bluetooth.provenance.clone();
            let adapters = bluetooth.controllers.len();
            items.push(DashboardItem {
                card: DashboardCard::Bluetooth,
                label: "Adaptadores".to_string(),
                value: adapters.to_string(),
                style: Style::default(),
                explain: self.build_explain_meta(
                    "Adaptadores Bluetooth",
                    "Quantidade de controladores HCI detectados.",
                    adapters.to_string(),
                    &provenance,
                    None,
                    None,
                    Vec::new(),
                    Some("sysfs".to_string()),
                ),
            });
            if adapters > 0 {
                let blocked = bluetooth
                    .controllers
                    .iter()
                    .any(|ctrl| ctrl.blocked == Some(true));
                let value = if blocked { "sim" } else { "nao" }.to_string();
                items.push(DashboardItem {
                    card: DashboardCard::Bluetooth,
                    label: "Bloqueado".to_string(),
                    value: value.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "RFKill",
                        "Estado de bloqueio via rfkill.",
                        value,
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        Some("rfkill".to_string()),
                    ),
                });
            }
            let connected = bluetooth
                .devices
                .iter()
                .filter(|dev| dev.connected == Some(true))
                .count();
            if connected > 0 {
                items.push(DashboardItem {
                    card: DashboardCard::Bluetooth,
                    label: "Conectados".to_string(),
                    value: connected.to_string(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Dispositivos conectados",
                        "Quantidade de dispositivos Bluetooth conectados.",
                        connected.to_string(),
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
            }
        }

        if let Some(usb) = self.system_snapshot.usb.value.as_ref() {
            let provenance = self.system_snapshot.usb.provenance.clone();
            let value = usb.devices.len().to_string();
            items.push(DashboardItem {
                card: DashboardCard::Usb,
                label: "Dispositivos".to_string(),
                value: value.clone(),
                style: Style::default(),
                explain: self.build_explain_meta(
                    "USB devices",
                    "Quantidade de dispositivos USB detectados.",
                    value,
                    &provenance,
                    None,
                    None,
                    Vec::new(),
                    Some("sysfs".to_string()),
                ),
            });
            if let Some(device) = usb.devices.first() {
                if let Some(product) = device.product.as_ref() {
                    items.push(DashboardItem {
                        card: DashboardCard::Usb,
                        label: "Exemplo".to_string(),
                        value: product.clone(),
                        style: Style::default(),
                        explain: self.build_explain_meta(
                            "USB device",
                            "Primeiro dispositivo detectado.",
                            product.clone(),
                            &provenance,
                            None,
                            None,
                            Vec::new(),
                            None,
                        ),
                    });
                }
            }
        }

        if let Some(serial) = self.system_snapshot.serial_ports.value.as_ref() {
            let provenance = self.system_snapshot.serial_ports.provenance.clone();
            let value = serial.ports.len().to_string();
            items.push(DashboardItem {
                card: DashboardCard::Serial,
                label: "Portas".to_string(),
                value: value.clone(),
                style: Style::default(),
                explain: self.build_explain_meta(
                    "Portas seriais",
                    "Quantidade de portas tty* detectadas.",
                    value,
                    &provenance,
                    None,
                    None,
                    Vec::new(),
                    None,
                ),
            });
            if let Some(port) = serial.ports.first() {
                items.push(DashboardItem {
                    card: DashboardCard::Serial,
                    label: "Exemplo".to_string(),
                    value: port.name.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Porta serial",
                        "Primeira porta detectada.",
                        port.name.clone(),
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
            }
        }

        if let Some(cameras) = self.system_snapshot.cameras.value.as_ref() {
            let provenance = self.system_snapshot.cameras.provenance.clone();
            let value = cameras.cameras.len().to_string();
            items.push(DashboardItem {
                card: DashboardCard::Cameras,
                label: "Cameras".to_string(),
                value: value.clone(),
                style: Style::default(),
                explain: self.build_explain_meta(
                    "Cameras",
                    "Quantidade de dispositivos /dev/video detectados.",
                    value,
                    &provenance,
                    None,
                    None,
                    Vec::new(),
                    Some("v4l2".to_string()),
                ),
            });
            if let Some(cam) = cameras.cameras.first() {
                items.push(DashboardItem {
                    card: DashboardCard::Cameras,
                    label: "Exemplo".to_string(),
                    value: cam.name.clone(),
                    style: Style::default(),
                    explain: self.build_explain_meta(
                        "Camera",
                        "Primeiro dispositivo de camera detectado.",
                        cam.name.clone(),
                        &provenance,
                        None,
                        None,
                        Vec::new(),
                        None,
                    ),
                });
            }
        }

        items
    }

    fn dashboard_items_for_card(&self, card: DashboardCard) -> Vec<DashboardItem> {
        self.dashboard_items()
            .into_iter()
            .filter(|item| item.card == card)
            .collect()
    }

    fn software_items(&self) -> Vec<SoftwareItem> {
        let mut items = Vec::new();
        let Some(software) = self.system_snapshot.software.value.as_ref() else {
            return items;
        };
        let provenance = self.system_snapshot.software.provenance.clone();

        let (kernel_value, kernel_style) =
            optional_value(software.kernel.kernel_version.as_ref().map(|s| s.to_string()));
        items.push(SoftwareItem {
            card: SoftwareCard::KernelDrivers,
            label: "Kernel".to_string(),
            value: kernel_value.clone(),
            style: kernel_style,
            explain: self.build_explain_meta(
                "Kernel",
                "Versao do kernel em execucao.",
                kernel_value,
                &provenance,
                None,
                None,
                Vec::new(),
                Some("sysinfo".to_string()),
            ),
        });

        let boot_summary = software
            .kernel
            .boot_params
            .as_ref()
            .map(|params| summarize_boot_params(params));
        let (boot_value, boot_style) = optional_value(boot_summary);
        items.push(SoftwareItem {
            card: SoftwareCard::KernelDrivers,
            label: "Boot params".to_string(),
            value: boot_value.clone(),
            style: boot_style,
            explain: self.build_explain_meta(
                "Boot params",
                "Parametros de boot relevantes.",
                boot_value,
                &provenance,
                None,
                None,
                Vec::new(),
                Some("/proc/cmdline".to_string()),
            ),
        });

        let (micro_value, micro_style) =
            optional_value(software.kernel.microcode.as_ref().map(|s| s.to_string()));
        items.push(SoftwareItem {
            card: SoftwareCard::KernelDrivers,
            label: "Microcode".to_string(),
            value: micro_value.clone(),
            style: micro_style,
            explain: self.build_explain_meta(
                "Microcode",
                "Versao de microcode carregada.",
                micro_value,
                &provenance,
                None,
                None,
                Vec::new(),
                Some("sysfs".to_string()),
            ),
        });

        let modules_value = software
            .kernel
            .modules_total
            .map(|total| total.to_string());
        let (modules_value, modules_style) = optional_value(modules_value);
        items.push(SoftwareItem {
            card: SoftwareCard::KernelDrivers,
            label: "Modulos".to_string(),
            value: modules_value.clone(),
            style: modules_style,
            explain: self.build_explain_meta(
                "Modulos",
                "Quantidade de modulos carregados.",
                modules_value,
                &provenance,
                None,
                None,
                Vec::new(),
                Some("/proc/modules".to_string()),
            ),
        });

        let (gpu_summary, gpu_style) = driver_summary(&software.kernel.gpu);
        items.push(SoftwareItem {
            card: SoftwareCard::KernelDrivers,
            label: "GPU drivers".to_string(),
            value: gpu_summary.clone(),
            style: gpu_style,
            explain: self.build_explain_meta(
                "Drivers GPU",
                "Drivers detectados para GPUs.",
                gpu_summary,
                &provenance,
                None,
                None,
                Vec::new(),
                Some("sysfs:drm".to_string()),
            ),
        });

        let (net_summary, net_style) = driver_summary(&software.kernel.network);
        items.push(SoftwareItem {
            card: SoftwareCard::KernelDrivers,
            label: "Rede drivers".to_string(),
            value: net_summary.clone(),
            style: net_style,
            explain: self.build_explain_meta(
                "Drivers rede",
                "Drivers detectados para interfaces de rede.",
                net_summary,
                &provenance,
                None,
                None,
                Vec::new(),
                Some("sysfs:net".to_string()),
            ),
        });

        let (storage_summary, storage_style) = driver_summary(&software.kernel.storage);
        items.push(SoftwareItem {
            card: SoftwareCard::KernelDrivers,
            label: "Storage drivers".to_string(),
            value: storage_summary.clone(),
            style: storage_style,
            explain: self.build_explain_meta(
                "Drivers storage",
                "Drivers detectados para dispositivos de storage.",
                storage_summary,
                &provenance,
                None,
                None,
                Vec::new(),
                Some("sysfs:block".to_string()),
            ),
        });

        if let Some(kernel_change) =
            kernel_changed_since_snapshot(software, self.latest_snapshot.as_ref())
        {
            let kernel_value = kernel_change.0.clone();
            items.push(SoftwareItem {
                card: SoftwareCard::KernelDrivers,
                label: "Mudanca kernel".to_string(),
                value: kernel_change.0,
                style: kernel_change.1,
                explain: self.build_explain_meta(
                    "Mudanca kernel",
                    "Indica mudanca desde o ultimo snapshot.",
                    kernel_value,
                    &provenance,
                    None,
                    None,
                    Vec::new(),
                    None,
                ),
            });
        }

        if let Some(driver_change) =
            driver_changes_since_snapshot(software, self.latest_snapshot.as_ref())
        {
            let driver_value = driver_change.0.clone();
            items.push(SoftwareItem {
                card: SoftwareCard::KernelDrivers,
                label: "Mudanca drivers".to_string(),
                value: driver_change.0,
                style: driver_change.1,
                explain: self.build_explain_meta(
                    "Mudanca drivers",
                    "Mudancas detectadas nos drivers desde o snapshot.",
                    driver_value,
                    &provenance,
                    None,
                    None,
                    Vec::new(),
                    None,
                ),
            });
        }

        if !software.services.is_empty() {
            let failures = software
                .services
                .iter()
                .filter(|service| service.active_state.as_deref() == Some("failed"))
                .count();
            let value = format!(
                "{} ativos | {} falha",
                software.services.len().saturating_sub(failures),
                failures
            );
            let style = if failures > 0 {
                Style::default().fg(Color::Red)
            } else {
                Style::default().fg(Color::Green)
            };
            items.push(SoftwareItem {
                card: SoftwareCard::Services,
                label: "Resumo".to_string(),
                value: value.clone(),
                style,
                explain: self.build_explain_meta(
                    "Servicos criticos",
                    "Resumo dos servicos monitorados.",
                    value,
                    &provenance,
                    None,
                    None,
                    Vec::new(),
                    Some("systemctl".to_string()),
                ),
            });
        }

        for service in &software.services {
            let state = service
                .active_state
                .clone()
                .unwrap_or_else(|| "n/a".to_string());
            let uptime = service
                .uptime_seconds
                .map(format_duration)
                .unwrap_or_else(|| "n/a".to_string());
            let value = format!("{state} | {uptime}");
            let style = match state.as_str() {
                "failed" => Style::default().fg(Color::Red),
                "inactive" | "deactivating" => Style::default().fg(Color::Yellow),
                "active" => Style::default().fg(Color::Green),
                "not-found" => Style::default().fg(Color::Yellow),
                _ => Style::default(),
            };
            items.push(SoftwareItem {
                card: SoftwareCard::Services,
                label: service.display_name.clone(),
                value: value.clone(),
                style,
                explain: self.build_explain_meta(
                    "Servico",
                    "Estado e uptime do servico critico.",
                    value,
                    &provenance,
                    None,
                    None,
                    Vec::new(),
                    Some(service.name.clone()),
                ),
            });
        }

        let (pkg_total, pkg_style) = optional_value(
            software
                .packages
                .total_installed
                .map(|total| total.to_string()),
        );
        items.push(SoftwareItem {
            card: SoftwareCard::Packages,
            label: "Pacotes".to_string(),
            value: pkg_total.clone(),
            style: pkg_style,
            explain: self.build_explain_meta(
                "Pacotes instalados",
                "Total de pacotes instalados.",
                pkg_total,
                &provenance,
                None,
                None,
                Vec::new(),
                software.packages.backend.clone(),
            ),
        });

        let pending = software
            .packages
            .pending_updates
            .map(|count| count.to_string());
        let (pending_value, pending_style) = if pending.as_deref() == Some("0") {
            (pending.unwrap(), Style::default().fg(Color::Green))
        } else {
            optional_value(pending)
        };
        items.push(SoftwareItem {
            card: SoftwareCard::Packages,
            label: "Updates".to_string(),
            value: pending_value.clone(),
            style: pending_style,
            explain: self.build_explain_meta(
                "Atualizacoes pendentes",
                "Quantidade de updates detectados.",
                pending_value,
                &provenance,
                None,
                None,
                Vec::new(),
                software.packages.backend.clone(),
            ),
        });

        if let Some(diff) = &self.latest_snapshot_diff {
            let delta_value = format!(
                "+{} / -{} / {} mud",
                diff.added_packages.len(),
                diff.removed_packages.len(),
                diff.package_changes.len()
            );
            let style = if diff.added_packages.is_empty()
                && diff.removed_packages.is_empty()
                && diff.package_changes.is_empty()
            {
                Style::default().fg(Color::Green)
            } else {
                Style::default().fg(Color::Yellow)
            };
            items.push(SoftwareItem {
                card: SoftwareCard::Packages,
                label: "Delta snapshot".to_string(),
                value: delta_value.clone(),
                style,
                explain: self.build_explain_meta(
                    "Delta pacote",
                    "Mudancas entre snapshots recentes.",
                    delta_value,
                    &provenance,
                    None,
                    None,
                    Vec::new(),
                    None,
                ),
            });
        }

        let flatpak_value = sandbox_summary(&software.sandboxes.flatpak);
        items.push(SoftwareItem {
            card: SoftwareCard::Sandboxes,
            label: "Flatpak".to_string(),
            value: flatpak_value.clone(),
            style: Style::default(),
            explain: self.build_explain_meta(
                "Flatpak",
                "Resumo do ambiente Flatpak.",
                flatpak_value,
                &provenance,
                None,
                None,
                Vec::new(),
                Some("flatpak".to_string()),
            ),
        });

        let snap_value = sandbox_summary(&software.sandboxes.snap);
        items.push(SoftwareItem {
            card: SoftwareCard::Sandboxes,
            label: "Snap".to_string(),
            value: snap_value.clone(),
            style: Style::default(),
            explain: self.build_explain_meta(
                "Snap",
                "Resumo do ambiente Snap.",
                snap_value,
                &provenance,
                None,
                None,
                Vec::new(),
                Some("snap".to_string()),
            ),
        });

        let container_value = sandbox_summary(&software.sandboxes.containers);
        items.push(SoftwareItem {
            card: SoftwareCard::Sandboxes,
            label: "Containers".to_string(),
            value: container_value.clone(),
            style: Style::default(),
            explain: self.build_explain_meta(
                "Containers",
                "Resumo de containers leves.",
                container_value,
                &provenance,
                None,
                None,
                Vec::new(),
                Some("container".to_string()),
            ),
        });

        let (host_value, host_style) =
            optional_value(software.config.hostname.as_ref().map(|s| s.to_string()));
        items.push(SoftwareItem {
            card: SoftwareCard::Config,
            label: "Hostname".to_string(),
            value: host_value.clone(),
            style: host_style,
            explain: self.build_explain_meta(
                "Hostname",
                "Identificador do host.",
                host_value,
                &provenance,
                None,
                None,
                Vec::new(),
                None,
            ),
        });

        let (tz_value, tz_style) =
            optional_value(software.config.timezone.as_ref().map(|s| s.to_string()));
        items.push(SoftwareItem {
            card: SoftwareCard::Config,
            label: "Timezone".to_string(),
            value: tz_value.clone(),
            style: tz_style,
            explain: self.build_explain_meta(
                "Timezone",
                "Fuso horario configurado.",
                tz_value,
                &provenance,
                None,
                None,
                Vec::new(),
                Some("timedatectl".to_string()),
            ),
        });

        let (locale_value, locale_style) =
            optional_value(software.config.locale.as_ref().map(|s| s.to_string()));
        items.push(SoftwareItem {
            card: SoftwareCard::Config,
            label: "Locale".to_string(),
            value: locale_value.clone(),
            style: locale_style,
            explain: self.build_explain_meta(
                "Locale",
                "Locale configurado.",
                locale_value,
                &provenance,
                None,
                None,
                Vec::new(),
                Some("locale".to_string()),
            ),
        });

        let (display_value, display_style) =
            optional_value(software.config.display_backend.as_ref().map(|s| s.to_string()));
        items.push(SoftwareItem {
            card: SoftwareCard::Config,
            label: "Backend grafico".to_string(),
            value: display_value.clone(),
            style: display_style,
            explain: self.build_explain_meta(
                "Backend grafico",
                "Tipo de sessao grafica (Xorg/Wayland).",
                display_value,
                &provenance,
                None,
                None,
                Vec::new(),
                None,
            ),
        });

        let cgroup_value = software.config.cgroup_v2.map(|value| {
            if value {
                "v2".to_string()
            } else {
                "v1".to_string()
            }
        });
        let (cgroup_value, cgroup_style) = optional_value(cgroup_value);
        items.push(SoftwareItem {
            card: SoftwareCard::Config,
            label: "Cgroup".to_string(),
            value: cgroup_value.clone(),
            style: cgroup_style,
            explain: self.build_explain_meta(
                "Cgroup",
                "Versao do cgroup ativa.",
                cgroup_value,
                &provenance,
                None,
                None,
                Vec::new(),
                Some("/sys/fs/cgroup".to_string()),
            ),
        });

        if let Some(config_change) =
            config_changes_since_snapshot(software, self.latest_snapshot.as_ref())
        {
            let config_value = config_change.0.clone();
            items.push(SoftwareItem {
                card: SoftwareCard::Config,
                label: "Mudanca config".to_string(),
                value: config_change.0,
                style: config_change.1,
                explain: self.build_explain_meta(
                    "Mudanca config",
                    "Alteracoes detectadas desde o snapshot.",
                    config_value,
                    &provenance,
                    None,
                    None,
                    Vec::new(),
                    None,
                ),
            });
        }

        items
    }

    fn software_items_for_card(&self, card: SoftwareCard) -> Vec<SoftwareItem> {
        self.software_items()
            .into_iter()
            .filter(|item| item.card == card)
            .collect()
    }

    fn card_lines(
        &self,
        card: DashboardCard,
        items: &[DashboardItem],
        selected: Option<usize>,
    ) -> Vec<Line<'static>> {
        let mut lines = Vec::new();
        lines.push(self.card_health_line(card));
        if let Some(trend) = self.card_trend_line(card) {
            lines.push(trend);
        }

        let card_items = items
            .iter()
            .filter(|item| item.card == card)
            .collect::<Vec<_>>();
        if card_items.is_empty() {
            if let Some(line) = self.availability_for_card(card) {
                lines.push(line);
            }
        } else {
            for (idx, item) in card_items.iter().enumerate() {
                let mut style = item.style;
                if selected == Some(idx) {
                    style = style.add_modifier(Modifier::BOLD).bg(Color::DarkGray);
                }
                lines.push(Line::styled(
                    format!("{}: {}", item.label, item.value),
                    style,
                ));
            }
        }

        if card == DashboardCard::Disks {
            lines.extend(self.disk_top_consumers_lines());
        }

        let restricted = self.restricted_fields_for_card(card);
        if restricted > 0 {
            lines.push(Line::styled(
                format!("Campos restritos: {restricted}"),
                Style::default().fg(Color::DarkGray),
            ));
        }
        lines
    }

    fn disk_top_consumers_lines(&self) -> Vec<Line<'static>> {
        let mut lines = Vec::new();
        lines.push(Line::from("Top consumers (quick):"));
        let Some(summary) = self.system_snapshot.storage_consumers.value.as_ref() else {
            lines.push(Line::styled(
                "Dados indisponiveis".to_string(),
                Style::default().fg(Color::DarkGray),
            ));
            return lines;
        };

        let journal = &summary.logs_journal;
        let journal_value = if journal.present {
            if journal.availability == ConsumerAvailability::Restricted && journal.total_bytes.is_none() {
                "presente (restrito)".to_string()
            } else {
                let total = format_optional_bytes(journal.total_bytes);
                let persist = format_optional_bytes(journal.persistent_bytes);
                let vol = format_optional_bytes(journal.volatile_bytes);
                if journal.persistent_bytes.is_some() || journal.volatile_bytes.is_some() {
                    format!("{total} (persist {persist} / volatile {vol})")
                } else {
                    total
                }
            }
        } else {
            "n/a".to_string()
        };
        let journal_pending = if journal.pending {
            " (calculando...)"
        } else {
            ""
        };
        let (journal_status, journal_style) =
            consumer_status(journal.total_bytes, journal.availability);
        lines.push(Line::styled(
            format!(
                "Logs (journal): {journal_value} [{journal_status}]{journal_pending}"
            ),
            journal_style,
        ));

        let var_log = &summary.logs_var;
        let var_log_value =
            format_consumer_value(var_log.total_bytes, var_log.availability, var_log.pending);
        let (var_status, var_style) = consumer_status(var_log.total_bytes, var_log.availability);
        lines.push(Line::styled(
            format!("Logs (/var/log): {var_log_value} [{var_status}]"),
            var_style,
        ));

        let containers = &summary.containers;
        let mut runtime_labels = Vec::new();
        let mut total_bytes = None;
        for runtime in &containers.runtimes_detected {
            if let Some(bytes) = runtime.bytes {
                total_bytes = Some(total_bytes.unwrap_or(0u64).saturating_add(bytes));
            }
            let value = format_consumer_value(
                runtime.bytes,
                runtime.availability,
                runtime.pending,
            );
            runtime_labels.push(format!("{} {value}", runtime.runtime_name));
        }
        let containers_value = if runtime_labels.is_empty() {
            "n/a".to_string()
        } else {
            runtime_labels.join(", ")
        };
        let (container_status, container_style) =
            consumer_status(total_bytes, containers.availability);
        lines.push(Line::styled(
            format!("Containers: {containers_value} [{container_status}]"),
            container_style,
        ));

        lines
    }

    fn software_card_lines(
        &self,
        card: SoftwareCard,
        items: &[SoftwareItem],
        selected: Option<usize>,
    ) -> Vec<Line<'static>> {
        let mut lines = Vec::new();
        lines.push(self.software_card_health_line(card));

        let card_items = items
            .iter()
            .filter(|item| item.card == card)
            .collect::<Vec<_>>();
        if card_items.is_empty() {
            if let Some(line) = self.software_availability_line() {
                lines.push(line);
            }
        } else {
            for (idx, item) in card_items.iter().enumerate() {
                let mut style = item.style;
                if selected == Some(idx) {
                    style = style.add_modifier(Modifier::BOLD).bg(Color::DarkGray);
                }
                lines.push(Line::styled(
                    format!("{}: {}", item.label, item.value),
                    style,
                ));
            }
        }
        let restricted = restricted_fields_count(&self.system_snapshot.software);
        if restricted > 0 {
            lines.push(Line::styled(
                format!("Campos restritos: {restricted}"),
                Style::default().fg(Color::DarkGray),
            ));
        }
        lines
    }

    fn build_explain_meta(
        &self,
        title: &str,
        description: &str,
        value: String,
        provenance: &Provenance,
        typical: Option<String>,
        limits: Option<String>,
        diagnostics: Vec<String>,
        source_hint: Option<String>,
    ) -> ExplainMeta {
        ExplainMeta {
            title: title.to_string(),
            description: description.to_string(),
            provenance: provenance.clone(),
            value,
            typical,
            limits,
            diagnostics,
            source_hint,
        }
    }

    fn describe_alerts<F>(&self, matcher: F) -> Vec<String>
    where
        F: Fn(&Alert) -> bool,
    {
        self.alerts
            .iter()
            .filter(|alert| matcher(alert))
            .map(|alert| format!("{} ({})", alert.title, severity_label(&alert.severity)))
            .collect()
    }

    fn card_health_line(&self, card: DashboardCard) -> Line<'static> {
        let severity = self.card_severity(card);
        let (label, style) = match severity {
            Some(Severity::Critical) => ("Saude: critical", Style::default().fg(Color::Red)),
            Some(Severity::Warning) => ("Saude: warning", Style::default().fg(Color::Yellow)),
            Some(Severity::Info) => ("Saude: info", Style::default().fg(Color::Cyan)),
            None => ("Saude: ok", Style::default().fg(Color::Green)),
        };
        Line::styled(label, style)
    }

    fn software_card_health_line(&self, card: SoftwareCard) -> Line<'static> {
        let severity = self.software_card_severity(card);
        let (label, style) = match severity {
            Some(Severity::Critical) => ("Saude: critical", Style::default().fg(Color::Red)),
            Some(Severity::Warning) => ("Saude: warning", Style::default().fg(Color::Yellow)),
            Some(Severity::Info) => ("Saude: info", Style::default().fg(Color::Cyan)),
            None => ("Saude: ok", Style::default().fg(Color::Green)),
        };
        Line::styled(label, style)
    }

    fn card_trend_line(&self, card: DashboardCard) -> Option<Line<'static>> {
        if card != DashboardCard::Cpu {
            return None;
        }
        let alert = self.alerts.iter().find(|alert| alert.id == "cpu_high")?;
        let sustained = alert
            .evidence
            .iter()
            .any(|evidence| evidence.trend.as_deref() == Some("sustained"));
        if sustained {
            Some(Line::from("Tendencia: sustentada"))
        } else {
            None
        }
    }

    fn card_severity(&self, card: DashboardCard) -> Option<Severity> {
        match card {
            DashboardCard::Cpu => self
                .alerts
                .iter()
                .filter(|alert| alert.id == "cpu_high")
                .map(|alert| alert.severity.clone())
                .max(),
            DashboardCard::Memory => self
                .alerts
                .iter()
                .filter(|alert| alert.id == "memory_pressure")
                .map(|alert| alert.severity.clone())
                .max(),
            DashboardCard::Disks => self
                .alerts
                .iter()
                .filter(|alert| alert.id.starts_with("disk_full:"))
                .map(|alert| alert.severity.clone())
                .max(),
            DashboardCard::Sensors => self
                .alerts
                .iter()
                .filter(|alert| alert.id == "temperature_high")
                .map(|alert| alert.severity.clone())
                .max(),
            DashboardCard::Network => self
                .alerts
                .iter()
                .filter(|alert| alert.id == "network_none")
                .map(|alert| alert.severity.clone())
                .max(),
            DashboardCard::Power
            | DashboardCard::Gpu
            | DashboardCard::Displays
            | DashboardCard::AudioOutput
            | DashboardCard::AudioInput
            | DashboardCard::Bluetooth
            | DashboardCard::Usb
            | DashboardCard::Serial
            | DashboardCard::Cameras => None,
        }
    }

    fn software_card_severity(&self, card: SoftwareCard) -> Option<Severity> {
        let category = match card {
            SoftwareCard::KernelDrivers => ProblemCategory::DriverKernel,
            SoftwareCard::Services => ProblemCategory::Service,
            SoftwareCard::Packages => ProblemCategory::SoftwareUpdate,
            SoftwareCard::Sandboxes => ProblemCategory::SoftwareUpdate,
            SoftwareCard::Config => ProblemCategory::Configuration,
        };
        self.analysis_problems
            .iter()
            .filter(|problem| problem.classification == category)
            .map(|problem| problem.severity.clone())
            .max()
    }

    fn restricted_fields_for_card(&self, card: DashboardCard) -> usize {
        match card {
            DashboardCard::Cpu => restricted_fields_count(&self.system_snapshot.cpu),
            DashboardCard::Memory => restricted_fields_count(&self.system_snapshot.memory),
            DashboardCard::Disks => {
                restricted_fields_count(&self.system_snapshot.disks)
                    + restricted_fields_count(&self.system_snapshot.storage_consumers)
            }
            DashboardCard::Network => restricted_fields_count(&self.system_snapshot.network),
            DashboardCard::Sensors => restricted_fields_count(&self.system_snapshot.sensors),
            DashboardCard::Power => restricted_fields_count(&self.system_snapshot.power),
            DashboardCard::Gpu => restricted_fields_count(&self.system_snapshot.gpu),
            DashboardCard::Displays => restricted_fields_count(&self.system_snapshot.displays),
            DashboardCard::AudioOutput => restricted_fields_count(&self.system_snapshot.audio_output),
            DashboardCard::AudioInput => restricted_fields_count(&self.system_snapshot.audio_input),
            DashboardCard::Bluetooth => restricted_fields_count(&self.system_snapshot.bluetooth),
            DashboardCard::Usb => restricted_fields_count(&self.system_snapshot.usb),
            DashboardCard::Serial => restricted_fields_count(&self.system_snapshot.serial_ports),
            DashboardCard::Cameras => restricted_fields_count(&self.system_snapshot.cameras),
        }
    }

    fn total_restricted_fields(&self) -> usize {
        restricted_fields_count(&self.system_snapshot.cpu)
            + restricted_fields_count(&self.system_snapshot.memory)
            + restricted_fields_count(&self.system_snapshot.disks)
            + restricted_fields_count(&self.system_snapshot.storage_consumers)
            + restricted_fields_count(&self.system_snapshot.network)
            + restricted_fields_count(&self.system_snapshot.sensors)
            + restricted_fields_count(&self.system_snapshot.power)
            + restricted_fields_count(&self.system_snapshot.gpu)
            + restricted_fields_count(&self.system_snapshot.displays)
            + restricted_fields_count(&self.system_snapshot.audio_output)
            + restricted_fields_count(&self.system_snapshot.audio_input)
            + restricted_fields_count(&self.system_snapshot.bluetooth)
            + restricted_fields_count(&self.system_snapshot.usb)
            + restricted_fields_count(&self.system_snapshot.serial_ports)
            + restricted_fields_count(&self.system_snapshot.cameras)
            + restricted_fields_count(&self.system_snapshot.software)
            + restricted_fields_count(&self.system_snapshot.logs)
    }

    fn availability_for_card(&self, card: DashboardCard) -> Option<Line<'static>> {
        match card {
            DashboardCard::Cpu => availability_line("CPU", &self.system_snapshot.cpu),
            DashboardCard::Memory => availability_line("Memoria", &self.system_snapshot.memory),
            DashboardCard::Disks => availability_line("Discos", &self.system_snapshot.disks),
            DashboardCard::Network => availability_line("Rede", &self.system_snapshot.network),
            DashboardCard::Sensors => availability_line("Sensores", &self.system_snapshot.sensors),
            DashboardCard::Power => availability_line("Energia", &self.system_snapshot.power),
            DashboardCard::Gpu => availability_line("GPU", &self.system_snapshot.gpu),
            DashboardCard::Displays => availability_line("Monitores", &self.system_snapshot.displays),
            DashboardCard::AudioOutput => {
                availability_line("Audio saida", &self.system_snapshot.audio_output)
            }
            DashboardCard::AudioInput => {
                availability_line("Microfones", &self.system_snapshot.audio_input)
            }
            DashboardCard::Bluetooth => availability_line("Bluetooth", &self.system_snapshot.bluetooth),
            DashboardCard::Usb => availability_line("USB", &self.system_snapshot.usb),
            DashboardCard::Serial => availability_line("Portas", &self.system_snapshot.serial_ports),
            DashboardCard::Cameras => availability_line("Cameras", &self.system_snapshot.cameras),
        }
    }

    fn software_availability_line(&self) -> Option<Line<'static>> {
        availability_line("Software", &self.system_snapshot.software)
    }

    fn render_alerts(&self, frame: &mut Frame, area: Rect) {
        let alerts = self.filtered_alerts();
        let items = alerts
            .iter()
            .map(|alert| {
                let title = format!("[{}] {}", severity_label(&alert.severity), alert.title);
                ListItem::new(title)
            })
            .collect::<Vec<_>>();
        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).title("Alertas"))
            .highlight_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
            .highlight_symbol(">> ");
        frame.render_stateful_widget(list, area, &mut list_state(alerts.len(), self.alert_index));
    }

    fn render_analysis(&mut self, frame: &mut Frame, area: Rect) {
        let problems = self.filtered_analysis_problems();
        let mut items = Vec::new();
        if problems.is_empty() {
            items.push(ListItem::new("nenhum problema detectado"));
            self.analysis_list_state.select(None);
        } else {
            for problem in &problems {
                let label = analysis_problem_label(problem);
                items.push(ListItem::new(label));
            }
            if self.analysis_index >= problems.len() {
                self.analysis_index = problems.len().saturating_sub(1);
            }
            self.analysis_list_state.select(Some(self.analysis_index));
        }

        let list_view_height = area.height.saturating_sub(2);
        ensure_list_state_visible(&mut self.analysis_list_state, problems.len(), list_view_height);

        let title = match self.triage_answers.as_ref() {
            Some(answers) => {
                let mut title =
                    format!("Problemas Detectados (triagem: {})", triage_summary(answers));
                if self.latest_snapshot.is_none() {
                    title.push_str(" | sugestao: crie snapshot (S)");
                }
                title
            }
            None => "Problemas Detectados".to_string(),
        };

        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).title(title))
            .highlight_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
            .highlight_symbol(">> ");
        frame.render_stateful_widget(list, area, &mut self.analysis_list_state);

        if problems.len() > area.height as usize {
            let mut scrollbar_state =
                ScrollbarState::new(problems.len()).position(self.analysis_list_state.offset());
            let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(Some("↑"))
                .end_symbol(Some("↓"));
            frame.render_stateful_widget(
                scrollbar,
                area.inner(&Margin {
                    vertical: 1,
                    horizontal: 0,
                }),
                &mut scrollbar_state,
            );
        }
    }

    fn render_investigation(&mut self, frame: &mut Frame, area: Rect) {
        let problems = self.filtered_analysis_problems();
        let Some(problem) = problems.get(self.analysis_index) else {
            self.render_investigation_empty(frame, area);
            return;
        };

        let tab_titles = vec!["Resumo", "Evidencias", "Logs", "Acoes"]
            .into_iter()
            .map(Line::from)
            .collect::<Vec<_>>();
        let selected = match self.investigation_tab {
            InvestigationTab::Summary => 0,
            InvestigationTab::Evidence => 1,
            InvestigationTab::Logs => 2,
            InvestigationTab::Actions => 3,
        };

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(0)].as_ref())
            .split(area);
        let tabs = Tabs::new(tab_titles)
            .select(selected)
            .block(Block::default().borders(Borders::ALL).title("Investigacao"))
            .highlight_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
        frame.render_widget(tabs, chunks[0]);

        let content_area = chunks[1];
        match self.investigation_tab {
            InvestigationTab::Summary => {
                let lines = build_investigation_summary(problem);
                self.render_investigation_text(frame, content_area, lines);
            }
            InvestigationTab::Evidence => {
                let lines = build_investigation_evidence(problem);
                self.render_investigation_text(frame, content_area, lines);
            }
            InvestigationTab::Logs => {
                self.detail_focus = DetailFocus::Logs;
                self.render_log_list(frame, content_area);
            }
            InvestigationTab::Actions => {
                let lines = build_investigation_actions(problem);
                self.render_investigation_text(frame, content_area, lines);
            }
        }
    }

    fn render_investigation_text(
        &mut self,
        frame: &mut Frame,
        area: Rect,
        lines: Vec<Line<'static>>,
    ) {
        let line_count = lines.len();
        let max_scroll = line_count.saturating_sub(area.height as usize);
        if self.investigation_scroll > max_scroll {
            self.investigation_scroll = max_scroll;
        }
        let paragraph = Paragraph::new(Text::from(lines))
            .block(Block::default().borders(Borders::ALL).title("Detalhe"))
            .wrap(Wrap { trim: false })
            .scroll((self.investigation_scroll as u16, 0));
        frame.render_widget(paragraph, area);

        if line_count > area.height as usize {
            let mut scrollbar_state =
                ScrollbarState::new(line_count).position(self.investigation_scroll);
            let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(Some("↑"))
                .end_symbol(Some("↓"));
            frame.render_stateful_widget(
                scrollbar,
                area.inner(&Margin {
                    vertical: 1,
                    horizontal: 0,
                }),
                &mut scrollbar_state,
            );
        }
    }

    fn render_investigation_empty(&mut self, frame: &mut Frame, area: Rect) {
        let tab_titles = vec!["Resumo", "Evidencias", "Logs", "Acoes"]
            .into_iter()
            .map(Line::from)
            .collect::<Vec<_>>();
        let selected = match self.investigation_tab {
            InvestigationTab::Summary => 0,
            InvestigationTab::Evidence => 1,
            InvestigationTab::Logs => 2,
            InvestigationTab::Actions => 3,
        };

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Min(0)].as_ref())
            .split(area);
        let tabs = Tabs::new(tab_titles)
            .select(selected)
            .block(Block::default().borders(Borders::ALL).title("Investigacao"))
            .highlight_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
        frame.render_widget(tabs, chunks[0]);

        let mut lines = Vec::new();
        match self.investigation_tab {
            InvestigationTab::Summary => {
                lines.push(Line::from("Nenhum problema detectado ainda."));
                if let Some(answers) = &self.triage_answers {
                    lines.push(Line::from(format!(
                        "Triagem: {}",
                        triage_summary(answers)
                    )));
                }
                lines.push(Line::from(
                    "Use triagem guiada para priorizar sintomas (t).",
                ));
                lines.push(Line::from(
                    "Crie um snapshot para comparar antes/depois (S).",
                ));
            }
            InvestigationTab::Evidence => {
                lines.push(Line::from("Sem evidencias disponiveis."));
                lines.push(Line::from(
                    "Evidencias aparecem quando problemas sao detectados.",
                ));
            }
            InvestigationTab::Logs => {
                lines.push(Line::from("Sem logs correlatos."));
                lines.push(Line::from(
                    "Logs aparecem apos detectar problemas ou alertas.",
                ));
            }
            InvestigationTab::Actions => {
                lines.push(Line::from("Acoes sugeridas:"));
                lines.push(Line::from("- t: iniciar triagem guiada"));
                lines.push(Line::from("- S: criar snapshot rapido"));
                lines.push(Line::from("- ?: ajuda de navegacao"));
            }
        }

        self.detail_focus = DetailFocus::Content;
        self.render_investigation_text(frame, chunks[1], lines);
    }

    fn render_alert_detail(&mut self, frame: &mut Frame, area: Rect) {
        let alerts = self.filtered_alerts();
        let alert = alerts.get(self.alert_index);
        let content = if let Some(alert) = alert {
            let mut lines = Vec::new();
            lines.push(Line::from(format!("{} ({:?})", alert.title, alert.severity)));
            lines.push(Line::from(alert.description.clone()));
            lines.push(Line::from("Evidencias:"));
            for evidence in &alert.evidence {
                let entry = if let Some(trend) = &evidence.trend {
                    format!("- {}: {} ({})", evidence.label, evidence.value, trend)
                } else {
                    format!("- {}: {}", evidence.label, evidence.value)
                };
                lines.push(Line::from(entry));
            }
            lines.push(Line::from("Recomendacoes:"));
            for rec in &alert.recommendations {
                lines.push(Line::from(format!("- {rec}")));
            }
            if !alert.logs.is_empty() {
                lines.push(Line::from("Logs:"));
                for entry in alert.logs.iter().flat_map(|bundle| &bundle.entries).take(10) {
                    lines.push(Line::from(format!("> {}", entry.message)));
                }
            }
            Text::from(lines)
        } else {
            Text::from("Sem alerta selecionado.")
        };

        let min_main = 6u16;
        let mut log_height = (area.height / 3).max(6);
        if area.height <= min_main + 3 {
            log_height = area.height / 2;
        }
        let log_height = log_height.min(area.height.saturating_sub(min_main));
        let main_height = area.height.saturating_sub(log_height);
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(main_height), Constraint::Length(log_height)].as_ref())
            .split(area);
        let main_area = chunks[0];
        let logs_area = chunks[1];

        let widget = Paragraph::new(content)
            .block(Block::default().borders(Borders::ALL).title("Detalhe"))
            .wrap(Wrap { trim: false });
        frame.render_widget(widget, main_area);
        self.render_log_list(frame, logs_area);
    }

    fn render_snapshots(&self, frame: &mut Frame, area: Rect) {
        let items = self
            .snapshots
            .iter()
            .map(|snapshot| {
                let title = format!("{} [{}]", snapshot.id, snapshot.created_at);
                ListItem::new(title)
            })
            .collect::<Vec<_>>();
        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).title("Snapshots"))
            .highlight_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
            .highlight_symbol(">> ");
        frame.render_stateful_widget(list, area, &mut list_state(self.snapshots.len(), self.snapshot_index));
    }

    fn render_snapshot_detail(&self, frame: &mut Frame, area: Rect) {
        let snapshot = self.snapshots.get(self.snapshot_index);
        let content = if let Some(snapshot) = snapshot {
            let mut lines = Vec::new();
            lines.push(Line::from(format!("Snapshot: {}", snapshot.id)));
            lines.push(Line::from(format!("Criado: {}", snapshot.created_at)));
            if let Some(reason) = snapshot.reason.as_ref() {
                lines.push(Line::from(format!("Motivo: {reason}")));
            }
            if !snapshot.tags.is_empty() {
                lines.push(Line::from(format!("Tags: {}", snapshot.tags.join(", "))));
            }
            lines.push(Line::from(format!("Privacidade: {:?}", snapshot.privacy_mode)));
            Text::from(lines)
        } else {
            Text::from("Sem snapshot selecionado.")
        };
        let widget = Paragraph::new(content)
            .block(Block::default().borders(Borders::ALL).title("Detalhe"))
            .wrap(Wrap { trim: false });
        frame.render_widget(widget, area);
    }

    fn render_snapshot_diff(&self, frame: &mut Frame, area: Rect) {
        let content = if let Some(diff) = &self.diff_view {
            let mut lines = Vec::new();
            if let Some((old, new)) = &diff.kernel_change {
                lines.push(Line::from(format!("Kernel: {old} -> {new}")));
            }
            if !diff.fs_changes.is_empty() {
                lines.push(Line::from("Filesystem:"));
                for change in &diff.fs_changes {
                    lines.push(Line::from(format!("- {change}")));
                }
            }
            if !diff.storage_changes.is_empty() {
                lines.push(Line::from("Storage consumers:"));
                for change in &diff.storage_changes {
                    lines.push(Line::from(format!("- {change}")));
                }
            }
            if !diff.added_packages.is_empty() {
                lines.push(Line::from("Pacotes adicionados:"));
                for pkg in diff.added_packages.iter().take(20) {
                    lines.push(Line::from(format!("- {} {}", pkg.name, pkg.version)));
                }
            }
            if !diff.removed_packages.is_empty() {
                lines.push(Line::from("Pacotes removidos:"));
                for pkg in diff.removed_packages.iter().take(20) {
                    lines.push(Line::from(format!("- {} {}", pkg.name, pkg.version)));
                }
            }
            if !diff.package_changes.is_empty() {
                lines.push(Line::from("Pacotes alterados:"));
                for change in diff.package_changes.iter().take(20) {
                    lines.push(Line::from(format!(
                        "- {} {} -> {} ({:?})",
                        change.name, change.from, change.to, change.direction
                    )));
                }
            }
            if !diff.driver_changes.is_empty() {
                lines.push(Line::from("Drivers:"));
                for change in diff.driver_changes.iter().take(20) {
                    lines.push(Line::from(format!("- {change}")));
                }
            }
            if !diff.config_changes.is_empty() {
                lines.push(Line::from("Configuracao:"));
                for change in diff.config_changes.iter().take(20) {
                    lines.push(Line::from(format!("- {change}")));
                }
            }
            Text::from(lines)
        } else {
            Text::from("Sem diff carregado.")
        };
        let widget = Paragraph::new(content)
            .block(Block::default().borders(Borders::ALL).title("Diff"))
            .wrap(Wrap { trim: false });
        frame.render_widget(widget, area);
    }

    fn render_log_viewer(&mut self, frame: &mut Frame, area: Rect) {
        let Some(viewer) = self.log_viewer.as_ref() else {
            let widget = Paragraph::new("Nenhum log carregado.")
                .block(Block::default().borders(Borders::ALL).title("Log"));
            frame.render_widget(widget, area);
            return;
        };

        let header = if viewer.truncated {
            format!("Log (truncado) - {}", viewer.title)
        } else {
            format!("Log - {}", viewer.title)
        };

        let mut footer = String::from("j/k ou setas para scroll | / buscar | t wrap | q voltar");
        if viewer.redacted {
            footer.push_str(" | redacao ativa");
        }

        let mut paragraph = Paragraph::new(Text::from(viewer.content.clone()))
            .block(Block::default().borders(Borders::ALL).title(header))
            .scroll((viewer.scroll as u16, 0));

        if viewer.wrap {
            paragraph = paragraph.wrap(Wrap { trim: false });
        }

        frame.render_widget(paragraph, area);

        let footer_area = Rect {
            x: area.x,
            y: area.y + area.height.saturating_sub(1),
            width: area.width,
            height: 1,
        };
        let footer_widget = Paragraph::new(footer);
        frame.render_widget(footer_widget, footer_area);

        self.log_viewer_height = area.height.saturating_sub(2) as usize;
    }

    fn render_status(&self, frame: &mut Frame, area: Rect) {
        let mode = if self.privilege.is_root {
            "Mode: root"
        } else {
            "Mode: unprivileged"
        };
        let restricted = self.total_restricted_fields();
        let mut spans = vec![
            Span::styled(mode, Style::default().fg(Color::Cyan)),
            Span::raw(" | "),
            Span::raw(format!(
                "Refresh: {}s",
                self.config.refresh_interval.as_secs()
            )),
            Span::raw(" | "),
            Span::raw(format!("Campos restritos: {restricted}")),
            Span::raw(" | "),
            Span::raw("Teclas: ? ajuda"),
        ];
        if let Some(message) = &self.command_message {
            spans.push(Span::raw(" | "));
            spans.push(Span::raw(format!("Msg: {message}")));
        }
        let search_query = match self.screen {
            Screen::DashboardDetail | Screen::SoftwareDetail | Screen::AlertDetail => {
                self.log_list_query.as_ref()
            }
            Screen::Investigation => {
                if self.investigation_tab == InvestigationTab::Logs {
                    self.log_list_query.as_ref()
                } else {
                    self.search_query.as_ref()
                }
            }
            Screen::LogViewer => self
                .log_viewer
                .as_ref()
                .and_then(|viewer| viewer.search_query.as_ref()),
            Screen::Alerts | Screen::Analysis => self.search_query.as_ref(),
            _ => self.search_query.as_ref(),
        };
        if let Some(query) = search_query {
            spans.push(Span::raw(format!(" | Search: {query}")));
        }
        let line = Line::from(spans);
        let widget = Paragraph::new(line).block(Block::default().borders(Borders::ALL));
        frame.render_widget(widget, area);
    }

    fn render_command(&self, frame: &mut Frame) {
        let area = centered_rect_fixed(70, 3, frame.size());
        let widget = Paragraph::new(format!(":{}", self.command_input))
            .block(Block::default().borders(Borders::ALL).title("Command"));
        frame.render_widget(Clear, area);
        frame.render_widget(widget, area);
    }

    fn render_search(&self, frame: &mut Frame) {
        let area = centered_rect_fixed(70, 3, frame.size());
        let widget = Paragraph::new(format!("/{}", self.search_input))
            .block(Block::default().borders(Borders::ALL).title("Search"));
        frame.render_widget(Clear, area);
        frame.render_widget(widget, area);
    }

    fn render_help(&self, frame: &mut Frame) {
        let area = centered_rect_percent(80, 60, frame.size());
        let content = Text::from(vec![
            Line::from("Navegacao"),
            Line::from("1-5: hardware/software/análise/alertas/snapshots"),
            Line::from("h/l: trocar card/aba"),
            Line::from("j/k: mover selecao"),
            Line::from("gg/G: topo/fim"),
            Line::from("Ctrl-d/Ctrl-u: rolagem/pagina"),
            Line::from("Enter: detalhe"),
            Line::from("q: voltar/sair"),
            Line::from("/: buscar (cards/listas/logs)"),
            Line::from("n/N: proximo/anterior resultado"),
            Line::from("Tab: alternar foco (lista/logs) em detalhes"),
            Line::from("Discos detalhe: Enter em Logs/Containers abre lista"),
            Line::from("Storage detail: Enter abre painel do item selecionado"),
            Line::from("Mouse wheel: rolar dashboard"),
            Line::from("Logs: / busca na lista, Enter abre log selecionado"),
            Line::from("Log viewer: j/k scroll, Ctrl-d/u page, gg/G topo/fim, / buscar, n/N, t wrap"),
            Line::from("e: explicar item selecionado (dashboard)"),
            Line::from("p/P: gerar prompt"),
            Line::from("y: copiar prompt"),
            Line::from("w: salvar prompt"),
            Line::from("S: snapshot rapido"),
            Line::from("t: triagem guiada (Analise)"),
            Line::from("Investigacao: h/l abas, Enter log, b/a snapshots, r relatorio"),
            Line::from(": comandos (snap, filter, set refresh)"),
            Line::from("Modo unprivileged: alguns campos exigem root ou grupos especificos"),
            Line::from("Use sudo para liberar dados adicionais (ex.: modulos de memoria)"),
        ]);
        let widget = Paragraph::new(content)
            .block(Block::default().borders(Borders::ALL).title("Ajuda"))
            .wrap(Wrap { trim: false });
        frame.render_widget(Clear, area);
        frame.render_widget(widget, area);
    }

    fn render_triage(&self, frame: &mut Frame) {
        let Some(state) = self.triage_state.as_ref() else {
            return;
        };
        let (title, options) = triage_step_content(state.step);
        let items = options
            .iter()
            .map(|option| ListItem::new((*option).to_string()))
            .collect::<Vec<_>>();
        let mut list_state = list_state(options.len(), state.selections[state.step]);

        let area = centered_rect_percent(70, 70, frame.size());
        let widget = List::new(items)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!("Triagem ({}/3) - {}", state.step + 1, title)),
            )
            .highlight_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
            .highlight_symbol(">> ");
        frame.render_widget(Clear, area);
        frame.render_stateful_widget(widget, area, &mut list_state);
    }

    fn handle_key(&mut self, key: KeyEvent) -> bool {
        if self.command_mode {
            return self.handle_command_input(key);
        }
        if self.search_mode {
            return self.handle_search_input(key);
        }
        if self.explain_open {
            if matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) {
                self.explain_open = false;
            }
            return false;
        }
        if self.storage_overlay.is_some() {
            if matches!(key.code, KeyCode::Esc | KeyCode::Char('q')) {
                self.storage_overlay = None;
            }
            return false;
        }
        if self.triage_state.is_some() {
            return self.handle_triage_input(key);
        }
        if self.screen == Screen::LogViewer {
            return self.handle_log_viewer_key(key);
        }

        match key.code {
            KeyCode::Char('q') => {
                if matches!(
                    self.screen,
                    Screen::AlertDetail
                        | Screen::SnapshotDetail
                        | Screen::SnapshotDiff
                        | Screen::DashboardDetail
                        | Screen::StorageDetail
                        | Screen::SoftwareDetail
                        | Screen::Investigation
                ) {
                    self.screen = match self.screen {
                        Screen::DashboardDetail => Screen::Dashboard,
                        Screen::StorageDetail => Screen::DashboardDetail,
                        Screen::SoftwareDetail => Screen::SoftwareDashboard,
                        Screen::AlertDetail => Screen::Alerts,
                        Screen::SnapshotDetail | Screen::SnapshotDiff => Screen::Snapshots,
                        Screen::Investigation => Screen::Analysis,
                        _ => self.screen,
                    };
                } else if self.screen == Screen::Help {
                    self.screen = Screen::Dashboard;
                } else {
                    return true;
                }
            }
            KeyCode::Esc => {
                if self.clear_active_filter_for_screen(self.screen) {
                    return false;
                }
                if matches!(
                    self.screen,
                    Screen::AlertDetail
                        | Screen::SnapshotDetail
                        | Screen::SnapshotDiff
                        | Screen::DashboardDetail
                        | Screen::StorageDetail
                        | Screen::SoftwareDetail
                        | Screen::Investigation
                ) {
                    self.screen = match self.screen {
                        Screen::DashboardDetail => Screen::Dashboard,
                        Screen::StorageDetail => Screen::DashboardDetail,
                        Screen::SoftwareDetail => Screen::SoftwareDashboard,
                        Screen::AlertDetail => Screen::Alerts,
                        Screen::SnapshotDetail | Screen::SnapshotDiff => Screen::Snapshots,
                        Screen::Investigation => Screen::Analysis,
                        _ => self.screen,
                    };
                } else if self.screen == Screen::Help {
                    self.screen = Screen::Dashboard;
                } else {
                    return true;
                }
            }
            KeyCode::Char('?') => {
                self.screen = if self.screen == Screen::Help {
                    Screen::Dashboard
                } else {
                    Screen::Help
                };
            }
            KeyCode::Char(':') => {
                self.command_mode = true;
                self.command_input.clear();
            }
            KeyCode::Char('/') => {
                self.search_mode = true;
                self.search_context = match self.screen {
                    Screen::Dashboard => SearchContext::DashboardCards,
                    Screen::SoftwareDashboard => SearchContext::SoftwareCards,
                    Screen::DashboardDetail | Screen::SoftwareDetail | Screen::AlertDetail => {
                        SearchContext::LogList
                    }
                    Screen::Investigation => {
                        if self.investigation_tab == InvestigationTab::Logs {
                            SearchContext::LogList
                        } else {
                            SearchContext::Problems
                        }
                    }
                    Screen::Analysis => SearchContext::Problems,
                    _ => SearchContext::Alerts,
                };
                self.search_input = match self.search_context {
                    SearchContext::DashboardCards => {
                        self.dashboard_filter.clone().unwrap_or_default()
                    }
                    SearchContext::SoftwareCards => {
                        self.software_filter.clone().unwrap_or_default()
                    }
                    _ => String::new(),
                };
            }
            KeyCode::Char('1') => self.switch_screen(Screen::Dashboard),
            KeyCode::Char('2') => self.switch_screen(Screen::SoftwareDashboard),
            KeyCode::Char('3') => self.switch_screen(Screen::Analysis),
            KeyCode::Char('4') => self.switch_screen(Screen::Alerts),
            KeyCode::Char('5') => self.switch_screen(Screen::Snapshots),
            KeyCode::Char('A') => self.switch_screen(Screen::Alerts),
            KeyCode::Char('s') => self.switch_screen(Screen::Snapshots),
            KeyCode::Char('h') | KeyCode::Left => {
                if self.screen == Screen::Dashboard {
                    self.move_to_prev_card();
                } else if self.screen == Screen::SoftwareDashboard {
                    self.move_to_prev_card();
                } else if self.screen == Screen::Investigation {
                    self.prev_investigation_tab();
                }
            }
            KeyCode::Char('l') | KeyCode::Right => {
                if self.screen == Screen::Dashboard {
                    self.move_to_next_card();
                } else if self.screen == Screen::SoftwareDashboard {
                    self.move_to_next_card();
                } else if self.screen == Screen::Investigation {
                    self.next_investigation_tab();
                }
            }
            KeyCode::Char('j') => self.move_selection(1),
            KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::Down => self.move_selection(1),
            KeyCode::Up => self.move_selection(-1),
            KeyCode::Char('n') => self.search_next(),
            KeyCode::Char('N') => self.search_prev(),
            KeyCode::Char('g') => {
                if self.pending_g {
                    self.go_top();
                    self.pending_g = false;
                } else {
                    self.pending_g = true;
                }
            }
            KeyCode::Char('G') => self.go_bottom(),
            KeyCode::Char('p') => self.generate_prompt(false),
            KeyCode::Char('P') => self.generate_prompt(true),
            KeyCode::Char('y') => self.copy_prompt(),
            KeyCode::Char('w') => self.write_prompt(),
            KeyCode::Char('e') => {
                if matches!(
                    self.screen,
                    Screen::Dashboard | Screen::DashboardDetail | Screen::SoftwareDashboard
                ) {
                    if self.screen == Screen::SoftwareDashboard {
                        let card = self.current_software_card();
                        if !self.software_items_for_card(card).is_empty() {
                            self.explain_open = true;
                        }
                    } else {
                        let card = self.current_dashboard_card();
                        if !self.dashboard_items_for_card(card).is_empty() {
                            self.explain_open = true;
                        }
                    }
                }
            }
            KeyCode::Char('S') => {
                self.quick_snapshot();
            }
            KeyCode::Tab | KeyCode::BackTab => {
                if self.screen == Screen::DashboardDetail || self.screen == Screen::SoftwareDetail {
                    self.toggle_detail_focus();
                } else if self.screen == Screen::Investigation {
                    self.next_investigation_tab();
                }
            }
            KeyCode::Enter => self.open_detail(),
            KeyCode::Char('t') => {
                if self.screen == Screen::Analysis {
                    self.open_triage();
                }
            }
            KeyCode::Char('b') => {
                if self.screen == Screen::Investigation {
                    self.snapshot_with_tag(Some("before".to_string()));
                }
            }
            KeyCode::Char('a') => {
                if self.screen == Screen::Investigation {
                    self.snapshot_with_tag(Some("after".to_string()));
                }
            }
            KeyCode::Char('r') => {
                if self.screen == Screen::Investigation {
                    self.export_problem_report();
                }
            }
            KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.page_scroll(1);
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.page_scroll(-1);
            }
            _ => {
                self.pending_g = false;
            }
        }
        false
    }

    fn handle_mouse(&mut self, mouse: MouseEvent) {
        match mouse.kind {
            MouseEventKind::ScrollDown => self.scroll_dashboard(1),
            MouseEventKind::ScrollUp => self.scroll_dashboard(-1),
            _ => {}
        }
    }

    fn handle_command_input(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Esc => {
                self.command_mode = false;
            }
            KeyCode::Enter => {
                let input = self.command_input.clone();
                self.command_mode = false;
                self.command_input.clear();
                self.command_message = Some(self.execute_command(&input));
            }
            KeyCode::Backspace => {
                self.command_input.pop();
            }
            KeyCode::Char(ch) => {
                self.command_input.push(ch);
            }
            _ => {}
        }
        false
    }

    fn handle_search_input(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Esc => {
                match self.search_context {
                    SearchContext::DashboardCards => {
                        self.search_input.clear();
                        self.dashboard_filter = None;
                        self.dashboard_scroll_row = 0;
                        self.normalize_dashboard_selection();
                    }
                    SearchContext::SoftwareCards => {
                        self.search_input.clear();
                        self.software_filter = None;
                        self.software_scroll_row = 0;
                        self.normalize_software_selection();
                    }
                    SearchContext::Alerts | SearchContext::Problems => {
                        self.search_input.clear();
                        self.search_query = None;
                    }
                    SearchContext::LogList => {
                        self.search_input.clear();
                        self.log_list_query = None;
                    }
                    SearchContext::LogViewer => {
                        self.search_input.clear();
                        if let Some(viewer) = self.log_viewer.as_mut() {
                            viewer.search_query = None;
                            viewer.search_matches.clear();
                            viewer.search_index = 0;
                        }
                    }
                }
                self.search_mode = false;
            }
            KeyCode::Enter => {
                self.search_mode = false;
                let query = self.search_input.trim();
                match self.search_context {
                    SearchContext::Alerts => {
                        if query.is_empty() {
                            self.search_query = None;
                            self.command_message = Some("busca limpa".to_string());
                        } else {
                            self.search_query = Some(self.search_input.clone());
                            self.command_message = Some("busca aplicada".to_string());
                            self.search_next();
                            if !matches!(self.screen, Screen::Alerts | Screen::AlertDetail) {
                                self.screen = Screen::Alerts;
                            }
                        }
                    }
                    SearchContext::Problems => {
                        if query.is_empty() {
                            self.search_query = None;
                            self.command_message = Some("busca limpa".to_string());
                        } else {
                            self.search_query = Some(self.search_input.clone());
                            self.command_message = Some("busca aplicada".to_string());
                            if !matches!(self.screen, Screen::Analysis | Screen::Investigation) {
                                self.screen = Screen::Analysis;
                            }
                            self.search_next();
                        }
                    }
                    SearchContext::DashboardCards => {
                        let empty = query.is_empty();
                        self.apply_dashboard_filter_from_input();
                        if empty {
                            self.command_message = Some("filtro limpo".to_string());
                        } else {
                            self.command_message = Some("filtro aplicado".to_string());
                        }
                    }
                    SearchContext::SoftwareCards => {
                        let empty = query.is_empty();
                        self.apply_software_filter_from_input();
                        if empty {
                            self.command_message = Some("filtro limpo".to_string());
                        } else {
                            self.command_message = Some("filtro aplicado".to_string());
                        }
                    }
                    SearchContext::LogList => {
                        if query.is_empty() {
                            self.log_list_query = None;
                            self.command_message = Some("busca limpa".to_string());
                        } else {
                            self.log_list_query = Some(self.search_input.clone());
                            self.command_message = Some("busca aplicada".to_string());
                            self.log_list_search_next();
                        }
                    }
                    SearchContext::LogViewer => {
                        if query.is_empty() {
                            if let Some(viewer) = self.log_viewer.as_mut() {
                                viewer.search_query = None;
                                viewer.search_matches.clear();
                                viewer.search_index = 0;
                            }
                            self.command_message = Some("busca limpa".to_string());
                        } else {
                            if let Some(viewer) = self.log_viewer.as_mut() {
                                viewer.search_query = Some(self.search_input.clone());
                            }
                            self.update_log_viewer_matches();
                            self.command_message = Some("busca aplicada".to_string());
                            self.log_viewer_search_next();
                        }
                    }
                }
                self.search_input.clear();
            }
            KeyCode::Backspace => {
                self.search_input.pop();
                match self.search_context {
                    SearchContext::DashboardCards => self.apply_dashboard_filter_from_input(),
                    SearchContext::SoftwareCards => self.apply_software_filter_from_input(),
                    _ => {}
                }
            }
            KeyCode::Char(ch) => {
                self.search_input.push(ch);
                match self.search_context {
                    SearchContext::DashboardCards => self.apply_dashboard_filter_from_input(),
                    SearchContext::SoftwareCards => self.apply_software_filter_from_input(),
                    _ => {}
                }
            }
            _ => {}
        }
        false
    }

    fn open_triage(&mut self) {
        if self.triage_state.is_none() {
            self.triage_state = Some(TriageState {
                step: 0,
                selections: [0, 0, 0],
            });
        }
    }

    fn handle_triage_input(&mut self, key: KeyEvent) -> bool {
        let Some(state) = self.triage_state.as_mut() else {
            return false;
        };
        let options_len = triage_step_content(state.step).1.len();
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => {
                self.triage_state = None;
            }
            KeyCode::Char('j') | KeyCode::Down => {
                let next = (state.selections[state.step] + 1).min(options_len.saturating_sub(1));
                state.selections[state.step] = next;
            }
            KeyCode::Char('k') | KeyCode::Up => {
                let current = state.selections[state.step];
                state.selections[state.step] = current.saturating_sub(1);
            }
            KeyCode::Enter => {
                if state.step < 2 {
                    state.step += 1;
                } else {
                    let answers = triage_answers_from_state(state);
                    self.triage_answers = Some(answers.clone());
                    self.triage_log_window = triage_window(answers.started);
                    self.triage_state = None;
                    self.analysis_index = 0;
                    self.analysis_list_state.select(Some(0));
                    self.command_message = Some("triagem aplicada".to_string());
                    self.refresh_detail_logs();
                }
            }
            _ => {}
        }
        false
    }

    fn execute_command(&mut self, input: &str) -> String {
        let mut parts = input.trim().split_whitespace();
        let Some(command) = parts.next() else {
            return "comando vazio".to_string();
        };

        match command {
            "snap" => match parts.next() {
                Some("list") => {
                    self.snapshots = self.snapshot_store.list().unwrap_or_default();
                    self.refresh_snapshot_cache();
                    self.analysis_problems = analysis::build_analysis_problems(
                        &self.system_snapshot,
                        &self.alerts,
                        self.latest_snapshot.as_ref(),
                        self.latest_snapshot_diff.as_ref(),
                    );
                    self.screen = Screen::Snapshots;
                    format!("{} snapshots carregados", self.snapshots.len())
                }
                Some("create") => {
                    let tag = parts.next().map(|s| s.to_string());
                    match create_snapshot(
                        &mut self.collector,
                        SnapshotLevel::Light,
                        tag,
                        None,
                        self.config.privacy_mode,
                    ) {
                        Ok(snapshot) => {
                            if let Err(err) = self.snapshot_store.save(&snapshot) {
                                return format!("erro ao salvar snapshot: {err}");
                            }
                            self.snapshots = self.snapshot_store.list().unwrap_or_default();
                            self.refresh_snapshot_cache();
                            self.analysis_problems = analysis::build_analysis_problems(
                                &self.system_snapshot,
                                &self.alerts,
                                self.latest_snapshot.as_ref(),
                                self.latest_snapshot_diff.as_ref(),
                            );
                            self.screen = Screen::Snapshots;
                            "snapshot criado".to_string()
                        }
                        Err(err) => format!("erro ao criar snapshot: {err}"),
                    }
                }
                Some("diff") => {
                    let a = parts.next();
                    let b = parts.next();
                    if let (Some(a), Some(b)) = (a, b) {
                        let snap_a = self.snapshot_store.load(a);
                        let snap_b = self.snapshot_store.load(b);
                        match (snap_a, snap_b) {
                            (Ok(a), Ok(b)) => {
                                self.diff_view = Some(diff_snapshots(&a, &b));
                                self.screen = Screen::SnapshotDiff;
                                "diff carregado".to_string()
                            }
                            (Err(err), _) | (_, Err(err)) => format!("erro ao carregar snapshot: {err}"),
                        }
                    } else {
                        "uso: :snap diff <a> <b>".to_string()
                    }
                }
                _ => "uso: :snap list|create|diff".to_string(),
            },
            "export" => match parts.next() {
                Some("prompt") => {
                    let alert_id = parts.next().unwrap_or("");
                    if let Some(alert) = self.alerts.iter().find(|a| a.id == alert_id) {
                        let prompt = build_prompt(
                            &self.system_snapshot,
                            alert,
                            &PromptOptions {
                                full: true,
                                privacy_mode: self.config.privacy_mode,
                            },
                        );
                        match write_prompt_to_file(&prompt) {
                            Ok(path) => format!("prompt salvo em {}", path.display()),
                            Err(err) => format!("erro ao salvar prompt: {err}"),
                        }
                    } else {
                        "alert_id nao encontrado".to_string()
                    }
                }
                _ => "uso: :export prompt <alert_id>".to_string(),
            },
            "set" => match parts.next() {
                Some(value) if value.starts_with("refresh=") => {
                    let raw = value.trim_start_matches("refresh=");
                    match self.config.set_refresh_from_str(raw) {
                        Ok(_) => format!("refresh atualizado para {raw}"),
                        Err(err) => err,
                    }
                }
                _ => "uso: :set refresh=5s".to_string(),
            },
            "filter" => {
                let value = parts.collect::<Vec<_>>().join(" ");
                if value.contains("severity>=warning") {
                    self.severity_filter = SeverityFilter::Warning;
                    "filtro severidade>=warning aplicado".to_string()
                } else if value.contains("severity>=critical") {
                    self.severity_filter = SeverityFilter::Critical;
                    "filtro severidade>=critical aplicado".to_string()
                } else if value.contains("severity>=info") {
                    self.severity_filter = SeverityFilter::All;
                    "filtro severidade>=info aplicado".to_string()
                } else {
                    "uso: :filter severity>=warning".to_string()
                }
            }
            "triage" => {
                self.open_triage();
                "triagem iniciada".to_string()
            }
            _ => "comando desconhecido".to_string(),
        }
    }

    fn move_selection(&mut self, delta: isize) {
        self.pending_g = false;
        match self.screen {
            Screen::Dashboard => {
                if self.filtered_dashboard_cards().is_empty() {
                    self.dashboard_item_index = 0;
                    return;
                }
                let card = self.current_dashboard_card();
                let len = self.dashboard_items_for_card(card).len() as isize;
                if len == 0 {
                    self.dashboard_item_index = 0;
                    return;
                }
                let mut next = self.dashboard_item_index as isize + delta;
                if next < 0 {
                    next = 0;
                } else if next >= len {
                    next = len - 1;
                }
                self.dashboard_item_index = next as usize;
            }
            Screen::SoftwareDashboard => {
                if self.filtered_software_cards().is_empty() {
                    self.software_item_index = 0;
                    return;
                }
                let card = self.current_software_card();
                let len = self.software_items_for_card(card).len() as isize;
                if len == 0 {
                    self.software_item_index = 0;
                    return;
                }
                let mut next = self.software_item_index as isize + delta;
                if next < 0 {
                    next = 0;
                } else if next >= len {
                    next = len - 1;
                }
                self.software_item_index = next as usize;
            }
            Screen::DashboardDetail => {
                let card = self.dashboard_detail.unwrap_or(DashboardCard::Cpu);
                if self.detail_focus == DetailFocus::Content && card_has_list(card) {
                    let len = self.detail_list_len(card) as isize;
                    if len == 0 {
                        self.detail_list_state.select(None);
                        return;
                    }
                    let current = self.detail_list_state.selected().unwrap_or(0) as isize;
                    let mut next = current + delta;
                    if next < 0 {
                        next = 0;
                    } else if next >= len {
                        next = len - 1;
                    }
                    self.detail_list_state.select(Some(next as usize));
                } else {
                    self.move_log_selection(delta);
                }
            }
            Screen::StorageDetail => {
                let kind = self.storage_detail.unwrap_or(StorageDetailKind::Logs);
                let len = self.storage_detail_items(kind).len() as isize;
                if len == 0 {
                    self.storage_detail_state.select(None);
                    return;
                }
                let current = self.storage_detail_state.selected().unwrap_or(0) as isize;
                let mut next = current + delta;
                if next < 0 {
                    next = 0;
                } else if next >= len {
                    next = len - 1;
                }
                self.storage_detail_state.select(Some(next as usize));
            }
            Screen::SoftwareDetail => {
                let card = self.software_detail.unwrap_or(SoftwareCard::KernelDrivers);
                if self.detail_focus == DetailFocus::Content && software_card_has_list(card) {
                    let len = self.software_detail_list_len(card) as isize;
                    if len == 0 {
                        self.detail_list_state.select(None);
                        return;
                    }
                    let current = self.detail_list_state.selected().unwrap_or(0) as isize;
                    let mut next = current + delta;
                    if next < 0 {
                        next = 0;
                    } else if next >= len {
                        next = len - 1;
                    }
                    self.detail_list_state.select(Some(next as usize));
                } else {
                    self.move_log_selection(delta);
                }
            }
            Screen::Alerts => {
                let len = self.filtered_alerts().len() as isize;
                if len == 0 {
                    self.alert_index = 0;
                    return;
                }
                let mut next = self.alert_index as isize + delta;
                if next < 0 {
                    next = 0;
                } else if next >= len {
                    next = len - 1;
                }
                self.alert_index = next as usize;
            }
            Screen::Analysis => {
                let len = self.filtered_analysis_problems().len() as isize;
                if len == 0 {
                    self.analysis_index = 0;
                    return;
                }
                let mut next = self.analysis_index as isize + delta;
                if next < 0 {
                    next = 0;
                } else if next >= len {
                    next = len - 1;
                }
                self.analysis_index = next as usize;
                self.analysis_list_state.select(Some(self.analysis_index));
            }
            Screen::Investigation => {
                if self.investigation_tab == InvestigationTab::Logs {
                    self.move_log_selection(delta);
                } else {
                    self.move_investigation_scroll(delta);
                }
            }
            Screen::AlertDetail => {
                self.move_log_selection(delta);
            }
            Screen::Snapshots | Screen::SnapshotDetail | Screen::SnapshotDiff => {
                let len = self.snapshots.len() as isize;
                if len == 0 {
                    self.snapshot_index = 0;
                    return;
                }
                let mut next = self.snapshot_index as isize + delta;
                if next < 0 {
                    next = 0;
                } else if next >= len {
                    next = len - 1;
                }
                self.snapshot_index = next as usize;
            }
            _ => {}
        }
    }

    fn page_scroll(&mut self, delta_pages: isize) {
        match self.screen {
            Screen::Dashboard => {
                let step = (self.dashboard_visible_rows.max(1) / 2).max(1) as isize;
                let delta = delta_pages * step;
                if delta > 0 {
                    self.dashboard_scroll_row = self.dashboard_scroll_row.saturating_add(delta as usize);
                } else {
                    self.dashboard_scroll_row = self.dashboard_scroll_row.saturating_sub(delta.unsigned_abs() as usize);
                }
            }
            Screen::SoftwareDashboard => {
                let step = (self.software_visible_rows.max(1) / 2).max(1) as isize;
                let delta = delta_pages * step;
                if delta > 0 {
                    self.software_scroll_row = self.software_scroll_row.saturating_add(delta as usize);
                } else {
                    self.software_scroll_row =
                        self.software_scroll_row.saturating_sub(delta.unsigned_abs() as usize);
                }
            }
            Screen::DashboardDetail => {
                let card = self.dashboard_detail.unwrap_or(DashboardCard::Cpu);
                if self.detail_focus == DetailFocus::Content && card_has_list(card) {
                    self.move_selection(delta_pages * 5);
                } else {
                    self.move_log_selection(delta_pages * 5);
                }
            }
            Screen::StorageDetail => {
                self.move_selection(delta_pages * 5);
            }
            Screen::SoftwareDetail => {
                let card = self.software_detail.unwrap_or(SoftwareCard::KernelDrivers);
                if self.detail_focus == DetailFocus::Content && software_card_has_list(card) {
                    self.move_selection(delta_pages * 5);
                } else {
                    self.move_log_selection(delta_pages * 5);
                }
            }
            Screen::AlertDetail => {
                self.move_log_selection(delta_pages * 5);
            }
            Screen::Investigation => {
                if self.investigation_tab == InvestigationTab::Logs {
                    self.move_log_selection(delta_pages * 5);
                } else {
                    self.move_investigation_scroll(delta_pages * 5);
                }
            }
            _ => self.move_selection(delta_pages * 5),
        }
    }

    fn move_log_selection(&mut self, delta: isize) {
        let len = self.detail_logs.len() as isize;
        if len == 0 {
            self.detail_log_state.select(None);
            return;
        }
        let current = self.detail_log_state.selected().unwrap_or(0) as isize;
        let mut next = current + delta;
        if next < 0 {
            next = 0;
        } else if next >= len {
            next = len - 1;
        }
        self.detail_log_state.select(Some(next as usize));
    }

    fn move_investigation_scroll(&mut self, delta: isize) {
        if delta > 0 {
            self.investigation_scroll = self.investigation_scroll.saturating_add(delta as usize);
        } else {
            self.investigation_scroll = self
                .investigation_scroll
                .saturating_sub(delta.unsigned_abs() as usize);
        }
    }

    fn scroll_dashboard(&mut self, delta: isize) {
        match self.screen {
            Screen::Dashboard => {
                if delta > 0 {
                    self.dashboard_scroll_row =
                        self.dashboard_scroll_row.saturating_add(delta as usize);
                } else {
                    self.dashboard_scroll_row =
                        self.dashboard_scroll_row.saturating_sub(delta.unsigned_abs() as usize);
                }
            }
            Screen::SoftwareDashboard => {
                if delta > 0 {
                    self.software_scroll_row =
                        self.software_scroll_row.saturating_add(delta as usize);
                } else {
                    self.software_scroll_row =
                        self.software_scroll_row.saturating_sub(delta.unsigned_abs() as usize);
                }
            }
            _ => {}
        }
    }

    fn go_top(&mut self) {
        match self.screen {
            Screen::Dashboard => self.dashboard_item_index = 0,
            Screen::SoftwareDashboard => self.software_item_index = 0,
            Screen::DashboardDetail => {
                if self.detail_focus == DetailFocus::Content {
                    let len = self.detail_list_len(self.dashboard_detail.unwrap_or(DashboardCard::Cpu));
                    if len > 0 {
                        self.detail_list_state.select(Some(0));
                    } else {
                        self.detail_list_state.select(None);
                    }
                } else {
                    self.detail_log_state.select(Some(0));
                }
            }
            Screen::StorageDetail => {
                let len = self
                    .storage_detail_items(self.storage_detail.unwrap_or(StorageDetailKind::Logs))
                    .len();
                if len > 0 {
                    self.storage_detail_state.select(Some(0));
                } else {
                    self.storage_detail_state.select(None);
                }
            }
            Screen::SoftwareDetail => {
                if self.detail_focus == DetailFocus::Content {
                    let len =
                        self.software_detail_list_len(self.software_detail.unwrap_or(SoftwareCard::KernelDrivers));
                    if len > 0 {
                        self.detail_list_state.select(Some(0));
                    } else {
                        self.detail_list_state.select(None);
                    }
                } else {
                    self.detail_log_state.select(Some(0));
                }
            }
            Screen::AlertDetail => {
                self.detail_log_state.select(Some(0));
            }
            Screen::Alerts => self.alert_index = 0,
            Screen::Analysis => {
                self.analysis_index = 0;
                self.analysis_list_state.select(Some(0));
            }
            Screen::Investigation => {
                if self.investigation_tab == InvestigationTab::Logs {
                    self.detail_log_state.select(Some(0));
                } else {
                    self.investigation_scroll = 0;
                }
            }
            Screen::Snapshots | Screen::SnapshotDetail | Screen::SnapshotDiff => self.snapshot_index = 0,
            _ => {}
        }
    }

    fn go_bottom(&mut self) {
        match self.screen {
            Screen::Dashboard => {
                let card = self.current_dashboard_card();
                let len = self.dashboard_items_for_card(card).len();
                if len > 0 {
                    self.dashboard_item_index = len - 1;
                }
            }
            Screen::SoftwareDashboard => {
                let card = self.current_software_card();
                let len = self.software_items_for_card(card).len();
                if len > 0 {
                    self.software_item_index = len - 1;
                }
            }
            Screen::DashboardDetail => {
                if self.detail_focus == DetailFocus::Content {
                    let len = self.detail_list_len(self.dashboard_detail.unwrap_or(DashboardCard::Cpu));
                    if len > 0 {
                        self.detail_list_state.select(Some(len - 1));
                    }
                } else if !self.detail_logs.is_empty() {
                    self.detail_log_state.select(Some(self.detail_logs.len() - 1));
                }
            }
            Screen::StorageDetail => {
                let len = self
                    .storage_detail_items(self.storage_detail.unwrap_or(StorageDetailKind::Logs))
                    .len();
                if len > 0 {
                    self.storage_detail_state.select(Some(len - 1));
                }
            }
            Screen::AlertDetail => {
                if !self.detail_logs.is_empty() {
                    self.detail_log_state.select(Some(self.detail_logs.len() - 1));
                }
            }
            Screen::Alerts => {
                let len = self.filtered_alerts().len();
                if len > 0 {
                    self.alert_index = len - 1;
                }
            }
            Screen::Analysis => {
                let len = self.filtered_analysis_problems().len();
                if len > 0 {
                    self.analysis_index = len - 1;
                    self.analysis_list_state.select(Some(self.analysis_index));
                }
            }
            Screen::Investigation => {
                if self.investigation_tab == InvestigationTab::Logs {
                    if !self.detail_logs.is_empty() {
                        self.detail_log_state.select(Some(self.detail_logs.len() - 1));
                    }
                } else {
                    self.investigation_scroll = usize::MAX;
                }
            }
            Screen::Snapshots | Screen::SnapshotDetail | Screen::SnapshotDiff => {
                let len = self.snapshots.len();
                if len > 0 {
                    self.snapshot_index = len - 1;
                }
            }
            _ => {}
        }
    }

    fn open_detail(&mut self) {
        match self.screen {
            Screen::Dashboard => {
                if self.filtered_dashboard_cards().is_empty() {
                    self.command_message = Some("nenhum card corresponde ao filtro".to_string());
                    return;
                }
                let card = self.current_dashboard_card();
                self.dashboard_detail = Some(card);
                self.screen = Screen::DashboardDetail;
                self.detail_focus = if card_has_list(card) {
                    DetailFocus::Content
                } else {
                    DetailFocus::Logs
                };
                self.detail_list_state.select(Some(0));
                self.refresh_detail_logs();
            }
            Screen::SoftwareDashboard => {
                if self.filtered_software_cards().is_empty() {
                    self.command_message = Some("nenhum card corresponde ao filtro".to_string());
                    return;
                }
                let card = self.current_software_card();
                self.software_detail = Some(card);
                self.screen = Screen::SoftwareDetail;
                self.detail_focus = if software_card_has_list(card) {
                    DetailFocus::Content
                } else {
                    DetailFocus::Logs
                };
                self.detail_list_state.select(Some(0));
                self.refresh_detail_logs();
            }
            Screen::DashboardDetail => {
                if self.detail_focus == DetailFocus::Logs {
                    self.open_log_viewer();
                } else if self.dashboard_detail == Some(DashboardCard::Disks) {
                    if let Some(kind) = self.disk_detail_action() {
                        self.storage_detail = Some(kind);
                        self.storage_detail_state.select(Some(0));
                        self.storage_overlay = None;
                        self.screen = Screen::StorageDetail;
                    }
                }
            }
            Screen::StorageDetail => {
                self.open_storage_overlay();
            }
            Screen::SoftwareDetail => {
                if self.detail_focus == DetailFocus::Logs {
                    self.open_log_viewer();
                }
            }
            Screen::Alerts => {
                self.screen = Screen::AlertDetail;
                self.detail_focus = DetailFocus::Logs;
                self.refresh_detail_logs();
            }
            Screen::AlertDetail => {
                self.open_log_viewer();
            }
            Screen::Analysis => {
                self.screen = Screen::Investigation;
                self.investigation_tab = InvestigationTab::Summary;
                self.investigation_scroll = 0;
                self.detail_focus = DetailFocus::Content;
                self.refresh_detail_logs();
            }
            Screen::Investigation => {
                if self.investigation_tab == InvestigationTab::Logs {
                    self.open_log_viewer();
                }
            }
            Screen::Snapshots => self.screen = Screen::SnapshotDetail,
            _ => {}
        }
    }

    fn open_storage_overlay(&mut self) {
        let kind = self.storage_detail.unwrap_or(StorageDetailKind::Logs);
        let items = self.storage_detail_items(kind);
        let Some(selected) = self.storage_detail_state.selected() else {
            return;
        };
        let Some(item) = items.get(selected) else {
            return;
        };
        let mut lines = item.overlay.clone();
        lines.push("q/Esc: fechar".to_string());
        self.storage_overlay = Some(StorageOverlay {
            title: item.overlay_title.clone(),
            lines,
        });
    }

    fn refresh_detail_logs(&mut self) {
        let logs = match self.screen {
            Screen::DashboardDetail => {
                let card = self.dashboard_detail.unwrap_or(DashboardCard::Cpu);
                let subsystem = match card {
                    DashboardCard::Cpu => Subsystem::Cpu,
                    DashboardCard::Memory => Subsystem::Memory,
                    DashboardCard::Disks => Subsystem::Disk,
                    DashboardCard::Network => Subsystem::Network,
                    DashboardCard::Sensors => Subsystem::Sensors,
                    DashboardCard::Power => Subsystem::Power,
                    DashboardCard::Gpu => Subsystem::Gpu,
                    DashboardCard::Displays => Subsystem::Displays,
                    DashboardCard::AudioOutput => Subsystem::AudioOutput,
                    DashboardCard::AudioInput => Subsystem::AudioInput,
                    DashboardCard::Bluetooth => Subsystem::Bluetooth,
                    DashboardCard::Usb => Subsystem::Usb,
                    DashboardCard::Serial => Subsystem::Serial,
                    DashboardCard::Cameras => Subsystem::Cameras,
                };
                self.log_resolver
                    .descriptors_for_subsystem(subsystem, &self.system_snapshot)
            }
            Screen::SoftwareDetail => {
                let card = self.software_detail.unwrap_or(SoftwareCard::KernelDrivers);
                match card {
                    SoftwareCard::KernelDrivers => self
                        .log_resolver
                        .descriptors_for_subsystem(Subsystem::Kernel, &self.system_snapshot),
                    SoftwareCard::Services => {
                        if let Some(problem) = self.software_service_problem() {
                            self.log_resolver
                                .descriptors_for_problem(&problem, &self.system_snapshot)
                        } else {
                            self.log_resolver
                                .descriptors_for_subsystem(Subsystem::Services, &self.system_snapshot)
                        }
                    }
                    SoftwareCard::Packages => self
                        .log_resolver
                        .descriptors_for_subsystem(Subsystem::Packages, &self.system_snapshot),
                    SoftwareCard::Sandboxes => self
                        .log_resolver
                        .descriptors_for_subsystem(Subsystem::Sandbox, &self.system_snapshot),
                    SoftwareCard::Config => self
                        .log_resolver
                        .descriptors_for_subsystem(Subsystem::Config, &self.system_snapshot),
                }
            }
            Screen::AlertDetail => {
                let alerts = self.filtered_alerts();
                if let Some(alert) = alerts.get(self.alert_index) {
                    self.log_resolver
                        .descriptors_for_alert(alert, &self.system_snapshot)
                } else {
                    Vec::new()
                }
            }
            Screen::Investigation => {
                let problems = self.filtered_analysis_problems();
                if let Some(problem) = problems.get(self.analysis_index) {
                    if let Some(window) = self.triage_log_window {
                        self.log_resolver
                            .descriptors_for_problem_with_window(problem, &self.system_snapshot, window)
                    } else {
                        self.log_resolver
                            .descriptors_for_problem(problem, &self.system_snapshot)
                    }
                } else {
                    Vec::new()
                }
            }
            _ => return,
        };

        self.detail_logs = logs;
        if self.detail_logs.is_empty() {
            self.detail_log_state.select(None);
            return;
        }
        let mut selected = self.detail_log_state.selected().unwrap_or(0);
        if selected >= self.detail_logs.len() {
            selected = self.detail_logs.len() - 1;
        }
        if let Some(query) = self.log_list_query.as_deref() {
            let matches = self.log_list_matches(query);
            if let Some(first) = matches.first() {
                selected = *first;
            }
        }
        self.detail_log_state.select(Some(selected));
    }

    fn software_service_problem(&self) -> Option<AnalysisProblem> {
        let software = self.system_snapshot.software.value.as_ref()?;
        let selected = self.detail_list_state.selected()?;
        let service = software.services.get(selected)?;
        Some(AnalysisProblem {
            id: format!("service_detail:{}", service.name),
            severity: Severity::Info,
            title: format!("Servico {}", service.display_name),
            description: "Logs do servico selecionado.".to_string(),
            classification: ProblemCategory::Service,
            confidence: crate::core::model::Confidence::Low,
            evidence: Vec::new(),
            hypotheses: Vec::new(),
            recommendations: Vec::new(),
            logs: Vec::new(),
            detected_at: Utc::now(),
            related_unit: Some(service.name.clone()),
            log_keywords: Vec::new(),
        })
    }

    fn open_log_viewer(&mut self) {
        let Some(selected) = self.detail_log_state.selected() else {
            self.command_message = Some("sem log selecionado".to_string());
            return;
        };
        let Some(descriptor) = self.detail_logs.get(selected) else {
            self.command_message = Some("sem log selecionado".to_string());
            return;
        };
        let content = self.log_resolver.content_for_descriptor(
            descriptor,
            &self.system_snapshot,
            self.config.privacy_mode,
        );
        let lines = content
            .content
            .lines()
            .map(|line| line.to_string())
            .collect::<Vec<_>>();
        self.log_viewer = Some(LogViewerState {
            title: descriptor.title.clone(),
            content: content.content,
            lines,
            scroll: 0,
            wrap: true,
            truncated: content.truncated,
            redacted: content.provenance.redacted,
            search_query: None,
            search_matches: Vec::new(),
            search_index: 0,
        });
        self.log_viewer_return = Some(self.screen);
        self.screen = Screen::LogViewer;
    }

    fn handle_log_viewer_key(&mut self, key: KeyEvent) -> bool {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                self.close_log_viewer();
            }
            KeyCode::Char('j') | KeyCode::Down => {
                self.scroll_log_viewer(1);
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.scroll_log_viewer(-1);
            }
            KeyCode::Char('g') => {
                if self.pending_g {
                    self.scroll_log_viewer_to(0);
                    self.pending_g = false;
                } else {
                    self.pending_g = true;
                }
            }
            KeyCode::Char('G') => {
                self.scroll_log_viewer_to_bottom();
            }
            KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.scroll_log_viewer_page(1);
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.scroll_log_viewer_page(-1);
            }
            KeyCode::Char('/') => {
                self.search_mode = true;
                self.search_input.clear();
                self.search_context = SearchContext::LogViewer;
            }
            KeyCode::Char('n') => self.log_viewer_search_next(),
            KeyCode::Char('N') => self.log_viewer_search_prev(),
            KeyCode::Char('t') => {
                if let Some(viewer) = self.log_viewer.as_mut() {
                    viewer.wrap = !viewer.wrap;
                }
            }
            _ => {
                self.pending_g = false;
            }
        }
        false
    }

    fn switch_screen(&mut self, screen: Screen) {
        self.pending_g = false;
        self.screen = screen;
        self.storage_overlay = None;
        match self.screen {
            Screen::Dashboard => self.dashboard_detail = None,
            Screen::SoftwareDashboard => self.software_detail = None,
            Screen::Analysis => {
                self.investigation_tab = InvestigationTab::Summary;
                self.investigation_scroll = 0;
            }
            _ => {}
        }
    }

    fn current_dashboard_card(&self) -> DashboardCard {
        self.filtered_dashboard_cards()
            .get(self.dashboard_card_index)
            .copied()
            .unwrap_or(DashboardCard::Cpu)
    }

    fn current_software_card(&self) -> SoftwareCard {
        self.filtered_software_cards()
            .get(self.software_card_index)
            .copied()
            .unwrap_or(SoftwareCard::KernelDrivers)
    }

    fn filtered_dashboard_cards(&self) -> Vec<DashboardCard> {
        let items = self.dashboard_items();
        self.filtered_dashboard_cards_with_items(&items)
    }

    fn filtered_dashboard_cards_with_items(&self, items: &[DashboardItem]) -> Vec<DashboardCard> {
        let query = self
            .dashboard_filter
            .as_ref()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(|value| value.to_lowercase());
        let Some(query) = query else {
            return dashboard_card_order().to_vec();
        };

        dashboard_card_order()
            .iter()
            .copied()
            .filter(|card| dashboard_card_matches(card, items, &query))
            .collect()
    }

    fn filtered_dashboard_card_titles(
        &self,
        items: &[DashboardItem],
    ) -> Vec<(DashboardCard, &'static str)> {
        if self
            .dashboard_filter
            .as_ref()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return dashboard_card_titles();
        }
        self.filtered_dashboard_cards_with_items(items)
            .into_iter()
            .map(|card| (card, card_title(card)))
            .collect()
    }

    fn filtered_software_cards(&self) -> Vec<SoftwareCard> {
        let items = self.software_items();
        self.filtered_software_cards_with_items(&items)
    }

    fn filtered_software_cards_with_items(&self, items: &[SoftwareItem]) -> Vec<SoftwareCard> {
        let query = self
            .software_filter
            .as_ref()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(|value| value.to_lowercase());
        let Some(query) = query else {
            return software_card_order().to_vec();
        };

        software_card_order()
            .iter()
            .copied()
            .filter(|card| software_card_matches(card, items, &query))
            .collect()
    }

    fn filtered_software_card_titles(
        &self,
        items: &[SoftwareItem],
    ) -> Vec<(SoftwareCard, &'static str)> {
        if self
            .software_filter
            .as_ref()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .is_none()
        {
            return software_card_titles();
        }
        self.filtered_software_cards_with_items(items)
            .into_iter()
            .map(|card| (card, software_card_title(card)))
            .collect()
    }

    fn normalize_dashboard_selection(&mut self) {
        let cards = self.filtered_dashboard_cards();
        if cards.is_empty() {
            self.dashboard_card_index = 0;
            self.dashboard_item_index = 0;
            return;
        }
        if self.dashboard_card_index >= cards.len() {
            self.dashboard_card_index = cards.len().saturating_sub(1);
        }
        let current_card = cards
            .get(self.dashboard_card_index)
            .copied()
            .unwrap_or(DashboardCard::Cpu);
        let item_count = self.dashboard_items_for_card(current_card).len();
        if item_count == 0 {
            self.dashboard_item_index = 0;
        } else if self.dashboard_item_index >= item_count {
            self.dashboard_item_index = item_count - 1;
        }
    }

    fn apply_dashboard_filter_from_input(&mut self) {
        let query = self.search_input.trim();
        if query.is_empty() {
            self.dashboard_filter = None;
        } else {
            self.dashboard_filter = Some(query.to_string());
        }
        self.dashboard_scroll_row = 0;
        self.normalize_dashboard_selection();
    }

    fn apply_software_filter_from_input(&mut self) {
        let query = self.search_input.trim();
        if query.is_empty() {
            self.software_filter = None;
        } else {
            self.software_filter = Some(query.to_string());
        }
        self.software_scroll_row = 0;
        self.normalize_software_selection();
    }

    fn normalize_software_selection(&mut self) {
        let cards = self.filtered_software_cards();
        if cards.is_empty() {
            self.software_card_index = 0;
            self.software_item_index = 0;
            return;
        }
        if self.software_card_index >= cards.len() {
            self.software_card_index = cards.len().saturating_sub(1);
        }
        let current_card = cards
            .get(self.software_card_index)
            .copied()
            .unwrap_or(SoftwareCard::KernelDrivers);
        let item_count = self.software_items_for_card(current_card).len();
        if item_count == 0 {
            self.software_item_index = 0;
        } else if self.software_item_index >= item_count {
            self.software_item_index = item_count - 1;
        }
    }

    fn toggle_detail_focus(&mut self) {
        match self.screen {
            Screen::DashboardDetail => {
                let card = self.dashboard_detail.unwrap_or(DashboardCard::Cpu);
                if !card_has_list(card) {
                    self.detail_focus = DetailFocus::Logs;
                    return;
                }
                self.detail_focus = match self.detail_focus {
                    DetailFocus::Content => DetailFocus::Logs,
                    DetailFocus::Logs => DetailFocus::Content,
                };
            }
            Screen::SoftwareDetail => {
                let card = self.software_detail.unwrap_or(SoftwareCard::KernelDrivers);
                if !software_card_has_list(card) {
                    self.detail_focus = DetailFocus::Logs;
                    return;
                }
                self.detail_focus = match self.detail_focus {
                    DetailFocus::Content => DetailFocus::Logs,
                    DetailFocus::Logs => DetailFocus::Content,
                };
            }
            _ => {}
        }
    }

    fn move_to_next_card(&mut self) {
        match self.screen {
            Screen::Dashboard => {
                let order = self.filtered_dashboard_cards();
                if order.is_empty() {
                    return;
                }
                let current = self.current_dashboard_card();
                let pos = order.iter().position(|card| *card == current).unwrap_or(0);
                let next = (pos + 1) % order.len();
                self.dashboard_card_index = next;
                let item_count = self.dashboard_items_for_card(order[next]).len();
                self.dashboard_item_index = if item_count == 0 {
                    0
                } else {
                    self.dashboard_item_index.min(item_count - 1)
                };
            }
            Screen::SoftwareDashboard => {
                let order = self.filtered_software_cards();
                if order.is_empty() {
                    return;
                }
                let current = self.current_software_card();
                let pos = order.iter().position(|card| *card == current).unwrap_or(0);
                let next = (pos + 1) % order.len();
                self.software_card_index = next;
                let item_count = self.software_items_for_card(order[next]).len();
                self.software_item_index = if item_count == 0 {
                    0
                } else {
                    self.software_item_index.min(item_count - 1)
                };
            }
            _ => {}
        }
    }

    fn move_to_prev_card(&mut self) {
        match self.screen {
            Screen::Dashboard => {
                let order = self.filtered_dashboard_cards();
                if order.is_empty() {
                    return;
                }
                let current = self.current_dashboard_card();
                let pos = order.iter().position(|card| *card == current).unwrap_or(0);
                let prev = if pos == 0 { order.len() - 1 } else { pos - 1 };
                self.dashboard_card_index = prev;
                let item_count = self.dashboard_items_for_card(order[prev]).len();
                self.dashboard_item_index = if item_count == 0 {
                    0
                } else {
                    self.dashboard_item_index.min(item_count - 1)
                };
            }
            Screen::SoftwareDashboard => {
                let order = self.filtered_software_cards();
                if order.is_empty() {
                    return;
                }
                let current = self.current_software_card();
                let pos = order.iter().position(|card| *card == current).unwrap_or(0);
                let prev = if pos == 0 { order.len() - 1 } else { pos - 1 };
                self.software_card_index = prev;
                let item_count = self.software_items_for_card(order[prev]).len();
                self.software_item_index = if item_count == 0 {
                    0
                } else {
                    self.software_item_index.min(item_count - 1)
                };
            }
            _ => {}
        }
    }

    fn next_investigation_tab(&mut self) {
        self.investigation_tab = match self.investigation_tab {
            InvestigationTab::Summary => InvestigationTab::Evidence,
            InvestigationTab::Evidence => InvestigationTab::Logs,
            InvestigationTab::Logs => InvestigationTab::Actions,
            InvestigationTab::Actions => InvestigationTab::Summary,
        };
        self.investigation_scroll = 0;
        self.detail_focus = if self.investigation_tab == InvestigationTab::Logs {
            DetailFocus::Logs
        } else {
            DetailFocus::Content
        };
        self.refresh_detail_logs();
    }

    fn prev_investigation_tab(&mut self) {
        self.investigation_tab = match self.investigation_tab {
            InvestigationTab::Summary => InvestigationTab::Actions,
            InvestigationTab::Evidence => InvestigationTab::Summary,
            InvestigationTab::Logs => InvestigationTab::Evidence,
            InvestigationTab::Actions => InvestigationTab::Logs,
        };
        self.investigation_scroll = 0;
        self.detail_focus = if self.investigation_tab == InvestigationTab::Logs {
            DetailFocus::Logs
        } else {
            DetailFocus::Content
        };
        self.refresh_detail_logs();
    }

    fn quick_snapshot(&mut self) {
        match create_snapshot(
            &mut self.collector,
            SnapshotLevel::Light,
            None,
            None,
            self.config.privacy_mode,
        ) {
            Ok(snapshot) => {
                if let Err(err) = self.snapshot_store.save(&snapshot) {
                    self.command_message = Some(format!("erro ao salvar snapshot: {err}"));
                    return;
                }
                self.snapshots = self.snapshot_store.list().unwrap_or_default();
                self.refresh_snapshot_cache();
                self.analysis_problems = analysis::build_analysis_problems(
                    &self.system_snapshot,
                    &self.alerts,
                    self.latest_snapshot.as_ref(),
                    self.latest_snapshot_diff.as_ref(),
                );
                self.command_message = Some("snapshot criado".to_string());
            }
            Err(err) => {
                self.command_message = Some(format!("erro ao criar snapshot: {err}"));
            }
        }
    }

    fn snapshot_with_tag(&mut self, tag: Option<String>) {
        match create_snapshot(
            &mut self.collector,
            SnapshotLevel::Light,
            tag.clone(),
            None,
            self.config.privacy_mode,
        ) {
            Ok(snapshot) => {
                if let Err(err) = self.snapshot_store.save(&snapshot) {
                    self.command_message = Some(format!("erro ao salvar snapshot: {err}"));
                    return;
                }
                self.snapshots = self.snapshot_store.list().unwrap_or_default();
                self.refresh_snapshot_cache();
                self.analysis_problems = analysis::build_analysis_problems(
                    &self.system_snapshot,
                    &self.alerts,
                    self.latest_snapshot.as_ref(),
                    self.latest_snapshot_diff.as_ref(),
                );
                let label = tag.unwrap_or_else(|| "snapshot".to_string());
                self.command_message = Some(format!("{label} criado"));
            }
            Err(err) => {
                self.command_message = Some(format!("erro ao criar snapshot: {err}"));
            }
        }
    }

    fn generate_prompt(&mut self, full: bool) {
        let prompt = match self.screen {
            Screen::Analysis => {
                let problems = self.filtered_analysis_problems();
                let Some(problem) = problems.get(self.analysis_index) else {
                    self.command_message = Some("sem problema selecionado".to_string());
                    return;
                };
                build_problem_prompt(
                    &self.system_snapshot,
                    problem,
                    &PromptOptions {
                        full,
                        privacy_mode: self.config.privacy_mode,
                    },
                )
            }
            Screen::SoftwareDashboard | Screen::SoftwareDetail => {
                let card = if self.screen == Screen::SoftwareDetail {
                    self.software_detail.unwrap_or(self.current_software_card())
                } else {
                    self.current_software_card()
                };
                if card != SoftwareCard::Packages {
                    self.command_message = Some("use o card de pacotes".to_string());
                    return;
                }
                let Some(prompt) = self.build_package_update_prompt(full) else {
                    self.command_message = Some("sem diff de pacotes".to_string());
                    return;
                };
                prompt
            }
            _ => {
                let alerts = self.filtered_alerts();
                let Some(alert) = alerts.get(self.alert_index) else {
                    self.command_message = Some("sem alerta selecionado".to_string());
                    return;
                };
                build_prompt(
                    &self.system_snapshot,
                    alert,
                    &PromptOptions {
                        full,
                        privacy_mode: self.config.privacy_mode,
                    },
                )
            }
        };
        self.last_prompt = Some(prompt.clone());
        match self.set_clipboard_text(prompt) {
            Ok(_) => {
                self.command_message = Some("prompt gerado e copiado".to_string());
            }
            Err(err) => {
                self.command_message = Some(format!("prompt gerado, erro clipboard: {err}"));
            }
        }
    }

    fn build_package_update_prompt(&self, full: bool) -> Option<String> {
        let diff = self.latest_snapshot_diff.as_ref()?;
        let limit = if full { 50 } else { 15 };
        let mut changes = Vec::new();
        for change in diff.package_changes.iter().take(limit) {
            changes.push(format!("~ {} {} -> {}", change.name, change.from, change.to));
        }
        for pkg in diff.added_packages.iter().take(limit) {
            changes.push(format!("+ {} {}", pkg.name, pkg.version));
        }
        for pkg in diff.removed_packages.iter().take(limit) {
            changes.push(format!("- {} {}", pkg.name, pkg.version));
        }
        if changes.is_empty() {
            return None;
        }

        let alert = Alert {
            id: "package_update".to_string(),
            severity: Severity::Warning,
            title: "Possivel regressao apos atualizacao".to_string(),
            description: "Mudancas recentes em pacotes podem ter causado a falha.".to_string(),
            evidence: vec![
                crate::core::model::Evidence {
                    label: "Delta".to_string(),
                    value: format!(
                        "+{} / -{} / {} mudancas",
                        diff.added_packages.len(),
                        diff.removed_packages.len(),
                        diff.package_changes.len()
                    ),
                    trend: None,
                },
                crate::core::model::Evidence {
                    label: "Mudancas".to_string(),
                    value: changes.join("\n"),
                    trend: None,
                },
            ],
            hypotheses: vec![
                "Update recente introduziu incompatibilidade".to_string(),
                "Pacote critico foi atualizado/removido".to_string(),
            ],
            recommendations: vec![
                "Revisar historico de updates".to_string(),
                "Testar rollback de pacotes criticos".to_string(),
            ],
            logs: Vec::new(),
            detected_at: Utc::now(),
        };
        Some(build_prompt(
            &self.system_snapshot,
            &alert,
            &PromptOptions {
                full,
                privacy_mode: self.config.privacy_mode,
            },
        ))
    }

    fn export_problem_report(&mut self) {
        let problems = self.filtered_analysis_problems();
        let Some(problem) = problems.get(self.analysis_index) else {
            self.command_message = Some("sem problema selecionado".to_string());
            return;
        };
        let report = build_problem_report(&self.system_snapshot, problem, &self.triage_answers);
        match write_report_to_file(&report) {
            Ok(path) => {
                self.command_message = Some(format!("relatorio salvo em {}", path.display()));
            }
            Err(err) => {
                self.command_message = Some(format!("erro ao salvar relatorio: {err}"));
            }
        }
    }

    fn copy_prompt(&mut self) {
        let Some(prompt) = self.last_prompt.clone() else {
            self.command_message = Some("nenhum prompt gerado".to_string());
            return;
        };
        match self.set_clipboard_text(prompt) {
            Ok(_) => {
                self.command_message = Some("prompt copiado".to_string());
            }
            Err(err) => {
                self.command_message = Some(format!("erro clipboard: {err}"));
            }
        }
    }

    fn set_clipboard_text(&mut self, text: String) -> Result<(), String> {
        if self.clipboard.is_none() {
            self.clipboard = Clipboard::new().ok();
        }
        let Some(clipboard) = self.clipboard.as_mut() else {
            return Err("clipboard indisponivel".to_string());
        };
        clipboard
            .set_text(text)
            .map_err(|err| format!("{err}"))
    }

    fn write_prompt(&mut self) {
        let Some(prompt) = self.last_prompt.clone() else {
            self.command_message = Some("nenhum prompt gerado".to_string());
            return;
        };
        match write_prompt_to_file(&prompt) {
            Ok(path) => {
                self.command_message = Some(format!("prompt salvo em {}", path.display()));
            }
            Err(err) => {
                self.command_message = Some(format!("erro ao salvar prompt: {err}"));
            }
        }
    }

    fn filtered_alerts(&self) -> Vec<Alert> {
        self.alerts
            .iter()
            .filter(|alert| self.severity_filter.allows(&alert.severity))
            .cloned()
            .collect()
    }

    fn filtered_analysis_problems(&self) -> Vec<AnalysisProblem> {
        let mut problems = self.analysis_problems.clone();
        if let Some(query) = &self.search_query {
            let query = query.to_lowercase();
            problems.retain(|problem| analysis_matches(problem, &query));
        }
        if let Some(answers) = &self.triage_answers {
            problems.sort_by(|a, b| {
                triage_score(b, answers)
                    .cmp(&triage_score(a, answers))
                    .then_with(|| b.severity.cmp(&a.severity))
            });
        }
        problems
    }

    fn search_matches(&self) -> Vec<usize> {
        let Some(query) = &self.search_query else {
            return Vec::new();
        };
        let query = query.to_lowercase();
        self.filtered_alerts()
            .iter()
            .enumerate()
            .filter(|(_, alert)| alert_matches(alert, &query))
            .map(|(idx, _)| idx)
            .collect()
    }

    fn analysis_search_matches(&self) -> Vec<usize> {
        let Some(query) = &self.search_query else {
            return Vec::new();
        };
        let query = query.to_lowercase();
        self.filtered_analysis_problems()
            .iter()
            .enumerate()
            .filter(|(_, problem)| analysis_matches(problem, &query))
            .map(|(idx, _)| idx)
            .collect()
    }

    fn search_next(&mut self) {
        match self.screen {
            Screen::DashboardDetail | Screen::SoftwareDetail | Screen::AlertDetail => {
                self.log_list_search_next()
            }
            Screen::Alerts | Screen::Dashboard => {
                let matches = self.search_matches();
                if matches.is_empty() {
                    self.command_message = Some("nenhum resultado".to_string());
                    return;
                }
                if let Some(pos) = matches.iter().position(|idx| *idx == self.alert_index) {
                    let next = (pos + 1) % matches.len();
                    self.alert_index = matches[next];
                } else {
                    self.alert_index = matches[0];
                }
            }
            Screen::Analysis | Screen::Investigation => {
                if self.screen == Screen::Investigation {
                    if self.investigation_tab == InvestigationTab::Logs {
                        self.log_list_search_next();
                    } else {
                        self.move_investigation_scroll(1);
                    }
                    return;
                }
                let matches = self.analysis_search_matches();
                if matches.is_empty() {
                    self.command_message = Some("nenhum resultado".to_string());
                    return;
                }
                if let Some(pos) = matches.iter().position(|idx| *idx == self.analysis_index) {
                    let next = (pos + 1) % matches.len();
                    self.analysis_index = matches[next];
                } else {
                    self.analysis_index = matches[0];
                }
            }
            _ => {}
        }
    }

    fn search_prev(&mut self) {
        match self.screen {
            Screen::DashboardDetail | Screen::SoftwareDetail | Screen::AlertDetail => {
                self.log_list_search_prev()
            }
            Screen::Alerts | Screen::Dashboard => {
                let matches = self.search_matches();
                if matches.is_empty() {
                    self.command_message = Some("nenhum resultado".to_string());
                    return;
                }
                if let Some(pos) = matches.iter().position(|idx| *idx == self.alert_index) {
                    let prev = if pos == 0 { matches.len() - 1 } else { pos - 1 };
                    self.alert_index = matches[prev];
                } else {
                    self.alert_index = matches[0];
                }
            }
            Screen::Analysis | Screen::Investigation => {
                if self.screen == Screen::Investigation {
                    if self.investigation_tab == InvestigationTab::Logs {
                        self.log_list_search_prev();
                    } else {
                        self.move_investigation_scroll(-1);
                    }
                    return;
                }
                let matches = self.analysis_search_matches();
                if matches.is_empty() {
                    self.command_message = Some("nenhum resultado".to_string());
                    return;
                }
                if let Some(pos) = matches.iter().position(|idx| *idx == self.analysis_index) {
                    let prev = if pos == 0 { matches.len() - 1 } else { pos - 1 };
                    self.analysis_index = matches[prev];
                } else {
                    self.analysis_index = matches[0];
                }
            }
            _ => {}
        }
    }

    fn log_list_matches(&self, query: &str) -> Vec<usize> {
        let query = query.to_lowercase();
        self.detail_logs
            .iter()
            .enumerate()
            .filter(|(_, descriptor)| {
                let source = format_log_source(&descriptor.source).to_lowercase();
                descriptor.title.to_lowercase().contains(&query)
                    || descriptor.summary.to_lowercase().contains(&query)
                    || source.contains(&query)
            })
            .map(|(idx, _)| idx)
            .collect()
    }

    fn log_list_search_next(&mut self) {
        let Some(query) = self.log_list_query.as_deref() else {
            return;
        };
        let matches = self.log_list_matches(query);
        if matches.is_empty() {
            self.command_message = Some("nenhum resultado".to_string());
            return;
        }
        let current = self.detail_log_state.selected().unwrap_or(0);
        if let Some(pos) = matches.iter().position(|idx| *idx == current) {
            let next = (pos + 1) % matches.len();
            self.detail_log_state.select(Some(matches[next]));
        } else {
            self.detail_log_state.select(Some(matches[0]));
        }
    }

    fn log_list_search_prev(&mut self) {
        let Some(query) = self.log_list_query.as_deref() else {
            return;
        };
        let matches = self.log_list_matches(query);
        if matches.is_empty() {
            self.command_message = Some("nenhum resultado".to_string());
            return;
        }
        let current = self.detail_log_state.selected().unwrap_or(0);
        if let Some(pos) = matches.iter().position(|idx| *idx == current) {
            let prev = if pos == 0 { matches.len() - 1 } else { pos - 1 };
            self.detail_log_state.select(Some(matches[prev]));
        } else {
            self.detail_log_state.select(Some(matches[0]));
        }
    }

    fn close_log_viewer(&mut self) {
        let next = self.log_viewer_return.unwrap_or(Screen::Dashboard);
        self.log_viewer = None;
        self.log_viewer_return = None;
        self.screen = next;
    }

    fn scroll_log_viewer(&mut self, delta: isize) {
        let height = self.log_viewer_height.max(1);
        let Some(viewer) = self.log_viewer.as_mut() else {
            return;
        };
        let max_scroll = viewer.lines.len().saturating_sub(height);
        let current = viewer.scroll as isize;
        let mut next = current + delta;
        if next < 0 {
            next = 0;
        } else if next as usize > max_scroll {
            next = max_scroll as isize;
        }
        viewer.scroll = next as usize;
    }

    fn scroll_log_viewer_page(&mut self, delta_pages: isize) {
        let height = self.log_viewer_height.max(1) as isize;
        self.scroll_log_viewer(delta_pages * height);
    }

    fn scroll_log_viewer_to(&mut self, position: usize) {
        let height = self.log_viewer_height.max(1);
        let Some(viewer) = self.log_viewer.as_mut() else {
            return;
        };
        let max_scroll = viewer.lines.len().saturating_sub(height);
        viewer.scroll = position.min(max_scroll);
    }

    fn scroll_log_viewer_to_bottom(&mut self) {
        let height = self.log_viewer_height.max(1);
        let Some(viewer) = self.log_viewer.as_mut() else {
            return;
        };
        let max_scroll = viewer.lines.len().saturating_sub(height);
        viewer.scroll = max_scroll;
    }

    fn update_log_viewer_matches(&mut self) {
        let Some(viewer) = self.log_viewer.as_mut() else {
            return;
        };
        let Some(query) = viewer.search_query.as_ref() else {
            viewer.search_matches.clear();
            viewer.search_index = 0;
            return;
        };
        let needle = query.to_lowercase();
        viewer.search_matches = viewer
            .lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.to_lowercase().contains(&needle))
            .map(|(idx, _)| idx)
            .collect();
        viewer.search_index = 0;
    }

    fn log_viewer_search_next(&mut self) {
        let height = self.log_viewer_height.max(1);
        let mut message = None;
        if let Some(viewer) = self.log_viewer.as_mut() {
            if viewer.search_matches.is_empty() {
                message = Some("nenhum resultado".to_string());
            } else {
                let pos = viewer.search_index % viewer.search_matches.len();
                let line = viewer.search_matches[pos];
                viewer.search_index = (pos + 1) % viewer.search_matches.len();
                let max_scroll = viewer.lines.len().saturating_sub(height);
                viewer.scroll = line.min(max_scroll);
            }
        }
        if let Some(message) = message {
            self.command_message = Some(message);
        }
    }

    fn log_viewer_search_prev(&mut self) {
        let height = self.log_viewer_height.max(1);
        let mut message = None;
        if let Some(viewer) = self.log_viewer.as_mut() {
            if viewer.search_matches.is_empty() {
                message = Some("nenhum resultado".to_string());
            } else {
                let pos = if viewer.search_index == 0 {
                    viewer.search_matches.len() - 1
                } else {
                    viewer.search_index - 1
                };
                viewer.search_index = pos;
                let line = viewer.search_matches[pos];
                let max_scroll = viewer.lines.len().saturating_sub(height);
                viewer.scroll = line.min(max_scroll);
            }
        }
        if let Some(message) = message {
            self.command_message = Some(message);
        }
    }
}

fn init_terminal() -> Result<Terminal<ratatui::backend::CrosstermBackend<Stdout>>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = ratatui::backend::CrosstermBackend::new(stdout);
    Ok(Terminal::new(backend)?)
}

fn restore_terminal(
    terminal: &mut Terminal<ratatui::backend::CrosstermBackend<Stdout>>,
) -> Result<()> {
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen, DisableMouseCapture)?;
    terminal.show_cursor()?;
    Ok(())
}

fn list_state(len: usize, selected: usize) -> ratatui::widgets::ListState {
    let mut state = ratatui::widgets::ListState::default();
    if len > 0 {
        state.select(Some(selected.min(len - 1)));
    }
    state
}

fn centered_rect_percent(percent_x: u16, percent_y: u16, rect: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints(
            [
                Constraint::Percentage((100 - percent_y) / 2),
                Constraint::Percentage(percent_y),
                Constraint::Percentage((100 - percent_y) / 2),
            ]
            .as_ref(),
        )
        .split(rect);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints(
            [
                Constraint::Percentage((100 - percent_x) / 2),
                Constraint::Percentage(percent_x),
                Constraint::Percentage((100 - percent_x) / 2),
            ]
            .as_ref(),
        )
        .split(popup_layout[1])[1]
}

fn centered_rect_fixed(width: u16, height: u16, rect: Rect) -> Rect {
    let height = height.min(rect.height.saturating_sub(2)).max(3);
    let width = width.min(rect.width.saturating_sub(2)).max(10);
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints(
            [
                Constraint::Length((rect.height.saturating_sub(height)) / 2),
                Constraint::Length(height),
                Constraint::Min(0),
            ]
            .as_ref(),
        )
        .split(rect);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints(
            [
                Constraint::Length((rect.width.saturating_sub(width)) / 2),
                Constraint::Length(width),
                Constraint::Min(0),
            ]
            .as_ref(),
        )
        .split(popup_layout[1])[1]
}

fn write_prompt_to_file(prompt: &str) -> Result<std::path::PathBuf> {
    let name = format!("rgs_prompt_{}.txt", Utc::now().format("%Y%m%d_%H%M%S"));
    let path = std::env::current_dir()?.join(name);
    std::fs::write(&path, prompt)?;
    Ok(path)
}

fn write_report_to_file(report: &str) -> Result<std::path::PathBuf> {
    let name = format!("rgs_report_{}.txt", Utc::now().format("%Y%m%d_%H%M%S"));
    let path = std::env::current_dir()?.join(name);
    std::fs::write(&path, report)?;
    Ok(path)
}

fn load_snapshot_cache(
    store: &SnapshotStore,
    snapshots: &[SnapshotMetadata],
) -> (Option<Snapshot>, Option<Snapshot>, Option<SnapshotDiff>) {
    let latest = snapshots.get(0).and_then(|meta| store.load(&meta.id).ok());
    let previous = snapshots.get(1).and_then(|meta| store.load(&meta.id).ok());
    let diff = match (previous.as_ref(), latest.as_ref()) {
        (Some(previous), Some(latest)) => Some(diff_snapshots(previous, latest)),
        _ => None,
    };
    (latest, previous, diff)
}

fn alert_matches(alert: &Alert, query: &str) -> bool {
    alert.title.to_lowercase().contains(query) || alert.description.to_lowercase().contains(query)
}

fn analysis_matches(problem: &AnalysisProblem, query: &str) -> bool {
    problem.title.to_lowercase().contains(query)
        || problem.description.to_lowercase().contains(query)
        || problem_category_label(&problem.classification)
            .to_lowercase()
            .contains(query)
}

fn analysis_problem_label(problem: &AnalysisProblem) -> String {
    format!(
        "[{}][{}][{}] {}",
        severity_label(&problem.severity),
        problem_category_label(&problem.classification),
        confidence_label(&problem.confidence),
        problem.title
    )
}

fn problem_category_label(category: &ProblemCategory) -> &'static str {
    match category {
        ProblemCategory::Hardware => "Hardware",
        ProblemCategory::DriverKernel => "Driver/Kernel",
        ProblemCategory::Service => "Servico",
        ProblemCategory::SoftwareUpdate => "Software",
        ProblemCategory::Configuration => "Config",
        ProblemCategory::Network => "Rede",
        ProblemCategory::Power => "Energia",
        ProblemCategory::Indeterminate => "Indeterminado",
    }
}

fn confidence_label(confidence: &crate::core::model::Confidence) -> &'static str {
    match confidence {
        crate::core::model::Confidence::High => "alta",
        crate::core::model::Confidence::Medium => "media",
        crate::core::model::Confidence::Low => "baixa",
    }
}

fn triage_step_content(step: usize) -> (&'static str, &'static [&'static str]) {
    const SYMPTOMS: [&str; 8] = [
        "Sem internet",
        "Lento / travando",
        "Sem audio",
        "Sem video / monitor",
        "Periferico nao funciona",
        "Disco cheio",
        "Bateria ruim",
        "Outro",
    ];
    const STARTS: [&str; 5] = [
        "Agora",
        "Hoje",
        "Apos atualizacao",
        "Apos troca de hardware",
        "Nao sei",
    ];
    const CONTINUITY: [&str; 2] = ["Continuo", "Intermitente"];

    match step {
        0 => ("Qual o sintoma principal?", &SYMPTOMS),
        1 => ("Quando comecou?", &STARTS),
        _ => ("O problema e continuo ou intermitente?", &CONTINUITY),
    }
}

fn triage_answers_from_state(state: &TriageState) -> TriageAnswers {
    let symptom = match state.selections[0] {
        0 => TriageSymptom::NoInternet,
        1 => TriageSymptom::Slow,
        2 => TriageSymptom::NoAudio,
        3 => TriageSymptom::NoVideo,
        4 => TriageSymptom::Peripheral,
        5 => TriageSymptom::DiskFull,
        6 => TriageSymptom::Battery,
        _ => TriageSymptom::Other,
    };
    let started = match state.selections[1] {
        0 => TriageStart::Now,
        1 => TriageStart::Today,
        2 => TriageStart::AfterUpdate,
        3 => TriageStart::AfterHardware,
        _ => TriageStart::Unknown,
    };
    let continuity = match state.selections[2] {
        0 => TriageContinuity::Continuous,
        _ => TriageContinuity::Intermittent,
    };
    TriageAnswers {
        symptom,
        started,
        continuity,
    }
}

fn triage_window(started: TriageStart) -> Option<chrono::Duration> {
    match started {
        TriageStart::Now => Some(chrono::Duration::minutes(30)),
        TriageStart::Today => Some(chrono::Duration::hours(6)),
        TriageStart::AfterUpdate => Some(chrono::Duration::hours(24)),
        TriageStart::AfterHardware => Some(chrono::Duration::hours(72)),
        TriageStart::Unknown => None,
    }
}

fn triage_summary(answers: &TriageAnswers) -> String {
    let symptom = match answers.symptom {
        TriageSymptom::NoInternet => "Sem internet",
        TriageSymptom::Slow => "Lento",
        TriageSymptom::NoAudio => "Sem audio",
        TriageSymptom::NoVideo => "Sem video",
        TriageSymptom::Peripheral => "Periferico",
        TriageSymptom::DiskFull => "Disco cheio",
        TriageSymptom::Battery => "Bateria",
        TriageSymptom::Other => "Outro",
    };
    let started = match answers.started {
        TriageStart::Now => "agora",
        TriageStart::Today => "hoje",
        TriageStart::AfterUpdate => "apos update",
        TriageStart::AfterHardware => "apos hardware",
        TriageStart::Unknown => "nao sei",
    };
    let continuity = match answers.continuity {
        TriageContinuity::Continuous => "continuo",
        TriageContinuity::Intermittent => "intermitente",
    };
    format!("{symptom} | {started} | {continuity}")
}

fn triage_score(problem: &AnalysisProblem, answers: &TriageAnswers) -> u8 {
    let mut score = 0u8;
    match answers.symptom {
        TriageSymptom::NoInternet => {
            if matches!(
                problem.classification,
                ProblemCategory::Network | ProblemCategory::Service | ProblemCategory::DriverKernel
            ) {
                score += 3;
            }
        }
        TriageSymptom::Slow => {
            if matches!(
                problem.classification,
                ProblemCategory::Hardware | ProblemCategory::SoftwareUpdate | ProblemCategory::DriverKernel
            ) {
                score += 2;
            }
        }
        TriageSymptom::NoAudio => {
            if matches!(problem.classification, ProblemCategory::Service | ProblemCategory::DriverKernel) {
                score += 3;
            }
        }
        TriageSymptom::NoVideo => {
            if matches!(
                problem.classification,
                ProblemCategory::DriverKernel | ProblemCategory::Hardware | ProblemCategory::Service
            ) {
                score += 3;
            }
        }
        TriageSymptom::Peripheral => {
            if matches!(problem.classification, ProblemCategory::DriverKernel | ProblemCategory::Hardware) {
                score += 2;
            }
        }
        TriageSymptom::DiskFull => {
            if matches!(problem.classification, ProblemCategory::Hardware) {
                score += 3;
            }
        }
        TriageSymptom::Battery => {
            if matches!(problem.classification, ProblemCategory::Power) {
                score += 3;
            }
        }
        TriageSymptom::Other => {}
    }

    match answers.started {
        TriageStart::AfterUpdate => {
            if problem.classification == ProblemCategory::SoftwareUpdate {
                score += 2;
            }
        }
        TriageStart::AfterHardware => {
            if matches!(
                problem.classification,
                ProblemCategory::Hardware | ProblemCategory::DriverKernel
            ) {
                score += 2;
            }
        }
        _ => {}
    }
    score
}

fn build_investigation_summary(problem: &AnalysisProblem) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    lines.push(Line::from(format!("Titulo: {}", problem.title)));
    lines.push(Line::from(format!(
        "Severidade: {:?} | Classificacao: {} | Confianca: {}",
        problem.severity,
        problem_category_label(&problem.classification),
        confidence_label(&problem.confidence)
    )));
    lines.push(Line::from(format!("Descricao: {}", problem.description)));
    let impact = match problem.severity {
        Severity::Critical => "alto",
        Severity::Warning => "medio",
        Severity::Info => "baixo",
    };
    lines.push(Line::from(format!("Impacto: {impact}")));
    if !problem.hypotheses.is_empty() {
        lines.push(Line::from("Hipoteses:"));
        for hypothesis in &problem.hypotheses {
            lines.push(Line::from(format!("- {hypothesis}")));
        }
    }
    if !problem.recommendations.is_empty() {
        lines.push(Line::from("Acoes sugeridas:"));
        for rec in &problem.recommendations {
            lines.push(Line::from(format!("- {rec}")));
        }
    }
    lines
}

fn build_investigation_evidence(problem: &AnalysisProblem) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if problem.evidence.is_empty() {
        lines.push(Line::from("Sem evidencias detalhadas."));
        return lines;
    }
    lines.push(Line::from("Evidencias:"));
    for evidence in &problem.evidence {
        if let Some(trend) = &evidence.trend {
            lines.push(Line::from(format!(
                "- {}: {} ({})",
                evidence.label, evidence.value, trend
            )));
        } else {
            lines.push(Line::from(format!(
                "- {}: {}",
                evidence.label, evidence.value
            )));
        }
    }
    lines
}

fn build_investigation_actions(problem: &AnalysisProblem) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    lines.push(Line::from("Acoes e atalhos:"));
    lines.push(Line::from("- p/P: gerar prompt IA (curto/completo)"));
    lines.push(Line::from("- b/a: snapshot before/after"));
    lines.push(Line::from("- r: exportar relatorio"));
    lines.push(Line::from("- Enter: abrir log selecionado (aba Logs)"));
    if !problem.recommendations.is_empty() {
        lines.push(Line::from("Testes sugeridos:"));
        for rec in &problem.recommendations {
            lines.push(Line::from(format!("- {rec}")));
        }
    }
    lines
}

fn build_problem_report(
    snapshot: &SystemSnapshot,
    problem: &AnalysisProblem,
    triage: &Option<TriageAnswers>,
) -> String {
    let mut sections = Vec::new();
    sections.push(format!(
        "Relatorio rgs - {}",
        Utc::now().format("%Y-%m-%d %H:%M:%S")
    ));
    if let Some(info) = snapshot.system_info.value.as_ref() {
        let mut context = Vec::new();
        if let Some(distro) = &info.distro {
            context.push(format!("Distro: {distro}"));
        }
        if let Some(kernel) = &info.kernel_version {
            context.push(format!("Kernel: {kernel}"));
        }
        if let Some(arch) = &info.arch {
            context.push(format!("Arquitetura: {arch}"));
        }
        if let Some(hostname) = &info.hostname {
            context.push(format!("Hostname: {hostname}"));
        }
        sections.push(format!("Contexto do sistema\n{}", context.join("\n")));
    }
    sections.push(format!(
        "Problema\nTitulo: {}\nSeveridade: {:?}\nClassificacao: {}\nConfianca: {}\n{}",
        problem.title,
        problem.severity,
        problem_category_label(&problem.classification),
        confidence_label(&problem.confidence),
        problem.description
    ));
    if let Some(answers) = triage.as_ref() {
        sections.push(format!("Triagem\n{}", triage_summary(answers)));
    }
    if problem.evidence.is_empty() {
        sections.push("Evidencias\nNenhuma evidencia detalhada.".to_string());
    } else {
        let mut lines = Vec::new();
        for evidence in &problem.evidence {
            if let Some(trend) = &evidence.trend {
                lines.push(format!(
                    "- {}: {} ({})",
                    evidence.label, evidence.value, trend
                ));
            } else {
                lines.push(format!("- {}: {}", evidence.label, evidence.value));
            }
        }
        sections.push(format!("Evidencias\n{}", lines.join("\n")));
    }
    if problem.recommendations.is_empty() {
        sections.push("Acoes sugeridas\nSem recomendacoes.".to_string());
    } else {
        let mut lines = Vec::new();
        for rec in &problem.recommendations {
            lines.push(format!("- {rec}"));
        }
        sections.push(format!("Acoes sugeridas\n{}", lines.join("\n")));
    }
    sections.join("\n\n")
}

fn availability_line<T>(label: &str, data: &DataPoint<T>) -> Option<Line<'static>> {
    match &data.availability {
        Availability::Available => None,
        Availability::Partial { reason } => Some(Line::from(format!("{label}: parcial ({reason})"))),
        Availability::Unavailable { reason } => {
            let note = if data.provenance.required.requires_root {
                "Requer privilegios (root)".to_string()
            } else {
                reason.clone()
            };
            Some(Line::from(format!("{label}: indisponivel ({note})")))
        }
    }
}

fn optional_value(value: Option<String>) -> (String, Style) {
    match value {
        Some(value) if !value.trim().is_empty() => (value, Style::default()),
        _ => ("n/a".to_string(), Style::default().fg(Color::DarkGray)),
    }
}

fn summarize_boot_params(params: &str) -> String {
    let mut iter = params.split_whitespace();
    let mut parts = Vec::new();
    for _ in 0..4 {
        if let Some(part) = iter.next() {
            parts.push(part);
        }
    }
    let mut summary = parts.join(" ");
    if iter.next().is_some() {
        summary.push_str(" ...");
    }
    if summary.is_empty() {
        "n/a".to_string()
    } else {
        summary
    }
}

fn driver_summary(entries: &[crate::core::model::DriverEntry]) -> (String, Style) {
    if entries.is_empty() {
        return ("nenhum".to_string(), Style::default().fg(Color::DarkGray));
    }
    let mut names = entries
        .iter()
        .filter_map(|entry| entry.driver.clone())
        .collect::<Vec<_>>();
    if names.is_empty() {
        return ("n/a".to_string(), Style::default().fg(Color::DarkGray));
    }
    names.sort();
    names.dedup();
    let shown = names.iter().take(3).cloned().collect::<Vec<_>>();
    let mut summary = shown.join(", ");
    if names.len() > shown.len() {
        summary.push_str(&format!(" (+{})", names.len() - shown.len()));
    }
    (summary, Style::default())
}

fn kernel_changed_since_snapshot(
    software: &crate::core::model::SoftwareMetrics,
    snapshot: Option<&Snapshot>,
) -> Option<(String, Style)> {
    let current = software.kernel.kernel_version.as_ref()?;
    let last = snapshot
        .and_then(|snap| snap.data.system_info.value.as_ref())
        .and_then(|info| info.kernel_version.as_ref())?;
    if current != last {
        Some((format!("{last} -> {current}"), Style::default().fg(Color::Yellow)))
    } else {
        Some(("nao".to_string(), Style::default().fg(Color::Green)))
    }
}

fn driver_changes_since_snapshot(
    software: &crate::core::model::SoftwareMetrics,
    snapshot: Option<&Snapshot>,
) -> Option<(String, Style)> {
    let previous = snapshot
        .and_then(|snap| snap.data.software.as_ref())
        .and_then(|data| data.value.as_ref())?;
    let count = driver_change_count(&software.kernel.gpu, &previous.kernel.gpu)
        + driver_change_count(&software.kernel.network, &previous.kernel.network)
        + driver_change_count(&software.kernel.storage, &previous.kernel.storage);
    if count == 0 {
        Some(("nenhuma".to_string(), Style::default().fg(Color::Green)))
    } else {
        Some((format!("{count} mudanca(s)"), Style::default().fg(Color::Yellow)))
    }
}

fn driver_change_count(
    current: &[crate::core::model::DriverEntry],
    previous: &[crate::core::model::DriverEntry],
) -> usize {
    let mut count = 0usize;
    for entry in current {
        let prev_driver = previous
            .iter()
            .find(|prev| prev.device == entry.device)
            .and_then(|prev| prev.driver.clone());
        if entry.driver != prev_driver {
            count += 1;
        }
    }
    count
}

fn config_changes_since_snapshot(
    software: &crate::core::model::SoftwareMetrics,
    snapshot: Option<&Snapshot>,
) -> Option<(String, Style)> {
    let previous = snapshot
        .and_then(|snap| snap.data.software.as_ref())
        .and_then(|data| data.value.as_ref())?;
    let mut changes = Vec::new();
    if software.config.hostname != previous.config.hostname {
        changes.push("hostname");
    }
    if software.config.timezone != previous.config.timezone {
        changes.push("timezone");
    }
    if software.config.locale != previous.config.locale {
        changes.push("locale");
    }
    if software.config.display_backend != previous.config.display_backend {
        changes.push("display");
    }
    if software.config.cgroup_v2 != previous.config.cgroup_v2 {
        changes.push("cgroup_v2");
    }
    if changes.is_empty() {
        Some(("nenhuma".to_string(), Style::default().fg(Color::Green)))
    } else {
        Some((
            format!("{} ({})", changes.len(), changes.join(", ")),
            Style::default().fg(Color::Yellow),
        ))
    }
}

fn sandbox_summary(info: &crate::core::model::SandboxInfo) -> String {
    if !info.available {
        return "ausente".to_string();
    }
    let installed = info
        .installed
        .map(|value| value.to_string())
        .unwrap_or_else(|| "n/a".to_string());
    let active = info
        .active
        .map(|value| value.to_string())
        .unwrap_or_else(|| "n/a".to_string());
    format!("{installed} inst | {active} ativos")
}

fn sandbox_detail_lines(info: &crate::core::model::SandboxInfo) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    lines.push(Line::from(format!(
        "Disponivel: {}",
        if info.available { "sim" } else { "nao" }
    )));
    lines.push(Line::from(format!(
        "Instalados: {}",
        info.installed
            .map(|value| value.to_string())
            .unwrap_or_else(|| "n/a".to_string())
    )));
    lines.push(Line::from(format!(
        "Ativos: {}",
        info.active
            .map(|value| value.to_string())
            .unwrap_or_else(|| "n/a".to_string())
    )));
    lines
}

fn format_duration(seconds: u64) -> String {
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3_600;
    let minutes = (seconds % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else {
        format!("{minutes}m")
    }
}

fn dashboard_card_order() -> &'static [DashboardCard] {
    const CARDS: [DashboardCard; 14] = [
        DashboardCard::Cpu,
        DashboardCard::Memory,
        DashboardCard::Disks,
        DashboardCard::Network,
        DashboardCard::Sensors,
        DashboardCard::Power,
        DashboardCard::Gpu,
        DashboardCard::Displays,
        DashboardCard::AudioOutput,
        DashboardCard::AudioInput,
        DashboardCard::Bluetooth,
        DashboardCard::Usb,
        DashboardCard::Serial,
        DashboardCard::Cameras,
    ];
    &CARDS
}

fn dashboard_card_titles() -> Vec<(DashboardCard, &'static str)> {
    dashboard_card_order()
        .iter()
        .map(|card| (*card, card_title(*card)))
        .collect()
}

fn dashboard_columns(width: u16) -> usize {
    if width >= 140 {
        3
    } else if width >= 90 {
        2
    } else {
        1
    }
}

fn max_dashboard_scroll_row(row_heights: &[usize], area_height: u16) -> usize {
    if row_heights.is_empty() {
        return 0;
    }
    let total = row_heights.iter().sum::<usize>();
    let mut prefix = 0usize;
    let mut max_row = 0usize;
    for (idx, height) in row_heights.iter().enumerate() {
        let remaining = total.saturating_sub(prefix);
        if remaining <= area_height as usize {
            max_row = idx;
            break;
        }
        prefix = prefix.saturating_add(*height);
        max_row = idx + 1;
    }
    max_row.min(row_heights.len().saturating_sub(1))
}

fn visible_dashboard_rows(row_heights: &[usize], area_height: u16, start_row: usize) -> usize {
    let mut used = 0usize;
    let mut visible = 0usize;
    for height in row_heights.iter().skip(start_row) {
        if used.saturating_add(*height) > area_height as usize {
            break;
        }
        used += *height;
        visible += 1;
    }
    visible.max(1)
}

fn ensure_dashboard_focus_visible(
    row_heights: &[usize],
    area_height: u16,
    focus_row: usize,
    current_scroll: usize,
) -> usize {
    if row_heights.is_empty() {
        return 0;
    }
    let mut scroll = current_scroll;
    for _ in 0..2 {
        let visible = visible_dashboard_rows(row_heights, area_height, scroll);
        if focus_row < scroll {
            scroll = focus_row;
        } else if focus_row >= scroll + visible {
            scroll = focus_row.saturating_sub(visible.saturating_sub(1));
        }
    }
    let max_scroll = max_dashboard_scroll_row(row_heights, area_height);
    scroll.min(max_scroll)
}

fn ensure_list_state_visible(state: &mut ListState, len: usize, view_height: u16) {
    let Some(selected) = state.selected() else {
        return;
    };
    if len == 0 {
        return;
    }
    let height = view_height as usize;
    if height == 0 {
        return;
    }
    let mut offset = state.offset();
    if selected < offset {
        offset = selected;
    } else if selected >= offset.saturating_add(height) {
        offset = selected.saturating_sub(height.saturating_sub(1));
    }
    let max_offset = len.saturating_sub(height);
    offset = offset.min(max_offset);
    *state.offset_mut() = offset;
}

fn compute_network_rate(
    prev_sample: Option<(NetworkMetrics, Instant)>,
    current: Option<&NetworkMetrics>,
    now: Instant,
) -> Option<NetworkRate> {
    let current = current?;
    let (prev, prev_at) = prev_sample?;
    let active = current.active_interface.as_ref()?;
    let current_iface = current.interfaces.iter().find(|iface| &iface.name == active)?;
    let prev_iface = prev.interfaces.iter().find(|iface| iface.name == current_iface.name)?;
    let elapsed = now.duration_since(prev_at).as_secs_f64();
    if elapsed <= 0.0 {
        return None;
    }
    let rx = current_iface
        .rx_bytes
        .saturating_sub(prev_iface.rx_bytes) as f64
        / elapsed;
    let tx = current_iface
        .tx_bytes
        .saturating_sub(prev_iface.tx_bytes) as f64
        / elapsed;
    Some(NetworkRate {
        rx_per_sec: rx,
        tx_per_sec: tx,
    })
}

fn restricted_fields_count<T>(data: &DataPoint<T>) -> usize {
    data.missing_fields
        .iter()
        .filter(|field| matches!(field.reason, MissingReason::Permission))
        .count()
}

fn format_data_source(source: &DataSource) -> String {
    match source {
        DataSource::Procfs => "procfs".to_string(),
        DataSource::Sysfs => "sysfs".to_string(),
        DataSource::Sysinfo => "sysinfo".to_string(),
        DataSource::Filesystem => "fs".to_string(),
        DataSource::LogFile => "logfile".to_string(),
        DataSource::Journal => "journal".to_string(),
        DataSource::KernelRingBuffer => "kernel".to_string(),
        DataSource::Command(name) => format!("command:{name}"),
        DataSource::Unknown => "unknown".to_string(),
    }
}

fn availability_label(availability: ConsumerAvailability) -> &'static str {
    match availability {
        ConsumerAvailability::Available => "available",
        ConsumerAvailability::Restricted => "restricted",
        ConsumerAvailability::NotSupported => "not-supported",
    }
}

fn format_optional_bytes(value: Option<u64>) -> String {
    value.map(format_bytes).unwrap_or_else(|| "n/a".to_string())
}

fn format_consumer_value(
    value: Option<u64>,
    availability: ConsumerAvailability,
    pending: bool,
) -> String {
    let mut label = match availability {
        ConsumerAvailability::NotSupported => "n/a".to_string(),
        ConsumerAvailability::Restricted => {
            if let Some(value) = value {
                format!("{} (restrito)", format_bytes(value))
            } else {
                "restrito (root)".to_string()
            }
        }
        ConsumerAvailability::Available => value.map(format_bytes).unwrap_or_else(|| "n/a".to_string()),
    };
    if pending {
        label.push_str(" (calculando...)");
    }
    label
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "sim"
    } else {
        "nao"
    }
}

const STORAGE_WARN_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const STORAGE_CRITICAL_BYTES: u64 = 10 * 1024 * 1024 * 1024;

fn consumer_status(bytes: Option<u64>, availability: ConsumerAvailability) -> (&'static str, Style) {
    if availability == ConsumerAvailability::NotSupported {
        return ("n/a", Style::default().fg(Color::DarkGray));
    }
    match bytes {
        Some(value) if value >= STORAGE_CRITICAL_BYTES => ("critical", Style::default().fg(Color::Red)),
        Some(value) if value >= STORAGE_WARN_BYTES => ("warn", Style::default().fg(Color::Yellow)),
        Some(_) => ("ok", Style::default()),
        None => ("n/a", Style::default().fg(Color::DarkGray)),
    }
}

fn format_log_source(source: &LogSource) -> String {
    let backend = match &source.backend {
        LogBackend::Journal => "journal".to_string(),
        LogBackend::Dmesg => "dmesg".to_string(),
        LogBackend::File(path) => {
            let name = std::path::Path::new(path)
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or(path);
            format!("file:{name}")
        }
        LogBackend::Command(cmd) => format!("cmd:{cmd}"),
        LogBackend::ProviderSpecific(name) => name.to_string(),
    };
    if source.backend_name.is_empty() {
        return backend;
    }
    if matches!(source.backend, LogBackend::File(_)) {
        return backend;
    }
    source.backend_name.clone()
}

fn format_storage_kind(kind: &StorageKind) -> &'static str {
    match kind {
        StorageKind::Hdd => "HDD",
        StorageKind::Ssd => "SSD",
        StorageKind::Nvme => "NVMe",
    }
}

fn format_battery_state(state: &BatteryState) -> &'static str {
    match state {
        BatteryState::Charging => "charging",
        BatteryState::Discharging => "discharging",
        BatteryState::Full => "full",
        BatteryState::Unknown => "unknown",
    }
}

fn format_power_state(summary: &PowerSummary) -> String {
    let mut parts = Vec::new();
    match summary.ac_online {
        Some(true) => parts.push("AC".to_string()),
        Some(false) => parts.push("battery".to_string()),
        None => parts.push("n/a".to_string()),
    }
    if let Some(state) = summary.state.as_ref() {
        parts.push(format_battery_state(state).to_string());
    }
    parts.join(" | ")
}

fn format_sensor_reading(reading: &SensorReading) -> String {
    let value = match reading.unit {
        SensorUnit::Celsius => format!("{:.1}C", reading.value),
        SensorUnit::Rpm => format!("{:.0} RPM", reading.value),
    };
    let mut line = format!("- {}: {}", reading.label, value);
    if reading.unit == SensorUnit::Celsius {
        let limits = format_temp_limits(reading.high, reading.crit);
        if !limits.is_empty() {
            line.push_str(&format!(" ({limits})"));
        }
    }
    if let Some(chip) = &reading.chip {
        line.push_str(&format!(" [{chip}]"));
    }
    line
}

fn format_temp_limits(high: Option<f32>, crit: Option<f32>) -> String {
    let mut parts = Vec::new();
    if let Some(value) = high {
        parts.push(format!("high {:.1}C", value));
    }
    if let Some(value) = crit {
        parts.push(format!("crit {:.1}C", value));
    }
    parts.join(", ")
}

fn format_energy_wh(value: u64) -> String {
    format!("{:.2} Wh", value as f64 / 1_000_000.0)
}

fn format_percent(value: f32) -> String {
    format!("{value:.1}%")
}

fn format_rate(value: f64) -> String {
    format_bytes(value.round() as u64)
}

fn percent_of(value: u64, total: u64) -> f32 {
    if total == 0 {
        0.0
    } else {
        (value as f32 / total as f32) * 100.0
    }
}

fn format_requirement(req: &AccessRequirement) -> String {
    let mut parts = Vec::new();
    if req.requires_root {
        parts.push("root".to_string());
    }
    if !req.required_groups.is_empty() {
        parts.push(format!("grupo {}", req.required_groups.join(",")));
    }
    if !req.required_caps.is_empty() {
        parts.push(format!("cap {}", req.required_caps.join(",")));
    }
    if parts.is_empty() {
        "nao especificado".to_string()
    } else {
        parts.join(", ")
    }
}

fn format_missing_reason(reason: &MissingReason) -> &'static str {
    match reason {
        MissingReason::Permission => "permissao",
        MissingReason::NotSupported => "nao suportado",
        MissingReason::NotAvailable => "nao disponivel",
    }
}

fn append_missing_fields(lines: &mut Vec<Line>, fields: &[MissingField]) {
    if fields.is_empty() {
        return;
    }
    lines.push(Line::from("Campos indisponiveis:"));
    for field in fields {
        let reason = format_missing_reason(&field.reason);
        let requirement = format_requirement(&field.requirement);
        lines.push(Line::from(format!(
            "- {}: {} (requisito: {})",
            field.name, reason, requirement
        )));
        if let Some(backend) = &field.backend {
            lines.push(Line::from(format!("  backend: {backend}")));
        }
    }
}

fn append_provenance(lines: &mut Vec<Line>, provenance: &Provenance) {
    let source = format_data_source(&provenance.source);
    let requirement = format_requirement(&provenance.required);
    lines.push(Line::from(format!(
        "Fonte: {source} (req: {requirement})"
    )));
}

fn audio_device_label_from(devices: &[AudioDevice], id: &str) -> String {
    devices
        .iter()
        .find(|device| device.id == id)
        .map(|device| device.name.clone())
        .unwrap_or_else(|| id.to_string())
}

fn format_connector_status(status: &ConnectorStatus) -> &'static str {
    match status {
        ConnectorStatus::Connected => "connected",
        ConnectorStatus::Disconnected => "disconnected",
        ConnectorStatus::Unknown => "unknown",
    }
}

fn format_display_mode(mode: &DisplayMode) -> String {
    match mode.refresh_hz {
        Some(refresh) => format!("{}x{}@{refresh:.0}Hz", mode.width, mode.height),
        None => format!("{}x{}", mode.width, mode.height),
    }
}

fn format_option_bool(value: Option<bool>) -> String {
    match value {
        Some(true) => "sim".to_string(),
        Some(false) => "nao".to_string(),
        None => "n/a".to_string(),
    }
}

fn format_option_percent(value: Option<u8>) -> String {
    value
        .map(|value| format!("{value}%"))
        .unwrap_or_else(|| "n/a".to_string())
}

fn format_serial_kind(kind: &SerialPortKind) -> &'static str {
    match kind {
        SerialPortKind::Onboard => "onboard",
        SerialPortKind::UsbSerial => "usb-serial",
        SerialPortKind::UsbAcm => "usb-acm",
        SerialPortKind::Unknown => "unknown",
    }
}

fn card_has_list(card: DashboardCard) -> bool {
    matches!(
        card,
        DashboardCard::Cpu
            | DashboardCard::Memory
            | DashboardCard::Disks
            | DashboardCard::Network
            | DashboardCard::Sensors
            | DashboardCard::Power
            | DashboardCard::Gpu
            | DashboardCard::Displays
            | DashboardCard::AudioOutput
            | DashboardCard::AudioInput
            | DashboardCard::Bluetooth
            | DashboardCard::Usb
            | DashboardCard::Serial
            | DashboardCard::Cameras
    )
}

fn card_title(card: DashboardCard) -> &'static str {
    match card {
        DashboardCard::Cpu => "CPU",
        DashboardCard::Memory => "Memoria",
        DashboardCard::Disks => "Discos/FS",
        DashboardCard::Network => "Rede",
        DashboardCard::Sensors => "Sensores",
        DashboardCard::Power => "Energia",
        DashboardCard::Gpu => "GPU/Video",
        DashboardCard::Displays => "Monitores",
        DashboardCard::AudioOutput => "Audio saida",
        DashboardCard::AudioInput => "Microfones",
        DashboardCard::Bluetooth => "Bluetooth",
        DashboardCard::Usb => "USB",
        DashboardCard::Serial => "Portas",
        DashboardCard::Cameras => "Cameras",
    }
}

fn dashboard_card_matches(card: &DashboardCard, items: &[DashboardItem], query: &str) -> bool {
    if card_title(*card).to_lowercase().contains(query) {
        return true;
    }
    items.iter().filter(|item| item.card == *card).any(|item| {
        item.label.to_lowercase().contains(query) || item.value.to_lowercase().contains(query)
    })
}

fn software_card_order() -> &'static [SoftwareCard] {
    const CARDS: [SoftwareCard; 5] = [
        SoftwareCard::KernelDrivers,
        SoftwareCard::Services,
        SoftwareCard::Packages,
        SoftwareCard::Sandboxes,
        SoftwareCard::Config,
    ];
    &CARDS
}

fn software_card_titles() -> Vec<(SoftwareCard, &'static str)> {
    software_card_order()
        .iter()
        .map(|card| (*card, software_card_title(*card)))
        .collect()
}

fn software_card_title(card: SoftwareCard) -> &'static str {
    match card {
        SoftwareCard::KernelDrivers => "Kernel/Drivers",
        SoftwareCard::Services => "Servicos",
        SoftwareCard::Packages => "Software/Updates",
        SoftwareCard::Sandboxes => "Sandboxes",
        SoftwareCard::Config => "Configuracao",
    }
}

fn software_card_matches(card: &SoftwareCard, items: &[SoftwareItem], query: &str) -> bool {
    if software_card_title(*card).to_lowercase().contains(query) {
        return true;
    }
    items.iter().filter(|item| item.card == *card).any(|item| {
        item.label.to_lowercase().contains(query) || item.value.to_lowercase().contains(query)
    })
}

fn software_card_has_list(card: SoftwareCard) -> bool {
    matches!(
        card,
        SoftwareCard::KernelDrivers
            | SoftwareCard::Services
            | SoftwareCard::Packages
            | SoftwareCard::Sandboxes
    )
}

fn is_cpu_label(label: &str) -> bool {
    let value = label.to_lowercase();
    value.contains("package") || value.contains("cpu") || value.contains("tctl")
}
