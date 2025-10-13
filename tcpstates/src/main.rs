use anyhow::{Context as _, Result};
use aya::{
    maps::{
        perf::{PerfBufferError, PerfEventArrayBuffer},
        MapData, PerfEventArray,
    },
    programs::KProbe,
    util::online_cpus,
    Ebpf,
};
use bytes::BytesMut;
use crossterm::{
    event::{self, Event as CEvent, KeyCode, KeyEvent, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use log::{debug, warn};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell as TuiCell, Paragraph, Row, Table, TableState, Wrap},
    Frame, Terminal,
};
use std::{
    io::{self, Stdout},
    net::SocketAddrV4,
    ptr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, OnceLock,
    },
    thread,
    time::Duration,
};
use tcpstates_common::TcpEvent;
use time::{
    Duration as TimeDuration, OffsetDateTime,
    format_description::well_known::Rfc3339,
};
use tokio::{signal, sync::mpsc, task};

const EVENT_SIZE: usize = core::mem::size_of::<TcpEvent>();
const BUFFER_COUNT: usize = 4;

static BASE_MONO_TS: OnceLock<u64> = OnceLock::new();
static BASE_WALL_TIME: OnceLock<OffsetDateTime> = OnceLock::new();

#[derive(Clone)]
struct TcpStateEvent {
    cpu_id: u32,
    pid: u32,
    tgid: u32,
    command: String,
    timestamp: OffsetDateTime,
    direction: &'static str,
    state_label: &'static str,
    state_id: u32,
    source: SocketAddrV4,
    destination: SocketAddrV4,
}

impl TcpStateEvent {
    fn from_raw(cpu_id: u32, event: TcpEvent) -> Self {
        let timestamp = absolute_event_time(&event);
        Self {
            cpu_id,
            pid: event.pid,
            tgid: event.tgid,
            command: event.command(),
            timestamp,
            direction: event.direction_label(),
            state_label: event.state_label(),
            state_id: event.state(),
            source: event.src_socket(),
            destination: event.dst_socket(),
        }
    }
}

struct CapturedState {
    summary: SummaryRow,
    details: Vec<DetailEntry>,
}

struct SummaryRow {
    cached_time: String,
    cpu: String,
    pid: String,
    tgid: String,
    command: String,
    direction: String,
    state: String,
    state_id: String,
    source: String,
    destination: String,
}

struct DetailEntry {
    label: &'static str,
    value: String,
}

impl DetailEntry {
    fn new(label: &'static str, value: String) -> Self {
        Self { label, value }
    }
}

struct App {
    events: Vec<CapturedState>,
    selected: Option<usize>,
}

impl App {
    fn new() -> Self {
        Self {
            events: Vec::new(),
            selected: None,
        }
    }

    fn on_event(&mut self, event: TcpStateEvent) {
        const MAX_EVENTS: usize = 512;
        let follow_tail = self
            .selected
            .map(|idx| idx + 1 == self.events.len())
            .unwrap_or(true);

        let captured = CapturedState::from(event);
        self.events.push(captured);

        if self.events.len() > MAX_EVENTS {
            self.events.remove(0);
            if let Some(idx) = self.selected {
                self.selected = Some(idx.saturating_sub(1));
            }
        }

        if self.events.is_empty() {
            self.selected = None;
        } else if follow_tail || self.selected.is_none() {
            self.selected = Some(self.events.len() - 1);
        } else if let Some(idx) = self.selected
            && idx >= self.events.len()
        {
            self.selected = Some(self.events.len() - 1);
        }
    }

    fn handle_input(&mut self, event: InputEvent) -> bool {
        match event {
            InputEvent::Key(KeyEvent { code, modifiers, .. }) => {
                if modifiers.contains(KeyModifiers::CONTROL)
                    && matches!(code, KeyCode::Char('c') | KeyCode::Char('C'))
                {
                    return true;
                }

                match code {
                    KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => return true,
                    KeyCode::Up => self.select_prev(1),
                    KeyCode::Down => self.select_next(1),
                    KeyCode::PageUp => self.select_prev(10),
                    KeyCode::PageDown => self.select_next(10),
                    KeyCode::Home => self.select_first(),
                    KeyCode::End => self.select_last(),
                    _ => {}
                }
            }
            InputEvent::Resize => {}
        }
        false
    }

    fn select_prev(&mut self, count: usize) {
        if self.events.is_empty() {
            return;
        }
        let current = self.selected.unwrap_or(0);
        let new = current.saturating_sub(count);
        self.selected = Some(new);
    }

    fn select_next(&mut self, count: usize) {
        if self.events.is_empty() {
            return;
        }
        let current = self
            .selected
            .unwrap_or_else(|| self.events.len().saturating_sub(1));
        let new = (current + count).min(self.events.len().saturating_sub(1));
        self.selected = Some(new);
    }

    fn select_first(&mut self) {
        if self.events.is_empty() {
            return;
        }
        self.selected = Some(0);
    }

    fn select_last(&mut self) {
        if self.events.is_empty() {
            return;
        }
        self.selected = Some(self.events.len() - 1);
    }

    fn current(&self) -> Option<&CapturedState> {
        self.selected.and_then(|idx| self.events.get(idx))
    }

    fn summary_start(&self, capacity: usize) -> usize {
        if self.events.len() <= capacity {
            return 0;
        }
        let selected = self
            .selected
            .unwrap_or_else(|| self.events.len().saturating_sub(1));
        if selected < capacity {
            0
        } else {
            selected + 1 - capacity
        }
    }
}

enum InputEvent {
    Key(KeyEvent),
    Resize,
}

impl From<TcpStateEvent> for CapturedState {
    fn from(event: TcpStateEvent) -> Self {
        let TcpStateEvent {
            cpu_id,
            pid,
            tgid,
            command,
            timestamp,
            direction,
            state_label,
            state_id,
            source,
            destination,
        } = event;

        let summary = SummaryRow {
            cached_time: format_short_time(timestamp),
            cpu: cpu_id.to_string(),
            pid: pid.to_string(),
            tgid: tgid.to_string(),
            command: command.clone(),
            direction: direction.to_string(),
            state: state_label.to_string(),
            state_id: state_id.to_string(),
            source: source.to_string(),
            destination: destination.to_string(),
        };

        let details = vec![
            DetailEntry::new("Timestamp", format_long_time(timestamp)),
            DetailEntry::new("CPU", cpu_id.to_string()),
            DetailEntry::new("PID", pid.to_string()),
            DetailEntry::new("TGID", tgid.to_string()),
            DetailEntry::new("Command", command),
            DetailEntry::new("Direction", direction.to_string()),
            DetailEntry::new("State", state_label.to_string()),
            DetailEntry::new("State ID", state_id.to_string()),
            DetailEntry::new("Source", source.to_string()),
            DetailEntry::new("Destination", destination.to_string()),
        ];

        Self { summary, details }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::init();

    bump_memlock_rlimit();

    let mut ebpf = load_ebpf()?;
    let program: &mut KProbe = ebpf
        .program_mut("tcpstates")
        .context("tcpstates program not found")?
        .try_into()?;
    program.load()?;
    program.attach("tcp_set_state", 0)?;

    let map = ebpf
        .take_map("EVENTS")
        .context("EVENTS map missing")?;
    let mut events = PerfEventArray::try_from(map)?;

    let running = Arc::new(AtomicBool::new(true));
    let (event_tx, event_rx) = mpsc::channel::<TcpStateEvent>(1024);
    let handles = spawn_reader_tasks(&mut events, event_tx.clone(), running.clone())?;
    drop(event_tx);

    let mut terminal = setup_terminal()?;
    let input_rx = spawn_input_listener();
    let app_result = run_app(&mut terminal, event_rx, input_rx).await;
    restore_terminal(&mut terminal)?;

    running.store(false, Ordering::Relaxed);
    for handle in handles {
        if let Err(err) = handle.await {
            warn!("reader task failed: {err}");
        }
    }

    app_result
}

fn bump_memlock_rlimit() {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }
}

fn load_ebpf() -> Result<Ebpf> {
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/tcpstates"
    )))?;
    if let Err(err) = aya_log::EbpfLogger::init(&mut ebpf) {
        warn!("failed to initialize eBPF logger: {err}");
    }
    Ok(ebpf)
}

fn setup_terminal() -> Result<Terminal<CrosstermBackend<Stdout>>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.hide_cursor()?;
    terminal.clear()?;
    Ok(terminal)
}

fn restore_terminal(terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> Result<()> {
    terminal.show_cursor()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    disable_raw_mode()?;
    Ok(())
}

fn spawn_input_listener() -> mpsc::UnboundedReceiver<InputEvent> {
    let (tx, rx) = mpsc::unbounded_channel();
    thread::spawn(move || {
        loop {
            if tx.is_closed() {
                break;
            }
            if event::poll(Duration::from_millis(200)).unwrap_or(false) {
                match event::read() {
                    Ok(CEvent::Key(key)) => {
                        if tx.send(InputEvent::Key(key)).is_err() {
                            break;
                        }
                    }
                    Ok(CEvent::Resize(_, _)) => {
                        let _ = tx.send(InputEvent::Resize);
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
    });
    rx
}

fn spawn_reader_tasks(
    events: &mut PerfEventArray<MapData>,
    tx: mpsc::Sender<TcpStateEvent>,
    running: Arc<AtomicBool>,
) -> Result<Vec<task::JoinHandle<()>>> {
    let perf_buffers = online_cpus()
        .map_err(|(_, error)| error)?
        .into_iter()
        .map(|cpu_id| events.open(cpu_id, None).map(|buf| (cpu_id, buf)))
        .collect::<Result<Vec<_>, _>>()?;

    let mut handles = Vec::with_capacity(perf_buffers.len());
    for (cpu_id, buf) in perf_buffers.into_iter() {
        let running = running.clone();
        let tx = tx.clone();
        handles.push(task::spawn_blocking(move || {
            let mut buf = buf;
            reader_loop(cpu_id, running, &mut buf, tx);
        }));
    }

    Ok(handles)
}

fn reader_loop(
    cpu_id: u32,
    running: Arc<AtomicBool>,
    buf: &mut PerfEventArrayBuffer<MapData>,
    tx: mpsc::Sender<TcpStateEvent>,
) {
    let mut buffers: [BytesMut; BUFFER_COUNT] =
        core::array::from_fn(|_| BytesMut::with_capacity(EVENT_SIZE));

    while running.load(Ordering::Relaxed) {
        match buf.read_events(&mut buffers) {
            Ok(events) => {
                if events.read > 0 {
                    buffers
                        .iter()
                        .filter(|buffer| !buffer.is_empty())
                        .for_each(|buffer| {
                            if let Some(event) = parse_event(buffer) {
                                let state = TcpStateEvent::from_raw(cpu_id, event);
                                if tx.blocking_send(state).is_err() {
                                    running.store(false, Ordering::Relaxed);
                                }
                            }
                        });
                }
                buffers.iter_mut().for_each(|buffer| buffer.clear());
                if events.read == 0 {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            Err(PerfBufferError::NoBuffers) => {
                warn!("perf buffer returned no buffers");
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => {
                warn!("failed to read perf event on cpu {cpu_id}: {error}");
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn parse_event(bytes: &BytesMut) -> Option<TcpEvent> {
    if bytes.len() < EVENT_SIZE {
        return None;
    }

    let mut event = TcpEvent::default();

    unsafe {
        ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            &mut event as *mut TcpEvent as *mut u8,
            EVENT_SIZE,
        );
    }

    Some(event)
}

fn absolute_event_time(event: &TcpEvent) -> OffsetDateTime {
    let base_ts = *BASE_MONO_TS.get_or_init(|| event.timestamp_ns());
    let base_wall = *BASE_WALL_TIME.get_or_init(|| {
        OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc())
    });
    let delta_ns = event.timestamp_ns().saturating_sub(base_ts);
    let seconds = (delta_ns / 1_000_000_000) as i64;
    let nanos = (delta_ns % 1_000_000_000) as i32;
    base_wall + TimeDuration::new(seconds, nanos)
}

async fn run_app(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    mut event_rx: mpsc::Receiver<TcpStateEvent>,
    mut input_rx: mpsc::UnboundedReceiver<InputEvent>,
) -> Result<()> {
    let mut app = App::new();
    let mut ctrl_c = Box::pin(signal::ctrl_c());
    let mut events_closed = false;
    let mut input_closed = false;

    loop {
        terminal.draw(|frame| draw(frame, &app))?;

        if events_closed && input_closed {
            break;
        }

        tokio::select! {
            _ = &mut ctrl_c => break,
            maybe_event = event_rx.recv(), if !events_closed => match maybe_event {
                Some(event) => app.on_event(event),
                None => events_closed = true,
            },
            maybe_input = input_rx.recv(), if !input_closed => match maybe_input {
                Some(event) => {
                    if app.handle_input(event) {
                        break;
                    }
                }
                None => input_closed = true,
            },
        }
    }

    Ok(())
}

fn draw(frame: &mut Frame<'_>, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(70),
            Constraint::Percentage(30),
        ])
        .split(frame.size());

    draw_summary(frame, chunks[0], app);
    draw_details(frame, chunks[1], app);
}

fn draw_summary(frame: &mut Frame<'_>, area: ratatui::layout::Rect, app: &App) {
    let view_capacity = area.height.saturating_sub(3).max(1) as usize;
    let start = app.summary_start(view_capacity);
    let rows: Vec<Row> = app
        .events
        .iter()
        .enumerate()
        .skip(start)
        .map(|(idx, event)| {
            let summary = &event.summary;
            Row::new(vec![
                TuiCell::from(summary.cached_time.clone()),
                TuiCell::from(summary.cpu.clone()),
                TuiCell::from(summary.pid.clone()),
                TuiCell::from(summary.tgid.clone()),
                TuiCell::from(summary.command.clone()),
                TuiCell::from(summary.direction.clone()),
                TuiCell::from(summary.state.clone()),
                TuiCell::from(summary.state_id.clone()),
                TuiCell::from(summary.source.clone()),
                TuiCell::from(summary.destination.clone()),
            ])
            .style(if Some(idx) == app.selected {
                Style::default().add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            })
        })
        .collect();

    let header = Row::new(vec![
        TuiCell::from("Time"),
        TuiCell::from("CPU"),
        TuiCell::from("PID"),
        TuiCell::from("TGID"),
        TuiCell::from("COMM"),
        TuiCell::from("DIR"),
        TuiCell::from("STATE"),
        TuiCell::from("ID"),
        TuiCell::from("SRC"),
        TuiCell::from("DST"),
    ]);

    let table = Table::new(
        rows,
        [
            Constraint::Length(14),
            Constraint::Length(4),
            Constraint::Length(6),
            Constraint::Length(6),
            Constraint::Length(16),
            Constraint::Length(4),
            Constraint::Length(12),
            Constraint::Length(4),
            Constraint::Length(22),
            Constraint::Length(22),
        ],
    )
    .header(header)
    .block(Block::default().borders(Borders::ALL).title("TCP States"))
    .highlight_style(
        Style::default()
            .bg(Color::Cyan)
            .fg(Color::Black)
            .add_modifier(Modifier::BOLD),
    )
    .highlight_symbol("▶ ");

    let mut table_state = TableState::default();
    if let Some(selected) = app.selected
        && selected >= start
    {
        table_state.select(Some(selected - start));
    }

    frame.render_stateful_widget(table, area, &mut table_state);
}

fn draw_details(frame: &mut Frame<'_>, area: ratatui::layout::Rect, app: &App) {
    let lines: Vec<Line> = match app.current() {
        Some(event) => event
            .details
            .iter()
            .map(|entry| {
                Line::from(vec![
                    Span::styled(
                        format!("{:<14}", entry.label),
                        Style::default().add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(entry.value.clone()),
                ])
            })
            .collect(),
        None => vec![Line::from("Waiting for events...")],
    };

    let paragraph = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title("Details"))
        .wrap(Wrap { trim: false });

    frame.render_widget(paragraph, area);
}

fn format_short_time(ts: OffsetDateTime) -> String {
    let time = ts.time();
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        time.hour(),
        time.minute(),
        time.second(),
        time.nanosecond() / 1_000_000
    )
}

fn format_long_time(ts: OffsetDateTime) -> String {
    ts.format(&Rfc3339).unwrap_or_else(|_| format!("{ts:?}"))
}
