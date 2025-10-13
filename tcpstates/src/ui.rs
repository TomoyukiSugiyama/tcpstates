use crate::app::App;
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell as TuiCell, Paragraph, Row, Table, TableState, Wrap},
};
use std::io::Stdout;

type CrosstermTerminal = Terminal<CrosstermBackend<Stdout>>;

type CrosstermFrame<'a> = Frame<'a>;

pub(crate) fn setup_terminal() -> anyhow::Result<CrosstermTerminal> {
    crossterm::terminal::enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    crossterm::execute!(stdout, crossterm::terminal::EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.hide_cursor()?;
    terminal.clear()?;
    Ok(terminal)
}

pub(crate) fn restore_terminal(terminal: &mut CrosstermTerminal) -> anyhow::Result<()> {
    terminal.show_cursor()?;
    crossterm::execute!(
        terminal.backend_mut(),
        crossterm::terminal::LeaveAlternateScreen
    )?;
    crossterm::terminal::disable_raw_mode()?;
    Ok(())
}

pub(crate) fn draw(frame: &mut CrosstermFrame<'_>, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(70), Constraint::Percentage(30)])
        .split(frame.size());

    draw_summary(frame, chunks[0], app);
    draw_details(frame, chunks[1], app);
}

fn draw_summary(frame: &mut CrosstermFrame<'_>, area: Rect, app: &App) {
    let view_capacity = area.height.saturating_sub(3).max(1) as usize;
    let start = app.summary_start(view_capacity);
    let rows: Vec<Row> = app
        .events()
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
            .style(if Some(idx) == app.selected() {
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
    if let Some(selected) = app.selected()
        && selected >= start
    {
        table_state.select(Some(selected - start));
    }

    frame.render_stateful_widget(table, area, &mut table_state);
}

fn draw_details(frame: &mut CrosstermFrame<'_>, area: Rect, app: &App) {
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
