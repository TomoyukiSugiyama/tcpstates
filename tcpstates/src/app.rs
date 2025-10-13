use crate::events::TcpStateEvent;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

const MAX_EVENTS: usize = 512;

pub(crate) struct App {
    events: Vec<CapturedState>,
    selected: Option<usize>,
}

impl App {
    pub(crate) fn new() -> Self {
        Self {
            events: Vec::new(),
            selected: None,
        }
    }

    pub(crate) fn on_event(&mut self, event: TcpStateEvent) {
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

    pub(crate) fn handle_input(&mut self, event: InputEvent) -> bool {
        match event {
            InputEvent::Key(KeyEvent {
                code, modifiers, ..
            }) => {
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

    pub(crate) fn current(&self) -> Option<&CapturedState> {
        self.selected.and_then(|idx| self.events.get(idx))
    }

    pub(crate) fn summary_start(&self, capacity: usize) -> usize {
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

    pub(crate) fn events(&self) -> &[CapturedState] {
        &self.events
    }

    pub(crate) fn selected(&self) -> Option<usize> {
        self.selected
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
}

pub(crate) enum InputEvent {
    Key(KeyEvent),
    Resize,
}

pub(crate) struct CapturedState {
    pub(crate) summary: SummaryRow,
    pub(crate) details: Vec<DetailEntry>,
}

pub(crate) struct SummaryRow {
    pub(crate) cached_time: String,
    pub(crate) cpu: String,
    pub(crate) pid: String,
    pub(crate) tgid: String,
    pub(crate) command: String,
    pub(crate) direction: String,
    pub(crate) state: String,
    pub(crate) state_id: String,
    pub(crate) source: String,
    pub(crate) destination: String,
}

pub(crate) struct DetailEntry {
    pub(crate) label: &'static str,
    pub(crate) value: String,
}

impl DetailEntry {
    pub(crate) fn new(label: &'static str, value: String) -> Self {
        Self { label, value }
    }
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
