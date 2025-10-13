use crate::app::InputEvent;
use crossterm::event::{self, Event as CEvent};
use std::{thread, time::Duration};
use tokio::sync::mpsc;

pub(crate) fn spawn_input_listener() -> mpsc::UnboundedReceiver<InputEvent> {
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
