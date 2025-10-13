mod app;
mod events;
mod input;
mod reader;
mod ui;

use anyhow::{Context as _, Result};
use aya::{
    maps::PerfEventArray,
    programs::KProbe,
    Ebpf,
};
use log::{debug, warn};
use tokio::{signal, sync::mpsc};

use crate::app::{App, InputEvent};
use crate::events::TcpStateEvent;
use crate::input::spawn_input_listener;
use crate::reader::spawn_reader_tasks;
use crate::ui::{draw, restore_terminal, setup_terminal};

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

    let map = ebpf.take_map("EVENTS").context("EVENTS map missing")?;
    let mut events = PerfEventArray::try_from(map)?;

    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (event_tx, event_rx) = mpsc::channel::<TcpStateEvent>(1024);
    let handles = spawn_reader_tasks(&mut events, event_tx.clone(), running.clone())?;
    drop(event_tx);

    let mut terminal = setup_terminal()?;
    let input_rx = spawn_input_listener();
    let app_result = run_app(&mut terminal, event_rx, input_rx).await;
    restore_terminal(&mut terminal)?;

    running.store(false, std::sync::atomic::Ordering::Relaxed);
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

async fn run_app(
    terminal: &mut ratatui::Terminal<ratatui::backend::CrosstermBackend<std::io::Stdout>>,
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
