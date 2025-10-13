use crate::events::{BUFFER_COUNT, EVENT_SIZE, TcpStateEvent, parse_event};
use anyhow::Result;
use aya::{
    maps::{
        MapData, PerfEventArray,
        perf::{PerfBufferError, PerfEventArrayBuffer},
    },
    util::online_cpus,
};
use bytes::BytesMut;
use log::warn;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use tokio::{sync::mpsc, task};

pub(crate) fn spawn_reader_tasks(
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
                if events.lost > 0 {
                    warn!(
                        "perf buffer lost {} events on cpu {}",
                        events.lost, cpu_id
                    );
                }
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
