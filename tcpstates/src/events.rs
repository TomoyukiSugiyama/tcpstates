use std::{net::SocketAddrV4, ptr, sync::OnceLock};

use bytes::BytesMut;
use tcpstates_common::TcpEvent;
use time::{Duration as TimeDuration, OffsetDateTime};

pub(crate) const EVENT_SIZE: usize = core::mem::size_of::<TcpEvent>();
pub(crate) const BUFFER_COUNT: usize = 4;

static BASE_MONO_TS: OnceLock<u64> = OnceLock::new();
static BASE_WALL_TIME: OnceLock<OffsetDateTime> = OnceLock::new();

#[derive(Clone)]
pub(crate) struct TcpStateEvent {
    pub(crate) cpu_id: u32,
    pub(crate) pid: u32,
    pub(crate) tgid: u32,
    pub(crate) command: String,
    pub(crate) timestamp: OffsetDateTime,
    pub(crate) direction: &'static str,
    pub(crate) state_label: &'static str,
    pub(crate) state_id: u32,
    pub(crate) source: SocketAddrV4,
    pub(crate) destination: SocketAddrV4,
}

impl TcpStateEvent {
    pub(crate) fn from_raw(cpu_id: u32, event: TcpEvent) -> Self {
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

pub(crate) fn parse_event(bytes: &BytesMut) -> Option<TcpEvent> {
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
    let base_wall = *BASE_WALL_TIME
        .get_or_init(|| OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc()));
    let delta_ns = event.timestamp_ns().saturating_sub(base_ts);
    let seconds = (delta_ns / 1_000_000_000) as i64;
    let nanos = (delta_ns % 1_000_000_000) as i32;
    base_wall + TimeDuration::new(seconds, nanos)
}
