//! One full-duplex telephone call over the modem's dedicated USB PCM port.

use std::{sync::Arc, time::Duration};

use axum::{
    body::Bytes,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::StatusCode,
    response::{IntoResponse, Response},
};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::{Semaphore, mpsc},
    time::{Instant, sleep, sleep_until, timeout},
};
use tokio_serial::SerialPortBuilderExt;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::ApiState;
use crate::{modem::ModemHandle, sms::validate_e164};

const FRAME_BYTES: usize = 320;
const FRAME_TIME: Duration = Duration::from_millis(20);
const UPLINK_QUEUE_FRAMES: usize = 6;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const SETUP_TIMEOUT: Duration = Duration::from_secs(45);
const CALL_LIMIT: Duration = Duration::from_secs(15 * 60);

#[derive(Clone)]
pub(crate) struct Voice {
    modem: ModemHandle,
    audio_port: String,
    at_port: String,
    slot: Arc<Semaphore>,
}

impl Voice {
    pub(crate) fn new(modem: ModemHandle, audio_port: String, at_port: String) -> Self {
        Self {
            modem,
            audio_port,
            at_port,
            slot: Arc::new(Semaphore::new(1)),
        }
    }
}

pub(super) fn routes() -> OpenApiRouter<ApiState> {
    OpenApiRouter::new().routes(routes!(upgrade))
}

#[utoipa::path(
    get,
    path = "/api/v1/voice",
    tag = "voice",
    security(("api_key" = [])),
    responses(
        (status = 101, description = "Bidirectional 8 kHz mono PCM WebSocket"),
        (status = 401, description = "Missing or invalid API key"),
        (status = 404, description = "Voice is disabled"),
        (status = 409, description = "Another voice session owns the modem"),
        (status = 429, description = "Rate limit exceeded")
    )
)]
async fn upgrade(State(state): State<ApiState>, ws: WebSocketUpgrade) -> Response {
    let Some(voice) = state.voice else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(slot) = voice.slot.clone().try_acquire_owned() else {
        return StatusCode::CONFLICT.into_response();
    };
    ws.max_message_size(FRAME_BYTES)
        .max_frame_size(FRAME_BYTES)
        .write_buffer_size(0)
        .max_write_buffer_size(4096)
        .on_upgrade(move |socket| async move {
            serve(socket, voice).await;
            drop(slot);
        })
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Start {
    Dial { to: String },
    Answer,
}

impl Start {
    fn command(&self) -> Option<String> {
        match self {
            Self::Dial { to } if validate_e164(to).is_ok() && !to.starts_with("+0") => {
                Some(format!("ATD{to};"))
            }
            Self::Answer => Some("ATA".into()),
            Self::Dial { .. } => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Call {
    id: u8,
    direction: u8,
    state: u8,
    mode: u8,
}

fn parse_call(line: &str) -> Option<Call> {
    let mut fields = line.trim().strip_prefix("+CLCC:")?.split(',');
    let mut next = || fields.next()?.trim().parse::<u8>().ok();
    Some(Call {
        id: next()?,
        direction: next()?,
        state: next()?,
        mode: next()?,
    })
}

async fn calls(modem: &ModemHandle) -> Result<Vec<Call>, &'static str> {
    let reply = modem.raw("AT+CLCC").await;
    if !reply.result.is_ok() {
        return Err("modem_unavailable");
    }
    reply
        .lines
        .iter()
        .filter(|line| line.trim().starts_with("+CLCC:"))
        .map(|line| parse_call(line).ok_or("modem_unavailable"))
        .collect()
}

async fn report(socket: &mut WebSocket, event: &str, reason: &'static str) {
    let response = serde_json::json!({ "event": event, "reason": reason });
    let _ = timeout(
        IO_TIMEOUT,
        socket.send(Message::Text(response.to_string().into())),
    )
    .await;
}

async fn initial_action(socket: &mut WebSocket) -> Option<Start> {
    // Start has one overall deadline, even if the peer sends control frames.
    timeout(Duration::from_secs(10), async {
        while let Some(Ok(message)) = socket.next().await {
            match message {
                Message::Text(text) => return serde_json::from_str(&text).ok(),
                Message::Ping(_) | Message::Pong(_) => {}
                _ => return None,
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

async fn preflight(voice: &Voice, start: &Start) -> Result<Option<u8>, &'static str> {
    let list = calls(&voice.modem).await?;
    match (start, list.as_slice()) {
        (Start::Dial { .. }, []) => Ok(None),
        (Start::Dial { .. }, _) => Err("modem_busy"),
        (Start::Answer, [call]) if call.direction == 1 && call.mode == 0 && call.state == 4 => {
            Ok(Some(call.id))
        }
        (Start::Answer, _) => Err("no_incoming_call"),
    }
}

fn open_audio(voice: &Voice) -> Option<tokio_serial::SerialStream> {
    // Catch by-id/tty aliases of the same device, not just identical strings.
    let audio_path = std::fs::canonicalize(&voice.audio_port).ok()?;
    let at_path = std::fs::canonicalize(&voice.at_port).ok()?;
    if audio_path == at_path {
        return None;
    }
    tokio_serial::new(audio_path.to_str()?, 115_200)
        .open_native_async()
        .ok()
}

fn owned(call: &Call, incoming: Option<u8>) -> bool {
    call.mode == 0
        && match incoming {
            Some(id) => call.id == id && call.direction == 1,
            None => call.direction == 0,
        }
}

async fn connect(
    modem: &ModemHandle,
    command: &str,
    incoming: Option<u8>,
) -> Result<u8, &'static str> {
    if !modem.raw(command).await.result.is_ok() {
        return Err("call_rejected");
    }
    let first_poll = Instant::now();
    let mut seen = false;
    loop {
        let list = calls(modem).await?;
        match list.iter().find(|call| owned(call, incoming)) {
            Some(call) if call.state == 0 => {
                if !modem.raw("AT+CPCMREG=1").await.result.is_ok() {
                    return Err("pcm_unavailable");
                }
                return Ok(call.id);
            }
            Some(_) => seen = true,
            None if seen || first_poll.elapsed() >= Duration::from_secs(3) => {
                return Err("not_connected");
            }
            None => {}
        }
        sleep(Duration::from_millis(250)).await;
    }
}

async fn wait_for_disconnect(socket: &mut WebSocket) {
    while matches!(
        socket.next().await,
        Some(Ok(Message::Ping(_) | Message::Pong(_)))
    ) {}
}

async fn serve(mut socket: WebSocket, voice: Voice) {
    let Some(start) = initial_action(&mut socket).await else {
        report(&mut socket, "error", "invalid_action").await;
        return;
    };
    let Some(command) = start.command() else {
        report(&mut socket, "error", "invalid_number").await;
        return;
    };
    let Some(audio) = open_audio(&voice) else {
        report(&mut socket, "error", "audio_port_unavailable").await;
        return;
    };
    let incoming = match timeout(IO_TIMEOUT.saturating_mul(3), preflight(&voice, &start)).await {
        Ok(Ok(incoming)) => incoming,
        Ok(Err(reason)) => {
            report(&mut socket, "error", reason).await;
            return;
        }
        Err(_) => {
            report(&mut socket, "error", "modem_unavailable").await;
            return;
        }
    };

    // Do not detach the call setup: a socket disconnect cancels this work
    // and still reaches cleanup. Any AT exchange already queued runs first.
    let established = tokio::select! {
        result = timeout(SETUP_TIMEOUT, connect(&voice.modem, &command, incoming)) => {
            Some(result.unwrap_or(Err("connect_timeout")))
        }
        _ = wait_for_disconnect(&mut socket) => None,
    };
    let (reason, established_call) = match established {
        Some(Ok(id)) => (
            stream_audio(&mut socket, audio, &voice.modem, id, incoming).await,
            true,
        ),
        Some(Err(reason)) => (reason, false),
        None => ("client_disconnected", false),
    };

    // Always attempt PCM shutdown even when the hangup command times out.
    let hangup = timeout(Duration::from_secs(10), async {
        // Never hang up an unrelated incoming call after our outgoing call ends.
        let active = calls(&voice.modem).await?;
        if active
            .iter()
            .any(|call| owned(call, incoming) && (incoming.is_none() || call.state != 4))
            && !voice.modem.raw("AT+CHUP").await.result.is_ok()
        {
            return Err("hangup_rejected");
        }
        Ok::<(), &'static str>(())
    })
    .await;
    if !matches!(hangup, Ok(Ok(()))) {
        tracing::warn!(?hangup, "voice call cleanup could not confirm hangup");
    }
    let pcm = timeout(Duration::from_secs(6), voice.modem.raw("AT+CPCMREG=0")).await;
    if !pcm.is_ok_and(|reply| reply.result.is_ok()) {
        tracing::warn!("voice call cleanup could not disable USB audio");
    }
    tracing::debug!(reason, established_call, "voice session ended");
    if reason != "client_disconnected" {
        report(
            &mut socket,
            if established_call { "ended" } else { "error" },
            reason,
        )
        .await;
    }
}

async fn stream_audio(
    socket: &mut WebSocket,
    audio: tokio_serial::SerialStream,
    modem: &ModemHandle,
    id: u8,
    incoming: Option<u8>,
) -> &'static str {
    let connected = Message::Text(
        r#"{"event":"connected","sample_rate":8000,"channels":1,"format":"s16le","frame_bytes":320}"#
            .into(),
    );
    if !matches!(
        timeout(IO_TIMEOUT, socket.send(connected)).await,
        Ok(Ok(()))
    ) {
        return "client_disconnected";
    }
    let (sink, source) = socket.split();
    let (audio_in, audio_out) = tokio::io::split(audio);
    tokio::select! {
        reason = uplink(source, audio_out) => reason,
        reason = downlink(sink, audio_in) => reason,
        reason = monitor(modem, id, incoming) => reason,
        _ = sleep(CALL_LIMIT) => "time_limit",
    }
}

async fn uplink(
    source: impl Stream<Item = Result<Message, axum::Error>> + Unpin,
    audio: impl AsyncWrite + Unpin,
) -> &'static str {
    let (frames_tx, frames_rx) = mpsc::channel(UPLINK_QUEUE_FRAMES);
    tokio::select! {
        reason = read_uplink(source, frames_tx) => reason,
        reason = play_uplink(audio, frames_rx) => reason,
    }
}

async fn read_uplink(
    mut source: impl Stream<Item = Result<Message, axum::Error>> + Unpin,
    frames: mpsc::Sender<Bytes>,
) -> &'static str {
    while let Some(Ok(message)) = source.next().await {
        match message {
            Message::Binary(data) if data.len() == FRAME_BYTES => {
                if frames.try_send(data).is_err() {
                    return "audio_rate_exceeded";
                }
            }
            Message::Ping(_) | Message::Pong(_) => {}
            Message::Close(_) => return "client_disconnected",
            _ => return "invalid_audio_frame",
        }
    }
    "client_disconnected"
}

async fn play_uplink(
    mut audio: impl AsyncWrite + Unpin,
    mut frames: mpsc::Receiver<Bytes>,
) -> &'static str {
    let mut next_frame = Instant::now();
    while let Some(data) = frames.recv().await {
        // Preserve the modem's 20 ms cadence even when TCP delivers a burst.
        // After an idle period the first available frame can play immediately.
        if next_frame > Instant::now() {
            sleep_until(next_frame).await;
        }
        if !matches!(
            timeout(IO_TIMEOUT, audio.write_all(&data)).await,
            Ok(Ok(()))
        ) {
            return "audio_io_failed";
        }
        let now = Instant::now();
        // Keep an absolute cadence to avoid accumulated timer rounding, but
        // rebase after a genuine stall instead of sending catch-up frames.
        let base = if now.saturating_duration_since(next_frame) >= FRAME_TIME {
            now
        } else {
            next_frame
        };
        next_frame = base.checked_add(FRAME_TIME).unwrap_or(now);
    }
    "client_disconnected"
}

async fn downlink(
    mut sink: impl Sink<Message, Error = axum::Error> + Unpin,
    mut audio: impl AsyncRead + Unpin,
) -> &'static str {
    let mut frame = [0; FRAME_BYTES];
    loop {
        // Kept in its own future: we only cancel a partial read at call end.
        if !matches!(
            timeout(IO_TIMEOUT, audio.read_exact(&mut frame)).await,
            Ok(Ok(_))
        ) {
            return "audio_io_failed";
        }
        if !matches!(
            timeout(
                IO_TIMEOUT,
                sink.send(Message::Binary(frame.to_vec().into()))
            )
            .await,
            Ok(Ok(()))
        ) {
            return "client_disconnected";
        }
    }
}

async fn monitor(modem: &ModemHandle, id: u8, incoming: Option<u8>) -> &'static str {
    loop {
        sleep(Duration::from_secs(1)).await;
        match timeout(Duration::from_secs(10), calls(modem)).await {
            Ok(Ok(list))
                if list.iter().any(|call| {
                    call.id == id && owned(call, incoming) && matches!(call.state, 0 | 1)
                }) => {}
            Ok(Ok(_)) => return "remote_hangup",
            _ => return "modem_unavailable",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{
        router,
        testutil::{insert_key, ready_db, test_state},
    };
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        net::{TcpListener, TcpStream},
    };

    #[tokio::test]
    async fn existing_api_key_can_open_voice_websocket() {
        let db = ready_db().await;
        insert_key(&db, "regular-api-key", None).await;
        let mut state = test_state(db);
        let (modem, _endpoint) = crate::modem::new_modem(1);
        state.voice = Some(Voice::new(modem, "test-audio".into(), "test-at".into()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router(state)).await });
        for (key_header, expected_status) in [
            ("", "HTTP/1.1 401"),
            ("X-Api-Key: regular-api-key\r\n", "HTTP/1.1 101"),
        ] {
            let mut conn = TcpStream::connect(address).await.unwrap();
            let request = format!(
                "GET /api/v1/voice HTTP/1.1\r\nHost: {address}\r\n\
                 Connection: Upgrade\r\nUpgrade: websocket\r\n\
                 Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 {key_header}\r\n"
            );
            conn.write_all(request.as_bytes()).await.unwrap();
            let mut status = String::new();
            timeout(IO_TIMEOUT, BufReader::new(conn).read_line(&mut status))
                .await
                .unwrap()
                .unwrap();
            assert!(status.starts_with(expected_status), "{status}");
        }
        server.abort();
    }

    #[test]
    fn parses_active_and_ringing_calls_without_using_phone_numbers() {
        assert_eq!(
            parse_call("+CLCC: 1,1,4,0,0,\"+14155550100\",145"),
            Some(Call {
                id: 1,
                direction: 1,
                state: 4,
                mode: 0
            }),
        );
        assert_eq!(parse_call("+CLCC: 1,0,0,0,0").unwrap().state, 0);
        assert_eq!(parse_call("+CLCC: invalid"), None);
    }

    #[test]
    fn dial_rejects_at_commands_and_non_e164_numbers() {
        assert_eq!(
            Start::Dial {
                to: "+14155550100".into()
            }
            .command()
            .as_deref(),
            Some("ATD+14155550100;")
        );
        for to in ["911", "+012345678", "+14155550100;\rAT+CHUP"] {
            assert!(Start::Dial { to: to.into() }.command().is_none());
        }
        assert_eq!(Start::Answer.command().as_deref(), Some("ATA"));
    }

    #[tokio::test]
    async fn uplink_rejects_malformed_frames() {
        let (sender, mut receiver) = mpsc::channel(UPLINK_QUEUE_FRAMES);
        let frames = futures_util::stream::iter([
            Ok(Message::Binary(vec![42; FRAME_BYTES].into())),
            Ok(Message::Binary(vec![0; 10].into())),
        ]);
        assert_eq!(read_uplink(frames, sender).await, "invalid_audio_frame");
        assert_eq!(receiver.recv().await.unwrap(), vec![42; FRAME_BYTES]);
    }

    #[tokio::test]
    async fn uplink_queue_refuses_excess_backlog() {
        let (sender, _receiver) = mpsc::channel(UPLINK_QUEUE_FRAMES);
        let frames =
            futures_util::stream::repeat_with(|| Ok(Message::Binary(vec![42; FRAME_BYTES].into())));
        assert_eq!(read_uplink(frames, sender).await, "audio_rate_exceeded");
    }

    #[tokio::test]
    async fn uplink_paces_a_burst_before_writing_to_the_modem() {
        let (sender, receiver) = mpsc::channel(UPLINK_QUEUE_FRAMES);
        let (mut modem_in, writer) = tokio::io::duplex(1024);
        sender.send(vec![7; FRAME_BYTES].into()).await.unwrap();
        sender.send(vec![9; FRAME_BYTES].into()).await.unwrap();
        drop(sender);
        let player = tokio::spawn(play_uplink(writer, receiver));
        let mut frame = [0; FRAME_BYTES];
        modem_in.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame, [7; FRAME_BYTES]);
        let started = Instant::now();
        modem_in.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame, [9; FRAME_BYTES]);
        assert!(started.elapsed() >= Duration::from_millis(15));
        assert_eq!(player.await.unwrap(), "client_disconnected");
    }

    #[tokio::test]
    async fn downlink_assembles_fragmented_serial_reads_into_pcm_messages() {
        let (mut modem_out, reader) = tokio::io::duplex(1024);
        modem_out.write_all(&[7; 100]).await.unwrap();
        modem_out.write_all(&[9; 220]).await.unwrap();
        drop(modem_out);
        // Use a borrow so we can inspect the exact message after EOF.
        let mut received = Vec::new();
        let sink = futures_util::sink::unfold(&mut received, |messages, message| {
            messages.push(message);
            std::future::ready(Ok::<_, axum::Error>(messages))
        });
        assert_eq!(downlink(sink, reader).await, "audio_io_failed");
        let [Message::Binary(frame)] = received.as_slice() else {
            panic!("expected exactly one PCM frame");
        };
        assert_eq!(
            frame.as_ref(),
            [&[7; 100][..], &[9; 220][..]].concat().as_slice()
        );
    }
}
