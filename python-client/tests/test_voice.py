import json
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import MagicMock

import pytest
import websocket

from green_relay import GreenRelay, VoiceCall, VoiceError

CONNECTED = json.dumps(
    {
        "event": "connected",
        "sample_rate": 8000,
        "channels": 1,
        "format": "s16le",
        "frame_bytes": 320,
    }
)


@pytest.fixture
def transport(monkeypatch):
    socket = MagicMock()
    connect = MagicMock(return_value=socket)
    monkeypatch.setattr(websocket, "create_connection", connect)
    return socket, connect


def test_dial_and_exchange_frames(transport):
    socket, connect = transport
    incoming = bytes(range(160)) * 2
    socket.recv.side_effect = [
        CONNECTED,
        incoming,
        '{"event":"ended","reason":"remote_hangup"}',
    ]
    client = GreenRelay(api_key="test-key", base_url="https://example.com")
    with client.voice.dial("+14155550100") as call:
        connect.assert_called_once_with(
            "wss://example.com/api/v1/voice",
            header={"X-Api-Key": "test-key"},
            timeout=30,
            enable_multithread=True,
            redirect_limit=0,
        )
        assert json.loads(socket.send.call_args.args[0]) == {
            "action": "dial",
            "to": "+14155550100",
        }
        call.send_audio(bytes(320))
        socket.send_bytes.assert_called_once_with(bytes(320))
        assert call.receive_audio() == incoming
        assert call.receive_audio() is None
        assert call.end_reason == "remote_hangup"
        with pytest.raises(VoiceError, match="call_ended"):
            call.send_audio(bytes(320))
    socket.shutdown.assert_called_once()


def test_close_wakes_reader_without_error(transport):
    socket, _ = transport
    receiving = Event()
    aborted = Event()

    def receive():
        receiving.set()
        assert aborted.wait(2)
        raise OSError("transport closed")

    socket.recv.side_effect = receive
    socket.abort.side_effect = aborted.set
    call = VoiceCall(socket)
    with ThreadPoolExecutor(max_workers=1) as worker:
        read = worker.submit(call.receive_audio)
        assert receiving.wait(2)
        call.close()
        assert read.result(2) is None
    call.close()
    socket.shutdown.assert_called_once()


def test_unexpected_frame_hangs_up_immediately(transport):
    socket, _ = transport
    socket.recv.return_value = bytes(319)
    call = VoiceCall(socket)
    with pytest.raises(VoiceError, match="invalid_server_event"):
        call.receive_audio()
    assert call.end_reason == "invalid_server_event"
    socket.shutdown.assert_called_once()


def test_no_ringing_call(transport):
    socket, _ = transport
    socket.recv.return_value = '{"event":"error","reason":"no_incoming_call"}'
    with pytest.raises(VoiceError, match="no_incoming_call"):
        GreenRelay("test-key", "http://localhost:8080").voice.answer()
    assert json.loads(socket.send.call_args.args[0]) == {"action": "answer"}
    socket.shutdown.assert_called_once()


def test_voice_requires_tls_off_loopback(transport):
    _, connect = transport
    with pytest.raises(ValueError, match="HTTPS"):
        GreenRelay("test-key", "http://example.com").voice.answer()
    connect.assert_not_called()


def test_rejects_invalid_pcm_frame(transport):
    socket, _ = transport
    socket.recv.return_value = CONNECTED
    with GreenRelay("test-key", "https://example.com").voice.answer() as call:
        with pytest.raises(ValueError, match="320"):
            call.send_audio(bytes(319))
    socket.send_bytes.assert_not_called()


def test_exposes_upgrade_status(transport):
    _, connect = transport
    connect.side_effect = websocket.WebSocketBadStatusException("Forbidden", status_code=403)
    with pytest.raises(VoiceError) as error:
        GreenRelay("test-key", "https://example.com").voice.answer()
    assert error.value.status_code == 403
