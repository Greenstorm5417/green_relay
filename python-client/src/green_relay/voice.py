"""Full-duplex, 20 ms PCM frames for Green Relay phone calls."""

from __future__ import annotations

import json
from contextlib import suppress
from threading import Lock
from typing import TYPE_CHECKING
from urllib.parse import urlsplit, urlunsplit

import websocket

if TYPE_CHECKING:
    from ._client import GreenRelay

FRAME_BYTES = 320


class VoiceError(Exception):
    """Voice setup or streaming failed; reason and HTTP status are available."""

    def __init__(self, reason: str, status_code: int | None = None) -> None:
        self.reason = reason
        self.status_code = status_code
        super().__init__(f"{reason} (HTTP {status_code})" if status_code is not None else reason)


def _event(message: str | bytes) -> dict:
    if isinstance(message, str):
        try:
            value = json.loads(message)
        except ValueError:
            pass
        else:
            if isinstance(value, dict):
                return value
    raise VoiceError("invalid_server_event")


class VoiceCall:
    """An active call. Use one reader thread and one writer thread for duplex audio.

    Each frame is 20 ms of signed little-endian, 16-bit mono PCM at 8 kHz.
    Pace writes at one frame every 20 ms. Exiting the context hangs up.
    """

    sample_rate = 8000
    channels = 1
    frame_bytes = FRAME_BYTES
    sample_format = "s16le"

    def __init__(self, socket: websocket.WebSocket) -> None:
        self._socket = socket
        self._end_lock = Lock()
        self.end_reason: str | None = None

    def send_audio(self, frame: bytes) -> None:
        """Send a 320-byte PCM frame to the phone."""
        if not isinstance(frame, bytes) or len(frame) != self.frame_bytes:
            raise ValueError(f"voice audio must be exactly {self.frame_bytes} bytes")
        if self.end_reason is not None:
            raise VoiceError("call_ended")
        try:
            self._socket.send_bytes(frame)
        except (websocket.WebSocketException, OSError) as exc:
            if self.end_reason is not None:
                raise VoiceError("call_ended") from exc
            self._finish("audio_send_failed")
            raise VoiceError("audio_send_failed") from exc

    def receive_audio(self) -> bytes | None:
        """Read the next PCM frame, or None when the call ends."""
        if self.end_reason is not None:
            return None
        try:
            message = self._socket.recv()
        except websocket.WebSocketConnectionClosedException:
            message = ""
        except (websocket.WebSocketException, OSError) as exc:
            if self.end_reason is not None:
                return None
            self._finish("audio_receive_failed")
            raise VoiceError("audio_receive_failed") from exc
        if isinstance(message, bytes) and len(message) == self.frame_bytes:
            return message
        if message == "":
            self.close()
            return None
        try:
            event = _event(message)
        except VoiceError:
            self._finish("invalid_server_event")
            raise
        reason = event.get("reason")
        if event.get("event") == "ended" and isinstance(reason, str):
            self._finish(reason)
            return None
        self._finish("invalid_server_event")
        raise VoiceError("invalid_server_event")

    def close(self) -> None:
        """End the call and wake any thread blocked in receive_audio."""
        self._finish("client_disconnected")

    def _finish(self, reason: str) -> None:
        with self._end_lock:
            if self.end_reason is not None:
                return
            self.end_reason = reason
            # A graceful close handshake would race the concurrent reader.
            with suppress(OSError):
                self._socket.abort()
            with suppress(OSError):
                self._socket.shutdown()

    def __enter__(self) -> VoiceCall:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()


class VoiceResource:
    """Dial a phone number or answer the modem's currently ringing call."""

    def __init__(self, client: GreenRelay) -> None:
        self._client = client

    def dial(self, to: str) -> VoiceCall:
        """Dial an E.164 number; return after the remote party answers."""
        return self._connect({"action": "dial", "to": to})

    def answer(self) -> VoiceCall:
        """Answer now. Raises VoiceError if there is no ringing call."""
        return self._connect({"action": "answer"})

    def _connect(self, request: dict[str, str]) -> VoiceCall:
        base = urlsplit(self._client.base_url)
        local = base.hostname in {"localhost", "127.0.0.1", "::1"}
        if (
            not base.hostname
            or base.username is not None
            or base.query
            or base.fragment
            or (base.scheme != "https" and not (local and base.scheme == "http"))
        ):
            raise ValueError("voice requires an HTTPS base URL (HTTP is allowed on loopback)")
        scheme = "wss" if base.scheme == "https" else "ws"
        url = urlunsplit((scheme, base.netloc, base.path + "/api/v1/voice", "", ""))
        try:
            socket = websocket.create_connection(
                url,
                header={"X-Api-Key": self._client.api_key},
                timeout=self._client.timeout,
                enable_multithread=True,
                redirect_limit=0,
            )
        except websocket.WebSocketBadStatusException as exc:
            raise VoiceError("upgrade_rejected", exc.status_code) from None
        except (websocket.WebSocketException, OSError) as exc:
            raise VoiceError("connection_failed") from exc
        try:
            socket.settimeout(55)
            socket.send(json.dumps(request))
            event = _event(socket.recv())
            if event.get("event") != "connected":
                reason = event.get("reason")
                raise VoiceError(reason if isinstance(reason, str) else "call_not_connected")
            if (
                event.get("sample_rate"),
                event.get("channels"),
                event.get("format"),
                event.get("frame_bytes"),
            ) != (8000, 1, "s16le", FRAME_BYTES):
                raise VoiceError("unsupported_audio_format")
            socket.settimeout(self._client.timeout)
        except VoiceError:
            socket.shutdown()
            raise
        except (websocket.WebSocketException, OSError) as exc:
            socket.shutdown()
            raise VoiceError("call_setup_failed") from exc
        return VoiceCall(socket)
