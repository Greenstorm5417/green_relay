# Green Relay Voice API

The SIM7600 handles the cellular call and Green Relay bridges its USB audio to
one WebSocket. This is a regular phone call, not a voice-message upload. Audio
is not recorded by Green Relay. The WebSocket leg uses TLS on an HTTPS
deployment; the cellular call is **not** end-to-end encrypted by Green Relay.

## Enable it

1. Make sure the SIM and carrier plan support voice (including VoLTE where
   needed). Identify the SIM7600's separate USB audio port. On a typical
   Waveshare SIM7600 this is `/dev/ttyUSB4`, USB interface `if04`. Use the stable
   `/dev/serial/by-id/` path when available. Do not use the AT command port.
2. Set `VOICE_AUDIO_PORT` in the service configuration and restart Green Relay.
   Any active Green Relay API key can place or answer calls. Leave the audio
   port unset to disable voice.
3. If using a reverse proxy, allow WebSocket upgrades and a connection long
   enough for a call; no new listen port is needed. Keep TLS enabled.

The modem should use the default 8 kHz USB PCM format. The service opens the
audio device only for a voice session. An inbound call rings until you request
that the relay answer it.

## Protocol

Open `wss://YOUR_HOST/api/v1/voice` with `X-Api-Key`. Within 10 seconds send
one JSON text message: `{"action":"dial","to":"+14155550100"}` or
`{"action":"answer"}`. Use an E.164 number. Do not use the API for emergency
calls.

Wait for `{"event":"connected","sample_rate":8000,"channels":1,"format":"s16le","frame_bytes":320}`
before sending audio. Then read and write concurrently. Each binary message is
exactly 320 bytes: 160 signed little-endian 16-bit samples, mono, 8 kHz. Send
one message every 20 ms; do not send a recording as a burst. The relay paces
short arrival bursts and ends the call on uplink queue overflow rather than
accumulating stale speech. Allow for network jitter on playback. The raw audio
payload is 128 kbit/s in each direction. Actual latency depends on the carrier,
network and audio device.

Close the WebSocket to hang up. The service also stops calls at 15 minutes.
Setup failures are text events with `"event":"error"` and a machine-readable
`reason`; normal completion uses `"event":"ended"`. A wrong key gets HTTP
401, an occupied voice session gets 409, and a disabled voice endpoint gets 404.

## Python

Client 0.2.0 adds `client.voice.dial(number)` and `client.voice.answer()`.
See the [Python voice example](../python-client/README.md#voice) for the
microphone and speaker client. For verification, dial a consenting test phone or
call the modem from it; speak in both directions and verify that closing the
client causes the phone to hang up. Test SMS afterward.

Hardware references: [Waveshare SIM7600 guide](https://www.waveshare.com/wiki/SIM7600X_Raspberry_Pi_Raspbian_Voice_Call)
and [SIMCom USB audio application note](https://files.waveshare.com/upload/8/8e/SIM7100_SIM7500_SIM7600_Series_USB_AUDIO_Application_Note_V1.03.pdf).
