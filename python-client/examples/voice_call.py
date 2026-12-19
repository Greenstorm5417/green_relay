"""Use your microphone and headphones for a call (requires sounddevice)."""

import argparse
import os
from concurrent.futures import ThreadPoolExecutor

import sounddevice

from green_relay import GreenRelay, VoiceCall

FRAMES_PER_BLOCK = 160


def transmit(call: VoiceCall, microphone: sounddevice.RawInputStream) -> None:
    try:
        while call.end_reason is None:
            frame, _overflow = microphone.read(FRAMES_PER_BLOCK)
            if call.end_reason is None:
                call.send_audio(bytes(frame))
    finally:
        if call.end_reason is None:
            call.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("to", nargs="?", help="phone number in E.164 format")
    mode.add_argument("--answer", action="store_true", help="answer a ringing call")
    args = parser.parse_args()
    with GreenRelay(os.environ["GREEN_RELAY_API_KEY"], os.environ["GREEN_RELAY_URL"]) as relay:
        with (
            sounddevice.RawInputStream(8000, FRAMES_PER_BLOCK, channels=1, dtype="int16") as mic,
            sounddevice.RawOutputStream(
                8000, FRAMES_PER_BLOCK, channels=1, dtype="int16"
            ) as speaker,
            ThreadPoolExecutor(max_workers=1) as workers,
        ):
            voice_call = relay.voice.answer() if args.answer else relay.voice.dial(args.to)
            with voice_call as call:
                sending = workers.submit(transmit, call, mic)
                try:
                    while (frame := call.receive_audio()) is not None:
                        speaker.write(frame)
                finally:
                    call.close()
                sending.result()


if __name__ == "__main__":
    main()
