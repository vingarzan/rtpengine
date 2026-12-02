#!/usr/bin/env python3
"""Verify in-band DTMF detection under media blocking using an isolated rtpengine.

Run from the repository root: python3 t/blocked-media-dtmf.py --binary daemon/rtpengine
Uses loopback media ports 46000-46100; do not run copies concurrently.

Authors(s):
  - Dragos Vingarzan - dragos@neatpath.net
  - OpenAI Codex (GPT-6)
"""

import argparse
import json
import math
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time
import uuid


def udp():
    """Allocate one loopback UDP endpoint."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    return sock


def pcmu(sample):
    """Encode a signed linear sample as G.711 mu-law."""
    mask = 0xff if sample >= 0 else 0x7f
    sample = min(abs(sample), 32635) + 132
    exponent = max(0, sample.bit_length() - 8)
    return ((exponent << 4) | ((sample >> (exponent + 3)) & 15)) ^ mask


def drain(sock):
    """Collect available datagrams without waiting."""
    packets = []
    sock.setblocking(False)
    try:
        while True:
            packets.append(sock.recv(65535))
    except BlockingIOError:
        return packets


def audio_rms(packet):
    """Measure PCMU speech energy after the fixed RTP header used by this test."""
    samples = []
    for value in packet[12:]:
        value ^= 0xff
        sample = (((value & 15) * 8 + 132) << ((value >> 4) & 7)) - 132
        samples.append(-sample if value & 128 else sample)
    return math.sqrt(sum(sample * sample for sample in samples) / max(1, len(samples)))


def exercise(endpoint, notifications, delay):
    """Check call and source blocking, then verify forwarding resumes without stale digits."""
    control = udp()
    control.settimeout(2)

    def ng(command, **fields):
        """Send one uniquely identified NG command."""
        cookie = uuid.uuid4().hex.encode()
        control.sendto(cookie + b" " + json.dumps(dict(command=command, **fields)).encode(), endpoint)
        response = control.recv(65535)
        assert response.startswith(cookie + b" "), response
        result = json.loads(response.split(b" ", 1)[1])
        assert result["result"] in ("ok", "pong"), result
        return result

    for _ in range(50):
        try:
            ng("ping")
            break
        except (TimeoutError, ConnectionRefusedError):
            time.sleep(.1)
    else:
        raise AssertionError("isolated rtpengine did not start")

    try:
        for mode in ("source", "call"):
            for suppress in (True, False):
                call = "blocked-dtmf-" + uuid.uuid4().hex
                source, sink = udp(), udp()
                try:
                    ports = []
                    for tag, sock in (("source", source), ("sink", sink)):
                        sdp = ("v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=blocked DTMF\r\n"
                               "c=IN IP4 127.0.0.1\r\nt=0 0\r\n"
                               f"m=audio {sock.getsockname()[1]} RTP/AVP 0 101\r\n"
                               "a=rtpmap:0 PCMU/8000\r\na=rtpmap:101 telephone-event/8000\r\n"
                               "a=fmtp:101 0-15\r\na=sendrecv\r\n")
                        result = ng("publish", **{"call-id": call, "from-tag": tag, "sdp": sdp,
                                    "flags": ["bidirectional", "detect DTMF"], "audio player": "off"})
                        ports.append(int(next(line.split()[1] for line in result["sdp"].splitlines()
                                              if line.startswith("m=audio "))))
                    if suppress:
                        ng("block DTMF", **{"call-id": call, "from-tag": "source",
                           "flags": ["directional", "detect DTMF"], "DTMF-security": "silence",
                           "delay-buffer": 100})
                    else:
                        ng("unblock DTMF", **{"call-id": call, "from-tag": "source",
                           "flags": ["directional", "detect DTMF"], "delay-buffer": 0})
                    ng("mesh", calls=[call], tags=[{"from": "source", "to": ["sink"]}],
                       flags=["unsubscribe"])
                    block = {"call-id": call}
                    if mode != "call":
                        block.update({"from-tag": "source", "flags": ["directional"]})
                    sequence = 100
                    clock_origin = time.monotonic()

                    def send(tone):
                        """Send paced speech and an optional in-band digit followed by silence."""
                        nonlocal sequence
                        count = 50 if tone else 25
                        start = time.monotonic()
                        timestamp = 16000 + round((start - clock_origin) * 8000)
                        for index in range(count):
                            payload = bytearray()
                            for offset in range(160):
                                sample_index = index * 160 + offset
                                if tone and 10 <= index < 25:
                                    value = 6000 * (math.sin(2 * math.pi * 770 * sample_index / 8000)
                                                    + math.sin(2 * math.pi * 1477 * sample_index / 8000))
                                elif not tone or index < 10:
                                    value = 6000 * math.sin(2 * math.pi * 440 * sample_index / 8000)
                                else:
                                    value = 0
                                payload.append(pcmu(int(value)))
                            source.sendto(struct.pack("!BBHII", 128, 0, sequence, timestamp + index * 160, 12345)
                                          + payload, ("127.0.0.1", ports[0]))
                            sequence += 1
                            time.sleep(max(0, start + (index + 1) * .02 - time.monotonic()))
                        time.sleep(.2)

                    for cycle in range(2):
                        ng("block media", **block)
                        drain(sink)
                        drain(notifications)
                        send(True)
                        received = [json.loads(packet) for packet in drain(notifications)]
                        digits = [event["event"] for event in received if event.get("callid") == call]
                        assert digits == [6], (delay, mode, suppress, cycle, "detected digits", digits)
                        assert not drain(sink), (delay, mode, suppress, cycle, "blocked RTP leaked")
                        ng("unblock media", **block)
                        # Blocked audio must not sit in a DTX, encoder, or delay buffer and leak on reopen.
                        time.sleep(.2)
                        assert not drain(sink), (delay, mode, suppress, cycle, "queued blocked RTP leaked")
                        send(False)
                        packets = drain(sink)
                        assert len(packets) >= 10, (delay, mode, suppress, cycle, "audio did not resume")
                        assert all((packet[1] & 127) == 0 for packet in packets), "stale telephone-event replayed"
                        assert max(map(audio_rms, packets)) > 1000, "resumed RTP contains no audible speech"
                        assert not drain(notifications), "stale DTMF notification replayed"
                    print(f"PASS dtx={delay} block={mode} suppress={suppress}: digits detected, zero blocked RTP, "
                          "audio resumed twice", flush=True)
                finally:
                    ng("delete", **{"call-id": call})
                    source.close()
                    sink.close()
    finally:
        control.close()


def main():
    """Launch and clean up disposable daemons without touching a deployed service."""
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--binary", type=Path)
    target.add_argument("--image")
    args = parser.parse_args()
    for delay in (0, 50):
        notifications = udp()
        reservation = udp()
        endpoint = reservation.getsockname()
        reservation.close()
        options = ["--config-file=none", "--foreground", "--log-stderr", "--log-level=6", "--table=-1",
                   "--interface=127.0.0.1", f"--listen-ng=127.0.0.1:{endpoint[1]}",
                   f"--dtmf-log-dest=127.0.0.1:{notifications.getsockname()[1]}", "--num-threads=2",
                   "--port-min=46000", "--port-max=46100", f"--dtx-delay={delay}"]
        container = "blocked-dtmf-test-" + uuid.uuid4().hex[:12]
        command = ([str(args.binary.resolve())] if args.binary else
                   ["docker", "run", "--rm", "--name", container, "--network", "host", "--entrypoint",
                    "rtpengine", args.image]) + options
        with tempfile.TemporaryFile(mode="w+") as log:
            process = subprocess.Popen(command, stdout=log, stderr=log)
            try:
                exercise(endpoint, notifications, delay)
            except BaseException:
                log.seek(0)
                print(log.read()[-6000:])
                raise
            finally:
                if args.image:
                    subprocess.run(["docker", "stop", "-t", "2", container], check=False,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                else:
                    process.terminate()
                process.wait(timeout=10)
                notifications.close()


if __name__ == "__main__":
    main()
