#!/usr/bin/env python3
"""Usage: test_relay.py [node|bun]

Runs the relay against four simulated devices on 127.0.0.x, with real TLS.

The simulated devices copy the apps' TLS roles, 1 s rate limits and transfer ports.
"""
import asyncio
import atexit
import hashlib
import json
import logging
import os
import ssl
import subprocess
import sys
import tempfile
import time

RELAY = "127.0.0.1"


def kill(pid):
    try:
        os.kill(pid, 9)
    except ProcessLookupError:
        pass


class Relay:
    """The real relay, as a separate process."""

    def __init__(self, bind, ids, state):
        with open(state + ".ids", "w") as f:
            f.write("\n".join(ids))
        here = os.path.dirname(os.path.abspath(__file__))
        self.command = [RUNTIME, f"{here}/relay.mjs", "--bind", bind, "--devices", state + ".ids", "--state", state]

    async def start(self):
        self.process = await asyncio.create_subprocess_exec(
            *self.command, stdout=subprocess.PIPE, env={**os.environ, "RETRY_MIN_MS": "2000"})
        atexit.register(kill, self.process.pid)
        ready = asyncio.Event()

        async def echo():
            async for line in self.process.stdout:
                print("     ", line.decode().rstrip().split(" ", 1)[1], flush=True)
                if b"listening on" in line:
                    ready.set()
        self.echo = asyncio.create_task(echo())
        await asyncio.wait_for(ready.wait(), 10)

    async def stop(self):
        self.process.terminate()
        await self.process.wait()


class Sim:
    def __init__(self, tmp, name, ip):
        self.name, self.ip = name, ip
        self.gateway = None  # outgoing connections come from here, if set
        self.id = hashlib.md5(name.encode()).hexdigest()
        self.cert, self.key = f"{tmp}/{name}.crt", f"{tmp}/{name}.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-subj", f"/CN={self.id}", "-keyout", self.key, "-out", self.cert],
                       check=True, capture_output=True)
        self.links, self.received, self.last = {}, {}, {}
        self.dropped = 0
        self.accepting = True

    def context(self, server, peer):
        # Pin the peer's certificate, as paired devices do
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.load_cert_chain(self.cert, self.key)
        ctx.load_verify_locations(peer.cert)
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx

    def limited(self, ip):
        now = time.monotonic()
        if now - self.last.get(ip, -9) < 1:
            self.dropped += 1
            return True
        self.last[ip] = now
        return False

    def packet(self, **extra):
        return json.dumps({"id": 0, "type": "kdeconnect.identity", "body": {
            "deviceId": self.id, "deviceName": self.name, "protocolVersion": 8, **extra}}).encode() + b"\n"

    async def start(self):
        sim = self

        class Udp(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                asyncio.ensure_future(sim.on_udp(data, addr[0]))

        self.udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(Udp, local_addr=(self.ip, 1716))
        self.tcp = await asyncio.start_server(self.on_tcp, self.ip, 1716)

    async def stop(self):
        self.udp.close()
        self.tcp.close()
        for _, writer in self.links.values():
            writer.transport.abort()
        self.links = {}

    def announce(self):
        self.udp.sendto(self.packet(tcpPort=1716), (RELAY, 1716))

    async def on_udp(self, data, ip):
        if self.limited(ip):
            return
        body = json.loads(data)["body"]
        peer = PEERS[body["deviceId"]]
        reader, writer = await asyncio.open_connection(ip, body["tcpPort"], local_addr=(self.gateway or self.ip, 0))
        writer.write(self.packet(targetDeviceId=peer.id, targetProtocolVersion=8))
        await writer.drain()
        await self.secure(reader, writer, peer, True)

    async def on_tcp(self, reader, writer):
        ip = writer.get_extra_info("peername")[0]
        if not self.accepting or self.limited(ip):
            writer.close()
            return
        body = json.loads(await asyncio.wait_for(reader.readline(), 1))["body"]
        assert body["targetDeviceId"] == self.id
        await self.secure(reader, writer, PEERS[body["deviceId"]], False)

    async def secure(self, reader, writer, peer, server):
        try:
            if server:
                # start_tls() on a client connection needs server_side set explicitly
                loop = asyncio.get_running_loop()
                transport = await loop.start_tls(writer.transport, writer.transport.get_protocol(),
                                                 self.context(True, peer), server_side=True)
                reader._transport = writer._transport = transport
            else:
                transport = await asyncio.get_running_loop().start_tls(
                    writer.transport, writer.transport.get_protocol(), self.context(False, peer), server_side=False)
                reader._transport = writer._transport = transport
            writer.write(self.packet())
            assert json.loads(await reader.readline())["body"]["deviceId"] == peer.id
            old = self.links.get(peer.id)
            self.links[peer.id] = (reader, writer)
            if old:
                old[1].close()
            while line := await reader.readline():
                message = json.loads(line)
                if "port" in message:
                    asyncio.ensure_future(self.fetch(peer, message["port"], writer.get_extra_info("peername")[0]))
                else:
                    self.received.setdefault(peer.id, []).append(message["text"])
        except (OSError, ssl.SSLError):
            pass
        finally:
            if self.links.get(peer.id, (None, None))[1] is writer:
                del self.links[peer.id]

    def send(self, peer, **message):
        self.links[peer.id][1].write(json.dumps(message).encode() + b"\n")

    async def fetch(self, peer, port, ip):
        reader, writer = await asyncio.open_connection(ip, port, ssl=self.context(False, peer),
                                                       server_hostname="", local_addr=(self.gateway or self.ip, 0))
        data = await reader.read(-1)
        self.received.setdefault(peer.id, []).append(hashlib.sha256(data).hexdigest())
        writer.close()

    async def share(self, peer, data, port):
        async def serve(reader, writer):
            writer.write(data)
            await writer.drain()
            writer.close()
        server = await asyncio.start_server(serve, self.ip, port, ssl=self.context(True, peer))
        self.send(peer, port=port)
        digest = hashlib.sha256(data).hexdigest()
        await until(lambda: digest in peer.received.get(self.id, []), 20, "file transfer")
        server.close()


async def until(condition, timeout, what):
    start = time.monotonic()
    while not condition():
        if time.monotonic() - start > timeout:
            raise AssertionError(f"timed out: {what}")
        await asyncio.sleep(0.05)
    print(f"  ok  {what} ({time.monotonic() - start:.1f}s)", flush=True)


def meshed(sims):
    return all(b.id in a.links and a.id in b.links for a in sims for b in sims if a is not b)


async def main():
    with tempfile.TemporaryDirectory() as tmp:
        sims = [Sim(tmp, n, f"127.0.0.{i}") for i, n in enumerate(["phone1", "phone2", "linux1", "linux2"], 2)]
        PEERS.update({s.id: s for s in sims})
        p1, p2, l1, l2 = sims
        l1.gateway = "127.0.0.44"
        state = os.path.join(tmp, "state.json")
        relay = Relay(RELAY, [s.id for s in sims], state)
        await relay.start()
        for s in sims:
            await s.start()
            s.announce()
        await until(lambda: meshed(sims), 60, "all 4 devices linked to each other")

        for a in sims:
            for b in sims:
                if a is not b:
                    a.send(b, text=f"hi from {a.name}")
        await until(lambda: all(f"hi from {a.name}" in b.received.get(a.id, []) for a in sims for b in sims if a is not b),
                    5, "messages in all 12 directions")

        before = dict(l1.links)
        l1.announce()
        await asyncio.sleep(3)
        assert l1.links == before, "refresh behind a gateway dropped links"
        print("  ok  refresh behind a gateway keeps links", flush=True)

        await l1.share(l2, os.urandom(1_000_000), 1743)
        for _ in range(12 if "--transfers" in sys.argv else 2):
            await p1.share(l1, os.urandom(20_000_000), 1739)
        if "--transfers" in sys.argv:
            return await relay.stop()
        await l2.share(p2, os.urandom(5_000_000), 1740)
        await asyncio.gather(p2.share(l1, os.urandom(3_000_000), 1741), l2.share(p1, os.urandom(3_000_000), 1742))

        # Roam without closing anything: the relay still has the old connections open
        p1.udp.close()
        p1.tcp.close()
        stale, p1.links, p1.ip, p1.last = p1.links, {}, "127.0.0.9", {}
        await p1.start()
        p1.announce()
        await until(lambda: meshed(sims), 40, "phone1 reconnected to all after changing address")
        del stale
        await l1.share(p1, os.urandom(2_000_000), 1739)

        # Come back on the same address while the relay still holds dead connections
        await asyncio.sleep(1)
        p1.udp.close()
        p1.tcp.close()
        stale, p1.links, p1.last = p1.links, {}, {}
        await asyncio.sleep(11)
        for s in (p2, l1, l2):
            s.send(p1, text="anyone there?")
        await asyncio.sleep(0.5)
        await p1.start()
        p1.announce()
        await until(lambda: meshed(sims), 40, "phone1 reconnected to all from the same address")
        del stale

        # Vanish for a while, then come back without announcing it
        p1.udp.close()
        p1.tcp.close()
        for _, writer in list(p1.links.values()):
            writer.transport.abort()
        p1.links, p1.last = {}, {}
        await asyncio.sleep(40)
        await p1.start()
        await until(lambda: meshed(sims), 25, "phone1 reconnected after 40 s away, without announcing")

        await relay.stop()
        await until(lambda: not any(s.links for s in sims), 10, "links closed when the relay stops")
        await asyncio.sleep(1)
        relay = Relay(RELAY, [s.id for s in sims], state)
        await relay.start()
        await until(lambda: meshed(sims), 60, "all relinked after a relay restart, without announcements")

        # A device that refuses inbound TCP can still be the one that dials
        await relay.stop()
        await until(lambda: not any(s.links for s in sims), 10, "links closed again")
        l2.accepting = False
        await asyncio.sleep(1)
        relay = Relay(RELAY, [s.id for s in sims], state)
        await relay.start()
        await until(lambda: meshed(sims), 90, "linked by swapping roles when linux2 refuses TCP")

        reader, writer = await asyncio.open_connection(RELAY, 1717, local_addr=("127.0.0.66", 0))
        writer.write(p1.packet())
        assert await asyncio.wait_for(reader.read(), 5) == b""
        reader, writer = await asyncio.open_connection(RELAY, 1739, local_addr=("127.0.0.66", 0))
        assert await asyncio.wait_for(reader.read(), 5) == b""
        print("  ok  strangers are disconnected")
        print(f"rate-limited contacts: {sum(s.dropped for s in sims)}")
        await relay.stop()
        for s in sims:
            await s.stop()


PEERS = {}
RUNTIME = sys.argv[1] if len(sys.argv) > 1 else "node"
if __name__ == "__main__":
    logging.getLogger("asyncio").setLevel(logging.ERROR)
    asyncio.run(main())
    print("PASS")
