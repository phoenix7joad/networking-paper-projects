"""A server that stands in for an object-detection service.

    ip netns exec s1 python3 -m latencylb.server

Each request is 64 bytes. The server can work on WORKERS requests at a time, and each one takes
SERVICE_MS milliseconds, so it can finish at most WORKERS * 1000 / SERVICE_MS requests per second.
Requests beyond that wait in a queue. Every reply is 1,000 bytes and starts with the number of
requests the server is holding right now (waiting or being worked on), counted over all clients.
This count is the aggregated in-flight number that the server reports to the load balancers.
A request whose first byte is "h" is a heartbeat. It is answered at once without using a worker.
"""
import argparse
import asyncio
import struct

REQ, REP = 64, 1000


async def main(port, workers, service_ms):
    sem = asyncio.Semaphore(workers)
    inflight = 0

    async def handle(reader, writer):
        nonlocal inflight
        try:
            while True:
                req = await reader.readexactly(REQ)
                if req[:1] == b"h":
                    writer.write(struct.pack("!I", inflight) + b"\0" * (REP - 4))
                    await writer.drain()
                    continue
                inflight += 1
                async with sem:
                    await asyncio.sleep(service_ms / 1000)
                inflight -= 1
                writer.write(struct.pack("!I", inflight) + b"\0" * (REP - 4))
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            writer.close()

    srv = await asyncio.start_server(handle, "0.0.0.0", port)
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--workers", type=int, default=2)
    p.add_argument("--service-ms", type=float, default=10)
    a = p.parse_args()
    asyncio.run(main(a.port, a.workers, a.service_ms))
