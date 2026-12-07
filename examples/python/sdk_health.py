"""Read one TRASSIR server's health using the project's MCP stdio server (Python 3.9+)."""

import argparse
import asyncio
import json
import math
import sys
from pathlib import Path


PROTOCOL = "2025-11-25"
HEALTH_FIELDS = {
    "disks", "database", "channels_total", "channels_online", "uptime", "cpu_load",
    "network", "automation", "disks_stat_main_days", "disks_stat_priv_days",
    "disks_stat_subs_days",
}


class ClientError(Exception):
    """Messages of this type are safe to print to an operator."""


async def send(process, method, params, request_id=None):
    packet = {"jsonrpc": "2.0", "method": method, "params": params}
    if request_id is not None:
        packet["id"] = request_id
    process.stdin.write(json.dumps(packet).encode("utf-8") + b"\n")
    await process.stdin.drain()


async def receive(process, request_id):
    while True:
        line = await process.stdout.readline()
        if not line:
            raise ClientError("MCP closed stdout before returning a result.")
        message = json.loads(line)
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            raise ClientError("Invalid MCP response.")
        if "id" not in message and isinstance(message.get("method"), str):
            continue  # JSON-RPC notification, e.g. a log or progress update.
        if message.get("id") != request_id or "error" in message:
            raise ClientError("The MCP request failed.")
        result = message.get("result")
        if not isinstance(result, dict):
            raise ClientError("The MCP response is missing its result.")
        return result


async def request(process, request_id, method, params, seconds):
    async def exchange():
        await send(process, method, params, request_id)
        return await receive(process, request_id)

    return await asyncio.wait_for(exchange(), seconds)


def health_indicators(result):
    if result.get("isError"):
        raise ClientError("The MCP server could not read health for this node.")
    blocks = result.get("content")
    if not isinstance(blocks, list) or len(blocks) != 1:
        raise ClientError("Expected one MCP content block.")
    block = blocks[0]
    if not isinstance(block, dict) or block.get("type") != "text" or not isinstance(block.get("text"), str):
        raise ClientError("Expected a text block with health indicators.")
    values = json.loads(block["text"])
    if not isinstance(values, dict):
        raise ClientError("Invalid health response.")
    indicators = {}
    for field in sorted(HEALTH_FIELDS.intersection(values)):
        value = values[field]
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            raise ClientError("Invalid numeric health indicator.")
        if not math.isfinite(float(value)):
            raise ClientError("Invalid numeric health indicator.")
        indicators[field] = value
    if not indicators:
        raise ClientError("No recognized health indicators were returned.")
    return indicators


async def close(process):
    process.stdin.close()
    try:
        await asyncio.wait_for(process.wait(), 3)
    except asyncio.TimeoutError:
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        try:
            await asyncio.wait_for(process.wait(), 2)
        except asyncio.TimeoutError:
            raise ClientError("MCP did not finish shutting down.") from None


async def read_health(args):
    process = await asyncio.create_subprocess_exec(
        str(args.binary.resolve()), "--socket-dir", str(args.socket_dir), "--port", str(args.port),
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL, env={}, limit=256 * 1024,
    )
    try:
        hello = await request(process, 1, "initialize", {
            "protocolVersion": PROTOCOL, "capabilities": {},
            "clientInfo": {"name": "trassir-python-health", "version": "1.0"},
        }, seconds=12)
        if hello.get("protocolVersion") != PROTOCOL:
            raise ClientError("The server selected an unsupported MCP protocol version.")
        await asyncio.wait_for(send(process, "notifications/initialized", {}), 3)
        response = await request(process, 2, "tools/call", {
            "name": "check_server_health", "arguments": {"server_id": args.server_id},
        }, seconds=60)
        values = health_indicators(response)
    finally:
        await close(process)
    if process.returncode:
        raise ClientError("MCP exited unsuccessfully.")
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="Path to the trusted trassir_mcp binary")
    parser.add_argument("--server-id", required=True, help="Enabled server ID in the PostgreSQL registry")
    parser.add_argument("--socket-dir", type=Path, default=Path("/tmp"), help="Absolute PostgreSQL Unix socket directory")
    parser.add_argument("--port", type=int, default=5432, help="PostgreSQL Unix socket port")
    args = parser.parse_args()
    if not args.socket_dir.is_absolute() or not 1 <= args.port <= 65535:
        parser.error("Use an absolute socket directory and port in the range 1..65535.")
    if not args.server_id.strip() or len(args.server_id) > 256:
        parser.error("Provide a nonempty server ID of at most 256 characters.")
    try:
        print(json.dumps(asyncio.run(read_health(args)), ensure_ascii=False, indent=2))
    except ClientError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except asyncio.TimeoutError:
        print("Timed out waiting for MCP.", file=sys.stderr)
        return 1
    except (OSError, ValueError, OverflowError, RecursionError):
        print("Could not start or communicate with MCP, or its response was invalid.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
