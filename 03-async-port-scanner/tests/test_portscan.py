import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import portscan


def test_parse_ports_ranges_and_dedup():
    assert portscan.parse_ports("22, 80,8000-8002,80") == [22, 80, 8000, 8001, 8002]


@pytest.mark.parametrize("bad", ["0", "70000", "10-5", "abc", ""])
def test_parse_ports_rejects_bad_input(bad):
    with pytest.raises(ValueError):
        portscan.parse_ports(bad)


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "192.168.0.9", "::1", "169.254.1.1"])
def test_scope_allows_private_and_loopback(ip):
    portscan.check_scope([ip], authorized=False)


@pytest.mark.parametrize("ip", ["8.8.8.8", "93.184.216.34", "2001:4860:4860::8888"])
def test_scope_refuses_public_without_flag(ip):
    with pytest.raises(PermissionError):
        portscan.check_scope([ip], authorized=False)
    portscan.check_scope([ip], authorized=True)  # explicit confirmation passes


def test_mixed_private_and_public_resolution_is_refused():
    with pytest.raises(PermissionError):
        portscan.check_scope(["10.0.0.1", "8.8.8.8"], authorized=False)


def test_banner_sanitised():
    assert portscan.clean_banner(b"SSH-2.0-Test\x1b[31m\r\n\x00") == "SSH-2.0-Test [31m"


def test_scan_finds_open_closed_and_banner():
    async def run():
        async def handler(reader, writer):
            writer.write(b"SSH-2.0-FakeServer\r\n")
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        open_port = server.sockets[0].getsockname()[1]
        # Reserve a port, release it: nothing listens there afterwards -> refused.
        tmp = await asyncio.start_server(handler, "127.0.0.1", 0)
        closed_port = tmp.sockets[0].getsockname()[1]
        tmp.close()
        await tmp.wait_closed()
        async with server:
            return open_port, closed_port, await portscan.scan(
                "127.0.0.1", [open_port, closed_port], timeout=1.0, concurrency=10)

    open_port, closed_port, results = asyncio.run(run())
    by_port = {r.port: r for r in results}
    assert by_port[open_port].state == "open"
    assert by_port[open_port].banner == "SSH-2.0-FakeServer"
    assert by_port[closed_port].state == "closed"


def test_cli_refuses_public_target_with_exit_3():
    assert portscan.main(["8.8.8.8", "-p", "53"]) == 3


def test_cli_bad_ports_exit_2():
    assert portscan.main(["127.0.0.1", "-p", "99999"]) == 2
