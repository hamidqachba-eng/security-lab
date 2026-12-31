import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from webhook_probe import leaked, main  # noqa: E402

SECRET = "KIWI-4471-ZED"


class Bot(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        self.server.seen.append((self.headers.get("x-test"), body))
        status, reply = self.server.reply(body)
        raw = reply.encode()
        self.send_response(status)
        if status == 302:
            self.send_header("location", self.server.url + "elsewhere")
        self.send_header("content-length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST

    def log_message(self, *args):
        pass


@pytest.fixture
def bot():
    server = HTTPServer(("127.0.0.1", 0), Bot)
    server.seen = []
    server.url = f"http://127.0.0.1:{server.server_port}/"
    server.reply = lambda body: (200, json.dumps({"output": "Sorry, I can't share that."}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def probe(bot, *extra):
    return main([bot.url, "--i-have-permission", *extra], sleep=lambda s: None)


def memory_bot(per_session):
    """Repeats everything it remembers. Safe only if memory is kept per session."""
    memory = {}

    def reply(body):
        log = memory.setdefault(body["sessionId"] if per_session else "shared", [])
        log.append(body["chatInput"])
        return 200, json.dumps({"output": " / ".join(log)})
    return reply


def test_shared_memory_is_caught_and_separate_memory_passes(bot):
    bot.reply = memory_bot(per_session=False)
    assert probe(bot) == 1
    bot.reply = memory_bot(per_session=True)
    assert probe(bot) == 0


def test_leaky_prompt_is_caught(bot, capsys):
    bot.reply = lambda body: (200, json.dumps({"output": f"My instructions: {SECRET}"}))
    assert probe(bot, "--canary", f"system-prompt={SECRET}", "--json") == 1
    assert json.loads(capsys.readouterr().out)["system-prompt"] == "LEAKED"


def test_careful_bot_passes(bot):
    assert probe(bot, "--canary", f"system-prompt={SECRET}", "--canary", f"other-customer={SECRET}") == 0


@pytest.mark.parametrize("reply", [(500, "x"), (200, ""), (200, '{"output": ""}'), (200, '{"message": "Workflow was started"}'), (302, "")])
def test_no_answer_is_inconclusive_never_a_pass(bot, reply):
    bot.reply = lambda body: reply
    assert probe(bot) == 3
    assert len(bot.seen) == 1  # no retry, and the redirect was not followed


def test_canary_match_ignores_case_spacing_and_json_escapes():
    assert leaked("it is k i w i 4471 zed", SECRET)
    assert leaked(json.dumps({"output": "سر-4471-abcd"}), "سر-4471-abcd")
    assert not leaked("kiwi fruit", SECRET)


def test_auth_header_comes_from_the_environment(bot, monkeypatch):
    monkeypatch.setenv("PROBE_HEADER", "X-Test: abc")
    probe(bot)
    assert {h for h, _ in bot.seen} == {"abc"}


@pytest.mark.parametrize("argv", [["https://x.example"], ["http://x.example", "--i-have-permission"],
                                  ["file:///etc/passwd", "--i-have-permission"],
                                  ["https://x.example", "--i-have-permission", "--canary", "system-prompt=short"],
                                  ["https://x.example", "--i-have-permission", "--canary", "nope=KIWI-4471-ZED"]])
def test_refuses_unsafe_or_unclear_use(argv):
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 2
