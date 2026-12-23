"""Show the leak, apply the fix, show it is gone."""
import json
import os
import subprocess
import sys
import tempfile

from stack import HERE, TABLES, Stack

stack = Stack().start()
try:
    config = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump({"url": stack.url, "tables": TABLES}, config)
    config.close()
    command = [sys.executable, str(HERE.parent / "leak_check.py"),
               config.name, "--i-have-permission"]
    for title, fix in (("BEFORE FIX", False), ("AFTER FIX", True)):
        if fix:
            stack.sql((HERE / "fix.sql").read_text())
        print(f"===== {title} =====", flush=True)
        code = subprocess.run(command, env={**os.environ, **stack.env()}).returncode
        print(f"exit code: {code}\n", flush=True)
    os.unlink(config.name)
finally:
    stack.stop()
