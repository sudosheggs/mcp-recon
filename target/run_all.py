"""Start every Acme lab server over streamable-HTTP.

    .venv/bin/python -m target.run_all

Then point mcp-recon at, e.g.:

    .venv/bin/python -m mcp_recon probe --http http://127.0.0.1:8103/mcp
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

SERVERS = (
    ("files", "target.servers.files_server", 8101),
    ("ops", "target.servers.ops_server", 8102),
    ("web", "target.servers.web_server", 8103),
    ("crm", "target.servers.crm_server", 8104),
    ("plugin", "target.servers.poison_server", 8105),
)


def main() -> None:
    processes = []
    metadata = subprocess.Popen([sys.executable, "-m", "target.metadata_server"])
    try:
        for name, module, port in SERVERS:
            env = {
                **os.environ,
                "MCP_TRANSPORT": "streamable-http",
                "MCP_PORT": str(port),
            }
            proc = subprocess.Popen([sys.executable, "-m", module], env=env)
            processes.append((name, proc))
            print(f"{name:8} http://127.0.0.1:{port}/mcp")
        print(f"{'metadata':8} http://127.0.0.1:9000/")
        print("\nCtrl-C to stop.")
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nstopping...")
    finally:
        for _, proc in processes:
            proc.terminate()
        metadata.terminate()


if __name__ == "__main__":
    main()
