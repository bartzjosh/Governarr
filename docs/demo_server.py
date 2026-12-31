"""Serve the real browser UI against deterministic, fictional metrics.

Documentation preview only. This does not start Governarr, connect any real
integration, expose credentials, or perform writes. Bind is always loopback.
"""
import argparse
import json
import math
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

STATIC = Path(__file__).resolve().parents[1] / "static"


def snapshot():
    now = int(time.time())
    arr = dict(state="ok", importing=1, queued=12, downloading=4, import_pending=2,
               active_commands=1, flagged=0, truncated=False, health_warnings=0,
               health_errors=0, wanted_missing=9, cutoff_unmet=3, response_ms=42)
    return dict(
        state="ok", version="1.0.1", timestamp=now, mode="monitor",
        control_status="Monitor only — no writes authorized",
        telemetry=dict(cpu_percent=64.5, iowait_percent=2.3,
                       memory_used_gb=22, memory_total_gb=64, interface="eth0",
                       network_percent=23.8, rx_mbps=218, tx_mbps=20,
                       cache=dict(state="ok", total_gb=1000, free_gb=672, latency_ms=2),
                       nas=dict(state="ok", total_gb=48000, free_gb=18600, latency_ms=17),
                       mount=dict(fstype="cifs")),
        services=dict(
            tdarr=dict(state="ok", name="Tdarr", matched=True, node="demo-worker",
                       limit=4, paused=False, fps=76, running_workers=4, node_count=1),
            sonarr=dict(arr, name="Sonarr"),
            radarr=dict(arr, name="Radarr", importing=0, queued=6, downloading=2),
            sabnzbd=dict(state="ok", name="SABnzbd", speed_mbps=92, post_processing=1,
                         status="Downloading", queued=5, failed_recent=0, response_ms=31),
            plex=dict(state="ok", name="Plex", streams=3, transcodes=1,
                      bandwidth_mbps=26, playing=3, paused=0, local=2, remote=1,
                      bandwidth_known=3, response_ms=48),
            plex_host=dict(state="not configured", name="Plex host"),
            rackstation_host=dict(state="not configured", name="NAS exporter")),
        policy=dict(max_workers=4, busy_workers=2, congested_workers=1, cpu_high=98,
                    io_high=12, net_high=75, sab_high=150, nas_latency=500,
                    cache_min_gb=100, nas_min_gb=100, link_mbps=1000,
                    confirmations=3, cooldown=180, auto_increase=False,
                    control_verified=False, poll_seconds=20, prometheus_enabled=False),
        recommendation=dict(target=2, ready=True,
                            reasons=["Scheduled evening worker ceiling",
                                     "Storage headroom remains healthy"],
                            blockers=["Read-only mode: no remote control authorized"]))


def events():
    now = int(time.time())
    return [
        dict(ts=now-90, level="info", source="Tdarr", message="Synthetic worker sample collected"),
        dict(ts=now-300, level="info", source="Storage", message="NAS and cache are available"),
        dict(ts=now-780, level="warning", source="Policy", message="Evening ceiling recommends two workers"),
    ]


def history():
    now = int(time.time())
    return [dict(ts=now-(59-i)*60, cpu=round(58 + 13*math.sin(i/6) + 4*math.sin(i/2), 1),
                 iowait=round(3 + math.sin(i/5), 1), rx=200+i, tx=20,
                 workers=4, target=2, cache=672, nas=18600)
            for i in range(60)]


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(STATIC), **kwargs)

    def send_payload(self, payload, mime, status=200):
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        target = urlsplit(self.path).path
        if target == "/":
            self.path = "/index.html"
        elif target == "/login":
            page = (STATIC / "login.html").read_text("utf-8")
            for key in ["LOGIN_CSRF", "LOGIN_MESSAGE", "RESET_VISIBILITY",
                        "PLEX_LOGIN_VISIBILITY", "OIDC_VISIBILITY"]:
                page = page.replace("{{" + key + "}}", "hidden" if key.endswith("VISIBILITY") else "")
            self.send_payload(page.encode(), "text/html; charset=utf-8")
            return
        elif target in {"/api/snapshot", "/api/events", "/api/history"}:
            fixtures = {"/api/snapshot": snapshot, "/api/events": events, "/api/history": history}
            self.send_payload(fixtures[target](), "application/json")
            return
        elif target.startswith("/api/"):
            self.send_payload({"error": "Not implemented by documentation preview"}, "application/json", 404)
            return
        super().do_GET()

    def do_POST(self):
        self.send_payload({"error": "Documentation preview is read-only"}, "application/json", 405)

    do_PUT = do_PATCH = do_DELETE = do_POST


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8799)
    args = parser.parse_args()
    print(f"Fictional preview: http://127.0.0.1:{args.port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()
