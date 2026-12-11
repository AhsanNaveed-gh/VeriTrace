import asyncio
import json
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path
import httpx

API_BASE_URL = "http://127.0.0.1:5251"  # Host LAN IP + Kestrel port
WATCH_DIR = Path("/tmp/veritrace_honeypot_downloads")
ALERT_LOG = Path("/tmp/veritrace_critical_alerts.jsonl")
WEBHOOK_URL = ""  # Optional Slack/Discord webhook

CRITICAL_EXTENSIONS = {".sql", ".bak", ".dump", ".env", ".pem", ".key", ".zip", ".tar", ".gz"}
CRITICAL_KEYWORDS = ("backup", "dump", "secret", "credential", "database", "internal")


def is_critical_file(file_path: Path) -> bool:
    name_lower = file_path.name.lower()
    return file_path.suffix.lower() in CRITICAL_EXTENSIONS or any(k in name_lower for k in CRITICAL_KEYWORDS)


async def emit_critical_alert(file_path: Path) -> None:
    event = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "alert_type": "CRITICAL_HONEYTOKEN_FILE_CAPTURED",
        "file_name": file_path.name,
        "size_bytes": file_path.stat().st_size,
    }
    ALERT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with ALERT_LOG.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")

    print(f"[ALERT] {event['timestamp_utc']} | {event['file_name']} ({event['size_bytes']} bytes)")

    if WEBHOOK_URL:
        async with httpx.AsyncClient(timeout=5.0) as client:
            await client.post(WEBHOOK_URL, json={"text": f"Critical honeytoken captured: {event['file_name']}"})


async def watch_critical_downloads(poll_seconds: float = 1.0) -> None:
    WATCH_DIR.mkdir(parents=True, exist_ok=True)
    seen = {p.name for p in WATCH_DIR.iterdir() if p.is_file()}

    while True:
        await asyncio.sleep(poll_seconds)
        for path in WATCH_DIR.iterdir():
            if path.is_file() and path.name not in seen:
                seen.add(path.name)
                if is_critical_file(path):
                    await emit_critical_alert(path)


async def run_network_evaluation(concurrency: int = 25, total_requests: int = 120) -> None:
    # Tuple format: (label, method, path, json_body)
    scenarios = [
        ("SQLi-Union", "GET", "/api/v1/honeypot/search?q=admin'+UNION+SELECT+username,password+FROM+users--", None),
        ("SQLi-CommentObf", "GET", "/api/v1/honeypot/search?q=admin'/**/OR/**/1=1--", None),
        ("SQLi-Encoded", "GET", "/api/v1/honeypot/search?q=1%2527%2520OR%25201%253D1--", None),
        ("SQLi-LoginPost", "POST", "/api/v1/honeypot/login", {"username": "admin' OR 1=1--", "password": "123"}),
        ("BruteForce-Login", "POST", "/api/v1/honeypot/login", {"username": "admin", "password": "wrongpassword"}),
        ("Honeytoken", "GET", "/api/v1/honeypot/internal-database-backup", None),
        ("BOLA", "GET", "/api/v1/honeypot/accounts/1042/balance", None),
    ]

    latencies_ms: list[float] = []
    status_counts: dict[int, int] = {}
    sem = asyncio.Semaphore(concurrency)

    async with httpx.AsyncClient(base_url=API_BASE_URL, timeout=10.0) as client:
        async def send_one(idx: int) -> None:
            _, method, path, body = scenarios[idx % len(scenarios)]
            async with sem:
                t0 = time.perf_counter()
                if method == "POST":
                    resp = await client.post(path, json=body)
                else:
                    resp = await client.get(path)
                elapsed = (time.perf_counter() - t0) * 1000
                latencies_ms.append(elapsed)
                status_counts[resp.status_code] = status_counts.get(resp.status_code, 0) + 1

        t_start = time.perf_counter()
        await asyncio.gather(*(send_one(i) for i in range(total_requests)))
        wall_sec = time.perf_counter() - t_start

    latencies_ms.sort()
    p95 = latencies_ms[max(0, int(0.95 * len(latencies_ms)) - 1)]
    print("\n=== VeriTrace Real-Network Evaluation Metrics ===")
    print(f"Target:         {API_BASE_URL}")
    print(f"Total Requests: {total_requests} (Concurrency: {concurrency})")
    print(f"Elapsed Time:   {wall_sec:.2f}s | Throughput: {total_requests / wall_sec:.2f} req/s")
    print(f"HTTP Statuses:  {status_counts}")
    print(f"Avg Latency:    {statistics.mean(latencies_ms):.2f} ms")
    print(f"P95 Latency:    {p95:.2f} ms")


if __name__ == "__main__":
    asyncio.run(run_network_evaluation())