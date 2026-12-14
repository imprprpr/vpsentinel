#!/opt/vpsentinel/venv/bin/python3
"""Daily EdgeTunnel Clean-IP Health Watchdog & Auto-Replacer.

- Tests every active IP in edgetunnel.clean_ips.anycast end-to-end via VLESS-over-WS
  (all configured Pages / Worker endpoints, including ed=2560 & socks5/proxyip paths).
- Keeps healthy existing IPs intact (no blind US-side overwrites).
- Automatically fetches fresh China-optimized Cloudflare IPv4 candidates from live feeds
  and replaces any failed/timed-out IPs so the pool always holds 4 verified working IPs.
"""
import asyncio
import ipaddress
import json
import logging
import os
import re
import ssl
import sys
import time
import urllib.request
import uuid

sys.path.insert(0, '/opt/vpsentinel')
from edt_optimizer import CF_NETWORKS, endpoints, fingerprint

CONFIG_PATH = os.environ.get('VPSENTINEL_CONFIG', '/var/lib/vpsentinel/config.json')
LOG_PATH = '/var/log/edt-daily-watchdog.log'
POOL_SIZE = 4
FALLBACK_IPS = [
    '104.17.148.174', '104.17.155.104', '162.159.135.42', '162.159.138.42',
    '162.159.137.42', '162.159.136.42', '104.26.0.1', '172.67.74.226',
    '104.18.26.163', '104.18.27.163', '172.67.195.156', '104.16.51.25',
]
FEEDS = [
    'https://bestcf.pages.dev/vvhan/ipv4.txt',
    'https://raw.githubusercontent.com/ymyuuu/IPDB/main/BestCF/bestcfv4.txt',
]

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler(LOG_PATH, encoding='utf-8'),
        logging.StreamHandler(sys.stdout),
    ],
)
log = logging.getLogger('edt-watchdog')


def is_valid_cf_ip(val: str) -> bool:
    try:
        ip = ipaddress.ip_address(val.strip())
        return ip.version == 4 and ip.is_global and any(ip in net for net in CF_NETWORKS)
    except Exception:
        return False


def fetch_fresh_candidates(exclude_set):
    candidates = []
    seen = set(exclude_set)
    for url in FEEDS:
        try:
            req = urllib.request.Request(url, headers={'User-Agent': 'VPSentinel-EDT-Watchdog/1.0'})
            with urllib.request.urlopen(req, timeout=8) as resp:
                text = resp.read(200_000).decode('utf-8', 'ignore')
            for ip in re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text):
                if ip not in seen and is_valid_cf_ip(ip):
                    seen.add(ip)
                    candidates.append(ip)
        except Exception as e:
            log.warning(f'Feed fetch failed ({url}): {e}')
    for ip in FALLBACK_IPS:
        if ip not in seen and is_valid_cf_ip(ip):
            seen.add(ip)
            candidates.append(ip)
    return candidates


async def probe_vless_ws(ip: str, ep: dict) -> tuple[bool, float, str]:
    """Full end-to-end VLESS-over-WS probe: outer TLS + WS + VLESS auth + inner HTTP via exit."""
    import websockets
    t0 = time.perf_counter()
    try:
        async with websockets.connect(
            f"wss://{ep['host']}{ep['path']}",
            host=ip, port=443, server_hostname=ep['host'],
            ssl=ssl.create_default_context(), proxy=None, compression=None,
            open_timeout=7, close_timeout=1,
        ) as ws:
            target = b'api.ipify.org'
            header = b'\x00' + uuid.UUID(ep['uuid']).bytes + b'\x00\x01\x00\x50\x02' + bytes([len(target)]) + target
            req = b'GET /?format=json HTTP/1.1\r\nHost: api.ipify.org\r\nConnection: close\r\n\r\n'
            await ws.send(header + req)
            data = b''
            for _ in range(5):
                try:
                    chunk = await asyncio.wait_for(ws.recv(), timeout=5)
                    if isinstance(chunk, bytes):
                        data += chunk
                    if b'}' in data:
                        break
                except asyncio.TimeoutError:
                    break
            body = data[2:].decode('utf-8', 'ignore')
            if '"ip"' in body:
                ms = (time.perf_counter() - t0) * 1000.0
                return True, round(ms, 1), body.split('\r\n\r\n', 1)[-1].strip()
            return False, 9999.0, 'empty_or_invalid_body'
    except Exception as e:
        return False, 9999.0, f'{type(e).__name__}: {e}'


async def check_ip_all_endpoints(ip: str, eps: list[dict]) -> tuple[bool, float, str]:
    latencies = []
    last_info = ''
    for ep in eps:
        ok, ms, info = await probe_vless_ws(ip, ep)
        if not ok:
            return False, 9999.0, f"{ep['host']}: {info}"
        latencies.append(ms)
        last_info = info
    return True, round(sum(latencies) / len(latencies), 1), last_info


async def run_watchdog():
    with open(CONFIG_PATH, encoding='utf-8') as f:
        cfg = json.load(f)

    edt = cfg.get('edgetunnel', {})
    if not edt.get('enabled'):
        log.info('EdgeTunnel disabled, skipping.')
        return

    eps = endpoints(edt)
    fp = fingerprint(eps)
    current_ips = [ip for ip in edt.get('clean_ips', {}).get('anycast', []) if is_valid_cf_ip(ip)]
    log.info(f'Starting daily EDT watchdog check. Endpoints={[e["host"] for e in eps]}, Current pool={current_ips}')

    healthy = []
    failed = []
    for ip in current_ips:
        ok, avg_ms, info = await check_ip_all_endpoints(ip, eps)
        if ok:
            log.info(f'  [OK]   {ip:16s} avg={avg_ms}ms exit={info}')
            healthy.append((ip, avg_ms))
        else:
            log.warning(f'  [DEAD] {ip:16s} reason={info}')
            failed.append(ip)

    replaced = []
    if len(healthy) < POOL_SIZE:
        needed = POOL_SIZE - len(healthy)
        log.info(f'Need {needed} replacement clean IP(s). Fetching fresh candidates...')
        exclude = {ip for ip, _ in healthy} | set(failed)
        candidates = fetch_fresh_candidates(exclude)[:24]
        sem = asyncio.Semaphore(4)

        async def test_cand(cip):
            async with sem:
                ok, ms, info = await check_ip_all_endpoints(cip, eps)
                return (cip, ok, ms, info)

        results = await asyncio.gather(*(test_cand(c) for c in candidates))
        good_cands = sorted([(ip, ms, info) for ip, ok, ms, info in results if ok], key=lambda x: x[1])
        for ip, ms, info in good_cands[:needed]:
            log.info(f'  [NEW]  {ip:16s} avg={ms}ms exit={info}')
            healthy.append((ip, ms))
            replaced.append(ip)

    new_pool = [ip for ip, _ in healthy[:POOL_SIZE]]
    if not new_pool:
        log.error('No healthy IPs found at all! Keeping existing config unchanged to prevent empty pool.')
        return

    edt.setdefault('clean_ips', {})['anycast'] = new_pool
    if len(new_pool) >= 2:
        edt['clean_ips']['telecom'] = list(new_pool)
    opt = edt.setdefault('optimizer', {})
    opt['last_watchdog_at'] = time.time()
    opt['last_watchdog_replaced'] = replaced
    opt['last_watchdog_failed'] = failed
    opt['verified_pools'] = {
        'anycast': {
            'ips': new_pool,
            'timestamp': time.time(),
            'fingerprint': fp,
        }
    }

    tmp_path = CONFIG_PATH + '.tmp'
    with open(tmp_path, 'w', encoding='utf-8') as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
    st = os.stat(CONFIG_PATH)
    os.chown(tmp_path, st.st_uid, st.st_gid)
    os.chmod(tmp_path, st.st_mode & 0o777)
    os.replace(tmp_path, CONFIG_PATH)

    log.info(f'Watchdog completed. Active pool={new_pool} (failed={failed}, added={replaced})')


if __name__ == '__main__':
    asyncio.run(run_watchdog())
