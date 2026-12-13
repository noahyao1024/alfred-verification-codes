"""Local timing comparison using fake accounts, a private socket and no pasteboard."""

import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import threading
import time

from test_login_flow import CatalogSession, Monitor, UI, broker, catalog_request, client, select_request


def measure(label, operation, count):
    timings = []
    for _ in range(count):
        started = time.perf_counter()
        result = operation()
        timings.append((time.perf_counter() - started) * 1000)
        if not result['ok']:
            raise RuntimeError('Fixture request failed')
    p95 = sorted(timings)[math.ceil(count * .95) - 1]
    print(f'{label}: n={count}, median={statistics.median(timings):.3f} ms, P95={p95:.3f} ms')


def cached_requests():
    with tempfile.TemporaryDirectory(dir='/tmp', prefix='pw-bench-') as home:
        root = Path(home) / 'Library/Application Support/Passwords Quick Copy'
        ready = threading.Event()
        copies = []
        thread = threading.Thread(target=broker.serve, kwargs={
            'root': root, 'monitor_factory': Monitor, 'session_factory': CatalogSession,
            'ready': ready, 'copier': lambda *_: copies.append(True), 'ui_factory': lambda *_: UI()})
        thread.start()
        try:
            if not ready.wait(3):
                raise RuntimeError('Fixture broker did not start')
            query = catalog_request()
            selection = select_request(client.rpc(query, root)['accounts'][0]['identity'])
            client.rpc(selection, root)
            measure('Cached catalog RPC', lambda: client.rpc(query, root), 30)
            measure('Cached selection RPC (mock clipboard)', lambda: client.rpc(selection, root), 30)
            entry = Path(__file__).resolve().parents[1] / 'src/apple-passwords.py'
            def script_filter():
                completed = subprocess.run([sys.executable, '-I', str(entry), '--menu', 'example.com alice'],
                                           env=dict(os.environ, HOME=home), capture_output=True,
                                           check=True, timeout=10)
                rows = json.loads(completed.stdout)['items']
                action = json.loads(rows[0]['arg'])
                return {'ok': action['action'] == 'select' and action['identity']['username'] == 'alice'}
            script_filter()
            measure('Script Filter incl. new Python process, cached catalog', script_filter, 20)
            if len(copies) != 31:
                raise RuntimeError('Unexpected copy count')
        finally:
            if ready.is_set():
                client.rpc({'op': 'stop'}, root)
            thread.join(5)
            if thread.is_alive():
                raise RuntimeError('Fixture broker did not stop')


def large_catalog():
    class LargeSession(CatalogSession):
        passwords = [{'USR': f'fixture{i}', 'sites': ['example.com']} for i in range(1000)]
        codes = [{'username': f'fixture{i}', 'domain': 'example.com'} for i in range(1000)]

    manager = broker.SessionManager(Monitor(), LargeSession, lambda *_: None)

    def build():
        manager.catalog_cache.clear()
        return manager.catalog(catalog_request())

    try:
        if len(build()['accounts']) != 1000:
            raise RuntimeError('Incomplete fixture catalog')
        measure('Build 1000 password + 1000 OTP rows (no IPC)', build, 20)
    finally:
        manager.close_session()


if __name__ == '__main__':
    cached_requests()
    large_catalog()
