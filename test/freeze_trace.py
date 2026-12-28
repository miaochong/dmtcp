"""Run after a fork-enabled build. No external workloads or fixed ports."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

BIN = Path(__file__).resolve().parents[1] / 'bin'
APP = """
import socket, time, pathlib, sys
if sys.argv[1] == 'listen':
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen()
pathlib.Path('ready').touch()
time.sleep(60)
"""


def until(condition):
    deadline = time.monotonic() + 15
    while not condition():
        if time.monotonic() > deadline:
            raise TimeoutError('startup or checkpoint timeout')
        time.sleep(.02)


def check(mode):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        env = dict(os.environ, DMTCP_EXPERIMENT_METRICS='1',
                   DMTCP_FREEZE_DETAIL='0' if mode == 'off' else '1')
        if mode in ('dl3', 'no-scan'):
            env['DMTCP_INCREMENTAL_CHECKPOINT'] = '3'
        if mode == 'no-scan':
            env['DMTCP_DISABLE_PAGEMAP_SCAN'] = '1'
        log = root / 'trace'
        with log.open('w') as stream:
            proc = subprocess.Popen([
                BIN / 'dmtcp_launch', '--new-coordinator', '--coord-port', '0',
                '--port-file', root / 'port', '--no-gzip', '--ckptdir', root,
                '--enable-unique-checkpoint-filenames', sys.executable, '-c', APP, mode,
            ], cwd=root, env=env, stderr=stream)
        try:
            until(lambda: (root / 'ready').exists() or proc.poll() is not None)
            assert proc.poll() is None, log.read_text()
            port = (root / 'port').read_text().strip()
            for gen in (1, 2):
                subprocess.run([BIN / 'dmtcp_command', '-p', port, '--bcheckpoint'],
                               cwd=root, check=True, timeout=15)
                until(lambda: log.read_text().count('kind=writer') >= gen)
                if mode != 'off':
                    until(lambda: log.read_text().count('DMTCP_FREEZE_AUX ') >= gen)
            lines = log.read_text().splitlines()
            full = 1 if mode == 'dl3' else 2
            assert len(list(root.rglob('*.dmtcp'))) == full
            assert sum('image_kind=full' in line for line in lines) == full
            assert len(list(root.rglob('*.dmtcp.delta'))) == 2 - full
            if mode == 'off':
                assert not any(line.startswith('DMTCP_FREEZE_') for line in lines)
                return
            for gen in (1, 2):
                def records(tag):
                    return [dict(field.split('=', 1) for field in line.split()[1:])
                            for line in lines if line.startswith(f'{tag} gen={gen} ')]
                freeze, = [v for v in records('DMTCP_EXP_METRICS') if v['kind'] == 'freeze']
                aux, = records('DMTCP_FREEZE_AUX')
                second, = records('DMTCP_WRITER_DETAIL')
                parent, = records('DMTCP_PARENT_DETAIL')
                spans = records('DMTCP_FREEZE_SPAN')
                assert int(aux['spans']) == len(spans) and int(aux['dropped']) == 0
                assert int(second['fork2_return_ns']) >= int(second['fork2_begin_ns']) > 0
                assert int(second['rename_done_ns']) > int(second['writer_start_ns'])
                assert int(second['file_bytes']) > 0
                assert parent['pid'] == second['source_pid'] != second['pid']
                assert int(parent['unlock_ns']) - int(parent['freeze_start_ns']) == int(freeze['freeze_ns'])
                if mode in ('dl3', 'no-scan'):
                    assert int(parent['reset_ok']) == 1
                    assert int(parent['parent_layers']) == gen - 1
                    if gen == 1:
                        assert int(parent['pm_calls']) == 0
                    elif mode == 'dl3':
                        assert int(parent['pm_calls']) > 0
                        assert int(parent['ranges_readback_ns']) >= 0
                        assert parent['fallback_reason'] == 'none'
                    else:
                        assert parent['fallback_reason'] == 'scan_disabled'
                steps = [s for s in spans if s['group'] == 'step']
                assert all(a['end_ns'] == b['begin_ns'] for a, b in zip(steps, steps[1:]))
                assert all(int(s['end_ns']) >= int(s['begin_ns']) > 0 for s in spans)
                assert int(steps[-1]['end_ns']) - int(steps[0]['begin_ns']) == int(freeze['freeze_ns'])
                assert int(aux['listeners']) == int(mode == 'listen')
                assert int(aux['poll_ns']) >= 0
                if mode == 'listen':
                    assert int(aux['poll_calls']) > 0 and int(aux['poll_timeouts']) > 0
        except Exception:
            print(log.read_text()[-4000:], file=sys.stderr)
            raise
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)


if __name__ == '__main__':
    for case in ('off', 'plain', 'listen', 'dl3', 'no-scan'):
        check(case)
        print(case, 'ok')
