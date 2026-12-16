#!/usr/bin/env python3
"""阻断3项修复实测：remote公网IP / 地区验证 / 租约授权。"""
import json, os, subprocess, sys, time
os.chdir(os.path.dirname(os.path.abspath(__file__)))
import exit_tool as e

fails = []
def check(name, cond, detail=''):
    print(('PASS' if cond else 'FAIL'), name, detail, flush=True)
    if not cond: fails.append(name)

# 1 validate_remote
for host, ok in [('8.8.8.8', True), ('219.100.37.233', True),
                 ('example.com', False), ('localhost', False),
                 ('127.0.0.1', False), ('10.0.0.1', False),
                 ('192.168.1.1', False), ('169.254.1.1', False),
                 ('100.64.0.1', False), ('0177.0.0.1', False),
                 ('2130706433', False), ('::1', False), ('fe80::1', False)]:
    try:
        e.validate_remote(host); got = True
    except ValueError:
        got = False
    check(f'validate_remote {host}', got == ok)

# 2 probe_once: IP接口全失败 / 国家不符 -> 抛错, 不verified
orig = e.lookup_ip
e.lookup_ip = lambda *a, **k: (_ for _ in ()).throw(RuntimeError('ipapi down; ipwho down'))
try:
    e.probe_once('JP', time.monotonic() + 10, __import__('threading').Event())
    check('probe IP全失败抛错', False)
except RuntimeError as ex:
    check('probe IP全失败抛错', 'down' in str(ex), str(ex))
e.lookup_ip = lambda *a, **k: {'query': '8.8.8.8', 'country': 'United States',
                               'countryCode': 'US', 'provider': 'mock'}
try:
    e.probe_once('JP', time.monotonic() + 10, __import__('threading').Event())
    check('probe 国家不符抛错', False)
except RuntimeError as ex:
    check('probe 国家不符抛错', '不符' in str(ex), str(ex))
e.lookup_ip = orig

# 3 switch级模拟: IP接口全失败 -> switch报失败(验证窗6秒)
os.environ['EXIT_TOOL_VERIFY_SECONDS'] = '6'
e.lookup_ip = lambda *a, **k: (_ for _ in ()).throw(RuntimeError('mock ip down'))
try:
    e.switch_exit('JP')
    check('switch IP全失败报失败', False)
except RuntimeError as ex:
    check('switch IP全失败报失败', '未通过' in str(ex), str(ex)[:160])
e.lookup_ip = orig
del os.environ['EXIT_TOOL_VERIFY_SECONDS']
check('模拟失败后无残留', not e.status()['running'] and not e.port_in_use())

def cli(*args, env=None):
    en = dict(os.environ); en.pop('EXIT_TOOL_SESSION_TOKEN', None)
    if env: en.update(env)
    r = subprocess.run([sys.executable, 'exit_tool.py', *args],
                       capture_output=True, text=True, timeout=180, env=en)
    print('$', ' '.join(args), 'env=', env or '-', 'exit=', r.returncode)
    print(r.stdout.strip())
    if r.stderr.strip(): print('stderr:', r.stderr.strip()[:300])
    return r.returncode, json.loads(r.stdout)

# 4 真 switch JP
code, out = cli('switch', 'JP')
check('真switch JP成功', code == 0 and out.get('verified') is True)
check('地区一致', out.get('exit_country_code') == 'JP' and out.get('region_match') is True,
      str(out.get('exit_ip')) + ' ' + str(out.get('exit_country')))
code, out = cli('current')
check('current JP', code == 0 and out.get('countryCode') == 'JP')
code, out = cli('status')
check('本会话持租约', out.get('leased_by_this_session') is True)

# 5 跨会话 stop/switch 被拒
other = {'EXIT_TOOL_SESSION_TOKEN': 'other-session-token-for-test'}
code, out = cli('stop', env=other)
check('跨会话stop被拒', code == 1 and '租约' in out.get('error', ''))
code, out = cli('switch', 'KR', env=other)
check('跨会话switch被拒', code == 1 and '租约' in out.get('error', ''))
code, out = cli('status', env=other)
check('他会话status非租约持有者', out.get('running') is True
      and out.get('leased_by_this_session') is False)
code, out = cli('current')
check('拒绝后原出口仍JP', code == 0 and out.get('countryCode') == 'JP')

# 6 自己会话 stop 正常
code, out = cli('stop')
check('本会话stop正常', code == 0 and out.get('stopped') is True)
code, out = cli('status')
check('stop后无残留', out.get('running') is False and not out.get('port_in_use'))

print('RESULT', 'ALL PASS' if not fails else f'FAILURES {fails}')
sys.exit(1 if fails else 0)
