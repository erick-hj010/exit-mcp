#!/usr/bin/env python3
# exit_tool.py：Python 3.9+，仅使用标准库，适用于 Linux/macOS。
import argparse
import atexit
import base64
import csv
import fcntl
import io
import ipaddress
import json
import math
import os
import queue
import re
import shlex
import signal
import stat
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.request
import uuid
from contextlib import contextmanager


BASE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(BASE, 'cache')
CSV_PATH = os.path.join(CACHE, 'vpngate.csv')
CONFIG = os.path.join(CACHE, 'mihomo.yaml')
PID_PATH = os.path.join(CACHE, 'mihomo.pid')
LOG_PATH = os.path.join(CACHE, 'mihomo.log')
LOCK_PATH = os.path.join(CACHE, 'state.lock')
BINARY = os.path.join(BASE, 'bin', 'mihomo')
API = 'https://www.vpngate.net/api/iphone/'
PROXY = 'http://127.0.0.1:17890'
SOCKS_PROXY = 'socks5h://127.0.0.1:17890'
CHECK_URL = 'https://www.gstatic.com/generate_204'
MAX_DOWNLOAD = 10 * 1024 * 1024
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))
PROCESS = None
_OWNER = 'cli'
_OWNER_TOKEN = None
_CLEANUP_REGISTERED = False
_SESSION_TOKEN_LOCK = threading.Lock()
_CLI_SESSION_TOKEN = None
# 跨会话接管只能由宿主授权：CLI 用 --force/--takeover，MCP 宿主
# 在配置里设 EXIT_MCP_ALLOW_TAKEOVER=1。模型自填参数不算授权。


class UsageError(ValueError):
    pass


class IdentityError(RuntimeError):
    pass


def configure_utf8():
    # 阻断项 5：入口强制 UTF-8，输入中的非法字节也不能打崩服务。
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, 'reconfigure', None)
        if reconfigure is not None:
            reconfigure(encoding='utf-8', errors='replace')


def log(message):
    print(str(message), file=sys.stderr, flush=True)


def ensure_cache():
    os.makedirs(CACHE, mode=0o700, exist_ok=True)
    # 已存在的缓存目录也必须修正权限。
    os.chmod(CACHE, 0o700)


def atomic_write(path, text):
    ensure_cache()
    fd, temporary = tempfile.mkstemp(prefix='.exit-mcp-', dir=CACHE)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8', newline='') as stream:
            fd = None
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


@contextmanager
def state_lock():
    # CLI 和 MCP 共用状态，避免并发切换覆盖配置或误删其他进程的记录。
    ensure_cache()
    fd = os.open(LOCK_PATH, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def session_token():
    # 租约令牌：环境变量优先；MCP 每进程一个；CLI 持久化到 cache，
    # 同一用户多次 CLI 调用视为同一会话，默认体验不变。
    global _OWNER_TOKEN, _CLI_SESSION_TOKEN
    with _SESSION_TOKEN_LOCK:
        environment_token = os.environ.get('EXIT_TOOL_SESSION_TOKEN')
        if environment_token is not None:
            if not environment_token.strip():
                raise ValueError('EXIT_TOOL_SESSION_TOKEN 不得为空')
            return environment_token
        if _OWNER == 'mcp':
            if _OWNER_TOKEN is None:
                _OWNER_TOKEN = f'{os.getpid()}:{uuid.uuid4().hex}'
            return _OWNER_TOKEN
        if _CLI_SESSION_TOKEN is not None:
            return _CLI_SESSION_TOKEN
        ensure_cache()
        token_path = os.path.join(CACHE, 'cli-session-token')
        temporary_path = os.path.join(
            CACHE, f'.cli-session-token.{os.getpid()}.{uuid.uuid4().hex}')
        candidate = uuid.uuid4().hex
        descriptor = os.open(
            temporary_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, 'w', encoding='ascii') as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(candidate + '\n')
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temporary_path, token_path)
            except FileExistsError:
                pass
        finally:
            os.unlink(temporary_path)
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
        descriptor = os.open(token_path, flags)
        with os.fdopen(descriptor, 'r', encoding='ascii') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError('CLI 会话令牌路径不是普通文件')
            os.fchmod(stream.fileno(), 0o600)
            raw_token = stream.read(4097)
        if len(raw_token) > 4096 or not raw_token.strip():
            raise ValueError('CLI 会话令牌文件无效')
        _CLI_SESSION_TOKEN = raw_token.strip()
        return _CLI_SESSION_TOKEN

def read_limited(stream, limit):
    # 阻断项 6：分块读取，不能先无上限下载再检查长度。
    chunks = []
    size = 0
    while True:
        chunk = stream.read(min(65536, limit - size + 1))
        if not chunk:
            return b''.join(chunks)
        size += len(chunk)
        if size > limit:
            raise ValueError(f'响应体积超过上限 {limit} 字节')
        chunks.append(chunk)


def short_text(value):
    # 阻断项 6：普通文本字段清除控制字符，并截断为 100 字符。
    if not isinstance(value, str):
        return ''
    return ''.join(c for c in value
                   if not unicodedata.category(c).startswith('C'))[:100]


def parse_csv(text):
    lines = text.lstrip('\ufeff').splitlines()
    start = next((i for i, line in enumerate(lines)
                  if line.startswith('#HostName,')), None)
    if start is None:
        raise ValueError('VPNGate CSV 缺少表头')
    body = [lines[start][1:]]
    for line in lines[start + 1:]:
        if line.strip() == '*':
            break
        if line.strip():
            body.append(line)
    csv.field_size_limit(MAX_DOWNLOAD)
    reader = csv.DictReader(io.StringIO('\n'.join(body)))
    required = {'CountryShort', 'CountryLong', 'Score',
                'OpenVPN_ConfigData_Base64'}
    if not required.issubset(reader.fieldnames or []):
        raise ValueError('VPNGate CSV 缺少必要字段')
    nodes = []
    for raw in reader:
        code = raw.get('CountryShort')
        if not isinstance(code, str) or not re.fullmatch(r'[A-Za-z]{2}', code):
            continue
        row = {}
        for key, value in raw.items():
            if not isinstance(key, str):
                continue
            if key == 'OpenVPN_ConfigData_Base64':
                row[key] = value if isinstance(value, str) else ''
            else:
                row[key] = short_text(value)
        row['CountryShort'] = code.upper()
        nodes.append(row)
    if not nodes:
        raise ValueError('VPNGate CSV 没有有效节点')
    return nodes


def load_nodes():
    cached = None
    try:
        with open(CSV_PATH, 'rb') as stream:
            text = read_limited(stream, MAX_DOWNLOAD).decode('utf-8-sig')
        cached = parse_csv(text)
        age = time.time() - os.path.getmtime(CSV_PATH)
        if 0 <= age < 3600:
            return cached, False
    except (OSError, ValueError, csv.Error, UnicodeError):
        pass
    try:
        request = urllib.request.Request(
            API, headers={'User-Agent': 'exit-mcp/1.0'})
        with DIRECT.open(request, timeout=30) as response:
            text = read_limited(response, MAX_DOWNLOAD).decode('utf-8-sig')
        nodes = parse_csv(text)
        atomic_write(CSV_PATH, text)
        return nodes, False
    except Exception as exc:
        if cached is not None:
            log(f'VPNGate 刷新失败，使用旧缓存：{exc}')
            return cached, True
        raise RuntimeError(f'拉取 VPNGate 失败，且没有有效缓存：{exc}') from exc


def list_regions():
    nodes, stale = load_nodes()
    regions = {}
    for row in nodes:
        code = row['CountryShort']
        item = regions.setdefault(code, {
            'country': code,
            'country_name': row.get('CountryLong', ''),
            'nodes': 0,
        })
        item['nodes'] += 1
    return {
        'regions': sorted(regions.values(),
                          key=lambda item: (-item['nodes'], item['country'])),
        'stale': stale,
    }


def node_score(row):
    # 阻断项 6：单个坏 Score 不影响整个国家。
    try:
        return int(row.get('Score') or '0')
    except (TypeError, ValueError, OverflowError):
        return 0


def validate_remote(host):
    # 阻断 5-1：只接受公网 IP 字面量。域名解析结果不受本工具控制，
    # 投毒域名可指向内网，故一律拒绝，不做预解析（封不住竞态）。
    if not isinstance(host, str) or not host or '%' in host:
        raise ValueError('remote 主机无效，只允许公网 IP 字面量')
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(
            'remote 只允许标准公网 IP 字面量，禁止域名及非标准 IP 写法') from exc
    if address.version == 4 and host != str(address):
        raise ValueError('remote 不允许非标准 IP 写法')
    if (not address.is_global or address.is_private or address.is_loopback or
            address.is_link_local or address.is_reserved or
            address.is_multicast or address.is_unspecified):
        raise ValueError('remote 不允许非公网 IP')
    return str(address)

def validate_pem(tag, value):
    # 阻断项 6：换行之外的控制字符全部拒绝；PEM 限于可打印 ASCII。
    if not value or any(c != '\n' and not 32 <= ord(c) <= 126 for c in value):
        raise ValueError(f'<{tag}> 含控制字符或非法 PEM 字符')
    value = value.strip(' \n')
    if tag in ('ca', 'cert'):
        pattern = (r'(?ms)^-----BEGIN CERTIFICATE-----\n.+?'
                   r'^-----END CERTIFICATE-----$')
    else:
        pattern = (r'(?ms)^-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----\n'
                   r'.+?^-----END \1-----$')
    if not re.search(pattern, value):
        raise ValueError(f'<{tag}> 缺少完整的 PEM 标记')
    return value


def parse_openvpn(row):
    encoded = ''.join((row.get('OpenVPN_ConfigData_Base64') or '').split())
    text = base64.b64decode(encoded, validate=True).decode('utf-8-sig')
    text = text.replace('\r\n', '\n')
    blocks = {}
    for tag in ('ca', 'cert', 'key'):
        pattern = (r'(?ims)^[ \t]*<' + tag + r'>[ \t]*\n?'
                   r'(.*?)^[ \t]*</' + tag + r'>[ \t]*$')
        match = re.search(pattern, text)
        if match is None:
            raise ValueError(f'OpenVPN 配置缺少 <{tag}> 块')
        blocks[tag] = validate_pem(tag, match.group(1))
    # 证书和私钥不参与指令解析，其他配置指令也不会原样交给内核。
    directives = re.sub(
        r'(?ims)^[ \t]*<([\w-]+)>.*?^[ \t]*</\1>[ \t]*$', '', text)
    options = {}
    for line in directives.splitlines():
        lexer = shlex.shlex(line, posix=True)
        lexer.whitespace_split = True
        lexer.commenters = '#;'
        parts = list(lexer)
        if parts:
            options.setdefault(parts[0].lstrip('-').lower(), parts[1:])
    remote = options.get('remote', [])
    if not remote:
        raise ValueError('OpenVPN 配置缺少 remote')
    server = validate_remote(remote[0])
    port = int(remote[1] if len(remote) > 1 else
               (options.get('port') or ['1194'])[0])
    if not 1 <= port <= 65535:
        raise ValueError('OpenVPN remote 端口无效')
    proto = (remote[2] if len(remote) > 2 else
             (options.get('proto') or ['udp'])[0]).lower()
    allowed_proto = {'udp', 'udp4', 'udp6', 'tcp', 'tcp4', 'tcp6',
                     'tcp-client', 'tcp4-client', 'tcp6-client'}
    if proto not in allowed_proto:
        raise ValueError('不支持的 OpenVPN proto')
    cipher = options.get('cipher', [])
    auth = options.get('auth', [])
    if not cipher or not auth:
        raise ValueError('OpenVPN 配置必须显式包含 cipher 和 auth')
    # 阻断项 6：阻止算法字段夹带额外语法。
    if any(not re.fullmatch(r'[A-Za-z0-9_-]+', value)
           for value in (cipher[0], auth[0])):
        raise ValueError('cipher/auth 含白名单之外的字符')
    return dict(server=server, port=port,
                proto='udp' if proto.startswith('udp') else 'tcp',
                cipher=cipher[0], auth=auth[0], **blocks)


def render_yaml(nodes, country):
    quote = lambda value: json.dumps(value, ensure_ascii=True)
    # 阻断项 1：respect-rules 让普通 DNS 查询遵循规则进入隧道。
    # 节点域名使用独立直连解析器，避免建立隧道前出现解析死循环。
    # 必须保留 redir-host：fake-ip 的 198.18.x.x 假地址经 OpenVPN
    # 隧道拨号会超时，这是已经实测确认的兼容性坑。
    lines = [
        'mixed-port: 17890',
        'bind-address: "127.0.0.1"',
        'allow-lan: false',
        'mode: rule',
        'log-level: info',
        'dns:',
        '  enable: true',
        '  ipv6: false',
        '  enhanced-mode: redir-host',
        '  respect-rules: true',
        '  nameserver:',
        '    - "https://dns.google/dns-query"',
        '    - "https://cloudflare-dns.com/dns-query"',
        '  proxy-server-nameserver:',
        '    - 223.5.5.5',
        '    - 8.8.8.8',
        '  default-nameserver:',
        '    - 223.5.5.5',
        '    - 8.8.8.8',
        'proxies:',
    ]
    names = []
    for index, node in enumerate(nodes, 1):
        name = f'{country}-{index}'
        names.append(name)
        lines += [f'  - name: {quote(name)}', '    type: openvpn']
        for key in ('server', 'proto', 'cipher', 'auth'):
            lines.append(f'    {key}: {quote(node[key])}')
        # 只能写该节点自身的 cipher：混入其他算法会造成数据黑洞。
        lines += [
            f'    port: {node["port"]}',
            '    udp: ' + ('true' if node['proto'] == 'udp' else 'false'),
            '    username: "vpn"',
            '    password: "vpn"',
            f'    data-ciphers: [{quote(node["cipher"])}]',
            f'    data-ciphers-fallback: {quote(node["cipher"])}',
            '    comp-lzo: "no"',
        ]
        for key in ('ca', 'cert', 'key'):
            lines.append(f'    {key}: |')
            lines.extend('      ' + line for line in node[key].split('\n'))
    lines += [
        'proxy-groups:',
        '  - name: "EXIT"',
        '    type: url-test',
        f'    url: {quote(CHECK_URL)}',
        '    interval: 60',
        '    lazy: false',
        '    proxies:',
    ]
    lines.extend('      - ' + quote(name) for name in names)
    # 阻断项 2：所有本地、内网和链路本地绕过规则必须位于 MATCH 前。
    rules = [
        'DOMAIN,localhost,DIRECT',
        'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
        'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
        'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
        'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
        'IP-CIDR,169.254.0.0/16,DIRECT,no-resolve',
        'IP-CIDR,100.64.0.0/10,DIRECT,no-resolve',
        'IP-CIDR6,::1/128,DIRECT,no-resolve',
        'IP-CIDR6,fc00::/7,DIRECT,no-resolve',
        'IP-CIDR6,fe80::/10,DIRECT,no-resolve',
        'MATCH,EXIT',
    ]
    lines.append('rules:')
    lines.extend('  - ' + quote(rule) for rule in rules)
    return '\n'.join(lines) + '\n'


def unlink_pid():
    try:
        os.unlink(PID_PATH)
    except FileNotFoundError:
        pass


def read_pid():
    # 阻断项 4：损坏、旧格式、非法内容均清理，不使后续操作瘫痪。
    try:
        with open(PID_PATH, 'rb') as stream:
            record = json.loads(read_limited(stream, 65536).decode('utf-8'))
        if not isinstance(record, dict):
            raise ValueError('记录不是对象')
        pid = record.get('pid')
        started = record.get('started_at')
        if (isinstance(pid, bool) or not isinstance(pid, int) or
                pid <= 1 or pid == os.getpid()):
            raise ValueError('pid 无效')
        if (isinstance(started, bool) or
                not isinstance(started, (int, float)) or
                not math.isfinite(started) or started <= 0):
            raise ValueError('started_at 无效')
        if (record.get('cmdline_marker') != 'mihomo' or
                record.get('config') != CONFIG or
                record.get('owner') not in ('cli', 'mcp')):
            raise ValueError('进程标记、配置路径或 owner 无效')
        if record['owner'] == 'mcp' and (
                not isinstance(record.get('owner_token'), str) or
                not record['owner_token']):
            raise ValueError('MCP 所有者标记无效')
        return record
    except FileNotFoundError:
        return None
    except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
        unlink_pid()
        log(f'已清理损坏的 pid 文件：{exc}')
        return None


def unlink_matching_pid(record):
    current = read_pid()
    if current is not None and all(current.get(key) == record.get(key)
                                   for key in ('pid', 'started_at', 'owner_token')):
        unlink_pid()


def alive(pid):
    if PROCESS is not None and PROCESS.pid == pid:
        return PROCESS.poll() is None
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # 阻断项 4：无权探测不等于进程不存在。
        return True
    if sys.platform.startswith('linux'):
        try:
            with open(f'/proc/{pid}/stat', encoding='utf-8') as stream:
                state = stream.read().rsplit(')', 1)[1].split()[0]
            if state == 'Z':
                return False
        except FileNotFoundError:
            return False
        except (OSError, IndexError):
            pass
    return True


def assert_identity(record):
    # 阻断项 4：每次发信号前都校验命令行，拒绝向复用 PID 的进程发信号。
    pid = record['pid']
    if not alive(pid):
        return False
    try:
        if sys.platform.startswith('linux'):
            with open(f'/proc/{pid}/cmdline', 'rb') as stream:
                arguments = stream.read(65536).decode(
                    'utf-8', errors='replace').rstrip('\0').split('\0')
            matches = (any(record['cmdline_marker'] in arg for arg in arguments)
                       and record['config'] in arguments)
        else:
            result = subprocess.run(
                ['ps', '-p', str(pid), '-o', 'command='],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                encoding='utf-8', errors='replace', timeout=3, check=False)
            command = result.stdout.strip()
            path_pattern = r'(?:^|\s)' + re.escape(record['config']) + r'(?:\s|$)'
            matches = (result.returncode == 0 and
                       record['cmdline_marker'] in command and
                       re.search(path_pattern, command) is not None)
    except (OSError, subprocess.SubprocessError) as exc:
        if not alive(pid):
            return False
        raise RuntimeError(f'无法校验进程 {pid}，拒绝发送信号：{exc}') from exc
    if not matches:
        if not alive(pid):
            return False
        raise IdentityError(f'进程 {pid} 的命令行不属于本工具，拒绝发送信号')
    return True


def terminate(record):
    pid = record['pid']
    for signum, seconds in ((signal.SIGTERM, 3), (signal.SIGKILL, 2)):
        if not assert_identity(record):
            return
        try:
            os.kill(pid, signum)
        except ProcessLookupError:
            return
        except PermissionError as exc:
            raise RuntimeError(f'无权停止 mihomo 进程 {pid}，保留 pid 文件') from exc
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if not alive(pid):
                return
            time.sleep(0.1)
    if alive(pid):
        raise RuntimeError(f'无法确认 mihomo 进程 {pid} 已退出，保留 pid 文件')


def stop_locked():
    record = read_pid()
    if record is None:
        return {'stopped': False, 'message': '没有有效 pid 记录'}
    was_running = alive(record['pid'])
    try:
        terminate(record)
    except IdentityError:
        unlink_matching_pid(record)
        raise
    unlink_matching_pid(record)
    return {'stopped': True,
            'message': '已停止' if was_running else '已清理失效 pid 文件'}


def stop_exit(force=False):
    with state_lock():
        assert_lease_locked(force)
        return stop_locked()

def running_record_locked():
    record = read_pid()
    if record is None:
        return None
    try:
        running = assert_identity(record)
    except IdentityError:
        unlink_matching_pid(record)
        raise
    if not running:
        unlink_matching_pid(record)
        return None
    return record


def assert_lease_locked(force=False):
    # 阻断 M-04：运行中出口归启动它的会话所有。跨会话 switch/stop
    # 默认拒绝；宿主接管走 CLI --force，MCP 工具不暴露 force。
    # 旧记录无令牌视为他人持有。调用者必须持有 state_lock。
    record = running_record_locked()
    if (record is not None and not force and
            os.environ.get('EXIT_MCP_ALLOW_TAKEOVER') != '1' and
            record.get('owner_token') != session_token()):
        raise PermissionError(
            '出口租约由其他会话持有，当前会话无权切换或停止；'
            '宿主可用 --force/--takeover 接管')
    return record

def port_in_use():
    # 绑定探测也能发现已绑定但尚未 listen 的占用者。
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(('127.0.0.1', 17890))
        except OSError:
            return True
    return False


def port_open():
    try:
        with socket.create_connection(('127.0.0.1', 17890), timeout=0.2):
            return True
    except OSError:
        return False


def status():
    with state_lock():
        record = running_record_locked()
        if record is None:
            return {'running': False, 'port_in_use': port_in_use(),
                    'leased_by_this_session': False}
        return {
            'running': True,
            'pid': record['pid'],
            'owner': record['owner'],
            'leased_by_this_session':
                record.get('owner_token') == session_token(),
            'started_at': record['started_at'],
            'config': record['config'],
            'listening': port_open(),
            'proxy': PROXY,
            'socks5': SOCKS_PROXY,
        }

class LocalProxyHandler(urllib.request.ProxyHandler):
    def __init__(self):
        super().__init__({'http': PROXY, 'https': PROXY})

    def proxy_open(self, request, proxy, protocol):
        # 阻断项 3：显式强制代理，避免 NO_PROXY 环境变量悄悄绕过验证。
        # HTTPS 由 urllib 的 HTTPSHandler 建立 CONNECT，并正常验证证书。
        request.set_proxy('127.0.0.1:17890', 'http')
        return None


def proxy_opener():
    return urllib.request.build_opener(LocalProxyHandler())


def request_timeout(timeout, deadline):
    if deadline is None:
        return timeout
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError('连通性验证已到截止时间')
    return min(timeout, remaining)


def reject_constant(value):
    raise ValueError(f'非法 JSON 常量：{value}')


def lookup_ip(opener, timeout=10, deadline=None, cancelled=None):
    # 阻断项 3：两个免 key 的 HTTPS 接口，首个失败自动尝试第二个。
    endpoints = [('https://ipapi.co/json/', 'ipapi'),
                 ('https://ipwho.is/', 'ipwho')]
    failures = []
    for url, provider in endpoints:
        if cancelled is not None and cancelled.is_set():
            raise TimeoutError('连通性验证已取消')
        try:
            request = urllib.request.Request(
                url, headers={'User-Agent': 'exit-mcp/1.0',
                              'Accept': 'application/json'})
            with opener.open(request, timeout=request_timeout(timeout, deadline)) as response:
                if response.getcode() != 200:
                    raise ValueError('IP 接口未返回 200')
                data = json.loads(read_limited(response, 65536).decode('utf-8'),
                                  parse_constant=reject_constant)
            if not isinstance(data, dict):
                raise ValueError('IP 接口返回值不是对象')
            if data.get('error') or data.get('success') is False:
                raise ValueError('IP 接口报告失败')
            address = ipaddress.ip_address(data.get('ip', ''))
            if not address.is_global or address.is_multicast:
                raise ValueError('IP 接口未返回公网出口地址')
            if provider == 'ipapi':
                country = data.get('country_name')
                code = data.get('country_code')
                isp = data.get('org')
            else:
                country = data.get('country')
                code = data.get('country_code')
                connection = data.get('connection')
                isp = connection.get('isp') if isinstance(connection, dict) else ''
            code = short_text(code).upper()
            return {
                'query': str(address),
                'country': short_text(country) or None,
                'countryCode': code if re.fullmatch(r'[A-Z]{2}', code) else None,
                'city': short_text(data.get('city')) or None,
                'isp': short_text(isp) or None,
                'provider': provider,
            }
        except Exception as exc:
            failures.append(f'{provider}: {exc}')
    raise RuntimeError('；'.join(failures))


def probe_once(country, deadline, cancelled):
    # 阻断 M-01：成功必须实测出口国家且与目标一致。
    # IP 接口全失败或国家不符都抛错重试，绝不以 204 连通冒充换区成功。
    if cancelled.is_set() or time.monotonic() >= deadline:
        raise TimeoutError('出口验证已取消或超时')
    measured = lookup_ip(
        proxy_opener(), timeout=4, deadline=deadline, cancelled=cancelled)
    if cancelled.is_set() or time.monotonic() >= deadline:
        raise TimeoutError('出口验证已取消或超时')
    measured_code = measured.get('countryCode')
    if measured_code != country:
        raise RuntimeError(
            f'出口国家不符：期望 {country}，'
            f'实测 {measured.get("country") or "未知国家"} '
            f'({measured_code or "未知代码"})')
    return {
        'verified': True,
        'verification': 'https_ip_region',
        'region_match': True,
        'region_verified': True,
        'verified_at': time.time(),
        'exit_ip': measured['query'],
        'exit_country': measured['country'],
        'exit_country_code': measured_code,
        'ip_provider': measured['provider'],
    }


def wait_verified(process, country):
    # 60 秒硬截止内反复探测，直到实测出口国家与目标一致。
    try:
        verify_seconds = float(os.environ.get('EXIT_TOOL_VERIFY_SECONDS', '60'))
    except ValueError:
        verify_seconds = 60
    verify_seconds = min(120, max(5, verify_seconds))
    deadline = time.monotonic() + verify_seconds
    cancelled = threading.Event()
    results = queue.Queue()

    def worker():
        while not cancelled.is_set() and time.monotonic() < deadline:
            try:
                result = probe_once(country, deadline, cancelled)
            except Exception as exc:
                results.put((False, str(exc)))
            else:
                results.put((True, result))
                return
            cancelled.wait(max(0, min(3, deadline - time.monotonic())))

    thread = threading.Thread(target=worker, name='exit-probe', daemon=True)
    thread.start()
    last_error = '尚无成功的出口 IP/国家验证'
    try:
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f'mihomo 提前退出，退出码 {process.returncode}')
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                succeeded, value = results.get(timeout=min(0.2, remaining))
            except queue.Empty:
                continue
            if succeeded:
                if time.monotonic() >= deadline:
                    break
                if process.poll() is not None:
                    raise RuntimeError('出口验证后 mihomo 已退出')
                return value
            last_error = value
        raise RuntimeError(f'{verify_seconds:g} 秒内代理始终未通过出口 IP/国家验证：{last_error}')
    finally:
        cancelled.set()

def current_ip():
    with state_lock():
        if running_record_locked() is None or not port_open():
            raise RuntimeError('本工具的本地代理未运行，请先 switch_exit')
        try:
            return lookup_ip(proxy_opener())
        except Exception as exc:
            raise RuntimeError(f'经本地代理查询出口 IP 失败：{exc}') from exc


def check_binary():
    if not os.path.isfile(BINARY) or not os.access(BINARY, os.X_OK):
        raise RuntimeError(f'找不到可执行的 {BINARY}')
    try:
        result = subprocess.run(
            [BINARY, '-v'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            encoding='utf-8', errors='replace', timeout=5, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f'读取 mihomo 版本失败：{exc}') from exc
    match = re.search(r'\bv?(\d+)\.(\d+)\.(\d+)\b', result.stdout)
    if result.returncode != 0 or match is None:
        raise RuntimeError('无法确认 mihomo 版本，请使用支持 OpenVPN 的兼容构建')
    if tuple(map(int, match.groups())) < (1, 19, 34):
        raise RuntimeError('需要 mihomo >= 1.19.34，并且构建必须支持 OpenVPN')


def log_tail():
    try:
        with open(LOG_PATH, 'rb') as stream:
            stream.seek(0, os.SEEK_END)
            stream.seek(max(0, stream.tell() - 4000))
            return stream.read(4000).decode('utf-8', errors='replace').strip()
    except OSError:
        return ''


def make_record(pid):
    return {
        'pid': pid,
        'cmdline_marker': 'mihomo',
        'started_at': time.time(),
        'config': CONFIG,
        'owner': _OWNER,
        'owner_token': session_token(),
    }

def switch_exit(country, force=False):
    global PROCESS
    if not isinstance(country, str):
        raise ValueError('country 必须是字符串')
    country = country.strip().upper()
    if not re.fullmatch(r'[A-Z]{2}', country):
        raise ValueError('country 必须是两字母国家代码，例如 JP')
    check_binary()
    with state_lock():
        assert_lease_locked(force)
    rows, stale = load_nodes()
    rows = [row for row in rows if row['CountryShort'] == country]
    rows.sort(key=node_score, reverse=True)
    if not rows:
        raise ValueError(f'没有 {country} 的节点')
    nodes, failures = [], []
    # 按评分逐个考察直到集满八个有效节点（最多四十个）；
    # 域名/内网 remote 被拒后自动补位，不因个别坏节点缩水。
    for index, row in enumerate(rows[:40], 1):
        try:
            nodes.append(parse_openvpn(row))
        except Exception as exc:
            failures.append(f'第 {index} 个节点：{exc}')
            continue
        if len(nodes) == 8:
            break
    if not nodes:
        raise RuntimeError(
            f'已考察的 {min(40, len(rows))} 个节点均无法解析；'
            + '；'.join(failures))
    for failure in failures:
        log(failure)
    config_text = render_yaml(nodes, country)
    with state_lock():
        assert_lease_locked(force)
        session_token()
        stop_locked()
        if port_in_use():
            raise RuntimeError('127.0.0.1:17890 已被其他服务占用')
        atomic_write(CONFIG, config_text)
        process = None
        record = None
        try:
            fd = os.open(LOG_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                os.fchmod(stream.fileno(), 0o600)
                process = subprocess.Popen(
                    [BINARY, '-d', CACHE, '-f', CONFIG], cwd=BASE,
                    stdin=subprocess.DEVNULL, stdout=stream,
                    stderr=subprocess.STDOUT, start_new_session=True)
            PROCESS = process
            record = make_record(process.pid)
            atomic_write(PID_PATH, json.dumps(record, ensure_ascii=True) + '\n')
            measured = wait_verified(process, country)
            return {
                'proxy': PROXY,
                # 阻断项 1：SOCKS 客户端必须把域名交给代理端解析。
                'socks5': SOCKS_PROXY,
                'country': country,
                'nodes': len(nodes),
                'pid': process.pid,
                'stale': stale,
                **measured,
            }
        except BaseException as exc:
            # 阻断项 3、4：验证失败或 MCP 被中断，都回收本次启动的进程。
            if process is not None:
                record = record or make_record(process.pid)
                try:
                    terminate(record)
                    unlink_matching_pid(record)
                except Exception as cleanup_error:
                    log(f'清理 mihomo 失败，保留可用的管理记录：{cleanup_error}')
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            tail = log_tail()
            raise RuntimeError(f'{exc}；日志尾：{tail or LOG_PATH}') from exc


def cleanup_mcp():
    # 只清理本 MCP 实例启动的进程，不能误停其他会话的出口。
    if _OWNER != 'mcp' or _OWNER_TOKEN is None:
        return
    try:
        token = session_token()
        with state_lock():
            record = read_pid()
            if (record is not None and record.get('owner') == 'mcp' and
                    record.get('owner_token') == token):
                stop_locked()
    except Exception as exc:
        log(f'MCP 退出清理失败：{exc}')


def enable_mcp_cleanup():
    global _OWNER, _OWNER_TOKEN, _CLEANUP_REGISTERED
    with _SESSION_TOKEN_LOCK:
        environment_token = os.environ.get('EXIT_TOOL_SESSION_TOKEN')
        if environment_token is not None and not environment_token.strip():
            raise ValueError('EXIT_TOOL_SESSION_TOKEN 不得为空')
        _OWNER = 'mcp'
        if environment_token is not None:
            _OWNER_TOKEN = environment_token
        elif _OWNER_TOKEN is None:
            _OWNER_TOKEN = f'{os.getpid()}:{uuid.uuid4().hex}'
        if not _CLEANUP_REGISTERED:
            atexit.register(cleanup_mcp)
            _CLEANUP_REGISTERED = True
    # CLI 不调用本函数，因此不会注册退出清理，代理可以跨 CLI 进程存活。

class JSONArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        raise UsageError(message)


def build_parser():
    parser = JSONArgumentParser(prog='exit_tool.py', add_help=False)
    parser.add_argument('-h', '--help', action='store_true')
    subparsers = parser.add_subparsers(dest='command', parser_class=JSONArgumentParser)
    for command in ('list', 'switch', 'current', 'stop', 'status'):
        child = subparsers.add_parser(command, add_help=False)
        child.add_argument('-h', '--help', action='store_true',
                           default=argparse.SUPPRESS)
        if command == 'switch':
            child.add_argument('country', nargs='?')
        if command in ('switch', 'stop'):
            child.add_argument('--force', '--takeover', dest='force',
                               action='store_true',
                               help='宿主接管其他会话持有的出口租约')
    return parser


def emit_json(value):
    print(json.dumps(value, ensure_ascii=False, allow_nan=False,
                     separators=(',', ':')), flush=True)


def main(argv=None):
    configure_utf8()
    try:
        parser = build_parser()
        arguments = parser.parse_args(argv)
        if arguments.help:
            emit_json({'ok': True,
                       'usage': 'exit_tool.py list|switch <CC> [--force]|current|stop [--force]|status',
                       'commands': {
                           'list': '列出国家及节点数',
                           'switch <CC> [--force]': '切换并验证出口 IP/国家；--force 宿主接管租约',
                           'current': '经代理查询出口 IP',
                           'stop [--force]': '停止当前会话的代理；--force 宿主接管租约',
                           'status': '查询进程和监听状态',
                       }})
            return 0
        if arguments.command is None:
            raise UsageError('缺少子命令：list/switch/current/stop/status')
        if arguments.command == 'switch':
            country = arguments.country
            if country is None or not re.fullmatch(r'[A-Za-z]{2}', country):
                raise UsageError('switch 需要两字母国家代码，例如 switch JP')
            result = switch_exit(country, force=arguments.force)
        else:
            if arguments.command == 'stop':
                result = stop_exit(force=arguments.force)
            else:
                functions = {'list': list_regions, 'current': current_ip,
                             'status': status}
                result = functions[arguments.command]()
        emit_json({'ok': True, **result})
        return 0
    except UsageError as exc:
        emit_json({'ok': False, 'error': str(exc)})
        return 2
    except KeyboardInterrupt:
        emit_json({'ok': False, 'error': '操作已中断'})
        return 1
    except Exception as exc:
        emit_json({'ok': False, 'error': str(exc)})
        return 1


if __name__ == '__main__':
    sys.exit(main())
