#!/usr/bin/env python3
# exit_mcp.py：MCP 薄适配层；stdout 仅输出逐行 JSON-RPC。
import datetime
import json
import math
import re
import signal
import sys

from exit_tool import (
    cleanup_mcp,
    configure_utf8,
    current_ip,
    enable_mcp_cleanup,
    list_regions,
    log,
    stop_exit,
    switch_exit,
)


DEFAULT_PROTOCOL = '2024-11-05'
EMPTY = {'type': 'object', 'properties': {}, 'additionalProperties': False}
TOOLS = [
    {
        'name': 'list_regions',
        'description': '列出 VPNGate 国家及节点数，支持一小时缓存和旧缓存回退。',
        'inputSchema': EMPTY,
    },
    {
        'name': 'switch_exit',
        'description': '按国家切换出口，验证成功后返回 HTTP/SOCKS5h 代理及实测信息。',
        'inputSchema': {
            'type': 'object',
            'properties': {
                'country': {
                    'type': 'string',
                    'pattern': '^[A-Za-z]{2}$',
                    'description': '两字母国家代码，例如 JP',
                },
            },
            'required': ['country'],
            'additionalProperties': False,
        },
    },
    {
        'name': 'current_ip',
        'description': '通过本地代理及 HTTPS 接口查询当前出口 IP 和地理信息。',
        'inputSchema': EMPTY,
    },
    {
        'name': 'stop_exit',
        'description': '校验进程身份后，停止本工具管理的 mihomo。',
        'inputSchema': EMPTY,
    },
]
FUNCTIONS = {
    'list_regions': list_regions,
    'switch_exit': switch_exit,
    'current_ip': current_ip,
    'stop_exit': stop_exit,
}


class InvalidParams(ValueError):
    pass


def error_reply(identifier, code, message):
    return {'jsonrpc': '2.0', 'id': identifier,
            'error': {'code': code, 'message': message}}


def valid_identifier(identifier):
    if identifier is None or isinstance(identifier, str):
        return True
    if isinstance(identifier, bool):
        return False
    if isinstance(identifier, int):
        return True
    return isinstance(identifier, float) and math.isfinite(identifier)


def protocol_version(value):
    # 协议版本采用合法的 YYYY-MM-DD 字符串，其他类型及非法日期均回退。
    if isinstance(value, str) and re.fullmatch(r'\d{4}-\d{2}-\d{2}', value):
        try:
            datetime.date.fromisoformat(value)
        except ValueError:
            pass
        else:
            return value
    return DEFAULT_PROTOCOL


def tool_call(params):
    name = params.get('name')
    # 未知工具属于 JSON-RPC 参数错误，不能包装成工具执行结果。
    if not isinstance(name, str) or name not in FUNCTIONS:
        raise InvalidParams('未知工具')
    arguments = params.get('arguments')
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise InvalidParams('arguments 必须是对象或 null')
    if name == 'switch_exit':
        if (set(arguments) != {'country'} or
                not isinstance(arguments['country'], str) or
                not re.fullmatch(r'[A-Za-z]{2}', arguments['country'])):
            raise InvalidParams('switch_exit 仅接受两字母字符串参数 country')
    elif arguments:
        raise InvalidParams(f'{name} 不接受参数')
    try:
        result = FUNCTIONS[name](**arguments)
        payload = {'ok': True, **result}
        failed = False
    except Exception as exc:
        log(f'工具 {name} 调用失败：{exc}')
        payload = {'ok': False, 'error': str(exc)}
        failed = True
    return {
        'content': [{'type': 'text',
                     'text': json.dumps(payload, ensure_ascii=True,
                                        allow_nan=False)}],
        'isError': failed,
    }


def dispatch(message):
    if not isinstance(message, dict):
        return error_reply(None, -32600, 'Invalid Request')
    identifier = message.get('id')
    if not valid_identifier(identifier):
        return error_reply(None, -32600, 'Invalid request id')
    method = message.get('method')
    if message.get('jsonrpc') != '2.0' or not isinstance(method, str):
        return error_reply(identifier, -32600, 'Invalid Request')
    # 合法通知不回复，也不执行带副作用的 tools/call 通知。
    if 'id' not in message:
        return None
    if method not in ('initialize', 'ping', 'tools/list', 'tools/call'):
        return error_reply(identifier, -32601, 'Method not found')
    params = message.get('params', {})
    if not isinstance(params, dict):
        return error_reply(identifier, -32602, 'params must be an object')
    if method == 'initialize':
        result = {
            'protocolVersion': protocol_version(params.get('protocolVersion')),
            'capabilities': {'tools': {}},
            'serverInfo': {'name': 'exit-mcp', 'version': '1.0.0'},
        }
    elif method == 'ping':
        result = {}
    elif method == 'tools/list':
        result = {'tools': TOOLS}
    else:
        try:
            result = tool_call(params)
        except InvalidParams as exc:
            return error_reply(identifier, -32602, str(exc))
    return {'jsonrpc': '2.0', 'id': identifier, 'result': result}


def reject_constant(value):
    raise ValueError(f'非法 JSON 常量：{value}')


def finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError('JSON 数字超出有限范围')
    return number


def serve():
    # 阻断项 5：逐行处理；单行坏 JSON、过深嵌套或非法数字不终止服务。
    for line in sys.stdin:
        try:
            message = json.loads(line, parse_constant=reject_constant,
                                 parse_float=finite_float)
        except (ValueError, RecursionError):
            reply = error_reply(None, -32700, 'Parse error')
        else:
            try:
                reply = dispatch(message)
            except Exception as exc:
                log(f'请求处理失败：{exc}')
                identifier = message.get('id') if isinstance(message, dict) else None
                if not valid_identifier(identifier):
                    identifier = None
                reply = error_reply(identifier, -32603, 'Internal error')
        if reply is not None:
            # ASCII 转义也能无损保留请求中的孤立代理码点，输出仍是 UTF-8。
            print(json.dumps(reply, ensure_ascii=True, allow_nan=False,
                             separators=(',', ':')), flush=True)


def handle_signal(signum, frame):
    # 阻断项 4：通过异常展开当前操作，先释放状态锁，再执行退出清理。
    raise SystemExit(128 + signum)


def main():
    # 阻断项 5：三个标准流全部强制 UTF-8，stdin 使用 replace。
    configure_utf8()
    # 阻断项 4：注册 atexit；owner=mcp 且实例令牌匹配才允许退出清理。
    enable_mcp_cleanup()
    previous = {}
    try:
        for signum in (signal.SIGTERM, signal.SIGINT):
            previous[signum] = signal.signal(signum, handle_signal)
        serve()
    except (KeyboardInterrupt, BrokenPipeError):
        pass
    finally:
        # stdin EOF、信号退出和普通异常都走这里；atexit 再作幂等兜底。
        # 清理期间暂时忽略重复退出信号，避免回收过程被再次打断。
        try:
            for signum in previous:
                signal.signal(signum, signal.SIG_IGN)
            cleanup_mcp()
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)


if __name__ == '__main__':
    main()
