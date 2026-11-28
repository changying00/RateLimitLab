"""RateLimitLab —— 按 IP 限流的爬虫靶场。

用途：给自己的代理池一个"能被打"的目标，验证池子在限流站点上的真实表现。

规则（可配）：
    - 单个 IP 在 WINDOW 秒内最多 LIMIT 次请求
    - 超出后封禁 BAN_SECONDS 秒
    - 封禁期间返回 STATUS_CODE（默认 403）+ 可识别的封禁页

关键设计：统计页会按 IP 分组，直接看出你的代理池到底用了几个不同出口。
"""
from __future__ import annotations

import os
import threading
import time
from collections import Counter

from flask import Flask, abort, jsonify, request

LIMIT = int(os.environ.get('LIMIT', '20'))
WINDOW = int(os.environ.get('WINDOW', '60'))
BAN_SECONDS = int(os.environ.get('BAN_SECONDS', '60'))
STATUS_CODE = int(os.environ.get('STATUS_CODE', '403'))
TRUST_XFF = os.environ.get('TRUST_XFF', '0') == '1'
ADMIN_TOKEN = os.environ.get('ADMIN_TOKEN', '')
ITEM_COUNT = int(os.environ.get('ITEM_COUNT', '200'))

app = Flask(__name__)

_state: dict[str, dict] = {}
_lock = threading.Lock()

BAN_PAGE = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>403 Forbidden</title></head>
<body style="font-family:system-ui;max-width:640px;margin:80px auto;line-height:1.8">
<h2>403 Forbidden</h2>
<p><b>访问过于频繁，当前 IP 已被临时封禁。</b></p>
<p>Access Denied — your IP has been temporarily banned.</p>
<p>剩余时间：{remain} 秒</p>
<p style="color:#888">规则：{window} 秒内最多 {limit} 次，超出封禁 {ban} 秒。</p>
</body></html>
"""


def client_ip() -> str:
    """取客户端 IP。TRUST_XFF=1 时信任反向代理传来的 X-Forwarded-For。"""
    if TRUST_XFF:
        xff = request.headers.get('X-Forwarded-For', '')
        if xff.strip():
            return xff.split(',')[0].strip()
    return request.remote_addr or 'unknown'


def hit(ip: str) -> tuple[bool, int]:
    """记一次请求。返回 (是否放行, 还需等待秒数)。"""
    now = time.time()
    with _lock:
        st = _state.get(ip)
        if st is None:
            st = {'hits': [], 'banned_until': 0.0, 'total': 0, 'banned': 0,
                  'first': now, 'last': now}
            _state[ip] = st

        st['total'] += 1
        st['last'] = now

        if st['banned_until'] > now:
            return False, int(st['banned_until'] - now) or 1

        # 滑动窗口：只保留 WINDOW 内的记录
        st['hits'] = [t for t in st['hits'] if now - t < WINDOW]

        if len(st['hits']) >= LIMIT:
            st['banned_until'] = now + BAN_SECONDS
            st['banned'] += 1
            return False, BAN_SECONDS

        st['hits'].append(now)
        return True, 0


def _items():
    return [{'id': i,
             'title': f'条目 {i}',
             'price': (i * 37) % 900 + 100,
             'url': f'/api/data/{i}'}
            for i in range(1, ITEM_COUNT + 1)]


@app.route('/health')
def health():
    return 'ok', 200


@app.route('/')
def index():
    ip = client_ip()
    with _lock:
        st = _state.get(ip, {})
        used = len(st.get('hits', []))
    return (f'<h2>RateLimitLab</h2>'
            f'<p>每 IP：{WINDOW} 秒内最多 {LIMIT} 次，超出封禁 {BAN_SECONDS} 秒</p>'
            f'<p>你的 IP：<code>{ip}</code>，本窗口已用 <b>{used}/{LIMIT}</b></p>'
            f'<ul><li><a href="/api/list">/api/list</a> 列表（受限流）</li>'
            f'<li><a href="/api/data/1">/api/data/&lt;id&gt;</a> 详情（受限流）</li>'
            f'<li><a href="/stats">/stats</a> 各 IP 统计（不受限流）</li></ul>')


@app.route('/api/list')
def api_list():
    ip = client_ip()
    ok, remain = hit(ip)
    if not ok:
        return BAN_PAGE.format(remain=remain, window=WINDOW, limit=LIMIT, ban=BAN_SECONDS), STATUS_CODE
    data = _items()
    with _lock:
        st = _state[ip]
        left = max(0, LIMIT - len(st['hits']))
    return jsonify({'ip': ip, 'remaining': left, 'count': len(data), 'items': data})


@app.route('/api/data/<int:item_id>')
def api_data(item_id: int):
    if not 1 <= item_id <= ITEM_COUNT:
        abort(404)
    ip = client_ip()
    ok, remain = hit(ip)
    if not ok:
        return BAN_PAGE.format(remain=remain, window=WINDOW, limit=LIMIT, ban=BAN_SECONDS), STATUS_CODE
    with _lock:
        left = max(0, LIMIT - len(_state[ip]['hits']))
    return jsonify({'ip': ip, 'remaining': left, 'item': _items()[item_id - 1]})


@app.route('/stats')
def stats():
    now = time.time()
    with _lock:
        rows = []
        for ip, st in _state.items():
            banned_for = int(st['banned_until'] - now)
            rows.append({
                'ip': ip,
                'total': st['total'],
                'banned_times': st['banned'],
                'in_window': len([t for t in st['hits'] if now - t < WINDOW]),
                'banned_remaining': banned_for if banned_for > 0 else 0,
            })
    rows.sort(key=lambda r: -r['total'])
    return jsonify({
        'rule': {'limit': LIMIT, 'window': WINDOW, 'ban': BAN_SECONDS, 'status': STATUS_CODE},
        'distinct_ips': len(rows),
        'total_requests': sum(r['total'] for r in rows),
        'ips': rows,
    })


@app.route('/admin/reset', methods=['POST'])
def admin_reset():
    if ADMIN_TOKEN:
        token = request.headers.get('X-Admin-Token') or request.args.get('token')
        if token != ADMIN_TOKEN:
            return jsonify({'error': 'forbidden'}), 403
    with _lock:
        _state.clear()
    return jsonify({'ok': True, 'cleared': True})


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', '8000')), threaded=True)
