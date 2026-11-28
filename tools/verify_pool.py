"""用 RateLimitLab 检验代理池的真实表现。

它能回答三个问题：
  1. 代理池到底用了几个不同出口 IP？（轮换有没有真发生）
  2. 在限流站点上，成功率是多少、被封多少次？
  3. 是不是少数几个 IP 被打爆、其余都在闲置？

用法：
    python tools/verify_pool.py --lab http://8.220.246.112:8000 \\
                                --pool http://8.220.246.112:5555 --key cn \\
                                --requests 60 --concurrency 4
"""
from __future__ import annotations

import argparse
import random
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor

import requests


def fetch_proxy(session: requests.Session, pool_url: str, key: str):
    """从代理池取一个代理，取不到返回 None。"""
    url = pool_url.rstrip('/') + '/random'
    if key:
        url += f'?key={key}'
    try:
        r = session.get(url, timeout=8)
        if r.status_code != 200:
            return None
        return r.text.strip() or None
    except requests.RequestException:
        return None


def hit_once(lab_url: str, proxy: str, item_id: int):
    """经代理打一次靶场。返回 (状态类别, 状态码, 响应里报的出口IP)。"""
    s = requests.Session()
    s.trust_env = False                      # 系统代理会干扰测试
    s.headers['User-Agent'] = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
                               'AppleWebKit/537.36 (KHTML, like Gecko) '
                               'Chrome/131.0.0.0 Safari/537.36')
    proxies = {'http': f'http://{proxy}', 'https': f'http://{proxy}'}
    url = f'{lab_url.rstrip("/")}/api/data/{item_id}'
    try:
        r = s.get(url, proxies=proxies, timeout=15)
    except requests.exceptions.ProxyError:
        return 'proxy_dead', None, None
    except requests.exceptions.Timeout:
        return 'timeout', None, None
    except requests.RequestException:
        return 'error', None, None

    if r.status_code == 200:
        try:
            return 'ok', 200, r.json().get('ip')
        except ValueError:
            return 'bad_body', 200, None
    if r.status_code in (403, 429):
        return 'banned', r.status_code, None
    return 'other', r.status_code, None


def main() -> int:
    ap = argparse.ArgumentParser(description='检验代理池在限流靶场上的表现')
    ap.add_argument('--lab', required=True, help='靶场地址，如 http://1.2.3.4:8000')
    ap.add_argument('--pool', required=True, help='代理池地址，如 http://1.2.3.4:5555')
    ap.add_argument('--key', default='cn', help='代理池的 key（默认 cn）')
    ap.add_argument('--requests', type=int, default=60, help='总共打多少次')
    ap.add_argument('--concurrency', type=int, default=4, help='并发数')
    ap.add_argument('--items', type=int, default=200, help='靶场条目总数（随机取 id）')
    args = ap.parse_args()

    lab = args.lab.rstrip('/')
    pool = args.pool.rstrip('/')

    # 0. 先确认靶场活着
    admin = requests.Session()
    admin.trust_env = False
    try:
        admin.get(f'{lab}/health', timeout=8).raise_for_status()
    except Exception as e:
        print(f'靶场连不上：{lab}/health -> {e}', file=sys.stderr)
        return 1

    # 1. 本机直连一次，记住自己的出口 IP，最后从统计里排除
    own_ip = None
    try:
        r = admin.get(f'{lab}/api/list', timeout=8)
        if r.status_code == 200:
            own_ip = r.json().get('ip')
    except Exception:
        pass
    print(f'靶场：{lab}')
    print(f'代理池：{pool}  (key={args.key})')
    print(f'本机出口 IP：{own_ip or "未知"}（统计时会排除）')
    print(f'计划：{args.requests} 次请求，并发 {args.concurrency}\n')

    # 2. 并发打靶
    tasks = []
    for _ in range(args.requests):
        tasks.append(random.randint(1, max(1, args.items)))

    results = []
    used_proxies = []

    def one(item_id: int):
        s = requests.Session()
        s.trust_env = False
        proxy = fetch_proxy(s, pool, args.key)
        if not proxy:
            return ('no_proxy', None, None, None)
        kind, code, seen_ip = hit_once(lab, proxy, item_id)
        return (kind, code, seen_ip, proxy)

    with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        for kind, code, seen_ip, proxy in ex.map(one, tasks):
            results.append((kind, code, seen_ip))
            if proxy:
                used_proxies.append(proxy)

    # 3. 汇总
    counts = Counter(k for k, _, _ in results)
    total = len(results)
    print('横向结果')
    print('-' * 46)
    for label, key in [('成功 200', 'ok'), ('被封 403/429', 'banned'),
                       ('代理连不上', 'proxy_dead'), ('代理超时', 'timeout'),
                       ('池子没给代理', 'no_proxy'), ('其它失败', 'error'),
                       ('响应异常', 'bad_body'), ('其它状态码', 'other')]:
        if counts.get(key):
            print(f'  {label:14s} {counts[key]:4d}  ({counts[key] * 100 / total:.0f}%)')
    print(f'  {"总计":14s} {total:4d}')

    # 4. 读靶场统计：这是判断"代理有没有真的在轮换"的关键
    try:
        st = admin.get(f'{lab}/stats', timeout=10).json()
    except Exception as e:
        print(f'\n读 /stats 失败：{e}', file=sys.stderr)
        return 0

    ips = [row for row in st.get('ips', []) if row['ip'] != own_ip]
    hit_by_ip = defaultdict(int)
    ban_by_ip = defaultdict(int)
    for row in ips:
        hit_by_ip[row['ip']] = row['total']
        ban_by_ip[row['ip']] = row['banned_times']

    print('\n靶场视角（只有站能看到这个）')
    print('-' * 46)
    print(f'  不同出口 IP      {len(ips)} 个')
    print(f'  代理请求总数     {sum(hit_by_ip.values())} 次')
    if hit_by_ip:
        top = sorted(hit_by_ip.items(), key=lambda x: -x[1])[:5]
        print('  请求最多的 IP：')
        for ip, n in top:
            print(f'    {ip:20s} {n:3d} 次，被封 {ban_by_ip[ip]} 次')

    # 5. 结论
    print('\n判断')
    print('-' * 46)
    if not ips:
        print('  ⚠ 靶场没记录到任何代理 IP —— 请求可能没走代理，检查 proxies 字典的 https 键')
    elif len(ips) == 1:
        print('  ⚠ 只有一个出口 IP —— 代理池没在轮换，等于单 IP 在打')
    elif len(ips) <= max(2, total // 20):
        print(f'  ⚠ 只有 {len(ips)} 个出口 IP，轮换率偏低')
    else:
        print(f'  ✓ {len(ips)} 个出口 IP 分摊 {total} 次请求，轮换正常')

    if counts.get('proxy_dead', 0) + counts.get('timeout', 0) > total * 0.3:
        print('  ⚠ 三成以上的代理连不上 —— 池子里的死代理偏多，考虑收紧 PROBE_MAX_AGE')
    if counts.get('banned', 0) > total * 0.2:
        print('  ⚠ 两成以上请求被封 —— 要么代理太少，要么靶场限流比池子轮换更快')

    return 0


if __name__ == '__main__':
    sys.exit(main())
