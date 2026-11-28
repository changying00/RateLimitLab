"""限流与封禁逻辑的测试。用 Flask test_client，不需要起服务。"""
import os

import pytest

os.environ.setdefault('LIMIT', '5')
os.environ.setdefault('WINDOW', '60')
os.environ.setdefault('BAN_SECONDS', '30')
os.environ.setdefault('STATUS_CODE', '403')
os.environ.setdefault('ITEM_COUNT', '200')

import app as lab  # noqa: E402

from app import app  # noqa: E402


@pytest.fixture(autouse=True)
def clean_state():
    lab._state.clear()
    yield
    lab._state.clear()


@pytest.fixture
def client():
    app.config['TESTING'] = True
    with app.test_client() as c:
        yield c


def test_limit_then_ban(client):
    codes = [client.get('/api/data/1').status_code for _ in range(5)]
    assert codes == [200] * 5, '前 LIMIT 次应该全部放行'

    r = client.get('/api/data/1')
    assert r.status_code == 403, '超出 LIMIT 后应该被封禁'
    body = r.get_data(as_text=True)
    assert '403 Forbidden' in body
    assert 'Access Denied' in body, 'ProxyProof 靠这个标记判定 BLOCKED'


def test_ban_persists_within_window(client):
    for _ in range(5):
        client.get('/api/data/1')
    assert client.get('/api/data/1').status_code == 403
    # 封禁期内再打，仍然 403，且不会重置剩余时间
    assert client.get('/api/data/1').status_code == 403


def test_stats_reports_per_ip(client):
    for _ in range(3):
        client.get('/api/data/1')
    data = client.get('/stats').get_json()
    assert data['distinct_ips'] == 1
    assert data['total_requests'] == 3
    row = data['ips'][0]
    assert row['total'] == 3
    assert row['banned_times'] == 0
    assert row['in_window'] == 3


def test_stats_counts_bans(client):
    for _ in range(6):
        client.get('/api/data/1')
    row = client.get('/stats').get_json()['ips'][0]
    assert row['banned_times'] == 1


def test_reset_clears_state(client):
    for _ in range(6):
        client.get('/api/data/1')
    assert client.post('/admin/reset').status_code == 200
    assert client.get('/stats').get_json()['total_requests'] == 0


def test_health_not_limited(client):
    for _ in range(20):
        assert client.get('/health').status_code == 200


def test_index_not_limited(client):
    for _ in range(20):
        assert client.get('/').status_code == 200


def test_unknown_item_404(client):
    assert client.get('/api/data/9999').status_code == 404
