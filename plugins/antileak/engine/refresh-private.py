#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of Claude Code Antileak Hooks and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
# refresh-private.py — 重建 private-repos.json：对**所有所有者**做一次私有仓并集。
import base64, http.client, ipaddress, json, os, re, secrets, socket, stat, subprocess, sys, time
import urllib.error, urllib.parse, urllib.request

# 中文 Windows / GBK 区域设置下 Python 默认按本地编码读写标准流：统一走 UTF-8，
# 否则读到的中文会乱码或抛错（抛错多半落进 fail-open 分支），输出 ✘ 等字符也会崩。
for _s in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_s, 'reconfigure'):
        _s.reconfigure(encoding='utf-8', errors='replace')

MAX_POLICY_BYTES = 128 * 1024
MAX_SEED_BYTES = 4 * 1024 * 1024
MAX_TOKEN_BYTES = 16 * 1024
MAX_HTTP_BODY_BYTES = 4 * 1024 * 1024
MAX_HTTP_ERROR_BYTES = 65536
TRUSTED_GITHUB_HOSTS = frozenset({'api.github.com'})
TRUSTED_CNB_HOSTS = frozenset({'api.cnb.cool'})

_CGNAT_NET = ipaddress.ip_network('100.64.0.0/10')
_BENCHMARK_NET = ipaddress.ip_network('198.18.0.0/15')
_IPV4_TRANSLATED_NET = ipaddress.ip_network('::ffff:0:0:0/96')
_NAT64_LOCAL_NET = ipaddress.ip_network('64:ff9b:1::/48')
_NAT64_WELLKNOWN_NET = ipaddress.ip_network('64:ff9b::/96')
_IPV6_TEREDO_NET = ipaddress.ip_network('2001::/32')
_IPV6_BENCHMARK_NET = ipaddress.ip_network('2001:2::/48')


def fail(msg):
    print('FAIL: ' + msg, file=sys.stderr)
    print('FAIL')
    sys.exit(1)


def read_text_nofollow(file_path, max_bytes):
    if not isinstance(file_path, str) or not file_path.strip() or '\x00' in file_path:
        raise ValueError('invalid file path')
    if os.path.islink(file_path):
        raise ValueError('symbolic link rejected')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(file_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            raise ValueError('invalid or oversized file')
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError('file exceeds size limit')
            chunks.append(chunk)
        return b''.join(chunks).decode('utf-8')
    finally:
        try:
            os.close(fd)
        except Exception:
            pass


def read_json_nofollow(file_path, max_bytes):
    parsed = json.loads(read_text_nofollow(file_path, max_bytes))
    if not isinstance(parsed, dict):
        raise ValueError('JSON root must be an object')
    return parsed


def _is_public_unicast_ipv4(ip4):
    return (
        ip4.is_global
        and not ip4.is_private
        and not ip4.is_loopback
        and not ip4.is_link_local
        and not ip4.is_multicast
        and not ip4.is_reserved
        and not ip4.is_unspecified
        and ip4 not in _CGNAT_NET
        and ip4 not in _BENCHMARK_NET
    )


def _is_public_unicast_ip(raw_addr):
    bare = str(raw_addr or '').split('%', 1)[0].strip()
    ip = ipaddress.ip_address(bare)
    if isinstance(ip, ipaddress.IPv4Address):
        return _is_public_unicast_ipv4(ip)
    if (
        ip in _IPV4_TRANSLATED_NET
        or ip in _NAT64_LOCAL_NET
        or ip in _IPV6_TEREDO_NET
        or ip in _IPV6_BENCHMARK_NET
        or getattr(ip, 'teredo', None) is not None
    ):
        return False
    if ip.ipv4_mapped is not None:
        return _is_public_unicast_ipv4(ip.ipv4_mapped)
    if ip in _NAT64_WELLKNOWN_NET:
        embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        return _is_public_unicast_ipv4(embedded)
    if ip.sixtofour is not None:
        return _is_public_unicast_ipv4(ip.sixtofour)
    return (
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def normalize_cnb_api_origin(raw_url, allowed_hosts=TRUSTED_CNB_HOSTS):
    candidate = str(raw_url or '').strip()
    if not candidate:
        return 'https://api.cnb.cool'
    if re.search(r'[\x00-\x1f\x7f]', candidate):
        raise ValueError('CNB API URL contains control characters')
    parsed = urllib.parse.urlsplit(candidate)
    if parsed.scheme.lower() != 'https':
        raise ValueError('CNB API URL must use https://')
    if parsed.username or parsed.password:
        raise ValueError('CNB API URL must not embed credentials')
    if parsed.query or parsed.fragment or (parsed.path and parsed.path != '/'):
        raise ValueError('CNB API URL must be a bare origin without path, query, or fragment')
    host = (parsed.hostname or '').lower()
    if not host or host.endswith('.'):
        raise ValueError('CNB API hostname is invalid')
    try:
        ipaddress.ip_address(host)
        raise ValueError('CNB API must target a trusted hostname, not an IP literal')
    except ValueError as exc:
        if 'IP literal' in str(exc):
            raise
    if host not in allowed_hosts:
        raise ValueError('CNB API host is not in the trusted allowlist')
    port = parsed.port
    if port is not None and port != 443:
        raise ValueError('CNB API must use default HTTPS port 443')
    return 'https://' + host


def validate_and_resolve_https_url(url, allowed_hosts):
    if not isinstance(url, str) or not url.strip() or re.search(r'[\x00-\x1f\x7f]', url):
        raise ValueError('invalid outbound URL')
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != 'https':
        raise ValueError('outbound bearer request requires https://')
    if parsed.username or parsed.password:
        raise ValueError('outbound URL must not embed credentials')
    host = (parsed.hostname or '').lower()
    if not host or host.endswith('.'):
        raise ValueError('invalid outbound hostname')
    try:
        ipaddress.ip_address(host)
        raise ValueError('IP literals are not allowed for trusted API hosts')
    except ValueError as exc:
        if 'IP literals' in str(exc):
            raise
    if host not in allowed_hosts:
        raise ValueError('outbound host is not in trusted allowlist')
    port = parsed.port or 443
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError('DNS resolution returned no records')
    validated = []
    seen_ips = set()
    for _fam, _stype, _proto, _canon, sockaddr in infos:
        ip_str = sockaddr[0]
        if not _is_public_unicast_ip(ip_str):
            raise ValueError('resolved IP is not a public unicast address')
        if ip_str not in seen_ips:
            seen_ips.add(ip_str)
            validated.append(ip_str)
    return host, port, validated


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """禁用全部 HTTP 3xx 重定向，防止 Authorization: Bearer 跨主机泄漏或降级内网。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, 'HTTP redirects are disabled', headers, fp)


_ENGINE_DIR = os.path.dirname(os.path.abspath(__file__))


def _load_tls_module():
    try:
        import private_source_tls
        return private_source_tls
    except ModuleNotFoundError:
        if _ENGINE_DIR not in sys.path:
            sys.path.insert(0, _ENGINE_DIR)
        import private_source_tls
        return private_source_tls


def _extract_tls_policy_error(exc):
    tls_mod = _load_tls_module()
    if isinstance(exc, tls_mod.TlsPolicyError):
        return exc
    reason = getattr(exc, 'reason', None)
    if isinstance(reason, tls_mod.TlsPolicyError):
        return reason
    return None


def _make_pinned_opener(pinned_ips, expected_host):
    ip_list = [pinned_ips] if isinstance(pinned_ips, str) else [str(ip) for ip in pinned_ips if ip]
    if not ip_list:
        raise ValueError('no validated IP addresses available')
    tls_mod = _load_tls_module()

    class _PinnedHTTPSConnection(http.client.HTTPSConnection):
        def connect(self):
            ssl_ctx = tls_mod.private_source_context()
            last_err = None
            for ip_addr in ip_list:
                raw_sock = None
                try:
                    raw_sock = socket.create_connection((ip_addr, self.port), self.timeout, self.source_address)
                    self.sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=expected_host)
                    return
                except Exception as exc:
                    if raw_sock is not None:
                        try:
                            raw_sock.close()
                        except Exception:
                            pass
                    last_err = exc
            raise last_err if last_err is not None else OSError('failed to connect to pinned address')

    class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(_PinnedHTTPSConnection, req)

    class _RejectNonHttpsHandler(urllib.request.BaseHandler):
        def unknown_open(self, req):
            raise urllib.error.URLError('unsupported URL scheme: ' + str(req.type))

    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(NoRedirectHandler())
    opener.add_handler(_RejectNonHttpsHandler())
    proxies = urllib.request.getproxies()
    https_proxy = None
    if proxies and not urllib.request.proxy_bypass(expected_host):
        https_proxy = proxies.get('https') or proxies.get('all')
    if https_proxy:
        proxy_url = str(https_proxy).strip()
        parsed_proxy = urllib.parse.urlsplit(proxy_url)
        # urllib establishes CONNECT before starting the target TLS handshake.
        if parsed_proxy.scheme.lower() == 'https':
            raise tls_mod.TlsPolicyError('Python private source downloads cannot negotiate TLS to an HTTPS proxy; use a direct connection or an explicitly trusted HTTP CONNECT proxy.')
        if parsed_proxy.scheme.lower() != 'http' or not parsed_proxy.hostname:
            raise ValueError('unsupported HTTPS proxy URL scheme')
        opener.add_handler(urllib.request.ProxyHandler({'https': proxy_url}))
        class _ProxyHTTPSHandler(urllib.request.HTTPSHandler):
            def https_open(self, req):
                return self.do_open(http.client.HTTPSConnection, req, context=tls_mod.private_source_context())

        opener.add_handler(_ProxyHTTPSHandler())
    else:
        opener.add_handler(_PinnedHTTPSHandler())
    return opener


def _read_bounded_json(resp, max_bytes=MAX_HTTP_BODY_BYTES):
    raw = resp.read(max_bytes + 1)
    if isinstance(raw, str):
        raw = raw.encode('utf-8')
    if len(raw) > max_bytes:
        raise ValueError('HTTP response body exceeds size limit')
    return json.loads(raw.decode('utf-8'))


def _safe_urlopen(req, timeout, allowed_hosts):
    host, _port, pinned_ips = validate_and_resolve_https_url(req.full_url, allowed_hosts)
    if getattr(urllib.request.urlopen, '__module__', '') != 'urllib.request':
        return urllib.request.urlopen(req, timeout=timeout)
    opener = _make_pinned_opener(pinned_ips, host)
    return opener.open(req, timeout=timeout)


def _safe_seg(seg):
    return urllib.parse.quote(str(seg), safe='')


def _safe_group_path(group_path):
    segs = [p for p in str(group_path).split('/') if p]
    if not segs or any(p in ('.', '..') for p in segs):
        return ''
    return '/'.join(_safe_seg(p) for p in segs)


# ---------- tokens (环境变量) ----------
def all_tokens():
    """返回 [(环境变量名, token)]。"""
    toks = []
    for k in sorted((k for k in os.environ if re.fullmatch(r'GH_TOKEN_\d+', k)), key=lambda k: int(k.split('_')[-1])):
        v = os.environ.get(k, '').strip()
        if v and v not in [t for _, t in toks]:
            toks.append((k, v))
    t = os.environ.get('GH_TOKEN', '').strip()
    if t and t != 'proxy-injected' and t not in [x for _, x in toks]:   # Anthropic 云端 云环境的占位符不是可用 token
        toks.append(('GH_TOKEN', t))
    return toks


# ---------- GitHub REST via token ----------
def api_once(url, tok):
    try:
        req = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + tok,
                                                   'Accept': 'application/vnd.github+json',
                                                   'User-Agent': 'refresh-private'})
        with _safe_urlopen(req, timeout=12, allowed_hosts=TRUSTED_GITHUB_HOSTS) as resp:
            return 'resolved', _read_bounded_json(resp)
    except urllib.error.HTTPError as e:
        if e.code in (403, 404):
            try:
                body = e.read(MAX_HTTP_ERROR_BYTES).decode('utf-8', 'replace').lower()
            except Exception:
                body = ''
            if e.code == 403 and ('rate limit' in body or e.headers.get('X-RateLimit-Remaining') == '0'):
                return 'error', None                   # 限流不是"看不到"，是失败
            return 'skipped', None
        return 'error', None
    except Exception as exc:
        tls_err = _extract_tls_policy_error(exc)
        if tls_err is not None:
            return 'fatal', str(tls_err)
        return 'error', None


def api_retry(url, tok):
    for _ in range(3):
        kind, val = api_once(url, tok)
        if kind != 'error':
            return kind, val
        time.sleep(1)
    return 'error', None


def api_pages(path, tok):
    """翻页拉全部；返回 (kind, list)。任一页 error => error。"""
    out = []
    for page in range(1, 11):                          # ≤1000 仓/owner
        kind, r = api_retry('https://api.github.com/%s%sper_page=100&page=%d' % (path, '&' if '?' in path else '?', page), tok)
        if kind == 'fatal':
            return 'fatal', r
        if kind != 'resolved':
            return kind, out
        if not isinstance(r, list):
            return 'error', out
        out.extend(r)
        if len(r) < 100:
            return 'resolved', out
    return 'fatal', 'GitHub private repository pagination exceeded 1000-item limit; narrow owner scope.'


# ---------- gh CLI (best-effort) ----------
def gh_raw(args, timeout=40):
    try:
        r = subprocess.run(['gh', 'api', *args], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout)
        return r.stdout if r.returncode == 0 else None
    except Exception:
        return None


def gh_json(args):
    out = gh_raw(args)
    if out is None:
        return None
    try:
        return json.loads(out)
    except Exception:
        return None


def gh_list(path):
    out = []
    for page in range(1, 11):
        r = gh_json(['%s%sper_page=100&page=%d' % (path, '&' if '?' in path else '?', page),
                     '--jq', '[.[]|{name,full_name,private,fork}]'])
        if not isinstance(r, list):
            return None
        out.extend(r)
        if len(r) < 100:
            return out
    return None


def cnb_api_once(cnb_api_base, path, tok):
    """CNB OpenAPI: Bearer + 必须带 accept: application/json(否则 406)。语义同 api_once。"""
    try:
        req = urllib.request.Request(cnb_api_base + path, headers={'Authorization': 'Bearer ' + tok,
                                                                   'accept': 'application/json',
                                                                   'User-Agent': 'refresh-private'})
        with _safe_urlopen(req, timeout=15, allowed_hosts=TRUSTED_CNB_HOSTS) as resp:
            return 'resolved', _read_bounded_json(resp)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return 'skipped', None
        return 'error', None
    except Exception as exc:
        tls_err = _extract_tls_policy_error(exc)
        if tls_err is not None:
            return 'fatal', str(tls_err)
        return 'error', None


def cnb_api_retry(cnb_api_base, path, tok):
    for _ in range(3):
        kind, val = cnb_api_once(cnb_api_base, path, tok)
        if kind != 'error':
            return kind, val
        time.sleep(1)
    return 'error', None


def cnb_pages(cnb_api_base, path, tok):
    """翻页拉全部；列表接口可能直接返回数组，也可能包在 list/items 里。"""
    out = []
    for page in range(1, 11):
        kind, r = cnb_api_retry(cnb_api_base, '%s%spage=%d&page_size=100' % (path, '&' if '?' in path else '?', page), tok)
        if kind == 'fatal':
            return 'fatal', r
        if kind != 'resolved':
            return kind, out
        items = r if isinstance(r, list) else (r.get('list') or r.get('items') or []) if isinstance(r, dict) else None
        if items is None:
            return 'error', out
        out.extend(items)
        if len(items) < 100:
            return 'resolved', out
    return 'fatal', 'CNB repository pagination exceeded 1000-item limit; narrow group scope.'


def read_cnb_token(cnb_token_file):
    t = os.environ.get('CNB_TOKEN', '').strip()
    if t:
        return t
    if cnb_token_file:
        try:
            content = read_text_nofollow(cnb_token_file, MAX_TOKEN_BYTES)
        except FileNotFoundError:
            return None
        except Exception as e:
            fail('读取 CNB 令牌文件失败: %s' % type(e).__name__)
        m = re.search(r'(?m)^Token:[ \t]*(\S+)', content)
        if m:
            return m.group(1)
    return None


def main():
    engine_dir = os.path.dirname(os.path.abspath(__file__))
    policy_path = (
        os.environ.get('LOOMWARD_ANTILEAK_POLICY')
        or os.environ.get('GUARD_POLICY')
        or ('/root/.claude/policy/policy.json' if os.path.exists('/root/.claude/policy/policy.json') else os.path.join(engine_dir, 'policy.json'))
    )
    try:
        policy = read_json_nofollow(policy_path, MAX_POLICY_BYTES)
    except Exception as e:
        fail('读取策略文件失败: %s' % type(e).__name__)

    cache_path = os.environ.get('LOOMWARD_ANTILEAK_CACHE') or policy.get('private_cache') or ''
    if not cache_path:
        fail('未配置私有仓缓存路径')
    seed_path = (os.environ.get('LOOMWARD_ANTILEAK_SEED') or policy.get('private_seed') or '').strip()
    expected = {str(x).strip() for x in (policy.get('expected_owners') or []) if str(x).strip()}
    ttl = int(policy.get('private_cache_ttl', 300))

    raw_cnb_api = os.environ.get('CNB_API', '').strip() or str(policy.get('cnb_api') or '').strip()
    try:
        cnb_api_base = normalize_cnb_api_origin(raw_cnb_api)
    except Exception as e:
        fail('CNB API 地址未通过安全白名单校验: %s' % e)
    cnb_token_file = (policy.get('cnb_token_file') or '').strip()

    priv, owners, covered, sources, patterns, token_owners = set(), set(expected), set(), [], [], {}
    cnb_groups = []

    def collect(items):
        seen = set()
        for it in items or []:
            if not isinstance(it, dict) or not it.get('private') or it.get('fork'):
                continue
            full = it.get('full_name') or ''
            if '/' not in full:
                continue
            o, nm = full.split('/', 1)
            priv.add(full)
            priv.add(nm)
            owners.add(o)
            covered.add(o)
            seen.add(o)
        return seen

    def cnb_collect(group_path, items):
        seen = set()
        for it in items or []:
            if not isinstance(it, dict):
                continue
            vis = str(it.get('visibility_level') or it.get('visibility') or '')
            if vis.lower() == 'public':
                continue
            nm = it.get('name') or ''
            full = it.get('path') or ('%s/%s' % (group_path, nm) if nm else '')
            if not nm or not full:
                continue
            priv.add(full)
            priv.add(nm)
            segs = full.split('/')
            if len(segs) >= 2:
                priv.add('/'.join(segs[-2:]))
            for o in segs[:-1]:
                owners.add(o)
                covered.add(o)
                seen.add(o)
        return seen

    # 1) 私有种子(本机文件；没有文件则看环境变量)
    seed_text = None
    seed_from_file = False
    if seed_path:
        try:
            seed_text = read_text_nofollow(seed_path, MAX_SEED_BYTES)
            seed_from_file = True
        except FileNotFoundError:
            seed_text = None
        except Exception as e:
            fail('私有种子文件读取失败: %s' % type(e).__name__)
    if seed_text is None and os.environ.get('GUARD_SEED_B64', '').strip():
        try:
            seed_text = base64.b64decode(os.environ['GUARD_SEED_B64'].strip()).decode('utf-8')
        except Exception as e:
            fail('GUARD_SEED_B64 解码失败: %s' % type(e).__name__)
    elif seed_text is None and os.environ.get('GUARD_SEED_JSON', '').strip():
        seed_text = os.environ['GUARD_SEED_JSON']
    if seed_text is not None:
        try:
            s = json.loads(seed_text)
            if not isinstance(s, dict):
                raise ValueError('seed must be JSON object')
            so = {str(x).strip() for x in (s.get('owners') or []) if str(x).strip()}
            sp = {str(x).strip() for x in (s.get('private') or []) if str(x).strip()}
            owners |= so
            covered |= so
            priv |= sp
            patterns = [str(x) for x in (s.get('patterns') or [])]
            for x in patterns:
                re.compile(x)                                # 坏正则在这里就炸，不进缓存
            for p in sp:
                if '/' in p:
                    o, nm = p.split('/', 1)
                    owners.add(o)
                    covered.add(o)
                    priv.add(nm)
            sources.append('seed' if seed_from_file else 'seed-env')
        except Exception as e:
            fail('私有种子解析失败: %s' % type(e).__name__)

    # 2) gh CLI
    me = (gh_raw(['user', '--jq', '.login']) or '').strip() or None     # --jq 输出裸字符串，不是 JSON
    if me:
        owners.add(me)
        orgs = gh_json(['user/memberships/orgs', '--jq', '[.[]|.organization.login]'])
        if isinstance(orgs, list):
            owners.update(o for o in orgs if isinstance(o, str) and o.strip())
        mine = gh_list('user/repos?affiliation=owner')
        if mine is not None:
            collect(mine)
            sources.append('gh')
    for o in sorted(owners):
        if o in ('', '.', '..') or (me and o.casefold() == me.casefold()):
            continue
        r = gh_list('orgs/%s/repos?type=all' % _safe_seg(o))
        if r is not None:
            collect(r)
            if 'gh' not in sources:
                sources.append('gh')

    # 3) tokens(每把都必须成功，任一失败 => 整体失败)
    for idx, (envname, tok) in enumerate(all_tokens(), 1):
        seen_here = set()
        kind, u = api_retry('https://api.github.com/user', tok)
        if kind == 'fatal':
            fail('token #%d: %s' % (idx, u))
        if kind == 'error':
            fail('token #%d 调用 /user 失败(网络/限流/无效)' % idx)
        login = u.get('login') if kind == 'resolved' and isinstance(u, dict) else None
        if login:
            owners.add(login)
        kind, mine = api_pages('user/repos?affiliation=owner', tok)
        if kind == 'fatal':
            fail('token #%d: %s' % (idx, mine))
        if kind == 'error':
            fail('token #%d 枚举 user/repos 失败' % idx)
        if kind == 'resolved':
            seen_here |= collect(mine)
        for o in sorted(owners):
            if o in ('', '.', '..') or (login and o.casefold() == login.casefold()):
                continue
            kind, r = api_pages('orgs/%s/repos?type=all' % _safe_seg(o), tok)
            if kind == 'fatal':
                fail('token #%d: %s' % (idx, r))
            if kind == 'error':
                fail('token #%d 枚举 orgs 失败' % idx)
            if kind == 'resolved':
                seen_here |= collect(r)
        token_owners[envname] = sorted(seen_here)
        sources.append('token%d' % idx)

    # 4) CNB 平台(令牌配置了就必须成功；没配置就跳过)
    cnb_tok = read_cnb_token(cnb_token_file)
    if cnb_tok:
        kind, groups = cnb_pages(cnb_api_base, '/user/groups', cnb_tok)
        if kind == 'fatal':
            fail(str(groups))
        if kind != 'resolved':
            fail('CNB 令牌已配置，但枚举 /user/groups 失败(网络/权限不足/令牌无效)')
        queue = [g.get('path') for g in (groups or []) if isinstance(g, dict) and g.get('path')]
        seen_paths = set()
        while queue:
            gp = str(queue.pop(0))
            if gp in seen_paths:
                continue
            safe_gp = _safe_group_path(gp)
            if not safe_gp:
                continue
            seen_paths.add(gp)
            for seg in gp.split('/'):
                if seg:
                    owners.add(seg)
            kind, subs = cnb_pages(cnb_api_base, '/user/groups/%s' % safe_gp, cnb_tok)
            if kind == 'fatal':
                fail(str(subs))
            if kind == 'error':
                fail('CNB 枚举子组织失败')
            for s in subs or []:
                if isinstance(s, dict) and s.get('path'):
                    queue.append(s['path'])
            kind, repos = cnb_pages(cnb_api_base, '/%s/-/repos' % safe_gp, cnb_tok)
            if kind == 'fatal':
                fail(str(repos))
            if kind == 'error':
                fail('CNB 枚举仓库失败')
            if kind == 'resolved':
                cnb_collect(gp, repos)
        cnb_groups = sorted(seen_paths)
        sources.append('cnb')

    # ---------- 完整性 ----------
    if not sources:
        fail('没有任何可用来源(无私有种子、未配置 CNB 令牌、gh 不可用、环境里没有 GH_TOKEN_n)。不回写，缓存保持缺失/陈旧 => 守卫按 ERROR 拦截')
    covered_cf = {str(x).casefold() for x in covered}
    missing = sorted(o for o in expected if o.casefold() not in covered_cf)
    if missing:
        fail('以下 owner 未被任何来源覆盖(种子未列出, CNB/gh/token 也没看到它的任何私有仓): %s => 名单不完整，不回写' % ', '.join(missing))
    if not expected and not priv:
        fail('policy.expected_owners 未配置，且没有从任何来源看到私有仓 —— 无法区分"确实没有"与"权限不足/被过滤"。'
             '不回写(否则会写出空名单，R1 会静默放行一切)。请配置 expected_owners，或在私有种子里列出 owners/private')

    now = time.time()
    cache_abs = os.path.abspath(cache_path)
    cache_dir = os.path.dirname(cache_abs)
    if os.path.islink(cache_dir) or os.path.islink(cache_abs):
        fail('私有仓缓存路径不允许为符号链接')
    os.makedirs(cache_dir, mode=0o700, exist_ok=True)
    if os.name == 'posix':
        try:
            os.chmod(cache_dir, 0o700)
        except OSError:
            pass
    tmp = '%s.%d.%s.tmp' % (cache_abs, os.getpid(), secrets.token_hex(6))
    tflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    try:
        tfd = os.open(tmp, tflags, 0o600)
        with os.fdopen(tfd, 'w', encoding='utf-8') as tf:
            json.dump({'generated_at': now, 'expires_at': now + ttl, 'status': 'fresh',
                       'sources': sources, 'covered_owners': sorted(covered),
                       'private': sorted(priv), 'owners': sorted(owners), 'patterns': patterns, 'token_owners': token_owners,
                       'cnb_groups': cnb_groups},
                      tf, ensure_ascii=False, indent=0)
            tf.flush()
            os.fsync(tf.fileno())
        if os.name == 'posix':
            os.chmod(tmp, 0o600)
        os.replace(tmp, cache_abs)                                   # 原子替换，check.py 不会读到半截文件
    except Exception:
        try:
            os.unlink(tmp)
        except Exception:
            pass
        raise
    print('private=%d owners=%d patterns=%d sources=%s ttl=%ds' % (len(priv), len(owners), len(patterns), '+'.join(sources), ttl))


if __name__ == '__main__':
    main()
