#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of Claude Code Antileak Hooks and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
# resolve-private.py — R1 补充：对"缓存里没有、但长得像仓库名(xxx-xxx)"的裸名做单名可见性查询。
#   用法: resolve-private.py <name>...      name = 裸名(如 foo-bar) 或 owner/repo
#   输出: 一行 JSON {name: {"status": private|public|absent|error, "owner": "..."}}；总是 exit 0，结果看 status。
import http.client, ipaddress, json, os, re, secrets, socket, stat, subprocess, sys, time
import urllib.error, urllib.parse, urllib.request

# 中文 Windows / GBK 区域设置下 Python 默认按本地编码读写标准流：统一走 UTF-8，
# 否则读到的中文会乱码或抛错（抛错多半落进 fail-open 分支），输出 ✘ 等字符也会崩。
for _s in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_s, 'reconfigure'):
        _s.reconfigure(encoding='utf-8', errors='replace')

MAX_POLICY_BYTES = 128 * 1024
MAX_CACHE_BYTES = 4 * 1024 * 1024
MAX_TOKEN_BYTES = 16 * 1024
MAX_HTTP_BODY_BYTES = 4 * 1024 * 1024
MAX_HTTP_ERROR_BYTES = 65536
PER_CALL_TIMEOUT = 3
TRUSTED_GITHUB_HOSTS = frozenset({'api.github.com'})
TRUSTED_CNB_HOSTS = frozenset({'api.cnb.cool'})

_CGNAT_NET = ipaddress.ip_network('100.64.0.0/10')
_BENCHMARK_NET = ipaddress.ip_network('198.18.0.0/15')
_IPV4_TRANSLATED_NET = ipaddress.ip_network('::ffff:0:0:0/96')
_NAT64_LOCAL_NET = ipaddress.ip_network('64:ff9b:1::/48')
_NAT64_WELLKNOWN_NET = ipaddress.ip_network('64:ff9b::/96')
_IPV6_TEREDO_NET = ipaddress.ip_network('2001::/32')
_IPV6_BENCHMARK_NET = ipaddress.ip_network('2001:2::/48')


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


_ENGINE_DIR = os.path.dirname(os.path.abspath(__file__))
_POLICY_PATH = (
    os.environ.get('LOOMWARD_ANTILEAK_POLICY')
    or os.environ.get('GUARD_POLICY')
    or ('/root/.claude/policy/policy.json' if os.path.exists('/root/.claude/policy/policy.json') else os.path.join(_ENGINE_DIR, 'policy.json'))
)
try:
    POLICY = read_json_nofollow(_POLICY_PATH, MAX_POLICY_BYTES)
except Exception:
    POLICY = {}

CACHE = os.environ.get('LOOMWARD_ANTILEAK_CACHE') or POLICY.get('private_cache', '')
NEG = (CACHE + '.resolve.json') if CACHE else ''
SEED = (os.environ.get('LOOMWARD_ANTILEAK_SEED') or POLICY.get('private_seed', '')).strip()
NEG_TTL = int(POLICY.get('resolve_cache_ttl', 86400))
CNB_TOKEN_FILE = (POLICY.get('cnb_token_file', '') or '').strip()
try:
    _raw_cnb_api = os.environ.get('CNB_API', '').strip() or str(POLICY.get('cnb_api', 'https://api.cnb.cool') or '').strip()
    CNB_API = normalize_cnb_api_origin(_raw_cnb_api)
except Exception:
    CNB_API = ''


def load(path, max_bytes=MAX_CACHE_BYTES):
    if not path:
        return {}
    try:
        return read_json_nofollow(path, max_bytes)
    except Exception:
        return {}


def tokens():
    out = {}
    for k in sorted((k for k in os.environ if re.fullmatch(r'GH_TOKEN_\d+', k)), key=lambda k: int(k.split('_')[-1])):
        v = os.environ.get(k, '').strip()
        if v:
            out[k] = v
    t = os.environ.get('GH_TOKEN', '').strip()
    if t and t != 'proxy-injected':
        out['GH_TOKEN'] = t
    return out


def cnb_token():
    t = os.environ.get('CNB_TOKEN', '').strip()
    if t:
        return t
    if CNB_TOKEN_FILE:
        try:
            content = read_text_nofollow(CNB_TOKEN_FILE, MAX_TOKEN_BYTES)
        except Exception:
            return None
        m = re.search(r'(?m)^Token:[ \t]*(\S+)', content)
        if m:
            return m.group(1)
    return None


def _safe_seg(seg):
    return urllib.parse.quote(str(seg), safe='')


def _safe_group_path(group_path):
    return '/'.join(_safe_seg(p) for p in str(group_path).split('/') if p)


def api(owner, repo, tok):
    if owner in ('', '.', '..') or repo in ('', '.', '..'):
        return 'skip'
    for attempt in range(2):
        try:
            req = urllib.request.Request('https://api.github.com/repos/%s/%s' % (_safe_seg(owner), _safe_seg(repo)),
                                         headers={'Authorization': 'Bearer ' + tok, 'Accept': 'application/vnd.github+json',
                                                  'User-Agent': 'resolve-private'})
            with _safe_urlopen(req, timeout=PER_CALL_TIMEOUT, allowed_hosts=TRUSTED_GITHUB_HOSTS) as resp:
                data = _read_bounded_json(resp)
                return 'private' if isinstance(data, dict) and data.get('private') else 'public'
        except urllib.error.HTTPError as e:
            if e.code in (403, 404):
                if e.code == 403 and e.headers.get('X-RateLimit-Remaining') == '0':
                    return 'error'
                return 'skip'
            if attempt == 0:
                time.sleep(0.5)
                continue
            return 'error'
        except Exception as exc:
            tls_err = _extract_tls_policy_error(exc)
            if tls_err is not None:
                print('WARN: ' + str(tls_err), file=sys.stderr)
                return 'error'
            if attempt == 0:
                time.sleep(0.5)
                continue
            return 'error'
    return 'error'


def gh_api(owner, repo):
    if owner in ('', '.', '..') or repo in ('', '.', '..'):
        return 'skip'
    try:
        r = subprocess.run(['gh', 'api', 'repos/%s/%s' % (_safe_seg(owner), _safe_seg(repo)), '--jq', '.private'],
                           capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=8)
        if r.returncode == 0 and r.stdout.strip() in ('true', 'false'):
            return 'private' if r.stdout.strip() == 'true' else 'public'
        if r.returncode != 0 and ('404' in r.stderr or 'Not Found' in r.stderr):
            return 'skip'
    except Exception:
        pass
    return 'error'


def cnb_api(group_path, repo, tok):
    """GET /{组织路径}/{仓名}：200 看 visibility_level；404/403 看不到；其余 error。必须带 accept: application/json。"""
    if not CNB_API:
        return 'error'
    if repo in ('', '.', '..') or any(p in ('', '.', '..') for p in group_path.split('/')):
        return 'skip'
    for attempt in range(2):
        try:
            req = urllib.request.Request('%s/%s/%s' % (CNB_API, _safe_group_path(group_path), _safe_seg(repo)),
                                         headers={'Authorization': 'Bearer ' + tok, 'accept': 'application/json',
                                                  'User-Agent': 'resolve-private'})
            with _safe_urlopen(req, timeout=PER_CALL_TIMEOUT, allowed_hosts=TRUSTED_CNB_HOSTS) as resp:
                d = _read_bounded_json(resp)
                if not isinstance(d, dict) or not ('visibility_level' in d or 'visibility' in d):
                    return 'skip'          # 同一路径也可能是子组织(响应没有 visibility_level)：组织名不是仓名，不算私有仓
                vis = str(d.get('visibility_level') or d.get('visibility') or '')
                return 'public' if vis.lower() == 'public' else 'private'
        except urllib.error.HTTPError as e:
            if e.code in (403, 404):
                return 'skip'
            if attempt == 0:
                time.sleep(0.5)
                continue
            return 'error'
        except Exception as exc:
            tls_err = _extract_tls_policy_error(exc)
            if tls_err is not None:
                print('WARN: ' + str(tls_err), file=sys.stderr)
                return 'error'
            if attempt == 0:
                time.sleep(0.5)
                continue
            return 'error'
    return 'error'


def resolve_github(name, owners, toks, token_owners, use_gh=False):
    if '/' in name:
        o, repo = name.split('/', 1)
        owners = [o]
    else:
        repo = name
    any_error = False
    any_public = None
    for o in owners:
        o_cf = o.casefold()
        mapped = [k for k in toks if any(str(x).casefold() == o_cf for x in token_owners.get(k, []))]
        order = mapped or list(toks)                     # 该 owner 有专属 PAT 时只问它: 它的 404 就是权威答案
        got = None
        for k in order:
            r = api(o, repo, toks[k])
            if r in ('private', 'public'):
                got = r
                break
            if r == 'error':
                any_error = True
        if got is None and use_gh:
            # 仅当 refresh 成功记录了 gh 来源时才查询 gh CLI，避免纯 PAT 环境被未登录的 gh 阻塞。
            r = gh_api(o, repo)
            if r in ('private', 'public'):
                got = r
            elif r == 'error':
                any_error = True
        if got == 'private':
            return {'status': 'private', 'owner': o}
        if got == 'public':
            any_public = o
    if any_error:
        return {'status': 'error', 'owner': ''}
    return {'status': 'public', 'owner': any_public} if any_public else {'status': 'absent', 'owner': ''}


def resolve_cnb(name, groups, tok):
    if '/' in name:
        o, _, repo = name.rpartition('/')
        o_cf = o.casefold()
        groups = [g for g in groups if g.split('/')[-1].casefold() == o_cf or g.casefold() == o_cf]
    else:
        repo = name
    any_error = False
    any_public = None
    for g in groups:
        r = cnb_api(g, repo, tok)
        if r == 'private':
            return {'status': 'private', 'owner': g}
        if r == 'public':
            any_public = g
        elif r == 'error':
            any_error = True
    if any_error:
        return {'status': 'error', 'owner': ''}
    return {'status': 'public', 'owner': any_public} if any_public else {'status': 'absent', 'owner': ''}


def merge(results):
    """多家来源的答案合并: 任一 private => private；任一 error => error；任一 public => public；否则 absent。"""
    for want in ('private', 'error', 'public'):
        for r in results:
            if r['status'] == want:
                return r
    return {'status': 'absent', 'owner': ''}


def main(names):
    cache = load(CACHE)
    seed = load(SEED) if SEED else {}
    owners = sorted(set(cache.get('owners', [])) | set(cache.get('covered_owners', [])) | set(seed.get('owners', [])))
    token_owners = cache.get('token_owners', {})
    srcs = cache.get('sources', [])
    use_gh = 'gh' in srcs
    use_tokens = any(s.startswith('token') or s == 'token' for s in srcs)
    use_github = use_gh or use_tokens
    use_cnb = 'cnb' in srcs
    toks = tokens() if use_tokens else {}
    ctok = cnb_token() if use_cnb else None
    neg = load(NEG) if NEG else {}
    now = time.time()
    out = {}
    for n in names:
        key = n.casefold()
        e = neg.get(key)
        if isinstance(e, dict) and now - e.get('ts', 0) < NEG_TTL:
            out[n] = {'status': e['status'], 'owner': e.get('owner', ''), 'cached': True}
            continue
        results = []
        if use_github:
            if not owners or (use_tokens and not toks) or (not use_gh and not toks):
                results.append({'status': 'error', 'owner': ''})
            if owners and (use_gh or (use_tokens and toks)):
                results.append(resolve_github(n, owners, toks, token_owners, use_gh=use_gh))
        if use_cnb:
            if not CNB_API or not ctok or not cache.get('cnb_groups'):
                results.append({'status': 'error', 'owner': ''})
            else:
                results.append(resolve_cnb(n, cache.get('cnb_groups', []), ctok))
        if not results:
            out[n] = {'status': 'error', 'owner': '', 'note': 'no usable source (refresh recorded none)'}
            continue
        r = merge(results)
        out[n] = r
        if r['status'] != 'error':
            neg[key] = {'status': r['status'], 'owner': r.get('owner', ''), 'ts': now}
    if NEG:
        tmp = None
        try:
            neg = {k: v for k, v in neg.items() if isinstance(v, dict) and now - v.get('ts', 0) < NEG_TTL}
            neg_abs = os.path.abspath(NEG)
            neg_dir = os.path.dirname(neg_abs)
            if not os.path.islink(neg_dir) and not os.path.islink(neg_abs):
                os.makedirs(neg_dir, mode=0o700, exist_ok=True)
                tmp = '%s.%d.%s.tmp' % (neg_abs, os.getpid(), secrets.token_hex(6))
                tflags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
                tfd = os.open(tmp, tflags, 0o600)
                with os.fdopen(tfd, 'w', encoding='utf-8') as tf:
                    json.dump(neg, tf)
                    tf.flush()
                    os.fsync(tf.fileno())
                if os.name == 'posix':
                    os.chmod(tmp, 0o600)
                os.replace(tmp, neg_abs)
                tmp = None
        except Exception:
            if tmp:
                try:
                    os.unlink(tmp)
                except Exception:
                    pass
    print(json.dumps(out, ensure_ascii=False))


if __name__ == '__main__':
    main([a for a in sys.argv[1:] if a and not a.startswith('--')])
