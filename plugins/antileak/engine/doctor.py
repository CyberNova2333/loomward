#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of Claude Code Antileak Hooks and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
# doctor.py — 一键自检：护栏是否装好/可用。输出 [PASS]/[FAIL]/[WARN] 各项 + Overall。
# 支持两种模式：
#   --mode loomward : LoomWard 宿主模式（当设置了 LOOMWARD_ANTILEAK_POLICY / LOOMWARD_ANTILEAK_CACHE 且未显式 --mode legacy 时自动启用）
#   --mode legacy   : 传统本机 Claude CLI + 全局 Git hooks 部署模式
import json, os, re, shutil, stat, sys, subprocess, time

# 中文 Windows / GBK 区域设置下 Python 默认按本地编码读写标准流：统一走 UTF-8，
# 否则读到的中文会乱码或抛错（抛错多半落进 fail-open 分支），输出 ✘ 等字符也会崩。
for _s in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_s, 'reconfigure'):
        _s.reconfigure(encoding='utf-8', errors='replace')

P = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(P)
H = os.path.join(BASE, 'hooks')
G = os.path.join(H, 'git')
MAX_POLICY_BYTES = 128 * 1024
MAX_CACHE_BYTES = 4 * 1024 * 1024

fails, warns = [], []


def ok(name, cond, why=''):
    print(('[PASS] ' if cond else '[FAIL] ') + name + ('' if cond or not why else ' — ' + why))
    if not cond:
        fails.append(name)


def warn(name, cond, why=''):
    if not cond:
        print('[WARN] ' + name + (' — ' + why if why else ''))
        warns.append(name)


def exe(p):
    return os.path.isfile(p) and os.access(p, os.X_OK)


def sh(*a):
    try:
        return subprocess.run(list(a), capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=20).stdout.strip()
    except Exception:
        return ''


def _is_safe_reg_file(file_path, max_bytes=None):
    if not isinstance(file_path, str) or not file_path.strip():
        return False
    if os.path.islink(file_path):
        return False
    fd = None
    try:
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
        fd = os.open(file_path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        if max_bytes is not None and st.st_size > max_bytes:
            return False
        return True
    except Exception:
        return False
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except Exception:
                pass


def _read_json_nofollow(file_path, max_bytes):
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
        parsed = json.loads(b''.join(chunks).decode('utf-8'))
        if not isinstance(parsed, dict):
            raise ValueError('JSON root must be an object')
        return parsed
    finally:
        try:
            os.close(fd)
        except Exception:
            pass


def _detect_mode(argv):
    explicit = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == '--mode' and i + 1 < len(argv):
            explicit = argv[i + 1].strip().lower()
            i += 2
            continue
        if arg.startswith('--mode='):
            explicit = arg.split('=', 1)[1].strip().lower()
            i += 1
            continue
        i += 1
    if explicit in ('loomward', 'legacy'):
        return explicit
    if os.environ.get('LOOMWARD_ANTILEAK_POLICY') or os.environ.get('LOOMWARD_ANTILEAK_CACHE'):
        return 'loomward'
    return 'legacy'


def _validate_policy_regexes(pol):
    fp = pol.get('forbidden_patterns')
    if fp is None:
        fp = []
    if not isinstance(fp, list) or not all(isinstance(x, str) for x in fp):
        return False, 'forbidden_patterns 必须为字符串数组'
    for idx, pat in enumerate(fp):
        if not pat:
            continue
        try:
            re.compile(pat, re.I)
        except re.error:
            return False, 'forbidden_patterns 第 %d 条正则语法无效' % (idx + 1)
    sr = pol.get('secret_regexes')
    if sr is None:
        sr = []
    if not isinstance(sr, list) or not all(isinstance(x, str) for x in sr):
        return False, 'secret_regexes 必须为字符串数组'
    for idx, pat in enumerate(sr):
        if not pat:
            continue
        try:
            re.compile(pat)
        except re.error:
            return False, 'secret_regexes 第 %d 条正则语法无效' % (idx + 1)
    return True, ''


def run_loomward_mode():
    pol = {}
    pol_path = os.environ.get('LOOMWARD_ANTILEAK_POLICY') or os.environ.get('GUARD_POLICY') or os.path.join(P, 'policy.json')
    try:
        pol = _read_json_nofollow(pol_path, MAX_POLICY_BYTES)
        ok('策略文件可读', True)
        rx_ok, rx_why = _validate_policy_regexes(pol)
        ok('策略正则语法合法', rx_ok, rx_why)
        warn('策略已配置敏感词或凭据规则', len(pol.get('forbidden_patterns') or []) > 0 or len(pol.get('secret_regexes') or []) > 0, '当前静态规则均为空')
    except Exception as e:
        ok('策略文件可读', False, type(e).__name__)

    for script_name in ('check.py', 'refresh-private.py', 'resolve-private.py', 'private_source_tls.py'):
        ok('离线引擎脚本 %s 就绪' % script_name, _is_safe_reg_file(os.path.join(P, script_name)))
    tls_ok = False
    tls_why = '未知错误'
    try:
        if P not in sys.path:
            sys.path.insert(0, P)
        from private_source_tls import private_source_context
        private_source_context()
        tls_ok = True
    except Exception as e:
        tls_why = str(e)
    warn(
        '当前 Python/OpenSSL 支持 TLS 1.3 + X25519MLKEM768(LoomWard 已优先经固定 Node 栈执行 HTTPS 刷新)',
        tls_ok,
        ('LoomWard 已启用 Node X25519MLKEM768 刷新；若单独直跑 Python 脚本需高版本 OpenSSL: ' + tls_why)
        if os.environ.get('LOOMWARD_ANTILEAK_NODE_REFRESH') == '1'
        else tls_why,
    )

    cache = os.environ.get('LOOMWARD_ANTILEAK_CACHE') or pol.get('private_cache') or ''
    if cache and _is_safe_reg_file(cache, MAX_CACHE_BYTES):
        try:
            d = _read_json_nofollow(cache, MAX_CACHE_BYTES)
            ok('私有仓缓存存在且可读', True)
            status_ok = d.get('status') != 'error'
            ok('私有仓缓存状态正常', status_ok, '缓存标记为 error（fail-closed）')
            exp = d.get('expires_at')
            is_fresh = isinstance(exp, (int, float)) and time.time() <= exp
            ok('私有仓缓存新鲜', is_fresh, '缓存已过期或缺少有效期，离线护栏当前处于 fail-closed 阻断态')
            warn('私有仓缓存非空', len(d.get('private') or []) > 0, '当前私有名单条数为 0')

            raw_pats = d.get('patterns') or []
            r4_valid = isinstance(raw_pats, list)
            if r4_valid:
                for pat in raw_pats:
                    try:
                        if str(pat):
                            re.compile(str(pat), re.I)
                    except re.error:
                        r4_valid = False
                        break
            ok('缓存 R4 动态业务标识正则合法', r4_valid, '缓存 patterns 包含非法正则')

            static_joined = ' '.join(str(x) for x in (pol.get('forbidden_patterns') or []))
            static_cf = static_joined.casefold()
            leak_count = sum(1 for n in (d.get('private') or []) if '/' not in str(n) and str(n) and str(n).casefold() in static_cf)
            ok('策略静态词表未包含私有仓名', leak_count == 0, '检测到 %d 项静态词表重叠（已脱敏）' % leak_count)
            leak_r4_count = sum(1 for x in raw_pats if str(x) and str(x) in static_joined)
            ok('策略静态词表未包含 R4 动态正则', leak_r4_count == 0, '检测到 %d 项正则重叠（已脱敏）' % leak_r4_count)

            warn('缓存含 R4 业务标识 patterns', len(raw_pats) > 0, '为空（未配置私有种子业务标识正则）')
            src = d.get('sources') or []
            warn('缓存来源含平台实时数据(cnb/gh/token)', any(x not in ('seed', 'seed-env') for x in src), '当前仅使用静态种子来源')
        except Exception as e:
            ok('私有仓缓存存在且可读', False, type(e).__name__)
    else:
        ok('私有仓缓存存在且可读', False, '缓存缺失或不可读，离线护栏当前处于 fail-closed 阻断态')

    seed = (os.environ.get('LOOMWARD_ANTILEAK_SEED') or pol.get('private_seed') or '').strip()
    if seed:
        warn('已配置的私有种子文件可读', _is_safe_reg_file(seed, MAX_CACHE_BYTES), '私有种子路径不可读或不存在')

    cnb_file = (pol.get('cnb_token_file') or '').strip()
    cnb_file_ok = bool(cnb_file) and _is_safe_reg_file(cnb_file, 16 * 1024)
    if cnb_file:
        warn('已配置的 CNB 令牌文件可读', cnb_file_ok, 'CNB 令牌文件不可读或不存在')
    has_cnb = bool(os.environ.get('CNB_TOKEN', '').strip()) or cnb_file_ok
    warn('CNB 令牌来源可用(可选)', has_cnb, '未检测到 CNB 令牌，刷新将仅依赖种子或 GitHub 来源')

    warn('ssh-keygen 可用(R6 签名指纹校验需要)', bool(shutil.which('ssh-keygen')), '未在 PATH 中检测到 ssh-keygen')


def run_legacy_mode():
    pol = {}
    try:
        _pol_path = os.environ.get('LOOMWARD_ANTILEAK_POLICY') or os.environ.get('GUARD_POLICY') or os.path.join(P, 'policy.json')
        pol = _read_json_nofollow(_pol_path, MAX_POLICY_BYTES)
        rx_ok, rx_why = _validate_policy_regexes(pol)
        ok('policy.json 可读', rx_ok, rx_why or ('规则数=%d' % len(pol.get('forbidden_patterns', []))))
    except Exception as e:
        ok('policy.json 可读', False, type(e).__name__)

    # 1) Claude hooks(本机 CLI 部署)
    SET = os.path.expanduser('~/.claude/settings.json')
    try:
        with open(SET, encoding='utf-8') as _sf:
            s = json.load(_sf)
        cmds = ' '.join(h.get('command', '') for grp in s.get('hooks', {}).get('PreToolUse', []) for h in grp.get('hooks', []))
        for n in ('forbid-content.sh', 'forbid-commit.sh', 'forbid-push.sh', 'forbid-read-secret.sh'):
            ok('Claude PreToolUse hook %s' % n, n in cmds)
        warn('Claude PreToolUse hook forbid-tamper.sh(可选)', 'forbid-tamper.sh' in cmds)
        ok('SessionStart 刷新钩子', 'refresh-private.py' in ' '.join(h.get('command', '') for grp in s.get('hooks', {}).get('SessionStart', []) for h in grp.get('hooks', [])))
        ok('attribution.sessionUrl 关闭', s.get('attribution', {}).get('sessionUrl') is False)
        forbid_content_path = os.path.join(H, 'forbid-content.sh')
        if os.path.isfile(forbid_content_path):
            with open(forbid_content_path, encoding='utf-8') as _fcf:
                ok('未输出 permissionDecision=allow(旧版会跳过全部权限确认)', 'permissionDecision":"allow' not in _fcf.read())
        else:
            ok('未输出 permissionDecision=allow(旧版会跳过全部权限确认)', False, '缺少 forbid-content.sh')
        if os.environ.get('CLAUDE_CODE_REMOTE') == 'true':
            print('[WARN] 当前是 Anthropic 云端 云会话: 官方文档称云端不读 ~/.claude/settings.json，以上 Claude hooks 可能根本没生效，请用仓库 .claude/settings.json')
            warns.append('cloud')
    except Exception as e:
        ok('~/.claude/settings.json 可读', False, type(e).__name__)

    # 2) Git hooks
    hp = sh('git', 'config', '--global', '--get', 'core.hooksPath')
    ok('git core.hooksPath(global)', hp == G, '全局 core.hooksPath 未指向 hooks/git')
    local_hp = sh('git', 'config', '--local', '--get', 'core.hooksPath') if sh('git', 'rev-parse', '--is-inside-work-tree') == 'true' else ''
    ok('当前仓库未用 core.hooksPath 覆盖全局', not local_hp or local_hp == G, '本仓库 core.hooksPath 会绕开全局钩子')
    for hk in ('pre-commit', 'pre-merge-commit', 'commit-msg', 'pre-push'):
        ok('git hook %s 可执行' % hk, exe(os.path.join(G, hk)))
    ok('policy/check.py 可执行', exe(os.path.join(P, 'check.py')))
    ok('hooks/resolve-private.py 可执行', exe(os.path.join(H, 'resolve-private.py')))

    def _code(path):
        with open(path, encoding='utf-8', errors='replace') as _f:
            return '\n'.join(l for l in _f.read().splitlines() if not l.lstrip().startswith('#'))

    if os.path.isdir(G) and all(os.path.isfile(os.path.join(G, hk)) for hk in ('pre-commit', 'commit-msg', 'pre-push')):
        ok('git 钩子带 --net(懒刷新/即时查询只在 git 层)', all('--net' in _code(os.path.join(G, hk)) for hk in ('pre-commit', 'commit-msg', 'pre-push')))
    else:
        ok('git 钩子带 --net(懒刷新/即时查询只在 git 层)', False, 'hooks/git 目录或钩子文件不存在')
    if os.path.isdir(H):
        ok('Claude hooks 不带 --net(不在 hook 内联网)', not any('--net' in _code(os.path.join(H, f)) for f in os.listdir(H) if f.endswith('.sh')))
    else:
        ok('Claude hooks 不带 --net(不在 hook 内联网)', False, 'hooks 目录不存在')

    # 3) R1 动态名单
    cache = os.environ.get('LOOMWARD_ANTILEAK_CACHE') or pol.get('private_cache') or os.path.join(H, 'private-repos.json')
    if _is_safe_reg_file(cache, MAX_CACHE_BYTES):
        try:
            d = _read_json_nofollow(cache, MAX_CACHE_BYTES)
            exp = d.get('expires_at', 0)
            ok('私有仓缓存存在', True)
            ok('缓存新鲜', isinstance(exp, (int, float)) and time.time() <= exp, '缓存已过期')
            ok('缓存非空', len(d.get('private', [])) > 0)
            pats = ' '.join(pol.get('forbidden_patterns', [])).casefold()
            leak = [n for n in d.get('private', []) if '/' not in str(n) and str(n).casefold() in pats]
            ok('policy.json(随包分发)不含缓存里的私有仓名', not leak, '检测到 %d 项静态词表重叠（已脱敏）' % len(leak))
            leak2 = [x for x in d.get('patterns', []) if str(x) in ' '.join(pol.get('forbidden_patterns', []))]
            ok('policy.json 不含缓存里的 R4 业务标识正则', not leak2, '检测到 %d 项正则重叠（已脱敏）' % len(leak2))
            warn('缓存含 R4 业务标识 patterns(来自种子)', len(d.get('patterns', [])) > 0, '为空 = R4 未生效')
            src = d.get('sources', [])
            warn('缓存来源含平台实时数据(cnb/gh/token)', any(x not in ('seed', 'seed-env') for x in src), '当前来源=%s' % '+'.join(src))
        except Exception as e:
            ok('私有仓缓存解析', False, type(e).__name__)
    else:
        ok('私有仓缓存存在', False, '缺失，请运行 refresh-private.py')

    seed = (pol.get('private_seed') or '').strip()
    if seed:
        warn('私有种子存在(本机)', _is_safe_reg_file(seed, MAX_CACHE_BYTES), '私有种子不存在')
    cnb_file = (pol.get('cnb_token_file') or '').strip()
    has_cnb = bool(os.environ.get('CNB_TOKEN', '').strip()) or bool(cnb_file and _is_safe_reg_file(cnb_file, 16 * 1024))
    warn('配置了 CNB 令牌', has_cnb, '没有 CNB 令牌')
    ntok = len([k for k in os.environ if k.startswith('GH_TOKEN_')])
    if ntok == 0:
        print('[INFO] 环境里没有 GH_TOKEN_n：GitHub 是可选来源，只在仍有私有仓托管在 GitHub 时才需要配置')

    # 4) 签名
    gs = sh('git', 'config', '--get', 'commit.gpgsign')
    ff = sh('git', 'config', '--get', 'gpg.format')
    ok('SSH 签名配置(commit.gpgsign=true,gpg.format=ssh)', gs == 'true' and ff == 'ssh', 'gpgsign=%s format=%s' % (gs, ff))
    hp2 = sh('git', 'config', '--get', 'gpg.ssh.allowedSignersFile')
    if not hp2:
        print('[INFO] 未配置 gpg.ssh.allowedSignersFile：不影响护栏(rev4 用 ssh-keygen check-novalidate 直接验签)，只是 git log --show-signature 会显示 N')
    warn('ssh-keygen 可用(pre-commit 指纹比对需要)', bool(shutil.which('ssh-keygen')))


def main(argv=None):
    mode = _detect_mode(sys.argv[1:] if argv is None else argv)
    if mode == 'loomward':
        run_loomward_mode()
    else:
        run_legacy_mode()
    print('Overall: ' + ('PASS' if not fails else 'DEGRADED') + (' (warnings: %d)' % len(warns) if warns else ''))
    sys.exit(0 if not fails else 1)


if __name__ == '__main__':
    main()
