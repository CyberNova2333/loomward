#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of Claude Code Antileak Hooks and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
# doctor.py — LoomWard 离线防泄漏引擎自检：输出 [PASS]/[FAIL]/[WARN] 各项 + Overall。
import json, os, re, shutil, stat, sys, subprocess, time

# 中文 Windows / GBK 区域设置下 Python 默认按本地编码读写标准流：统一走 UTF-8，
# 否则读到的中文会乱码或抛错（抛错多半落进 fail-open 分支），输出 ✘ 等字符也会崩。
for _s in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_s, 'reconfigure'):
        _s.reconfigure(encoding='utf-8', errors='replace')

P = os.path.dirname(os.path.abspath(__file__))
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


def _parse_mode(argv):
    explicit = 'loomward'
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
    if explicit != 'loomward':
        raise ValueError('仅支持 --mode loomward')
    return explicit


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

    ok('离线引擎脚本 check.py 就绪', _is_safe_reg_file(os.path.join(P, 'check.py')))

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


def main(argv=None):
    _parse_mode(sys.argv[1:] if argv is None else argv)
    run_loomward_mode()
    print('Overall: ' + ('PASS' if not fails else 'DEGRADED') + (' (warnings: %d)' % len(warns) if warns else ''))
    sys.exit(0 if not fails else 1)


if __name__ == '__main__':
    main()
