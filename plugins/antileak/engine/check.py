#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# This file is part of Claude Code Antileak Hooks and is licensed under GNU AGPLv3 with Additional Terms (see LICENSE and LICENSE-ADDITIONAL_TERMS-zh-CN.md; ref: LICENSE-ADDITIONAL_TERMS-en.md).
# check.py — 单一 policy engine。Claude hooks 与 Git hooks 都只调用它。
#   check.py content [file] [--net]        (无 file 读 stdin)
#   check.py commit  [msgfile] [--net]
#   check.py push    [remote-name] [--net] (refs 从 stdin)
# 输出: pass | violation | error (+ 命中明细到 stderr)。三态，绝不在异常时静默放行。
# --net: 允许走网络(缓存过期时懒刷新；对缓存里没有的 xxx-xxx 裸名调用 resolve-private.py)。
#        git 钩子 / scan-repo 传 --net；Claude hooks **不传**——hook 被 Claude Code 超时掐掉 = 放行，
#        所以 Claude hook 路径永不走网络：缓存过期直接 ERROR 并让 Agent 手动跑 refresh。
#
# rev4 变更:
#   * R1 私有仓名只来自 private-repos.json(动态缓存)，policy.json 里不再有私有仓名；
#     content / commit / push 三个模式统一做 R1，缓存不可用一律 ERROR(fail closed)。
#   * 命中回显脱敏: 凭据形态的命中只回显前 8 字符，守卫自己不再把 token 打进会话。
#   * R6 指纹比较统一去掉 "SHA256:" 前缀(git %GK 带前缀，旧版永远比不中)。
#   * push 模式接收 remote 名，只审 "远端还没有的提交"(--not --remotes=<remote>)，
#     新分支/远端 SHA 本地不可见 时不再全历史重审。
#   * R4 业务标识正则也不在 policy.json 里了：来自缓存的 patterns(本机种子提供)。
#   * R5 = 禁止推送到任何 Agent 分支(claude/ codex/ chatgpt/ … 见 policy.agent_branch_prefixes，大小写不敏感)。
#     不做 main 保护/强推保护——那是托管平台的活(CNB 的保护分支与推送管控、GitHub 的 ruleset)。
#   * R6 签名验证不再依赖 gpg.ssh.allowedSignersFile：直接取提交对象里的 gpgsig，用
#     `ssh-keygen -Y check-novalidate` 做密码学验签并取出签名密钥指纹(git 的 %G?/%GK 没有 allowedSigners 时全是空)。
#   * push 模式也扫新提交的**内容**(新增行)：cherry-pick/rebase/am/合并/--no-verify 进来的内容在这里兜底。
#   * R1 补充(--net)：缓存里没有的 xxx-xxx 裸名交给 resolve-private.py 单名查询；未知名过多时改为整体 refresh 一次再比。
# rev4.2 变更:
#   * push 模式的"重签豁免"：待推提交的 patch-id(--stable)若等于远端已有某提交的 patch-id，
#     说明内容改动逐字节等于远端本来就有的，只是换了签名/committer/父提交——不再重扫其新增行；
#     消息、签名、作者/提交者邮箱照查。远端"已有"以 --net 下 ls-remote 的真实顶点为准(本地 refs/remotes 可被伪造)，
#     无网络退回本地跟踪 ref。算不出 patch-id 就退化为全扫，绝不因此放行。policy.resign_exempt=false 可整体关闭。
import sys, os, stat, json, re, subprocess, time, tempfile, unicodedata
# 中文 Windows / GBK 区域设置下 Python 默认按本地编码读写标准流：统一走 UTF-8，
# 否则读到的中文会乱码或抛错（抛错多半落进 fail-open 分支），输出 ✘ 等字符也会崩。
for _s in (sys.stdin, sys.stdout, sys.stderr):
    if hasattr(_s, 'reconfigure'):
        _s.reconfigure(encoding='utf-8', errors='replace')

_ENGINE_DIR = os.path.dirname(os.path.abspath(__file__))
POLICY_PATH = (
    os.environ.get('LOOMWARD_ANTILEAK_POLICY')
    or os.environ.get('GUARD_POLICY')
    or ('/root/.claude/policy/policy.json' if os.path.exists('/root/.claude/policy/policy.json') else os.path.join(_ENGINE_DIR, 'policy.json'))
)
def norm_fp(s):
    s = (s or '').strip()
    return s.split(':', 1)[1] if s.upper().startswith('SHA256:') else s


_pfd = None
try:
    _pflags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    _pfd = os.open(POLICY_PATH, _pflags)
    _pst = os.fstat(_pfd)
    if not stat.S_ISREG(_pst.st_mode) or _pst.st_size > 1024 * 1024:
        os.close(_pfd)
        _pfd = None
        raise ValueError('invalid policy file')
    with os.fdopen(_pfd, 'r', encoding='utf-8') as _pf:
        _pfd = None
        POLICY = json.load(_pf)
    if not isinstance(POLICY, dict):
        raise ValueError('policy must be a JSON object')
    _raw_forbidden = POLICY.get('forbidden_patterns')
    if _raw_forbidden is None:
        _raw_forbidden = []
    if not isinstance(_raw_forbidden, list) or not all(isinstance(p, str) for p in _raw_forbidden):
        raise ValueError('invalid forbidden_patterns')
    FORBIDDEN = [re.compile(p, re.I) for p in _raw_forbidden if p]
    _raw_secrets = POLICY.get('secret_regexes')
    if _raw_secrets is None:
        _raw_secrets = []
    if not isinstance(_raw_secrets, list) or not all(isinstance(p, str) for p in _raw_secrets):
        raise ValueError('invalid secret_regexes')
    SECRETS = [re.compile(p) for p in _raw_secrets if p]
    FINGER = norm_fp(POLICY.get('agent_signing_fingerprint', ''))
    BRANCH_PREFIXES = [p.casefold() for p in (POLICY.get('agent_branch_prefixes') or [])]
    SIGN_HELP = POLICY.get('signing_instructions', '请先确认本地、CI 和托管平台能使用 ssh-mldsa44-ed25519 提交签名，再生成独立的带口令密钥并向维护者登记公钥。')
    PROVIDER_EMAILS = [e.casefold() for e in (POLICY.get('agent_provider_emails') or [])]
    CACHE = os.environ.get('LOOMWARD_ANTILEAK_CACHE') or POLICY.get('private_cache', '')
    REFRESH = (
        os.environ.get('LOOMWARD_ANTILEAK_REFRESH')
        or (os.path.join(_ENGINE_DIR, 'refresh-private.py') if os.environ.get('LOOMWARD_ANTILEAK_POLICY') else POLICY.get('refresh_script', os.path.join(_ENGINE_DIR, 'refresh-private.py')))
    )
    RESOLVE = (
        os.environ.get('LOOMWARD_ANTILEAK_RESOLVE')
        or (os.path.join(_ENGINE_DIR, 'resolve-private.py') if os.environ.get('LOOMWARD_ANTILEAK_POLICY') else POLICY.get('resolve_script', os.path.join(os.path.dirname(REFRESH), 'resolve-private.py')))
    )
    RESOLVE_BUDGET = int(POLICY.get('resolve_budget', 30))
    RESOLVE_IGNORE = {str(x).casefold() for x in (POLICY.get('resolve_ignore') or [])} | {
        'co-authored-by', 'signed-off-by', 'reviewed-by', 'acked-by', 'tested-by', 'reported-by', 'suggested-by', 'helped-by',
        'pre-commit', 'pre-push', 'commit-msg', 'pre-merge-commit', 'post-commit', 'utf-8', 'x86-64', 'read-only', 'no-verify'}
except Exception:
    if _pfd is not None:
        try:
            os.close(_pfd)
        except Exception:
            pass
    print('error')
    print('  ✘ 无法读取策略文件(fail-closed)', file=sys.stderr)
    sys.exit(1)
NET = False                                               # 由 main 按 --net 设置
ZERO = '0' * 40
# xxx-xxx 裸名候选: 由 - 连接的 ≥2 段，段内字母数字(可含 .)，前后不是路径/单词字符(排除 --flag、a/b-c 路径段)
RX_SLUG = re.compile(r'(?<![A-Za-z0-9_./\\-])([A-Za-z0-9.]+(?:-[A-Za-z0-9.]+)+)(?![A-Za-z0-9_/:-])')   # 后跟 ':' 的是 trailer 键/HTTP 头，不是仓名

PASS, VIOLATION, ERROR = 'pass', 'violation', 'error'
CRED_PREFIX = re.compile(r'(?i)^(ghp|gho|ghs|ghu|ghr)_|^github_pat_')


def read_stdin():
    return sys.stdin.buffer.read().decode('utf-8', 'replace')


def mask(s):
    """命中若是凭据形态，只回显前缀——deny 理由会进入 Agent 会话/transcript。"""
    if CRED_PREFIX.search(s) or any(r.search(s) for r in SECRETS):
        return s[:8] + '…(凭据已脱敏,%d字符)' % len(s)
    return s


RX_B64CHAR = re.compile(r'[A-Za-z0-9+/]')


def in_b64_run(text, a, b, minlen=48):
    """命中 [a,b) 是否整个落在一段 ≥minlen、纯 base64 字符组成、大小写与数字混杂的高熵编码串里
    (JSON 里内嵌的图片/音频等编码数据)。仅当命中子串自身全由 base64 字符构成，且不含 URL/域名/英文路径/CamelCase 标识符特征时才豁免；
    只用于 R2 型号/会话规则；R7 凭据规则不走这里(凭据本身就是这种形态)。"""
    matched = text[a:b]
    if not matched or len(matched) > 24 or not re.fullmatch(r'[A-Za-z0-9+/]+', matched):
        return False
    i, j = a, b
    while i > 0 and RX_B64CHAR.match(text[i - 1]):
        i -= 1
    while j < len(text) and RX_B64CHAR.match(text[j]):
        j += 1
    run = text[i:j]
    if len(run) < minlen:
        return False
    if '//' in run or text[max(0, i - 3):i].endswith('://'):
        return False
    if (i > 0 and text[i - 1] == '.') or (j < len(text) and text[j] == '.'):
        return False
    if '/' in run and any(re.fullmatch(r'[a-z]{3,}|[A-Z][a-z]{2,}', seg) for seg in run.split('/') if seg):
        return False
    digit_cnt = len(re.findall(r'[0-9]', run))
    upper_cnt = len(re.findall(r'[A-Z]', run))
    has_b64_sym = '+' in run or '/' in run
    if digit_cnt < (3 if has_b64_sym else 4) or upper_cnt < 4 or not re.search(r'[a-z]', run):
        return False
    non_lower = sum(1 for ch in run if not ('a' <= ch <= 'z'))
    return (non_lower / len(run)) >= 0.40


ZERO_WIDTH_RE = re.compile(r'[\u200b\u200c\u200d\ufeff\u00ad]')


def normalize_scan_text(text):
    return ZERO_WIDTH_RE.sub('', unicodedata.normalize('NFKC', text))


def scan_variants(text):
    norm = normalize_scan_text(text)
    return (text,) if norm == text else (text, norm)


def scan(text):
    """R2/R4/R7: 静态正则(不含私有仓名)。原文与 NFKC+零宽字符剥离规范化文本均扫描。"""
    hits = set()
    for variant in scan_variants(text):
        for r in FORBIDDEN:
            for m in r.finditer(variant):
                if in_b64_run(variant, m.start(), m.end()):
                    continue
                hits.add('[R2] ' + mask(m.group(0)))
        for r in SECRETS:
            for m in r.finditer(variant):
                hits.add('[R7] SECRET:' + mask(m.group(0)))
    return sorted(hits)


# ---------- private repo cache (canonical) ----------
def ck(v):
    v = v.strip()
    if '/' in v:
        o, _, r = v.partition('/')
        return o.strip().casefold() + '/' + r.strip().casefold()
    return v.casefold()


def load_cache():
    fd = None
    try:
        flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
        fd = os.open(CACHE, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 4 * 1024 * 1024:
            os.close(fd)
            fd = None
            return None
        with os.fdopen(fd, 'r', encoding='utf-8') as f:
            fd = None
            d = json.load(f)
        if isinstance(d, dict):
            return d
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except Exception:
                pass
    return None


def cache_status(d):
    if not isinstance(d, dict):
        return 'error'
    if d.get('status') == 'error':
        return 'error'
    exp = d.get('expires_at'); gen = d.get('generated_at')
    if isinstance(exp, (int, float)) and time.time() <= exp:
        return 'fresh'
    if isinstance(gen, (int, float)):
        return 'stale'
    return 'unknown'


def refresh_inplace():
    """懒刷新一次(只在 --net 下调用)；成功返回新 dict，失败返回 None。git 钩子没有超时问题。"""
    try:
        subprocess.run([sys.executable, REFRESH], capture_output=True, timeout=60)
        return load_cache()
    except Exception:
        return None


def cache_private(d):
    priv = set()
    if isinstance(d, dict):
        for n in d.get('private', []):
            n = str(n)
            priv.add(n.casefold()); priv.add(ck(n))
    return priv


def cache_patterns(d):
    """R4: 业务标识正则(来自本机种子 -> 缓存)。坏正则按 ERROR 处理，不静默跳过。"""
    raw = d.get('patterns', []) if isinstance(d, dict) else []
    if not isinstance(raw, list):
        raise re.error('patterns must be a list')
    return [re.compile(str(x), re.I) for x in raw if str(x)]


def private_check(text):
    """R1: 私有仓名(owner/repo 与 裸名 两种形态)。缓存缺失/损坏/过期且刷新失败 => ERROR。"""
    d = load_cache(); st = cache_status(d)
    if st != 'fresh' and NET:                             # 缺失/损坏/过期: 只有 --net 才就地刷新
        d = refresh_inplace() or d
        st = cache_status(d)
    if st != 'fresh':
        if not NET:
            return ERROR, ['私有仓缓存%s，本层不联网刷新。请先运行: python3 %s  然后重试' % ('缺失/损坏' if st == 'error' else '已过期', REFRESH)]
        if st == 'error':
            return ERROR, ['私有仓缓存缺失/损坏且刷新失败——请检查 私有种子/CNB 令牌/GH_TOKEN_n/网络 后运行 refresh-private.py']
        return ERROR, ['私有仓缓存刷新失败(%s)，为防泄露按拦截处理——请修复网络/token 后重试' % st]
    try:
        rxs = cache_patterns(d)
    except re.error as e:
        return ERROR, ['缓存 patterns 含非法正则(%s)，请修本机种子' % e]
    variants = scan_variants(text)
    if rxs:
        hits = sorted({m.group(0) for variant in variants for rx in rxs for m in rx.finditer(variant)})
        if hits:
            return VIOLATION, ['[R4] 业务标识: ' + ' '.join(hits[:5])]
    priv = cache_private(d)
    priv_rxs = [(p, re.compile(r'(?<![a-z0-9])' + re.escape(p) + r'(?![a-z0-9])')) for p in priv if p]
    for variant in variants:
        low = variant.casefold()
        for m in re.finditer(r'[\w.-]+/[\w.-]+', variant):
            if ck(m.group(0)) in priv:
                return VIOLATION, ['[R1] 私有仓名: ' + m.group(0)]
        for p, rx in priv_rxs:
            if rx.search(low):
                return VIOLATION, ['[R1] 私有仓名: ' + p]
    if NET:
        return resolve_unknown(text, d, priv)
    return PASS, []


def slug_candidates(text, priv, owners=()):
    out = set()
    owners_cf = {o.casefold() for o in owners}
    for m in re.finditer(r'(?<![A-Za-z0-9._-])([A-Za-z0-9._-]+)/(?=([A-Za-z0-9._-]+))', text):     # 正向前瞻捕获 URL/多级路径中的末尾 owner/repo
        owner_part = m.group(1)
        repo_part = m.group(2)
        if repo_part.casefold().endswith('.git') and len(repo_part) > 4:
            repo_part = repo_part[:-4]
        if owner_part in ('.', '..') or repo_part in ('', '.', '..'):
            continue
        cand = f'{owner_part}/{repo_part}'
        if owner_part.casefold() in owners_cf and ck(cand) not in priv and 1 <= len(repo_part) <= 100:
            out.add(cand)
    for m in RX_SLUG.finditer(text):
        t = m.group(1)
        if t.casefold().endswith('.git') and len(t) > 4:
            t = t[:-4]
        if not (6 <= len(t) <= 100) or t.casefold() in priv or t.casefold() in RESOLVE_IGNORE:
            continue
        if not any(re.search(r'[A-Za-z]{2}', part) for part in t.split('-')):
            continue                                      # 2026-09-04 / 1-2-3 之类
        out.add(t)
    return out


def resolve_unknown(text, d, priv):
    """缓存里没有的 xxx-xxx 裸名 -> resolve-private.py 单名查询(负缓存 24h)。
    候选超过 resolve_budget 时不逐个查，改为整体 refresh 一次(O(owners) 个请求)再按新名单比。"""
    owners = []
    if isinstance(d, dict):
        owners.extend(str(o) for o in (d.get('owners') or []) if o)
        for gp in (d.get('cnb_groups') or []):
            for seg in str(gp).split('/'):
                if seg:
                    owners.append(seg)
    cands = sorted(set().union(*(slug_candidates(v, priv, owners) for v in scan_variants(text))))
    if not cands:
        return PASS, []
    if len(cands) > RESOLVE_BUDGET:
        d2 = refresh_inplace()
        if cache_status(d2) != 'fresh':
            return ERROR, ['未知裸名 %d 个超出单查预算且整体刷新失败——请修复 CNB 令牌/GH_TOKEN_n/网络 后重试' % len(cands)]
        priv2 = cache_private(d2)
        low_variants = [v.casefold() for v in scan_variants(text)]
        hits = [p for p in priv2 - priv if p and any(p in lv for lv in low_variants)]
        return (VIOLATION, ['[R1] 私有仓名(刷新后新增): ' + hits[0]]) if hits else (PASS, [])
    try:
        r = subprocess.run([sys.executable, RESOLVE, *cands], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=120)
        res = json.loads(r.stdout.strip() or '{}')
    except Exception as e:
        return ERROR, ['resolve-private 调用失败(%s)' % type(e).__name__]
    priv_hits = [n for n, v in res.items() if isinstance(v, dict) and v.get('status') == 'private']
    if priv_hits:
        return VIOLATION, ['[R1] 私有仓名(即时查询): ' + ' '.join(priv_hits[:5])]
    errs = [n for n in cands if not isinstance(res.get(n), dict) or res[n].get('status') == 'error']
    if errs:
        return ERROR, ['无法确认 %d 个裸名是否私有仓(CNB 令牌/GH_TOKEN_n/gh/网络 均不可用): %s' % (len(errs), ' '.join(errs[:5]))]
    return PASS, []


def full_check(text):
    """静态规则 + R1 动态规则。三模式共用。"""
    hits = scan(text)
    if hits:
        return VIOLATION, hits
    return private_check(text)


# ---------- git helpers ----------
def git(args, cwd=None, timeout=60):
    """返回 (ok, stdout)。任何异常都算失败，交给调用方保守处理。"""
    try:
        r = subprocess.run(['git', *args], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout, cwd=cwd)
        return r.returncode == 0, r.stdout
    except Exception:
        return False, ''


def commit_signature(sha, cwd=None):
    """读提交对象，剥出 gpgsig 头 => (kind, fp)。kind: none|ssh|pgp|bad|error。ssh 时 fp='SHA256:…'。
    等价于 git 内部 parse_signed_commit + ssh-keygen -Y check-novalidate，但不需要 allowedSignersFile。"""
    try:
        r = subprocess.run(['git', 'cat-file', 'commit', sha], capture_output=True, timeout=30, cwd=cwd)
    except Exception:
        return 'error', ''
    if r.returncode != 0:
        return 'error', ''
    head, _, msg = r.stdout.partition(b'\n\n')
    sig, payload, in_sig = [], [], False
    for line in head.split(b'\n'):
        if line.startswith(b'gpgsig ') or line.startswith(b'gpgsig-sha256 '):
            in_sig = True; sig.append(line.split(b' ', 1)[1]); continue
        if in_sig and line.startswith(b' '):
            sig.append(line[1:]); continue
        in_sig = False; payload.append(line)
    if not sig:
        return 'none', ''
    sigblob = b'\n'.join(sig) + b'\n'
    if sigblob.startswith(b'-----BEGIN PGP'):
        return 'pgp', ''
    if not sigblob.startswith(b'-----BEGIN SSH SIGNATURE-----'):
        return 'bad', ''
    data = b'\n'.join(payload) + b'\n\n' + msg
    try:
        with tempfile.NamedTemporaryFile('wb', suffix='.sig', delete=False) as f:
            f.write(sigblob); sigpath = f.name
        v = subprocess.run(['ssh-keygen', '-Y', 'check-novalidate', '-n', 'git', '-s', sigpath],
                           input=data, capture_output=True, timeout=30)
    except Exception:
        return 'error', ''
    finally:
        try: os.unlink(sigpath)
        except Exception: pass
    if v.returncode != 0:
        return 'bad', ''
    m = re.search(rb'key (SHA256:[A-Za-z0-9+/=]+)', v.stdout + v.stderr)
    return 'ssh', (m.group(1).decode() if m else '')


def is_provider(email):
    e = (email or '').casefold()
    return any(p in e for p in PROVIDER_EMAILS)


# ---------- modes ----------
def cmd_content(text):
    return full_check(text)


def cmd_commit(msgfile=None, cwd=None):
    if msgfile and os.path.isfile(msgfile):
        with open(msgfile, encoding='utf-8', errors='replace') as _mf:
            msg = _mf.read()
    else:
        msg = read_stdin()
    # 仅剥离 Git 自动生成的剪刀线（--- >8 ---）及其后内容，或交互式 COMMIT_EDITMSG 末尾模板注释块；
    # 绝不无条件剥离普通 '#' 行（git commit -m / -F 默认保留 '#' 行并直接写入提交对象）。
    ok, cc = git(['config', '--get', 'core.commentChar'], cwd)
    cc = cc.strip() if ok else ''
    if len(cc) != 1:
        cc = '#'
    raw_lines = msg.splitlines()
    scissors_marker = cc + ' ------------------------ >8 ------------------------'
    for idx, line in enumerate(raw_lines):
        if line == scissors_marker:
            raw_lines = raw_lines[:idx]
            break
    for idx, line in enumerate(raw_lines):
        if line.startswith(cc + ' Please enter the commit message for your changes.') and all(l.startswith(cc) for l in raw_lines[idx:]):
            raw_lines = raw_lines[:idx]
            break
    body = '\n'.join(raw_lines)
    res, note = full_check(body)
    if res != PASS:
        return res, note
    ok, out = git(['var', 'GIT_AUTHOR_IDENT'], cwd, 10)
    if not ok:
        return ERROR, ['无法读取 git 作者身份']
    m = re.search(r'<([^>]*)>', out); email = m.group(1) if m else ''
    if is_provider(email):
        return VIOLATION, ['作者是 Agent 提供商 noreply: ' + email]
    if not re.search(r'(?im)^\s*Co-authored-by:', body):
        ok, cnt = git(['rev-list', '--count', 'HEAD'], cwd, 10)
        if ok and int(cnt.strip() or '0') > 0:
            return VIOLATION, ['缺少 Co-authored-by: <Agent>']
    return PASS, []


def new_commits(lsha, rsha, remote, cwd, tips=()):
    """要审的提交 = 本地要推的 tip 减去远端已有的。rev4.2：优先按远端真实顶点(ls-remote)排除；
    其次远端跟踪分支(覆盖新分支/远端 SHA 本地不可见)。"""
    if tips:
        ok, out = git(['rev-list', lsha, '--not', *tips], cwd, 300)
        if ok:
            return out.splitlines()
    if remote:
        ok, out = git(['rev-list', lsha, '--not', '--remotes=' + remote], cwd, 300)
        if ok:
            return out.splitlines()
    if rsha != ZERO:
        ok, out = git(['rev-list', lsha, '--not', rsha], cwd, 300)
        if ok:
            return out.splitlines()
    ok, out = git(['rev-list', lsha], cwd, 300)          # 兜底: 全量(保守)
    return out.splitlines() if ok else None


def remote_tips(remote, cwd):
    """远端真实的 ref 顶点。--net 时问远端本身(ls-remote)，本地 refs/remotes/* 是可以被随手 update-ref 伪造的；
    无网络时退回本地跟踪 ref。只保留本地已有的对象(算 patch-id 要读得到)。"""
    shas = []
    if NET:
        ok, out = git(['ls-remote', '--heads', '--tags', remote], cwd, 120)
        if ok:
            shas = [l.split()[0] for l in out.splitlines() if l.strip() and not l.endswith('^{}')]
    if not shas:
        ok, out = git(['for-each-ref', '--format=%(objectname)', 'refs/remotes/' + remote], cwd, 30)
        shas = out.split() if ok else []
    have = []
    for s in shas:
        ok, _ = git(['cat-file', '-e', s + '^{commit}'], cwd, 10)
        if ok:
            have.append(s)
    return have


def commit_index(revs_args, cwd):
    """{sha: (tree, parents, author_time)}。只读提交头，不碰 blob——远端历史就算缺 blob(部分克隆/不完整镜像)也能算。"""
    ok, out = git(['log', '--format=%H %T %at %P', *revs_args], cwd, 300)
    if not ok:
        return None
    idx = {}
    for l in out.splitlines():
        p = l.split()
        if len(p) >= 3:
            idx[p[0]] = (p[1], tuple(p[3:]), p[2])
    return idx


def patch_id(sha, cwd, cache):
    """单个提交的 patch-id(--stable：与行号/hunk 顺序无关；默认忽略空白——空白加不出泄露内容)。
    合并提交按 -m 对每个父分别比。算不出(缺 blob 等) => None，只影响这一个提交。"""
    if sha in cache:
        return cache[sha]
    pid = None
    try:
        d = subprocess.run(['git', 'diff-tree', '--root', '-r', '-m', '-p', '--no-color', sha], cwd=cwd, capture_output=True, timeout=300)
        if d.returncode == 0 and d.stdout.strip():
            r = subprocess.run(['git', 'patch-id', '--stable'], cwd=cwd, input=d.stdout, capture_output=True, timeout=300)
            if r.returncode == 0 and r.stdout.split():
                pid = r.stdout.split()[0].decode('ascii', 'replace')
    except Exception:
        pid = None
    cache[sha] = pid
    return pid


def known_content(tips, lsha, cwd):
    """重签豁免(rev4.2)：待推提交若与远端已有某个提交"内容改动完全相同"，说明只是换了签名/committer/父提交
    (整仓重签、rebase、原样 cherry-pick)——这种提交不再重扫新增行(消息、签名、作者/提交者邮箱照查)。
    判定二选一，任一成立即豁免：
      a) 树签名相同：(tree, 各父提交的 tree) 逐一相等 => diff 必然相同，且完全不用读 blob；
      b) patch-id 相同：只对作者时间相同的远端候选逐个算(diff-tree)，单个算不出就不豁免该提交。
    返回豁免的待推提交集合；任何环节失败都只是"不豁免"，绝不因此放行。"""
    if not tips or not POLICY.get('resign_exempt', True):
        return set()
    remote = commit_index([*tips], cwd)
    mine = commit_index([lsha, '--not', *tips], cwd)
    if not remote or not mine:
        return set()
    tree_of = {s: v[0] for s, v in remote.items()}
    tree_of.update({s: v[0] for s, v in mine.items()})

    def sig(tree, parents):
        pts = tuple(tree_of.get(p) for p in parents)
        return None if None in pts else (tree, pts)
    rsigs, by_time = set(), {}
    for s, (tree, parents, at) in remote.items():
        g = sig(tree, parents)
        if g:
            rsigs.add(g)
        by_time.setdefault(at, []).append(s)
    cache, exempt = {}, set()
    for s, (tree, parents, at) in mine.items():
        g = sig(tree, parents)
        if g and g in rsigs:
            exempt.add(s); continue
        cands = by_time.get(at, [])
        if not cands:
            continue
        mp = patch_id(s, cwd, cache)
        if mp and any(patch_id(c, cwd, cache) == mp for c in cands):
            exempt.add(s)
    return exempt


def cmd_push(remote=None, cwd=None):
    data = read_stdin()
    for line in data.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        lref, lsha, rref, rsha = parts[:4]
        for pre in BRANCH_PREFIXES:
            if rref.casefold().startswith('refs/heads/' + pre):
                return VIOLATION, ['R5: 禁止推送到 Agent 分支 %s。请用中性分支名(或按约定直推 main)。' % rref]
        if lsha == ZERO:
            continue                                      # 删除远端分支
        tips = remote_tips(remote, cwd) if remote else []
        commits = new_commits(lsha, rsha, remote, cwd, tips)
        if commits is None:
            return ERROR, ['无法枚举待推送提交(git rev-list 失败)']
        exempt = known_content(tips, lsha, cwd)
        for c in commits:
            c = c.strip()
            if not c:
                continue
            ok, info = git(['show', '-s', '--format=%ae%x00%ce%x00%B', c], cwd, 30)
            if not ok or info.count('\x00') < 2:
                return ERROR, ['无法读取提交 ' + c[:9]]
            ae, ce, body = info.split('\x00', 2)
            kind, fp = commit_signature(c, cwd)
            if kind == 'error':
                return ERROR, ['无法验证提交 %s 的签名(git cat-file / ssh-keygen 不可用)' % c[:9]]
            if kind == 'none':
                return VIOLATION, ['未签名提交 %s。%s' % (c[:9], SIGN_HELP)]
            if kind == 'pgp':
                return VIOLATION, ['提交 %s 用的是 OpenPGP 签名，规则6 要求 SSH 签名。%s' % (c[:9], SIGN_HELP)]
            if kind == 'bad':
                return VIOLATION, ['提交 %s 的 SSH 签名验签失败(损坏/篡改)。' % c[:9]]
            if not fp or norm_fp(fp) == FINGER:
                return VIOLATION, ['提交 %s 使用了 Agent 通用签名密钥(或无法读出密钥指纹)。%s' % (c[:9], SIGN_HELP)]
            res, note = full_check(body)
            if res != PASS:
                return res, ['提交 %s: %s' % (c[:9], ' '.join(note[:4]))]
            if is_provider(ae) or is_provider(ce):
                return VIOLATION, ['提交作者/提交者是 Agent noreply: ' + c[:9]]
            if c in exempt:
                continue                                  # 内容改动与远端已有提交完全相同(纯重签/换父)，不算新内容
            ok, added = added_lines(c, cwd)
            if not ok:
                return ERROR, ['无法读取提交 %s 的内容差异' % c[:9]]
            if added.strip():
                res, note = full_check(added)
                if res != PASS:
                    return res, ['提交 %s 内容: %s' % (c[:9], ' '.join(note[:4]))]
    return PASS, []


def added_lines(sha, cwd):
    """该提交相对其父提交新增的行 + 涉及路径(合并提交对每个父分别比；含根提交 --root)。"""
    ok, out = git(['diff-tree', '--root', '-r', '-m', '--no-color', '--unified=0', '--diff-filter=ACMR', '-p', sha], cwd, 300)
    if not ok:
        return False, ''
    lines = []
    for l in out.splitlines():
        if l.startswith('+++ b/'):
            lines.append(l[6:])
        elif l.startswith('+') and not l.startswith('+++'):
            lines.append(l[1:])
    return True, '\n'.join(lines)


# ---------- main ----------
def main(argv):
    global NET
    args = [a for a in argv if not a.startswith('--')]
    NET = '--net' in argv
    mode = args[0] if args else 'content'
    extra = args[1] if len(args) > 1 else ''
    try:
        if mode == 'content':
            if extra and os.path.isfile(extra):
                with open(extra, encoding='utf-8', errors='replace') as _ef:
                    text = _ef.read()
            else:
                text = read_stdin()
            res, note = cmd_content(text)
        elif mode == 'commit':
            res, note = cmd_commit(extra or None)
        elif mode == 'push':
            res, note = cmd_push(extra or None)
        else:
            res, note = ERROR, ['未知模式 ' + mode]
    except Exception as e:                                # 引擎自身异常也不放行
        res, note = ERROR, ['check.py 内部异常: %s' % type(e).__name__]
    print(res)
    if note:
        sys.stderr.write('\n'.join(note) + '\n')
    sys.exit(0 if res == PASS else 1)


if __name__ == '__main__':
    main(sys.argv[1:])
