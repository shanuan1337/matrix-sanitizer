from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Tuple
from urllib.parse import urlsplit, urlunsplit

from flask import Flask, Response, redirect, render_template_string, request, send_file, url_for

CONFIG_PATH = './config.json'

def load_config() -> dict:
    try:
        with open(CONFIG_PATH, 'r', encoding='utf-8') as f:
            cfg = json.load(f)
    except FileNotFoundError:
        raise RuntimeError('Не найден ./config.json')
    except json.JSONDecodeError as e:
        raise RuntimeError(f'Ошибка JSON в ./config.json: {e}')

    if 'port' not in cfg:
        raise RuntimeError('В ./config.json отсутствует обязательный параметр "port"')
    try:
        port = int(cfg['port'])
    except (TypeError, ValueError):
        raise RuntimeError('"port" в ./config.json должен быть целым числом')
    if not (1 <= port <= 65535):
        raise RuntimeError('"port" в ./config.json должен быть в диапазоне 1..65535')

    domains = cfg.get('default_domains', [])
    if not isinstance(domains, list):
        raise RuntimeError('"default_domains" в ./config.json должен быть массивом строк')

    cleaned = []
    for item in domains:
        d = str(item).strip().lower().lstrip('*.').rstrip('.')
        if d and d not in cleaned:
            cleaned.append(d)

    cfg['port'] = port
    cfg['default_domains'] = cleaned
    return cfg


def configured_domains() -> List[str]:
    return load_config().get('default_domains', [])


app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 512 * 1024 * 1024

JOB_TTL = 30 * 60
JOBS: Dict[str, 'Job'] = {}

IPV4_RE = re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])')
HOST_RE = re.compile(r'(?<![A-Za-z0-9_-])(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,63}(?![A-Za-z0-9_-])', re.I)
URL_RE = re.compile(r'https?://[^\s<>"\']+', re.I)

@dataclass
class Job:
    filename: str
    encoding: str
    delimiter: str
    headers: List[str]
    rows: List[List[str]]
    created: float = field(default_factory=time.time)
    mappings: Dict[str, Dict[str, str]] = field(default_factory=dict)
    counters: Dict[str, int] = field(default_factory=dict)
    output_text: str | None = None
    output_name: str | None = None
    stats: Dict[str, int] = field(default_factory=dict)

    def token(self, tag: str, value: str) -> str:
        tag = clean_tag(tag)
        if value == '':
            return value
        bucket = self.mappings.setdefault(tag, {})
        if value not in bucket:
            self.counters[tag] = self.counters.get(tag, 0) + 1
            bucket[value] = f'{tag}_{self.counters[tag]}'
        return bucket[value]


def cleanup_jobs() -> None:
    now = time.time()
    for jid in list(JOBS):
        if now - JOBS[jid].created > JOB_TTL:
            del JOBS[jid]


def clean_tag(tag: str) -> str:
    tag = (tag or 'TAG').strip().upper().replace(' ', '_')
    tag = re.sub(r'[^0-9A-ZА-ЯЁ_-]+', '_', tag, flags=re.I)
    return tag[:40] or 'TAG'


def decode_upload(raw: bytes) -> Tuple[str, str]:
    for enc in ('utf-8-sig', 'utf-8', 'cp1251'):
        try:
            return raw.decode(enc), enc
        except UnicodeDecodeError:
            pass
    return raw.decode('utf-8', errors='replace'), 'utf-8'


def detect_delimiter(text: str) -> str:
    sample = text[:32768]
    try:
        return csv.Sniffer().sniff(sample, delimiters=';,\t|').delimiter
    except csv.Error:
        counts = {d: sample.count(d) for d in (';', ',', '\t', '|')}
        return max(counts, key=counts.get)


def parse_csv(text: str, delimiter: str) -> Tuple[List[str], List[List[str]]]:
    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    rows = list(reader)
    if not rows:
        raise ValueError('CSV пустой')
    width = max(len(r) for r in rows)
    rows = [r + [''] * (width - len(r)) for r in rows]
    headers = rows[0]
    if len(set(headers)) != len(headers) or any(h == '' for h in headers):
        headers = [h if h else f'COLUMN_{i+1}' for i, h in enumerate(headers)]
    return headers, rows[1:]


def valid_ip(s: str):
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        return None


def replace_ips(text: str, job: Job, policy: str) -> str:
    if policy != 'replace':
        return text

    def repl(m):
        value = m.group(0)
        if not valid_ip(value):
            return value
        job.stats['IP'] = job.stats.get('IP', 0) + 1
        return job.token('IP', value)

    return IPV4_RE.sub(repl, text)


def matching_base_domain(host: str, corp_domains: List[str]) -> str | None:
    h = (host or '').lower().rstrip('.')
    matches = []
    for base in corp_domains:
        b = (base or '').lower().strip().lstrip('*.').rstrip('.')
        if b and (h == b or h.endswith('.' + b)):
            matches.append(b)
    return max(matches, key=len) if matches else None


def domain_matches(host: str, corp_domains: List[str]) -> bool:
    return matching_base_domain(host, corp_domains) is not None


def replace_host(host: str, job: Job, corp_domains: List[str]) -> str:
    """Заменяет только настроенный доменный суффикс, сохраняя поддомен."""
    if not host:
        return host

    clean_host = host.lower().rstrip('.')
    base = matching_base_domain(clean_host, corp_domains)
    if not base:
        return host

    token = job.token('ДОМЕН', base)
    job.stats['ДОМЕН'] = job.stats.get('ДОМЕН', 0) + 1

    if clean_host == base:
        return token

    prefix = clean_host[:-(len(base) + 1)]
    return prefix + '.' + token


def sanitize_domains(text: str, job: Job, corp_domains: List[str]) -> str:
    if not text or not corp_domains:
        return text

    def url_repl(m):
        raw = m.group(0)
        try:
            p = urlsplit(raw)
            if p.hostname and domain_matches(p.hostname, corp_domains):
                new_host = replace_host(p.hostname, job, corp_domains)

                userinfo = ''
                if p.username is not None:
                    userinfo = p.username
                    if p.password is not None:
                        userinfo += ':' + p.password
                    userinfo += '@'

                netloc = userinfo + new_host
                if p.port:
                    netloc += f':{p.port}'
                return urlunsplit((p.scheme, netloc, p.path, p.query, p.fragment))
        except Exception:
            pass
        return raw

    text = URL_RE.sub(url_repl, text)

    def host_repl(m):
        host = m.group(0)
        if domain_matches(host, corp_domains):
            return replace_host(host, job, corp_domains)
        return host

    return HOST_RE.sub(host_repl, text)


def scan_known(text: str, job: Job) -> str:
    replacements = []
    for tag, mapping in job.mappings.items():
        if tag in {'ДОМЕН', 'IP'}:
            continue
        for src, dst in mapping.items():
            if src and len(src) >= 3:
                replacements.append((src, dst))
    replacements.sort(key=lambda x: len(x[0]), reverse=True)
    for src, dst in replacements:
        text = text.replace(src, dst)
    return text


def apply_simple(value: str, mode: str, tag: str, job: Job, ip_policy: str, corp_domains: List[str]) -> str:
    if mode == 'keep':
        return value
    if mode == 'drop':
        return ''
    if mode == 'tag':
        out = job.token(tag, value)
        if value:
            job.stats[clean_tag(tag)] = job.stats.get(clean_tag(tag), 0) + 1
        return out
    if mode == 'ip':
        return replace_ips(value, job, ip_policy)
    if mode == 'domain':
        return sanitize_domains(value, job, corp_domains)
    if mode == 'scan':
        value = sanitize_domains(value, job, corp_domains)
        value = replace_ips(value, job, ip_policy)
        return scan_known(value, job)
    return value


def parse_composite_spec(spec: str):
    # Example: TAG:ПК|IP|KEEP
    result = []
    for part in (spec or '').split('|'):
        part = part.strip()
        upper = part.upper()
        if upper.startswith('TAG:'):
            result.append(('tag', part.split(':', 1)[1].strip()))
        elif upper == 'IP':
            result.append(('ip', ''))
        elif upper == 'DOMAIN':
            result.append(('domain', ''))
        elif upper == 'SCAN':
            result.append(('scan', ''))
        elif upper == 'DROP':
            result.append(('drop', ''))
        else:
            result.append(('keep', ''))
    return result



FIO_RE = re.compile(r'^[А-ЯЁ][а-яё-]{1,40}\s+[А-ЯЁ][а-яё-]{1,40}(?:\s+[А-ЯЁ][а-яё-]{1,40})?$')
EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
PHONE_RE = re.compile(r'^\+?[0-9][0-9\s()\-]{7,18}$')

def first_nonempty_values(job: Job, col: int, limit: int = 10) -> List[str]:
    result = []
    for row in job.rows:
        if col >= len(row):
            continue
        value = (row[col] or '').strip()
        if value:
            result.append(value)
            if len(result) >= limit:
                break
    return result

def contains_valid_ip(text: str) -> bool:
    for m in IPV4_RE.finditer(text or ''):
        if valid_ip(m.group(0)):
            return True
    return False

def contains_sensitive_domain(text: str, domains: List[str]) -> bool:
    if not text:
        return False
    for m in HOST_RE.finditer(text):
        if domain_matches(m.group(0), domains):
            return True
    for m in URL_RE.finditer(text):
        try:
            p = urlsplit(m.group(0))
            if p.hostname and domain_matches(p.hostname, domains):
                return True
        except Exception:
            pass
    return False

def infer_rule(job: Job, col: int, domains: List[str]) -> Tuple[str, str, str]:
    header = (job.headers[col] or '').strip().lower()
    values = first_nonempty_values(job, col, 10)

    if any(contains_sensitive_domain(v, domains) for v in values):
        return 'domain', '', 'найден чувствительный домен'
    if any(contains_valid_ip(v) for v in values):
        return 'ip', '', 'найден IP'

    if any(x in header for x in ('отправитель', 'получатель', 'фио', 'сотрудник', 'владелец', 'ответственный')):
        return 'tag', 'ФИО', 'по названию столбца'
    if any(x in header for x in ('рабочая станция', 'имя компьютера', 'hostname', 'компьютер', 'узел')):
        return 'tag', 'ПК', 'по названию столбца'
    if any(x in header for x in ('логин', 'login', 'учетн', 'учётн', 'username')):
        return 'tag', 'ЛОГИН', 'по названию столбца'
    if 'телефон' in header or 'phone' in header or 'mobile' in header:
        return 'tag', 'ТЕЛЕФОН', 'по названию столбца'
    if 'email' in header or 'e-mail' in header or 'почта' in header:
        return 'tag', 'EMAIL', 'по названию столбца'

    if values:
        n = len(values)
        fio_hits = sum(bool(FIO_RE.match(v)) for v in values)
        email_hits = sum(bool(EMAIL_RE.match(v)) for v in values)
        phone_hits = sum(bool(PHONE_RE.match(v)) for v in values)
        if fio_hits >= max(2, (n * 7 + 9) // 10):
            return 'tag', 'ФИО', 'похоже на ФИО'
        if email_hits >= max(2, (n * 7 + 9) // 10):
            return 'tag', 'EMAIL', 'похоже на email'
        if phone_hits >= max(2, (n * 8 + 9) // 10):
            return 'tag', 'ТЕЛЕФОН', 'похоже на телефон'

    return 'keep', '', ''

def infer_rules(job: Job, domains: List[str]) -> List[Tuple[str, str, str]]:
    return [infer_rule(job, i, domains) for i in range(len(job.headers))]

def process_job(job: Job, form) -> None:
    corp_domains = [
        x.strip().lower().lstrip('*.').rstrip('.')
        for x in form.get('corp_domains', '').replace(',', '\n').splitlines()
        if x.strip()
    ] or configured_domains()

    rules = []
    for i, header in enumerate(job.headers):
        mode = form.get(f'mode_{i}', 'keep')
        tag = form.get(f'tag_{i}', '')
        rules.append((mode, tag))

    for row in job.rows:
        for i, value in enumerate(row):
            mode, tag = rules[i]
            if mode == 'tag' and value:
                job.token(tag, value)

    output = []
    for row in job.rows:
        new_row = []
        for i, value in enumerate(row):
            mode, tag = rules[i]

            if mode == 'tag':
                if value:
                    value = job.token(tag, value)
                    job.stats[clean_tag(tag)] = job.stats.get(clean_tag(tag), 0) + 1
            elif mode == 'ip':
                value = replace_ips(value, job, 'replace')
            elif mode == 'domain':
                value = sanitize_domains(value, job, corp_domains)

            # Sensitive configured domains are always sanitized, even in KEEP.
            value = sanitize_domains(value, job, corp_domains)
            new_row.append(value)

        output.append(new_row)

    sio = io.StringIO(newline='')
    writer = csv.writer(sio, delimiter=job.delimiter, lineterminator='\n')
    writer.writerow(job.headers)
    writer.writerows(output)
    job.output_text = sio.getvalue()
    base = os.path.splitext(os.path.basename(job.filename))[0]
    job.output_name = base + '_sanitized.csv'


PAGE = '<!doctype html>\n<html lang="ru">\n<head>\n<meta charset="utf-8">\n<meta name="viewport" content="width=device-width,initial-scale=1">\n<title>Matrix Sanitizer</title>\n<style>\n:root{--g:#00ff72;--bg:#020704;--panel:#07110b;--dim:#78c995;--line:#174d2b;--bad:#ff5577}\n*{box-sizing:border-box;scrollbar-width:thin;scrollbar-color:#00ff72 #031007}\n*::-webkit-scrollbar{width:10px;height:10px}\n*::-webkit-scrollbar-track{background:#031007;border:1px solid #0b2e19}\n*::-webkit-scrollbar-thumb{background:#0a5128;border:1px solid #00ff72;box-shadow:inset 0 0 6px #00ff72}\n*::-webkit-scrollbar-thumb:hover{background:#0d7338}\n*::-webkit-scrollbar-corner{background:#031007}\nbody{margin:0;background:radial-gradient(circle at top,#07180d,#010302 55%);color:var(--g);font:14px/1.45 Consolas,Monaco,monospace;min-height:100vh}\nbody:before{content:"";position:fixed;inset:0;pointer-events:none;opacity:.08;background:repeating-linear-gradient(0deg,transparent 0 3px,#0f4 4px);mix-blend-mode:screen}\n.wrap{width:calc(100% - 40px);margin:0 20px;padding:26px 0 40px}\n.brand{font-size:28px;font-weight:800;letter-spacing:4px;text-shadow:0 0 18px #0f8}\n.sub{color:var(--dim);margin:4px 0 20px}\n.panel{background:#041008e8;border:1px solid var(--line);box-shadow:0 0 30px #002c16 inset,0 0 16px #001b0d;padding:16px;margin:12px 0}\n.upload{border:1px dashed var(--g);padding:42px;text-align:center}\n.btn,button,input[type=file]::file-selector-button{background:#061d10;color:var(--g);border:1px solid var(--g);padding:9px 14px;font:inherit;cursor:pointer;text-decoration:none}\n.btn:hover,button:hover{background:#0b3a1e}\ninput,select,textarea{background:#020a05;color:var(--g);border:1px solid #1f5f35;padding:7px;font:inherit}\ntextarea{width:100%;min-height:72px}\n.danger{color:var(--bad)} .muted{color:#77a986}.small{font-size:12px}.ok{border-color:#1c6;background:#052514}\n.rules-wrap{width:100%;overflow-x:visible}\n.rules-wrap.scroll-x{overflow-x:auto;padding-bottom:8px}\n.rules-matrix{width:100%;border-collapse:collapse;table-layout:fixed;margin-top:12px}\n.rules-wrap.scroll-x .rules-matrix{min-width:1800px}\n.rules-matrix td{border:1px solid #123c22;padding:8px 7px;text-align:left;vertical-align:top;overflow-wrap:anywhere;word-break:break-word;background:#031008}\n.rules-matrix select,.rules-matrix input{width:100%;min-width:0}\n.rules-matrix .column-name{font-weight:800;color:var(--g);text-align:center}\n.rules-matrix .example{color:#b8ffd0;font-size:12px}\n.rules-matrix .autodetected{margin-top:4px}\n.preview{width:100%;border-collapse:collapse;table-layout:fixed}\n.preview th,.preview td{border-bottom:1px solid #123c22;padding:7px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere;word-break:break-word}\n.preview th{background:#06140b}\n.stats{display:flex;gap:10px;flex-wrap:wrap}.chip{border:1px solid #196b38;padding:6px 9px}\n.actions{text-align:right}.autodetected{color:#b8ffd0;font-size:12px}\n</style>\n<script>\nfunction modeChanged(i){\n  const m=document.getElementById(\'mode_\'+i).value;\n  document.getElementById(\'tag_\'+i).style.display=m===\'tag\'?\'block\':\'none\';\n}\nwindow.addEventListener(\'DOMContentLoaded\',()=>{\n  document.querySelectorAll(\'[data-auto-mode]\').forEach(el=>{\n    el.value=el.dataset.autoMode;\n    const i=el.dataset.i;\n    const tag=document.getElementById(\'tag_\'+i);\n    if(tag){\n      tag.value=el.dataset.autoTag||\'\';\n      tag.style.display=el.value===\'tag\'?\'block\':\'none\';\n    }\n  });\n});\n</script>\n</head>\n<body><div class="wrap">\n<div class="brand">MATRIX // SANITIZER</div>\n<div class="sub">stateless CSV anonymizer · deterministic · локально</div>\n{% if error %}<div class="panel danger">{{error}}</div>{% endif %}\n\n{% if not job %}\n<div class="panel upload">\n<form method="post" action="{{url_for(\'upload\')}}" enctype="multipart/form-data">\n<p><b>ЗАКИНЬ CSV</b></p>\n<input type="file" name="file" accept=".csv,text/csv" required>\n<button>ПРОЧИТАТЬ ФАЙЛ</button>\n<p class="muted small">UTF-8 / UTF-8 BOM / CP1251 · разделитель определяется автоматически</p>\n</form>\n</div>\n{% else %}\n<div class="panel"><b>{{job.filename}}</b> · строк: {{job.rows|length}} · колонок: {{job.headers|length}} · encoding: {{job.encoding}} · delimiter: <b>{{\'TAB\' if job.delimiter==\'\\t\' else job.delimiter}}</b></div>\n\n{% if not job.output_text %}\n<form method="post" action="{{url_for(\'process\', jid=jid)}}">\n<div class="panel">\n<b>ДОМЕНЫ ДЛЯ ОБЕЗЛИЧИВАНИЯ</b>\n<p class="muted small">Меняется только указанный доменный суффикс. Например pochta.kontora.ru → pochta.ДОМЕН_1.</p>\n<textarea name="corp_domains" placeholder="{{domain_placeholder}}">{{domain_text}}</textarea>\n</div>\n\n<div class="panel">\n<b>РАЗМЕТКА</b>\n<p class="muted small">Первые 10 непустых значений каждой колонки уже проверены. IP и чувствительные домены выставляются автоматически, остальное — по заголовкам и простым шаблонам.</p>\n<div class="rules-wrap{% if job.headers|length > 18 %} scroll-x{% endif %}">\n<table class="rules-matrix">\n<tr>\n{% for h in job.headers %}<td class="column-name">{{h}}</td>{% endfor %}\n</tr>\n<tr>\n{% for h in job.headers %}\n{% set i=loop.index0 %}\n{% set auto=auto_rules[i] %}\n<td>\n<select id="mode_{{i}}" name="mode_{{i}}" onchange="modeChanged({{i}})" data-i="{{i}}" data-auto-mode="{{auto[0]}}" data-auto-tag="{{auto[1]}}">\n<option value="keep">ОСТАВИТЬ</option>\n<option value="tag">ТЕГ</option>\n<option value="ip">ЗАТЕРЕТЬ IP</option>\n<option value="domain">ЗАТЕРЕТЬ ДОМЕН</option>\n</select>\n</td>\n{% endfor %}\n</tr>\n<tr>\n{% for h in job.headers %}\n{% set i=loop.index0 %}\n<td><input id="tag_{{i}}" name="tag_{{i}}" placeholder="Например ФИО" style="display:none"></td>\n{% endfor %}\n</tr>\n<tr>\n{% for h in job.headers %}\n{% set i=loop.index0 %}\n{% set auto=auto_rules[i] %}\n<td class="example">\n<div>{{ job.rows[0][i] if job.rows else \'\' }}</div>\n{% if auto[2] %}<div class="autodetected">AUTO: {{auto[2]}}</div>{% endif %}\n</td>\n{% endfor %}\n</tr>\n</table>\n</div>\n</div>\n<div class="panel actions"><button>ОБЕЗЛИЧИТЬ</button></div>\n</form>\n\n<div class="panel">\n<b>ИСХОДНЫЙ PREVIEW</b>\n<table class="preview"><thead><tr>{% for h in job.headers %}<th>{{h}}</th>{% endfor %}</tr></thead>\n<tbody>{% for row in job.rows[:10] %}<tr>{% for v in row %}<td>{{v}}</td>{% endfor %}</tr>{% endfor %}</tbody>\n</table>\n</div>\n{% else %}\n<div class="panel ok"><b>ГОТОВО.</b> Результат находится только в памяти текущего job.</div>\n\n<div class="panel">\n<a class="btn" href="{{url_for(\'download\', jid=jid)}}">СКАЧАТЬ {{job.output_name}}</a> <a class="btn" href="{{url_for(\'forget\', jid=jid)}}">УНИЧТОЖИТЬ JOB</a>\n</div>\n\n<div class="panel">\n<b>PREVIEW РЕЗУЛЬТАТА</b>\n<table class="preview"><thead><tr>{% for h in output_headers %}<th>{{h}}</th>{% endfor %}</tr></thead>\n<tbody>{% for row in output_rows %}<tr>{% for v in row %}<td>{{v}}</td>{% endfor %}</tr>{% endfor %}</tbody>\n</table>\n</div>\n\n<div class="panel">\n<b>АНАЛИТИКА</b>\n<div class="stats">{% if job.stats %}{% for k,v in job.stats.items() %}<span class="chip">{{k}}: {{v}}</span>{% endfor %}{% else %}<span class="muted">замен не зафиксировано</span>{% endif %}</div>\n</div>\n{% endif %}\n{% endif %}\n</div></body></html>'


def render_page(*, job=None, jid=None, error=None, status=200):
    domains = configured_domains()
    domain_text = '\n'.join(domains)
    domain_placeholder = domain_text or 'Домены не заданы в config.json'
    auto_rules = infer_rules(job, domains) if job and job.output_text is None else []

    output_headers = []
    output_rows = []
    if job and job.output_text is not None:
        try:
            rr = list(csv.reader(io.StringIO(job.output_text), delimiter=job.delimiter))
            if rr:
                output_headers = rr[0]
                output_rows = rr[1:11]
        except Exception:
            pass

    html = render_template_string(
        PAGE,
        job=job,
        jid=jid,
        error=error,
        domain_text=domain_text,
        domain_placeholder=domain_placeholder,
        auto_rules=auto_rules,
        output_headers=output_headers,
        output_rows=output_rows,
    )
    return html, status

@app.get('/')
def index():
    cleanup_jobs()
    return render_page(job=None, error=None)


@app.post('/upload')
def upload():
    cleanup_jobs()
    f = request.files.get('file')
    if not f or not f.filename:
        return render_page(job=None, error='Файл не выбран', status=400)
    raw = f.read()
    if not raw:
        return render_page(job=None, error='Файл пустой', status=400)
    try:
        text, enc = decode_upload(raw)
        delim = detect_delimiter(text)
        headers, rows = parse_csv(text, delim)
    except Exception as e:
        return render_page(job=None, error=f'Не удалось разобрать CSV: {e}', status=400)
    jid = uuid.uuid4().hex
    JOBS[jid] = Job(f.filename, enc, delim, headers, rows)
    return redirect(url_for('job_view', jid=jid))


@app.get('/job/<jid>')
def job_view(jid):
    cleanup_jobs()
    job = JOBS.get(jid)
    if not job:
        return redirect(url_for('index'))
    return render_page(job=job, jid=jid, error=None)


@app.post('/job/<jid>/process')
def process(jid):
    cleanup_jobs()
    job = JOBS.get(jid)
    if not job:
        return redirect(url_for('index'))
    job.mappings.clear(); job.counters.clear(); job.stats.clear(); job.output_text = None
    try:
        process_job(job, request.form)
    except Exception as e:
        return render_page(job=job, jid=jid, error=f'Ошибка обработки: {e}', status=400)
    return redirect(url_for('job_view', jid=jid))


@app.get('/job/<jid>/download')
def download(jid):
    cleanup_jobs()
    job = JOBS.get(jid)
    if not job or job.output_text is None:
        return redirect(url_for('index'))
    data = io.BytesIO(job.output_text.encode('utf-8-sig'))
    return send_file(data, as_attachment=True, download_name=job.output_name, mimetype='text/csv; charset=utf-8')


@app.get('/job/<jid>/forget')
def forget(jid):
    JOBS.pop(jid, None)
    return redirect(url_for('index'))



if __name__ == '__main__':
    cfg = load_config()
    port = cfg['port']
    app.config['MAX_CONTENT_LENGTH'] = int(cfg.get('max_upload_mb', 512)) * 1024 * 1024

    print(f'\nMATRIX SANITIZER: http://0.0.0.0:{port}')
    print(f'CONFIG: {CONFIG_PATH}')
    print('DOMAINS: ' + (', '.join(cfg.get('default_domains', [])) or '(none)') + '\n')

    app.run(host='0.0.0.0', port=port, debug=False, threaded=True)
