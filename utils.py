import base64
import calendar
import hashlib
import hmac
import ipaddress
import json
import os
import smtplib
import socket
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta
from email.message import EmailMessage
from flask import current_app, flash, g, jsonify, redirect, request, session, url_for
from sqlalchemy import or_
from extensions import db

try:
    from cryptography.fernet import Fernet
    HAS_FERNET = True
except ImportError:
    HAS_FERNET = False


def get_current_user(force_refresh=False):
    if not force_refresh and hasattr(g, '_cached_current_user'):
        return g._cached_current_user
    uid = session.get('user_id')
    if not uid:
        g._cached_current_user = None
        return None
    from models import User
    u = User.query.get(uid)
    if u:
        # Sinkronkan role & username di session agar konsisten dengan DB
        if session.get('role') != u.role:
            session['role'] = u.role
        if session.get('username') != u.username:
            session['username'] = u.username
    g._cached_current_user = u
    return u


def refresh_current_user():
    return get_current_user(force_refresh=True)


def has_perm(menu_key, action='view'):
    u = get_current_user()
    if not u:
        return False
    if getattr(u, 'role', None) == 'super_admin':
        return True
    return bool(u.has_perm(menu_key, action))


def normalize_permission_matrix(form_data, menu_schema=None, actions=None):
    """Membangun dict izin secara deterministik dari checkbox form (menangani unchecked)."""
    from models import MENU_PERMISSION_SCHEMA
    schema = menu_schema if menu_schema is not None else MENU_PERMISSION_SCHEMA
    action_list = actions or ['view', 'add', 'edit', 'delete']
    matrix = {}

    for item in schema:
        m_key = item.get('key') if isinstance(item, dict) else item
        if not m_key:
            continue
        allowed_actions = item.get('actions', action_list) if isinstance(item, dict) else action_list
        m_perms = {}
        for act in action_list:
            if act not in allowed_actions:
                m_perms[act] = False
                continue
            checked = (
                request_has_flag(form_data, f"perm__{m_key}__{act}")
                or request_has_flag(form_data, f"perms[{m_key}][{act}]")
                or request_has_flag(form_data, f"{m_key}_{act}")
            )
            m_perms[act] = checked
        # Jika ada izin tulis/hapus/edit yang aktif, pastikan 'view' juga aktif bila masuk schema
        if 'view' in allowed_actions and any(m_perms.get(k) for k in ('add', 'edit', 'delete')):
            m_perms['view'] = True
        matrix[m_key] = m_perms

    return matrix


def request_has_flag(form_data, field_name):
    if not form_data:
        return False
    val = form_data.get(field_name)
    if val is None:
        return False
    return str(val).strip().lower() in ('1', 'true', 'on', 'yes')


def get_first_allowed_dashboard_params(user_obj=None):
    u = user_obj or get_current_user()
    if not u:
        return {'tab': 'tasks'}
    if u.role == 'super_admin':
        return {'tab': 'tasks'}

    route_map = [
        ('tasks', {'tab': 'tasks'}),
        ('incidents', {'tab': 'incident_summary'}),
        ('pm_schedule', {'tab': 'pm_schedule'}),
        ('change_management', {'tab': 'change_management'}),
        ('uptime_monitor', {'tab': 'uptime_monitor'}),
        ('notes', {'tab': 'notes'}),
        ('all_assets', {'tab': 'hardware', 'hw_view': 'assets', 'hw_section': 'All', 'hw_cat': 'All'}),
        ('topology', {'tab': 'hardware', 'hw_view': 'topology'}),
        ('ipam', {'tab': 'hardware', 'hw_view': 'ipam'}),
        ('spareparts', {'tab': 'hardware', 'hw_view': 'spareparts'}),
        ('hardware', {'tab': 'hardware', 'hw_view': 'assets', 'hw_section': 'Hardware', 'hw_cat': 'All'}),
        ('software', {'tab': 'hardware', 'hw_view': 'assets', 'hw_section': 'Software', 'hw_cat': 'All'}),
        ('licenses', {'tab': 'licenses'}),
        ('credentials', {'tab': 'credentials'}),
        ('contacts', {'tab': 'contacts'}),
    ]
    for m_key, params in route_map:
        if u.has_perm(m_key, 'view'):
            return params
    return None


def require_perm(menu_key, action='view', redirect_params=None, is_json=False):
    if 'user_id' not in session:
        if is_json:
            return jsonify({'ok': False, 'error': 'Unauthorized'}), 401
        return redirect(url_for('login'))

    if not has_perm(menu_key, action):
        if is_json:
            return jsonify({'ok': False, 'error': f'Akses ditolak ({menu_key}:{action})'}), 403
        flash(f'Akses ditolak! Anda tidak memiliki izin ({action}) untuk modul ini.', 'danger')
        if redirect_params:
            return redirect(url_for('dashboard', **redirect_params))
        fallback = get_first_allowed_dashboard_params()
        if fallback:
            return redirect(url_for('dashboard', **fallback))
        return redirect(url_for('dashboard', tab='no_access'))
    return None


def _get_vault_key_bytes():
    env_key = os.environ.get('VAULT_MASTER_KEY', '').strip()
    if env_key:
        raw_env = env_key.encode('utf-8')
        if len(raw_env) >= 32:
            return raw_env

    os.makedirs(current_app.instance_path, exist_ok=True)
    key_file = os.path.join(current_app.instance_path, 'vault_master.key')
    if os.path.exists(key_file):
        with open(key_file, 'rb') as f:
            raw = f.read().strip()
            if len(raw) >= 32:
                return raw
    new_key = base64.urlsafe_b64encode(os.urandom(32)) if not HAS_FERNET else Fernet.generate_key()
    with open(key_file, 'wb') as f:
        f.write(new_key)
    return new_key


def encrypt_secret(plain_text):
    if not plain_text:
        return ''
    if plain_text.startswith('ENC::'):
        return plain_text
    key_bytes = _get_vault_key_bytes()
    if HAS_FERNET:
        f = Fernet(key_bytes)
        token = f.encrypt(plain_text.encode('utf-8')).decode('utf-8')
        return f"ENC::FERNET::{token}"
    nonce = os.urandom(16)
    data = plain_text.encode('utf-8')
    keystream = bytearray()
    counter = 0
    while len(keystream) < len(data):
        block = hmac.new(key_bytes, nonce + counter.to_bytes(4, 'big'), hashlib.sha256).digest()
        keystream.extend(block)
        counter += 1
    cipher = bytes(a ^ b for a, b in zip(data, keystream[:len(data)]))
    mac = hmac.new(key_bytes, nonce + cipher, hashlib.sha256).digest()[:16]
    packed = base64.urlsafe_b64encode(nonce + mac + cipher).decode('utf-8')
    return f"ENC::FALLBACK::{packed}"


def decrypt_secret(stored_text):
    if not stored_text:
        return ''
    if not stored_text.startswith('ENC::'):
        return stored_text
    key_bytes = _get_vault_key_bytes()
    try:
        if stored_text.startswith('ENC::FERNET::') and HAS_FERNET:
            token = stored_text.split('ENC::FERNET::', 1)[1]
            return Fernet(key_bytes).decrypt(token.encode('utf-8')).decode('utf-8')
        elif stored_text.startswith('ENC::FALLBACK::'):
            packed = base64.urlsafe_b64decode(stored_text.split('ENC::FALLBACK::', 1)[1].encode('utf-8'))
            nonce, mac, cipher = packed[:16], packed[16:32], packed[32:]
            expected_mac = hmac.new(key_bytes, nonce + cipher, hashlib.sha256).digest()[:16]
            if not hmac.compare_digest(mac, expected_mac):
                return '[DECRYPT_ERROR]'
            keystream = bytearray()
            counter = 0
            while len(keystream) < len(cipher):
                block = hmac.new(key_bytes, nonce + counter.to_bytes(4, 'big'), hashlib.sha256).digest()
                keystream.extend(block)
                counter += 1
            plain = bytes(a ^ b for a, b in zip(cipher, keystream[:len(cipher)]))
            return plain.decode('utf-8')
    except Exception:
        return '[DECRYPT_ERROR]'
    return stored_text


def log_audit(module, action, description, username=None, role=None, target_type=None, target_id=None):
    from models import AuditLog
    uname = username or session.get('username', 'system')
    urole = role or session.get('role', 'system')
    desc_final = description
    if target_type or target_id is not None:
        ref_str = f"{target_type or ''}#{target_id if target_id is not None else ''}".strip('#')
        if ref_str and f"({ref_str})" not in desc_final:
            desc_final = f"{desc_final} ({ref_str})"
    db.session.add(AuditLog(
        username=uname,
        role=urole,
        module=module,
        action=action,
        description=desc_final
    ))


# ==============================================================================
# PROACTIVE NOTIFICATION ENGINE (TELEGRAM BOT & SMTP EMAIL ALERT)
# ==============================================================================
def get_app_setting(key, default=''):
    from models import AppSetting
    row = AppSetting.query.get(key)
    if row and row.value is not None:
        return row.value
    return default


def set_app_setting(key, value):
    from models import AppSetting
    row = AppSetting.query.get(key)
    val_str = '' if value is None else str(value)
    if row:
        row.value = val_str
    else:
        db.session.add(AppSetting(key=key, value=val_str))


def get_alert_settings():
    return {
        'tg_enabled': get_app_setting('alert_tg_enabled', '0') == '1',
        'tg_token': get_app_setting('alert_tg_token', ''),
        'tg_chat_id': get_app_setting('alert_tg_chat_id', ''),
        'email_enabled': get_app_setting('alert_email_enabled', '0') == '1',
        'email_to': get_app_setting('alert_email_to', ''),
        'smtp_server': get_app_setting('alert_smtp_server', current_app.config.get('MAIL_SERVER', 'smtp.gmail.com')),
        'smtp_port': get_app_setting('alert_smtp_port', str(current_app.config.get('MAIL_PORT', 587))),
        'smtp_user': get_app_setting('alert_smtp_user', current_app.config.get('MAIL_USERNAME', '')),
        'smtp_pass': get_app_setting('alert_smtp_pass', ''),
        'on_uptime_down': get_app_setting('alert_on_uptime_down', '1') == '1',
        'on_incident_new': get_app_setting('alert_on_incident_new', '1') == '1',
        'on_daily_digest': get_app_setting('alert_on_daily_digest', '1') == '1',
        'bg_interval_sec': int(get_app_setting('alert_bg_interval_sec', '300') or 300),
        'last_digest_date': get_app_setting('alert_last_digest_date', ''),
    }


def send_telegram_message(bot_token, chat_id, text_msg):
    token = (bot_token or '').strip()
    cid = (chat_id or '').strip()
    if not token or not cid:
        return False, 'Bot Token atau Chat ID kosong.'

    api_url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps({
        'chat_id': cid,
        'text': text_msg,
        'disable_web_page_preview': True
    }).encode('utf-8')

    req = urllib.request.Request(
        api_url,
        data=payload,
        headers={'Content-Type': 'application/json'},
        method='POST'
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            body = json.loads(resp.read().decode('utf-8'))
            if body.get('ok'):
                return True, 'Telegram terkirim'
            return False, body.get('description', 'Error API Telegram')
    except urllib.error.HTTPError as e:
        try:
            err_body = e.read().decode('utf-8')
        except Exception:
            err_body = str(e)
        return False, f"HTTP {e.code}: {err_body[:140]}"
    except Exception as e:
        return False, str(e)


def send_alert_email(subject, body_text, cfg=None):
    cfg = cfg or get_alert_settings()
    raw_to = (cfg.get('email_to') or '').strip()
    recipients = [e.strip() for e in raw_to.split(',') if '@' in e]
    if not recipients:
        return False, 'Alamat email penerima belum diisi.'

    smtp_server = (cfg.get('smtp_server') or current_app.config.get('MAIL_SERVER', 'smtp.gmail.com')).strip()
    try:
        smtp_port = int(cfg.get('smtp_port') or current_app.config.get('MAIL_PORT', 587))
    except ValueError:
        smtp_port = 587

    smtp_user = (cfg.get('smtp_user') or current_app.config.get('MAIL_USERNAME', '')).strip()
    smtp_pass = (cfg.get('smtp_pass') or current_app.config.get('MAIL_PASSWORD', '')).strip()
    if not smtp_user or not smtp_pass or 'email_pengirim@gmail.com' in smtp_user:
        return False, 'Kredensial SMTP pengirim belum dikonfigurasi.'

    msg = EmailMessage()
    msg['Subject'] = subject
    msg['From'] = smtp_user
    msg['To'] = ', '.join(recipients)
    msg.set_content(body_text)

    try:
        with smtplib.SMTP(smtp_server, smtp_port, timeout=10) as server:
            if current_app.config.get('MAIL_USE_TLS', True):
                server.starttls()
            server.login(smtp_user, smtp_pass)
            server.send_message(msg)
        return True, 'Email alert terkirim'
    except Exception as e:
        return False, str(e)


def dispatch_proactive_alert(event_category, title, detail_lines, force_send=False):
    """Mengirim notifikasi Telegram dan/atau Email sesuai pengaturan di UI."""
    cfg = get_alert_settings()
    if not force_send:
        if event_category == 'uptime' and not cfg['on_uptime_down']:
            return []
        if event_category == 'incident' and not cfg['on_incident_new']:
            return []
        if event_category == 'digest' and not cfg['on_daily_digest']:
            return []

    now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    body_text = (
        f"[IT TASK CENTER ALERT]\n"
        f"{title}\n"
        f"Waktu: {now_str}\n"
        f"----------------------------------------\n"
        + "\n".join(detail_lines)
    )

    results = []
    if cfg['tg_enabled'] or (force_send and cfg['tg_token'] and cfg['tg_chat_id']):
        ok_tg, msg_tg = send_telegram_message(cfg['tg_token'], cfg['tg_chat_id'], body_text)
        results.append(('Telegram', ok_tg, msg_tg))

    if cfg['email_enabled'] or (force_send and cfg['email_to']):
        ok_em, msg_em = send_alert_email(f"[IT Alert] {title}", body_text, cfg=cfg)
        results.append(('Email', ok_em, msg_em))

    return results


def run_daily_digest_check(force=False):
    """Mengecek Lisensi Expiring, PM Overdue/Due Soon, & Password Rotation Overdue lalu mengirim ringkasan."""
    from models import Credential, LicenseContract, PreventiveMaintenance

    today_str = datetime.now().strftime('%Y-%m-%d')
    cfg = get_alert_settings()
    if not force:
        if not cfg['on_daily_digest']:
            return False, 'Daily digest dinonaktifkan.'
        if not (cfg['tg_enabled'] or cfg['email_enabled']):
            return False, 'Channel Telegram & Email nonaktif.'
        if cfg['last_digest_date'] == today_str:
            return False, 'Digest hari ini sudah terkirim.'

    lines = []
    # 1. Lisensi & Kontrak
    lic_alerts = []
    for lic in LicenseContract.query.order_by(LicenseContract.expiry_date.asc()).all():
        st_lbl, _, st_note = lic.get_expiry_status()
        if st_lbl in ['EXPIRED', 'EXPIRING SOON']:
            lic_alerts.append(f"  - [{lic.code}] {lic.name}: {st_lbl} ({st_note})")
    if lic_alerts:
        lines.append(f"1. LISENSI & KONTRAK ({len(lic_alerts)} item):")
        lines.extend(lic_alerts[:12])
        lines.append("")

    # 2. Preventive Maintenance
    pm_alerts = []
    for pm in PreventiveMaintenance.query.order_by(PreventiveMaintenance.next_due_date.asc()).all():
        st_lbl, _, st_note = pm.get_due_status()
        if st_lbl in ['OVERDUE', 'DUE SOON']:
            pm_alerts.append(f"  - [{pm.pm_code}] {pm.title} (PIC: {pm.pic}): {st_lbl} ({st_note})")
    if pm_alerts:
        lines.append(f"2. PREVENTIVE MAINTENANCE ({len(pm_alerts)} jadwal):")
        lines.extend(pm_alerts[:12])
        lines.append("")

    # 3. Password Rotation Vault
    cred_alerts = []
    for cr in Credential.query.all():
        st_lbl, _, st_note = cr.get_rotation_status()
        if st_lbl == 'ROTATION OVERDUE':
            cred_alerts.append(f"  - {cr.name} ({cr.ip_address}): {st_note}")
    if cred_alerts:
        lines.append(f"3. ROTASI PASSWORD OVERDUE ({len(cred_alerts)} akun):")
        lines.extend(cred_alerts[:10])
        lines.append("")

    if not lines:
        if force:
            lines.append("Semua Lisensi, Preventive Maintenance, dan Rotasi Password dalam kondisi AMAN (tidak ada item jatuh tempo).")
        else:
            set_app_setting('alert_last_digest_date', today_str)
            db.session.commit()
            return False, 'Tidak ada item jatuh tempo hari ini.'

    res = dispatch_proactive_alert(
        'digest',
        f"DAILY IT HEALTH & EXPIRY DIGEST ({today_str})",
        lines,
        force_send=force
    )
    if res:
        set_app_setting('alert_last_digest_date', today_str)
        db.session.commit()
    return True, res


def format_seconds_duration(total_seconds):
    sec = max(int(total_seconds), 0)
    days = sec // 86400
    hours = (sec % 86400) // 3600
    minutes = (sec % 3600) // 60
    if days > 0:
        return f"{days}h {hours}j {minutes}m"
    elif hours > 0:
        return f"{hours}j {minutes}m"
    else:
        return f"{minutes}m"


def probe_tcp_host(host_ip, port, timeout_sec=1.5):
    start_t = time.perf_counter()
    try:
        with socket.create_connection((host_ip.strip(), int(port)), timeout=timeout_sec):
            elapsed_ms = round((time.perf_counter() - start_t) * 1000.0, 1)
            return 'ONLINE', elapsed_ms
    except Exception:
        return 'OFFLINE', None


def send_reset_email(to_email, reset_url):
    msg = EmailMessage()
    msg['Subject'] = 'Reset Password Administrator - IT Task Center'
    msg['From'] = current_app.config['MAIL_DEFAULT_SENDER']
    msg['To'] = to_email
    msg.set_content(
        f"Halo Administrator,\n\n"
        f"Kami menerima permintaan reset password untuk akun Super Admin Anda.\n"
        f"Klik tautan berikut (berlaku 30 menit):\n{reset_url}\n\n"
        f"Jika Anda tidak meminta reset password, abaikan email ini."
    )

    with smtplib.SMTP(current_app.config['MAIL_SERVER'], current_app.config['MAIL_PORT']) as server:
        if current_app.config['MAIL_USE_TLS']:
            server.starttls()
        server.login(current_app.config['MAIL_USERNAME'], current_app.config['MAIL_PASSWORD'])
        server.send_message(msg)


def get_filtered_tasks():
    from models import Task
    start_date = request.args.get('start_date', '').strip()
    end_date = request.args.get('end_date', '').strip()
    search_cat = request.args.get('search_category', '').strip()
    sidebar_cat = request.args.get('sidebar_cat', '').strip()
    search_status = request.args.get('search_status', 'All').strip()
    q_text = request.args.get('q', '').strip().lower()

    active_cat = 'All'
    if sidebar_cat and sidebar_cat != 'All':
        active_cat = sidebar_cat
    elif search_cat and search_cat != 'All':
        active_cat = search_cat

    active_status = search_status if search_status else 'All'

    query = Task.query
    if active_cat != 'All':
        query = query.filter_by(category=active_cat)
    if active_status != 'All':
        query = query.filter_by(status=active_status)
    if start_date:
        try:
            sd = datetime.strptime(start_date, '%Y-%m-%d').replace(hour=0, minute=0, second=0)
            query = query.filter(Task.start_date >= sd)
        except ValueError:
            pass
    if end_date:
        try:
            ed = datetime.strptime(end_date, '%Y-%m-%d').replace(hour=23, minute=59, second=59)
            query = query.filter(
                or_(
                    Task.end_date <= ed,
                    (Task.end_date.is_(None)) & (Task.start_date <= ed)
                )
            )
        except ValueError:
            pass

    results = query.order_by(Task.created_at.desc()).all()
    if q_text:
        results = [
            t for t in results
            if q_text in (t.task_name or '').lower()
            or q_text in (t.pic or '').lower()
            or q_text in (t.comments or '').lower()
            or q_text in (t.category or '').lower()
        ]
    return results, active_cat, active_status


def generate_next_code(model_cls, col_name, prefix):
    existing = model_cls.query.all()
    max_num = 0
    for item in existing:
        code = (getattr(item, col_name, '') or '').strip().upper()
        if code.startswith(prefix):
            suffix = code.replace(prefix, '', 1)
            if suffix.isdigit():
                max_num = max(max_num, int(suffix))
    return f"{prefix}{max_num + 1:03d}"


def normalize_cidr_input(raw_subnet):
    """Mengubah input seperti '172.22.1' atau '172.22.0.0/23' menjadi objek ipaddress.IPv4Network."""
    txt = (raw_subnet or '').strip()
    if not txt:
        txt = '192.168.1.0/24'
    elif '/' not in txt:
        parts = [p for p in txt.split('.') if p.isdigit()]
        if len(parts) == 3:
            txt = f"{'.'.join(parts)}.0/24"
        elif len(parts) == 4:
            txt = f"{'.'.join(parts[:3])}.0/24"
        else:
            txt = '192.168.1.0/24'

    try:
        net = ipaddress.ip_network(txt, strict=False)
        if net.version != 4:
            net = ipaddress.ip_network('192.168.1.0/24', strict=False)
        if net.prefixlen < 22:
            net = ipaddress.ip_network(f"{net.network_address}/22", strict=False)
        elif net.prefixlen > 30:
            net = ipaddress.ip_network(f"{net.network_address}/30", strict=False)
        return net
    except ValueError:
        return ipaddress.ip_network('192.168.1.0/24', strict=False)


def build_ipam_grid(subnet_input, all_hw, subnet_meta=None):
    net = normalize_cidr_input(subnet_input)
    cidr_str = str(net)

    ip_map = {}
    for hw in all_hw:
        ip_clean = (hw.ip_address or '').strip().split('/')[0]
        try:
            ip_obj = ipaddress.ip_address(ip_clean)
            if ip_obj in net:
                ip_map[str(ip_obj)] = hw
        except ValueError:
            continue

    hosts = list(net.hosts())
    cells = []
    used_count = 0
    for idx, ip_obj in enumerate(hosts, start=1):
        full_ip = str(ip_obj)
        hw_obj = ip_map.get(full_ip)
        if hw_obj:
            used_count += 1
        cells.append({
            'host': idx,
            'ip': full_ip,
            'used': hw_obj is not None,
            'hostname': hw_obj.hostname if hw_obj else '',
            'category': hw_obj.category if hw_obj else '',
            'vlan': hw_obj.vlan if hw_obj else (subnet_meta.vlan if subnet_meta and subnet_meta.vlan else ''),
            'status': hw_obj.lifecycle_status if hw_obj else '',
            'hw_id': hw_obj.id if hw_obj else None
        })

    return {
        'cidr': cidr_str,
        'network_address': str(net.network_address),
        'broadcast_address': str(net.broadcast_address),
        'netmask': str(net.netmask),
        'prefixlen': net.prefixlen,
        'total_hosts': len(hosts),
        'used_count': used_count,
        'free_count': len(hosts) - used_count,
        'subnet_name': subnet_meta.name if subnet_meta else '',
        'subnet_vlan': subnet_meta.vlan if subnet_meta else '',
        'subnet_gateway': subnet_meta.gateway if subnet_meta else '',
        'cells': cells
    }


def resolve_sla_period(inc_start, inc_end, inc_month):
    now = datetime.now()
    if inc_start and inc_end:
        try:
            sd = datetime.strptime(inc_start, '%Y-%m-%d').date()
            ed = datetime.strptime(inc_end, '%Y-%m-%d').date()
            if ed >= sd:
                days_cnt = (ed - sd).days + 1
                return sd, ed, days_cnt * 86400, f"{sd.strftime('%d %b %Y')} s/d {ed.strftime('%d %b %Y')} ({days_cnt} hari)"
        except ValueError:
            pass

    if inc_month and inc_month != 'All':
        try:
            y_str, m_str = inc_month.split('-')
            year_val = int(y_str)
            month_val = int(m_str)
            days_in_month = calendar.monthrange(year_val, month_val)[1]
            sd = datetime(year_val, month_val, 1).date()
            ed = datetime(year_val, month_val, days_in_month).date()
            return sd, ed, days_in_month * 86400, f"Bulan {inc_month} ({days_in_month} hari)"
        except ValueError:
            pass

    days_in_curr = calendar.monthrange(now.year, now.month)[1]
    sd = datetime(now.year, now.month, 1).date()
    ed = datetime(now.year, now.month, days_in_curr).date()
    return sd, ed, days_in_curr * 86400, f"Bulan Berjalan {now.strftime('%Y-%m')} ({days_in_curr} hari)"


def build_incident_analytics():
    from models import (
        IncidentLog, IncidentCategory, IncidentVendor,
        IncidentEscalationLevel, SlaTarget
    )
    inc_start = request.args.get('inc_start', '')
    inc_end = request.args.get('inc_end', '')
    inc_cat = request.args.get('inc_cat', 'All')
    inc_vendor = request.args.get('inc_vendor', 'All')
    inc_month = request.args.get('inc_month', 'All')
    inc_esc = request.args.get('inc_esc', 'All')
    inc_asset = request.args.get('inc_asset', 'All')

    all_incidents = IncidentLog.query.order_by(IncidentLog.incident_at.desc()).all()
    available_months = sorted({
        inc.incident_at.strftime('%Y-%m') for inc in all_incidents if inc.incident_at
    }, reverse=True)

    filtered = []
    for inc in all_incidents:
        if not inc.incident_at:
            continue
        inc_date = inc.incident_at.date()
        if inc_start:
            try:
                if inc_date < datetime.strptime(inc_start, '%Y-%m-%d').date():
                    continue
            except ValueError:
                pass
        if inc_end:
            try:
                if inc_date > datetime.strptime(inc_end, '%Y-%m-%d').date():
                    continue
            except ValueError:
                pass
        if inc_cat != 'All' and inc.issue_category != inc_cat:
            continue
        if inc_vendor != 'All' and inc.vendor != inc_vendor:
            continue
        if inc_month != 'All' and inc.incident_at.strftime('%Y-%m') != inc_month:
            continue
        if inc_esc != 'All' and (inc.escalation_level or 'L1 - Internal IT') != inc_esc:
            continue
        if inc_asset != 'All':
            if inc_asset == 'linked' and not inc.hardware_id:
                continue
            elif inc_asset != 'linked' and str(inc.hardware_id or '') != str(inc_asset):
                continue
        filtered.append(inc)

    total_incidents = len(filtered)
    closed_incidents = sum(1 for i in filtered if i.status == 'Closed')
    open_in_progress = sum(1 for i in filtered if i.status in ['Open', 'In Progress'])
    high_critical = sum(1 for i in filtered if i.priority in ['High', 'Critical'])
    escalated_count = sum(1 for i in filtered if (i.escalation_level or 'L1 - Internal IT') != 'L1 - Internal IT')

    total_seconds = sum(i.get_duration_seconds() for i in filtered)
    avg_res_hours = round((total_seconds / 3600.0) / total_incidents, 2) if total_incidents > 0 else 0.0
    avg_progress_label = format_seconds_duration(total_seconds / total_incidents) if total_incidents > 0 else "0m"
    closure_rate = round((closed_incidents / total_incidents) * 100.0, 1) if total_incidents > 0 else 0.0

    asset_map = {}
    for inc in filtered:
        if inc.hardware_id and inc.hardware:
            aid = inc.hardware_id
            if aid not in asset_map:
                asset_map[aid] = {
                    'hardware_id': aid,
                    'hostname': inc.hardware.hostname,
                    'category': inc.hardware.category,
                    'ip_address': inc.hardware.ip_address,
                    'location': inc.hardware.location,
                    'total': 0,
                    'open_count': 0,
                    'seconds': 0
                }
            asset_map[aid]['total'] += 1
            if inc.status != 'Closed':
                asset_map[aid]['open_count'] += 1
            asset_map[aid]['seconds'] += inc.get_duration_seconds()

    asset_incident_rows = []
    for item in sorted(asset_map.values(), key=lambda x: (-x['total'], -x['seconds'], x['hostname'])):
        asset_incident_rows.append({
            **item,
            'total_downtime': format_seconds_duration(item['seconds'])
        })

    sla_sd, sla_ed, period_seconds, sla_period_label = resolve_sla_period(inc_start, inc_end, inc_month)
    sla_period_incidents = [
        inc for inc in all_incidents
        if inc.incident_at
        and sla_sd <= inc.incident_at.date() <= sla_ed
        and inc.priority in ['High', 'Critical']
    ]

    sla_rows = []
    for target in SlaTarget.query.order_by(SlaTarget.name.asc()).all():
        matched = []
        for inc in sla_period_incidents:
            if target.target_type == 'vendor':
                if target.vendor_name and inc.vendor == target.vendor_name:
                    matched.append(inc)
            elif target.target_type == 'category':
                if target.category_name and inc.issue_category == target.category_name:
                    matched.append(inc)
            else:
                v_ok = (not target.vendor_name) or (inc.vendor == target.vendor_name)
                c_ok = (not target.category_name) or (inc.issue_category == target.category_name)
                if v_ok and c_ok:
                    matched.append(inc)

        downtime_sec = sum(i.get_duration_seconds() for i in matched)
        max_allowed_sec = period_seconds * max(0.0, (100.0 - float(target.sla_percent)) / 100.0)
        remaining_sec = max_allowed_sec - downtime_sec
        actual_uptime = max(0.0, round((1.0 - (downtime_sec / period_seconds)) * 100.0, 3)) if period_seconds > 0 else 100.0

        if downtime_sec > max_allowed_sec:
            sla_status = 'BREACHED'
            status_badge = 'danger'
        elif max_allowed_sec > 0 and remaining_sec <= (0.20 * max_allowed_sec):
            sla_status = 'WARNING'
            status_badge = 'warning'
        else:
            sla_status = 'AMAN'
            status_badge = 'success'

        if target.target_type == 'vendor':
            scope_label = f"Vendor: {target.vendor_name or '-'}"
        elif target.target_type == 'category':
            scope_label = f"Category: {target.category_name or '-'}"
        else:
            scope_label = f"Vendor: {target.vendor_name or 'All'} | Cat: {target.category_name or 'All'}"

        rem_label = format_seconds_duration(remaining_sec) if remaining_sec >= 0 else f"-{format_seconds_duration(abs(remaining_sec))} (Over)"

        sla_rows.append({
            'id': target.id,
            'name': target.name,
            'scope_label': scope_label,
            'sla_percent': target.sla_percent,
            'incident_count': len(matched),
            'downtime_label': format_seconds_duration(downtime_sec),
            'max_allowed_label': format_seconds_duration(max_allowed_sec),
            'remaining_label': rem_label,
            'actual_uptime': actual_uptime,
            'sla_status': sla_status,
            'status_badge': status_badge,
        })

    cat_map = {ic.name: {'category': ic.name, 'total': 0, 'closed': 0, 'seconds': 0} for ic in IncidentCategory.query.order_by(IncidentCategory.name.asc()).all()}
    for inc in filtered:
        cname = inc.issue_category or 'Uncategorized'
        if cname not in cat_map:
            cat_map[cname] = {'category': cname, 'total': 0, 'closed': 0, 'seconds': 0}
        cat_map[cname]['total'] += 1
        if inc.status == 'Closed':
            cat_map[cname]['closed'] += 1
        cat_map[cname]['seconds'] += inc.get_duration_seconds()

    category_rows = []
    for item in sorted(cat_map.values(), key=lambda x: (-x['total'], x['category'])):
        t_cnt = item['total']
        category_rows.append({
            'category': item['category'],
            'total': t_cnt,
            'closed': item['closed'],
            'avg_hours': round((item['seconds'] / 3600.0) / t_cnt, 2) if t_cnt > 0 else 0.0
        })

    vendor_map = {iv.name: {'vendor': iv.name, 'total': 0, 'closed': 0, 'seconds': 0} for iv in IncidentVendor.query.order_by(IncidentVendor.name.asc()).all()}
    for inc in filtered:
        vname = inc.vendor or 'Unassigned'
        if vname not in vendor_map:
            vendor_map[vname] = {'vendor': vname, 'total': 0, 'closed': 0, 'seconds': 0}
        vendor_map[vname]['total'] += 1
        if inc.status == 'Closed':
            vendor_map[vname]['closed'] += 1
        vendor_map[vname]['seconds'] += inc.get_duration_seconds()

    vendor_rows = []
    for item in sorted(vendor_map.values(), key=lambda x: (-x['total'], x['vendor'])):
        t_cnt = item['total']
        vendor_rows.append({
            'vendor': item['vendor'],
            'total': t_cnt,
            'closed': item['closed'],
            'avg_duration': format_seconds_duration(item['seconds'] / t_cnt) if t_cnt > 0 else "0m"
        })

    esc_objs = IncidentEscalationLevel.query.order_by(IncidentEscalationLevel.id.asc()).all()
    esc_levels = [e.name for e in esc_objs]
    esc_color_map = {e.name: e.badge_color for e in esc_objs}
    esc_map = {e.name: {'level': e.name, 'badge_color': e.badge_color, 'total': 0, 'open_progress': 0, 'closed': 0, 'seconds': 0} for e in esc_objs}
    for inc in filtered:
        lvl = inc.escalation_level or 'L1 - Internal IT'
        if lvl not in esc_map:
            esc_map[lvl] = {'level': lvl, 'badge_color': 'secondary', 'total': 0, 'open_progress': 0, 'closed': 0, 'seconds': 0}
        esc_map[lvl]['total'] += 1
        if inc.status == 'Closed':
            esc_map[lvl]['closed'] += 1
        else:
            esc_map[lvl]['open_progress'] += 1
        esc_map[lvl]['seconds'] += inc.get_duration_seconds()

    escalation_rows = []
    for lvl_item in esc_map.values():
        t_cnt = lvl_item['total']
        escalation_rows.append({
            **lvl_item,
            'avg_duration': format_seconds_duration(lvl_item['seconds'] / t_cnt) if t_cnt > 0 else "0m"
        })

    week_map = {}
    for inc in filtered:
        monday = inc.incident_at.date() - timedelta(days=inc.incident_at.weekday())
        w_key = monday.strftime('%Y-%m-%d')
        if w_key not in week_map:
            week_map[w_key] = {'label': monday.strftime('%d %b'), 'total': 0, 'closed': 0, 'open_progress': 0}
        week_map[w_key]['total'] += 1
        if inc.status == 'Closed':
            week_map[w_key]['closed'] += 1
        else:
            week_map[w_key]['open_progress'] += 1

    weekly_rows = [week_map[k] for k in sorted(week_map.keys())]

    return {
        'incidents': filtered,
        'available_months': available_months,
        'incident_categories': [c.name for c in IncidentCategory.query.order_by(IncidentCategory.name.asc()).all()],
        'incident_vendors': [v.name for v in IncidentVendor.query.order_by(IncidentVendor.name.asc()).all()],
        'escalation_levels': esc_levels,
        'escalation_color_map': esc_color_map,
        'sla_period_label': sla_period_label,
        'sla_rows': sla_rows,
        'asset_incident_rows': asset_incident_rows,
        'kpis': {
            'total_incidents': total_incidents,
            'closed_incidents': closed_incidents,
            'open_in_progress': open_in_progress,
            'avg_res_hours': avg_res_hours,
            'high_critical': high_critical,
            'escalated_count': escalated_count,
            'avg_progress_label': avg_progress_label,
            'closure_rate': closure_rate,
        },
        'category_rows': category_rows,
        'vendor_rows': vendor_rows,
        'escalation_rows': escalation_rows,
        'weekly_rows': weekly_rows,
    }