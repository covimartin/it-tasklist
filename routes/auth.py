import json
import os
import secrets
import shutil
from datetime import datetime, timedelta
from flask import Blueprint, current_app, flash, jsonify, redirect, render_template, request, send_file, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from extensions import db
from models import MENU_PERMISSION_SCHEMA, PERMISSION_ACTIONS, User
from utils import (
    dispatch_proactive_alert, get_alert_settings, log_audit,
    refresh_current_user, run_daily_digest_check, send_reset_email, set_app_setting
)

auth_bp = Blueprint('auth', __name__)

SCHEMA_MODULE_KEYS = [key for key, _ in MENU_PERMISSION_SCHEMA]


def _extract_form_module_keys(form_data):
    keys = list(SCHEMA_MODULE_KEYS)
    seen = set(keys)
    for field_name in form_data.keys():
        candidate = None
        if field_name.startswith('perm__'):
            # Format: perm__<module>__<action>
            rest = field_name[6:]
            for act in PERMISSION_ACTIONS:
                suffix = f'__{act}'
                if rest.endswith(suffix):
                    candidate = rest[:-len(suffix)]
                    break
        elif field_name.startswith('perm_'):
            # Format: perm_<module>_<action>
            rest = field_name[5:]
            for act in PERMISSION_ACTIONS:
                suffix = f'_{act}'
                if rest.endswith(suffix):
                    candidate = rest[:-len(suffix)]
                    break
        else:
            for act in PERMISSION_ACTIONS:
                suffix = f'_{act}'
                if field_name.endswith(suffix):
                    candidate = field_name[:-len(suffix)]
                    break

        if candidate == 'incident_summary':
            candidate = 'incidents'
        if candidate and candidate not in seen:
            seen.add(candidate)
            keys.append(candidate)
    return keys


def _is_checked(form_data, *names):
    for name in names:
        val = form_data.get(name)
        if val is not None and str(val).strip().lower() in ('1', 'true', 'on', 'yes'):
            return True
    return False


def _build_permissions_from_form(form_data):
    perms_dict = {}
    for mod in _extract_form_module_keys(form_data):
        v = _is_checked(form_data, f'perm_{mod}_view', f'perm__{mod}__view', f'{mod}_view')
        a = _is_checked(form_data, f'perm_{mod}_add', f'perm__{mod}__add', f'{mod}_add')
        e = _is_checked(form_data, f'perm_{mod}_edit', f'perm__{mod}__edit', f'{mod}_edit')
        d = _is_checked(form_data, f'perm_{mod}_delete', f'perm__{mod}__delete', f'{mod}_delete')
        if a or e or d:
            v = True
        perms_dict[mod] = {'view': v, 'add': a, 'edit': e, 'delete': d}
    return perms_dict


@auth_bp.route('/', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = User.query.filter_by(username=username).first() if username else None
        if user and check_password_hash(user.password, password):
            session['user_id'] = user.id
            session['username'] = user.username
            session['role'] = user.role
            log_audit('Auth', 'LOGIN', f'User {user.username} berhasil login ke dashboard.', user.username, user.role)
            db.session.commit()
            refresh_current_user()
            flash(f'Selamat datang, {user.username}!', 'success')
            return redirect(url_for('dashboard'))
        else:
            flash('Username atau password salah!', 'danger')

    return render_template('login.html')


@auth_bp.route('/logout')
def logout():
    if 'username' in session:
        log_audit('Auth', 'LOGOUT', f"User {session.get('username')} logout dari sistem.")
        db.session.commit()
    session.clear()
    flash('Anda telah logout.', 'info')
    return redirect(url_for('login'))


@auth_bp.route('/change_password', methods=['POST'])
def change_password():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    current_password = request.form.get('current_password', '')
    new_password = request.form.get('new_password', '')
    confirm_password = request.form.get('confirm_password', '')
    return_tab = request.form.get('return_tab', 'tasks')

    if not current_password or not new_password or not confirm_password:
        flash('Semua field ganti password wajib diisi!', 'danger')
        return redirect(url_for('dashboard', tab=return_tab))

    if new_password != confirm_password:
        flash('Konfirmasi password baru tidak cocok!', 'danger')
        return redirect(url_for('dashboard', tab=return_tab))

    if len(new_password) < 6:
        flash('Password baru minimal 6 karakter!', 'warning')
        return redirect(url_for('dashboard', tab=return_tab))

    user = User.query.get(session['user_id'])
    if not user or not check_password_hash(user.password, current_password):
        flash('Password saat ini salah!', 'danger')
        return redirect(url_for('dashboard', tab=return_tab))

    user.password = generate_password_hash(new_password)
    log_audit('Auth', 'CHANGE_PASSWORD', f'User {user.username} mengganti password akun sendiri.')
    db.session.commit()
    flash('Password berhasil diperbarui!', 'success')
    return redirect(url_for('dashboard', tab=return_tab))


@auth_bp.route('/forgot_password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email_input = request.form.get('email', '').strip().lower()
        user = User.query.filter(
            db.func.lower(User.email) == email_input,
            User.role == 'super_admin'
        ).first()

        if user:
            token = secrets.token_urlsafe(32)
            user.reset_token = token
            user.reset_token_expires = datetime.now() + timedelta(minutes=30)
            db.session.commit()

            reset_link = url_for('reset_password', token=token, _external=True)
            try:
                send_reset_email(user.email, reset_link)
                flash('Link reset password telah dikirim ke email Administrator (Super Admin).', 'info')
            except Exception:
                flash('Gagal mengirim email. Periksa konfigurasi SMTP di app.py.', 'danger')
        else:
            flash('Email tidak terdaftar sebagai Administrator (Super Admin).', 'warning')

        return redirect(url_for('login'))

    return render_template('forgot_password.html')


@auth_bp.route('/reset_password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    user = User.query.filter_by(reset_token=token, role='super_admin').first()
    if not user or not user.reset_token_expires or user.reset_token_expires < datetime.now():
        flash('Link reset password tidak valid atau sudah kedaluwarsa.', 'danger')
        return redirect(url_for('forgot_password'))

    if request.method == 'POST':
        new_pass = request.form.get('new_password', '')
        confirm_pass = request.form.get('confirm_password', '')

        if len(new_pass) < 6:
            flash('Password baru minimal 6 karakter.', 'warning')
            return render_template('reset_password.html', token=token)
        if new_pass != confirm_pass:
            flash('Konfirmasi password tidak cocok.', 'danger')
            return render_template('reset_password.html', token=token)

        user.password = generate_password_hash(new_pass)
        user.reset_token = None
        user.reset_token_expires = None
        log_audit('Auth', 'RESET_PASSWORD', f'Reset password via token email untuk {user.username}.', user.username, user.role)
        db.session.commit()

        flash('Password Administrator berhasil direset. Silakan login.', 'success')
        return redirect(url_for('login'))

    return render_template('reset_password.html', token=token)


@auth_bp.route('/save_alert_settings', methods=['POST'])
def save_alert_settings():
    if session.get('role') != 'super_admin':
        flash('Akses ditolak!', 'danger')
        return redirect(url_for('dashboard'))

    set_app_setting('alert_tg_enabled', '1' if request.form.get('tg_enabled') else '0')
    set_app_setting('alert_tg_token', request.form.get('tg_token', '').strip())
    set_app_setting('alert_tg_chat_id', request.form.get('tg_chat_id', '').strip())

    set_app_setting('alert_email_enabled', '1' if request.form.get('email_enabled') else '0')
    set_app_setting('alert_email_to', request.form.get('email_to', '').strip())
    set_app_setting('alert_smtp_server', request.form.get('smtp_server', '').strip() or 'smtp.gmail.com')
    set_app_setting('alert_smtp_port', request.form.get('smtp_port', '').strip() or '587')
    set_app_setting('alert_smtp_user', request.form.get('smtp_user', '').strip())

    new_smtp_pass = request.form.get('smtp_pass', '').strip()
    if new_smtp_pass:
        set_app_setting('alert_smtp_pass', new_smtp_pass)

    set_app_setting('alert_on_uptime_down', '1' if request.form.get('on_uptime_down') else '0')
    set_app_setting('alert_on_incident_new', '1' if request.form.get('on_incident_new') else '0')
    set_app_setting('alert_on_daily_digest', '1' if request.form.get('on_daily_digest') else '0')

    interval_raw = request.form.get('bg_interval_sec', '300').strip()
    interval_val = max(int(interval_raw), 60) if interval_raw.isdigit() else 300
    set_app_setting('alert_bg_interval_sec', str(interval_val))

    log_audit('System', 'UPDATE_ALERTS', 'Memperbarui konfigurasi notifikasi Telegram Bot & SMTP Email Alert.')
    db.session.commit()
    flash('Konfigurasi Notifikasi Proaktif (Telegram & Email) berhasil disimpan!', 'success')
    return redirect(url_for('dashboard', tab='users'))


@auth_bp.route('/test_proactive_alert', methods=['POST'])
def test_proactive_alert():
    if session.get('role') != 'super_admin':
        flash('Akses ditolak!', 'danger')
        return redirect(url_for('dashboard'))

    action_type = request.form.get('action_type', 'test')
    if action_type == 'digest':
        sent, detail = run_daily_digest_check(force=True)
        if sent and detail:
            summary = ', '.join([f"{ch}: {'OK' if ok else msg}" for ch, ok, msg in detail])
            flash(f'Daily Digest dikirim -> {summary}', 'info')
        else:
            flash('Channel Telegram/Email belum diisi. Lengkapi konfigurasi lalu Simpan terlebih dahulu.', 'warning')
        return redirect(url_for('dashboard', tab='users'))

    cfg = get_alert_settings()
    if not (cfg['tg_token'] and cfg['tg_chat_id']) and not cfg['email_to']:
        flash('Isi minimal Telegram (Bot Token + Chat ID) atau Email Penerima lalu klik Simpan terlebih dahulu.', 'warning')
        return redirect(url_for('dashboard', tab='users'))

    results = dispatch_proactive_alert(
        'test',
        'TEST NOTIFIKASI REAL-TIME BERHASIL',
        [
            f"Penguji: {session.get('username', 'super_admin')}",
            "Status: Koneksi ke IT Task Center aktif dan siap mengirim alert otomatis."
        ],
        force_send=True
    )
    if not results:
        flash('Tidak ada channel alert yang aktif.', 'warning')
    else:
        for ch, ok, msg in results:
            flash(f'Test {ch}: {"BERHASIL (" + msg + ")" if ok else "GAGAL (" + msg + ")"}', 'success' if ok else 'danger')
    return redirect(url_for('dashboard', tab='users'))


@auth_bp.route('/backup_database')
def backup_database():
    if session.get('role') != 'super_admin':
        flash('Akses ditolak!', 'danger')
        return redirect(url_for('dashboard'))

    db.session.commit()
    db_path = os.path.join(current_app.instance_path, 'it_tasks.db')
    if not os.path.exists(db_path):
        db_path = os.path.abspath('it_tasks.db')

    if not os.path.exists(db_path):
        flash('File database tidak ditemukan di server!', 'danger')
        return redirect(url_for('dashboard', tab='users'))

    log_audit('System', 'BACKUP_DB', 'Super Admin mengunduh backup database SQLite.')
    db.session.commit()

    timestamp_str = datetime.now().strftime('%Y%m%d_%H%M%S')
    return send_file(
        db_path,
        as_attachment=True,
        download_name=f"Backup_IT_TaskCenter_{timestamp_str}.db",
        mimetype="application/octet-stream"
    )


@auth_bp.route('/restore_database', methods=['POST'])
def restore_database():
    if session.get('role') != 'super_admin':
        flash('Akses ditolak!', 'danger')
        return redirect(url_for('dashboard'))

    uploaded_file = request.files.get('db_file')
    if not uploaded_file or not uploaded_file.filename.endswith('.db'):
        flash('Pilih file backup database dengan ekstensi .db yang valid!', 'danger')
        return redirect(url_for('dashboard', tab='users'))

    header_bytes = uploaded_file.read(16)
    uploaded_file.seek(0)
    if not header_bytes.startswith(b'SQLite format 3'):
        flash('File yang diunggah bukan file database SQLite 3 yang valid!', 'danger')
        return redirect(url_for('dashboard', tab='users'))

    db_path = os.path.join(current_app.instance_path, 'it_tasks.db')
    if not os.path.exists(db_path):
        db_path = os.path.abspath('it_tasks.db')

    backup_before_restore = f"{db_path}.pre_restore_{datetime.now().strftime('%Y%m%d_%H%M%S')}.bak"
    db.session.remove()
    db.engine.dispose()

    if os.path.exists(db_path):
        shutil.copy2(db_path, backup_before_restore)
    uploaded_file.save(db_path)

    flash('Database berhasil di-restore! Silakan periksa data Anda.', 'success')
    return redirect(url_for('dashboard', tab='users'))


@auth_bp.route('/add_user', methods=['POST'])
def add_user():
    if session.get('role') != 'super_admin':
        flash('Akses ditolak!', 'danger')
        return redirect(url_for('dashboard'))

    username = request.form.get('username', '').strip()
    email = request.form.get('email', '').strip() or None
    password = request.form.get('password', '')
    role = request.form.get('role', 'user')

    if role not in ['super_admin', 'admin', 'user']:
        role = 'user'

    if not username or len(password) < 6:
        flash('Username wajib diisi dan password minimal 6 karakter!', 'danger')
        return redirect(url_for('dashboard', tab='users'))

    if User.query.filter_by(username=username).first():
        flash(f'Username "{username}" sudah digunakan!', 'warning')
        return redirect(url_for('dashboard', tab='users'))

    if email and User.query.filter_by(email=email).first():
        flash(f'Email "{email}" sudah terdaftar pada akun lain!', 'warning')
        return redirect(url_for('dashboard', tab='users'))

    perms_dict = _build_permissions_from_form(request.form)
    new_user = User(
        username=username,
        email=email if role == 'super_admin' else None,
        password=generate_password_hash(password),
        role=role,
        permissions=json.dumps(perms_dict)
    )
    db.session.add(new_user)
    log_audit('Users', 'CREATE', f'Membuat user baru "{username}" dengan role {role}.')
    db.session.commit()
    flash(f'User "{username}" ({role}) berhasil dibuat!', 'success')
    return redirect(url_for('dashboard', tab='users'))


@auth_bp.route('/edit_user/<int:target_user_id>', methods=['POST'])
def edit_user(target_user_id):
    if session.get('role') != 'super_admin':
        flash('Akses ditolak!', 'danger')
        return redirect(url_for('dashboard'))

    target_user = User.query.get_or_404(target_user_id)
    new_username = request.form.get('username', '').strip()
    new_role = request.form.get('role', target_user.role)
    new_email = request.form.get('email', '').strip() or None
    new_password = request.form.get('new_password', '')

    if not new_username:
        flash('Username tidak boleh kosong!', 'danger')
        return redirect(url_for('dashboard', tab='users'))

    if new_role not in ['super_admin', 'admin', 'user']:
        new_role = target_user.role

    if target_user.id == session.get('user_id') and new_role != 'super_admin':
        other_super = User.query.filter(User.id != target_user.id, User.role == 'super_admin').count()
        if other_super == 0:
            flash('Tidak dapat menurunkan role akun Anda karena belum ada Super Admin lain!', 'warning')
            return redirect(url_for('dashboard', tab='users'))

    existing_uname = User.query.filter(User.username == new_username, User.id != target_user.id).first()
    if existing_uname:
        flash(f'Username "{new_username}" sudah digunakan akun lain!', 'warning')
        return redirect(url_for('dashboard', tab='users'))

    if new_role == 'super_admin' and new_email:
        existing_email = User.query.filter(User.email == new_email, User.id != target_user.id).first()
        if existing_email:
            flash(f'Email "{new_email}" sudah digunakan akun lain!', 'warning')
            return redirect(url_for('dashboard', tab='users'))

    if new_password and len(new_password) < 6:
        flash('Password baru minimal 6 karakter!', 'warning')
        return redirect(url_for('dashboard', tab='users'))

    target_user.username = new_username
    target_user.role = new_role
    target_user.email = new_email if new_role == 'super_admin' else None

    if new_password:
        target_user.password = generate_password_hash(new_password)

    if new_role != 'super_admin':
        has_perm_fields = any(k.startswith('perm_') or k.endswith(('_view', '_add', '_edit', '_delete')) for k in request.form.keys())
        if has_perm_fields:
            perms_dict = _build_permissions_from_form(request.form)
            target_user.permissions = json.dumps(perms_dict)

    log_audit('Users', 'UPDATE', f'Mengubah profil/role/hak akses user "{target_user.username}" ({target_user.role}).')
    db.session.commit()

    if target_user.id == session.get('user_id'):
        session['username'] = target_user.username
        session['role'] = target_user.role
        refresh_current_user()

    flash(f'Data user "{target_user.username}" berhasil diperbarui!', 'success')
    return redirect(url_for('dashboard', tab='users'))


@auth_bp.route('/update_user_permissions/<int:target_user_id>', methods=['POST'])
def update_user_permissions(target_user_id):
    if session.get('role') != 'super_admin':
        if request.is_json:
            return jsonify({'ok': False, 'message': 'Akses ditolak!'}), 403
        flash('Akses ditolak!', 'danger')
        return redirect(url_for('dashboard'))

    target_user = User.query.get_or_404(target_user_id)
    if target_user.role == 'super_admin':
        if request.is_json:
            return jsonify({'ok': False, 'message': 'Role Super Admin otomatis memiliki semua hak akses.'}), 400
        flash('Super Admin otomatis memiliki penuh seluruh hak akses.', 'info')
        return redirect(url_for('dashboard', tab='users'))

    perms_dict = {}
    if request.is_json:
        payload = request.get_json(silent=True) or {}
        raw_perms = payload.get('permissions', payload)
        all_keys = set(SCHEMA_MODULE_KEYS) | (set(raw_perms.keys()) if isinstance(raw_perms, dict) else set())
        for mod in all_keys:
            norm_mod = 'incidents' if mod == 'incident_summary' else mod
            mod_data = raw_perms.get(mod, {}) if isinstance(raw_perms, dict) else {}
            v = bool(mod_data.get('view', False))
            a = bool(mod_data.get('add', False))
            e = bool(mod_data.get('edit', False))
            d = bool(mod_data.get('delete', False))
            if a or e or d:
                v = True
            perms_dict[norm_mod] = {'view': v, 'add': a, 'edit': e, 'delete': d}
    else:
        perms_dict = _build_permissions_from_form(request.form)

    target_user.permissions = json.dumps(perms_dict)
    log_audit('Users', 'UPDATE_PERMISSIONS', f'Memperbarui hak akses (RBAC) untuk user "{target_user.username}".')
    db.session.commit()
    if target_user.id == session.get('user_id'):
        refresh_current_user()

    if request.is_json:
        return jsonify({'ok': True, 'message': f'Hak akses "{target_user.username}" berhasil disimpan!'})

    flash(f'Hak akses untuk user "{target_user.username}" berhasil disimpan!', 'success')
    return redirect(url_for('dashboard', tab='users'))


@auth_bp.route('/admin_reset_password/<int:target_user_id>', methods=['POST'])
def admin_reset_password(target_user_id):
    if session.get('role') != 'super_admin':
        flash('Akses ditolak!', 'danger')
        return redirect(url_for('dashboard'))

    target_user = User.query.get_or_404(target_user_id)
    new_password = request.form.get('new_password', '')
    confirm_password = request.form.get('confirm_password', '')

    if len(new_password) < 6:
        flash('Password baru minimal 6 karakter!', 'warning')
        return redirect(url_for('dashboard', tab='users'))

    if new_password != confirm_password:
        flash('Konfirmasi password baru tidak cocok!', 'danger')
        return redirect(url_for('dashboard', tab='users'))

    target_user.password = generate_password_hash(new_password)
    log_audit('Users', 'RESET_PASSWORD', f'Super Admin mereset password user "{target_user.username}".')
    db.session.commit()
    flash(f'Password untuk "{target_user.username}" berhasil direset!', 'success')
    return redirect(url_for('dashboard', tab='users'))


@auth_bp.route('/delete_user/<int:target_user_id>')
def delete_user(target_user_id):
    if session.get('role') != 'super_admin':
        flash('Akses ditolak!', 'danger')
        return redirect(url_for('dashboard'))

    if target_user_id == session.get('user_id'):
        flash('Anda tidak dapat menghapus akun Anda sendiri yang sedang login!', 'warning')
        return redirect(url_for('dashboard', tab='users'))

    target_user = User.query.get_or_404(target_user_id)
    uname = target_user.username
    db.session.delete(target_user)
    log_audit('Users', 'DELETE', f'Menghapus user "{uname}".')
    db.session.commit()
    flash(f'User "{uname}" berhasil dihapus!', 'warning')
    return redirect(url_for('dashboard', tab='users'))