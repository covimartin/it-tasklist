import io
from datetime import datetime
from flask import Blueprint, flash, jsonify, redirect, request, send_file, session, url_for
from openpyxl import Workbook
from extensions import db
from models import Credential, CredentialCategory
from utils import encrypt_secret, log_audit, require_perm

credentials_bp = Blueprint('credentials', __name__)


@credentials_bp.route('/add_cred_category', methods=['POST'])
def add_cred_category():
    if session.get('role') != 'super_admin':
        flash('Hanya Super Admin yang dapat menambah sub-menu Kredensial!', 'danger')
        return redirect(url_for('dashboard', tab='credentials'))

    name = request.form.get('cred_cat_name', '').strip()
    if name:
        if not CredentialCategory.query.filter_by(name=name).first():
            db.session.add(CredentialCategory(name=name))
            log_audit('CredentialCategories', 'CREATE', f'Menambah sub-menu kredensial "{name}".')
            db.session.commit()
            flash(f'Sub-menu kredensial "{name}" berhasil ditambahkan!', 'success')
        else:
            flash(f'Sub-menu "{name}" sudah ada!', 'warning')
    return redirect(url_for('dashboard', tab='credentials'))


@credentials_bp.route('/edit_cred_category/<int:cc_id>', methods=['POST'])
def edit_cred_category(cc_id):
    if session.get('role') != 'super_admin':
        flash('Hanya Super Admin yang dapat mengubah sub-menu Kredensial!', 'danger')
        return redirect(url_for('dashboard', tab='credentials'))

    cc = CredentialCategory.query.get_or_404(cc_id)
    new_name = request.form.get('cred_cat_name', '').strip()
    if not new_name:
        flash('Nama sub-menu tidak boleh kosong!', 'danger')
        return redirect(url_for('dashboard', tab='credentials'))

    existing = CredentialCategory.query.filter(CredentialCategory.name == new_name, CredentialCategory.id != cc.id).first()
    if existing:
        flash(f'Sub-menu "{new_name}" sudah ada!', 'warning')
        return redirect(url_for('dashboard', tab='credentials'))

    old_name = cc.name
    cc.name = new_name
    Credential.query.filter_by(category=old_name).update({'category': new_name})
    log_audit('CredentialCategories', 'UPDATE', f'Mengubah sub-menu kredensial "{old_name}" menjadi "{new_name}".')
    db.session.commit()
    flash(f'Sub-menu "{old_name}" diubah menjadi "{new_name}"!', 'success')
    return redirect(url_for('dashboard', tab='credentials'))


@credentials_bp.route('/delete_cred_category/<int:cc_id>')
def delete_cred_category(cc_id):
    if session.get('role') != 'super_admin':
        flash('Hanya Super Admin yang dapat menghapus sub-menu Kredensial!', 'danger')
        return redirect(url_for('dashboard', tab='credentials'))

    cc = CredentialCategory.query.get_or_404(cc_id)
    if CredentialCategory.query.count() <= 1:
        flash('Minimal harus menyisakan 1 sub-menu Kredensial!', 'warning')
        return redirect(url_for('dashboard', tab='credentials'))

    fallback = CredentialCategory.query.filter(CredentialCategory.id != cc.id).first()
    Credential.query.filter_by(category=cc.name).update({'category': fallback.name})
    old_name = cc.name
    db.session.delete(cc)
    log_audit('CredentialCategories', 'DELETE', f'Menghapus sub-menu kredensial "{old_name}".')
    db.session.commit()
    flash(f'Sub-menu "{old_name}" dihapus. Kredensial dipindah ke "{fallback.name}".', 'info')
    return redirect(url_for('dashboard', tab='credentials'))


@credentials_bp.route('/add_credential', methods=['POST'])
def add_credential():
    guard = require_perm('credentials', 'add', {'tab': 'credentials'})
    if guard:
        return guard

    hw_raw = request.form.get('hardware_id', '').strip()
    hardware_id = int(hw_raw) if hw_raw.isdigit() else None

    rot_days = int(request.form.get('rotation_days', 90) or 90)
    plain_pw = request.form['password']
    plain_2fa = request.form.get('secret_2fa', '').strip()

    cred = Credential(
        category=request.form.get('category', 'General'),
        hardware_id=hardware_id,
        name=request.form['name'].strip(),
        ip_address=request.form['ip_address'].strip(),
        access_url=request.form.get('access_url', '').strip() or None,
        username=request.form['username'].strip(),
        password=encrypt_secret(plain_pw),
        secret_2fa=encrypt_secret(plain_2fa) if plain_2fa else None,
        criticality=request.form.get('criticality', 'Standard'),
        last_rotated=datetime.now().date(),
        rotation_days=rot_days,
        remarks=request.form.get('remarks', '').strip()
    )
    db.session.add(cred)
    log_audit('Credentials', 'CREATE', f'Menambah kredensial terenkripsi "{cred.name}" ({cred.ip_address}).')
    db.session.commit()
    flash('Kredensial terenkripsi berhasil disimpan!', 'success')
    return redirect(url_for('dashboard', tab='credentials'))


@credentials_bp.route('/edit_credential/<int:cred_id>', methods=['POST'])
def edit_credential(cred_id):
    guard = require_perm('credentials', 'edit', {'tab': 'credentials'})
    if guard:
        return guard

    cred = Credential.query.get_or_404(cred_id)
    hw_raw = request.form.get('hardware_id', '').strip()
    cred.hardware_id = int(hw_raw) if hw_raw.isdigit() else None

    cred.category = request.form.get('category', cred.category)
    cred.name = request.form['name'].strip()
    cred.ip_address = request.form['ip_address'].strip()
    cred.access_url = request.form.get('access_url', '').strip() or None
    cred.username = request.form['username'].strip()
    cred.criticality = request.form.get('criticality', 'Standard')
    cred.rotation_days = int(request.form.get('rotation_days', 90) or 90)
    cred.remarks = request.form.get('remarks', '').strip()

    new_pw = request.form.get('password', '')
    if new_pw:
        if new_pw != cred.get_plain_password():
            cred.last_rotated = datetime.now().date()
        cred.password = encrypt_secret(new_pw)

    new_2fa = request.form.get('secret_2fa', '').strip()
    if new_2fa:
        cred.secret_2fa = encrypt_secret(new_2fa)
    elif request.form.get('clear_2fa') == '1':
        cred.secret_2fa = None

    log_audit('Credentials', 'UPDATE', f'Mengedit kredensial "{cred.name}" ({cred.ip_address}).')
    db.session.commit()
    flash('Kredensial berhasil diperbarui!', 'success')
    return redirect(url_for('dashboard', tab='credentials'))


@credentials_bp.route('/rotate_credential/<int:cred_id>', methods=['GET', 'POST'])
def rotate_credential(cred_id):
    guard = require_perm('credentials', 'edit', {'tab': 'credentials'})
    if guard:
        return guard

    cred = Credential.query.get_or_404(cred_id)
    today = datetime.now().date()

    new_pw = (request.form.get('new_password') or request.form.get('password') or '').strip()
    if new_pw:
        cred.password = encrypt_secret(new_pw)

    new_2fa = (request.form.get('new_secret_2fa') or request.form.get('secret_2fa') or '').strip()
    if new_2fa:
        cred.secret_2fa = encrypt_secret(new_2fa)

    cred.last_rotated = today
    rot_note = (request.form.get('rotation_notes') or request.form.get('remarks') or '').strip()
    if rot_note:
        prev = cred.remarks or ''
        cred.remarks = f"{prev}\n[Rotated {today}] {rot_note}".strip()

    log_audit('Credentials', 'ROTATE', f'Mencatat rotasi kredensial "{cred.name}" ({cred.ip_address}).')
    db.session.commit()
    flash(f'Jadwal rotasi kredensial "{cred.name}" diperbarui ({today.strftime("%Y-%m-%d")})!', 'success')
    return redirect(url_for('dashboard', tab='credentials'))


@credentials_bp.route('/reveal_credential_secret/<int:cred_id>', methods=['POST'])
def reveal_credential_secret(cred_id):
    guard = require_perm('credentials', 'view', is_json=True)
    if guard:
        return guard

    cred = Credential.query.get_or_404(cred_id)
    field_type = request.form.get('field_type', 'password')
    log_audit('Credentials', 'REVEAL_SECRET', f'Membuka/menyalin {field_type.upper()} untuk "{cred.name}" ({cred.ip_address}).')
    db.session.commit()

    if field_type == '2fa':
        return jsonify({'ok': True, 'value': cred.get_plain_secret_2fa() or ''})
    return jsonify({'ok': True, 'value': cred.get_plain_password() or ''})


@credentials_bp.route('/delete_credential/<int:cred_id>')
def delete_credential(cred_id):
    guard = require_perm('credentials', 'delete', {'tab': 'credentials'})
    if guard:
        return guard

    cred = Credential.query.get_or_404(cred_id)
    cname = cred.name
    db.session.delete(cred)
    log_audit('Credentials', 'DELETE', f'Menghapus kredensial "{cname}".')
    db.session.commit()
    flash('Kredensial berhasil dihapus!', 'warning')
    return redirect(url_for('dashboard', tab='credentials'))


@credentials_bp.route('/export_credentials_excel')
def export_credentials_excel():
    guard = require_perm('credentials', 'view', {'tab': 'credentials'})
    if guard:
        return guard

    creds = Credential.query.order_by(Credential.category.asc(), Credential.name.asc()).all()
    wb = Workbook()
    ws = wb.active
    ws.title = "IT Credentials Vault"
    ws.append([
        'No', 'Sub-Menu / Category', 'Linked Asset', 'Device / System Name',
        'IP Address', 'Access URL', 'Username', 'Password (Decrypted)',
        '2FA / Recovery Key', 'Criticality', 'Last Rotated', 'Remarks'
    ])

    for idx, c in enumerate(creds, start=1):
        ws.append([
            idx, c.category, c.hardware.hostname if c.hardware else '-',
            c.name, c.ip_address, c.access_url or '-', c.username,
            c.get_plain_password(), c.get_plain_secret_2fa() or '-',
            c.criticality,
            c.last_rotated.strftime('%Y-%m-%d') if c.last_rotated else '-',
            c.remarks or '-'
        ])

    output = io.BytesIO()
    wb.save(output)
    output.seek(0)
    log_audit('Credentials', 'EXPORT_DECRYPTED', f'Mengekspor {len(creds)} data kredensial ke Excel.')
    db.session.commit()
    return send_file(
        output,
        as_attachment=True,
        download_name=f"IT_Credentials_Vault_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx",
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )