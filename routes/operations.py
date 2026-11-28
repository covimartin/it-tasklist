import io
from datetime import datetime, timedelta
from flask import Blueprint, flash, jsonify, redirect, request, send_file, session, url_for
from openpyxl import Workbook
from extensions import db
from models import (
    ChangeRequest, Contact, DeviceMonitor, ItNote,
    LicenseContract, PreventiveMaintenance
)
from utils import (
    dispatch_proactive_alert, generate_next_code,
    log_audit, probe_tcp_host, require_perm
)

operations_bp = Blueprint('operations', __name__)


def _evaluate_monitor_transition(mon, prev_status, new_status, latency):
    """Mengirim notifikasi proaktif saat status monitor berubah ONLINE <-> OFFLINE."""
    if prev_status == new_status:
        return
    if new_status == 'OFFLINE':
        dispatch_proactive_alert(
            'uptime',
            f"HOST DOWN / OFFLINE: {mon.name}",
            [
                f"Target: {mon.host_ip}:{mon.check_port}",
                f"Role: {mon.device_role}",
                f"Status Sebelumnya: {prev_status} -> Sekarang: OFFLINE"
            ]
        )
    elif new_status == 'ONLINE' and prev_status == 'OFFLINE':
        dispatch_proactive_alert(
            'uptime',
            f"HOST RECOVERED / ONLINE: {mon.name}",
            [
                f"Target: {mon.host_ip}:{mon.check_port}",
                f"Role: {mon.device_role}",
                f"Latency: {latency} ms (Pulih dari OFFLINE)"
            ]
        )


# ==========================================
# 1. LIVE UPTIME MONITOR (uptime_monitor)
# ==========================================
@operations_bp.route('/add_monitor', methods=['POST'])
def add_monitor():
    guard = require_perm('uptime_monitor', 'add', {'tab': 'uptime_monitor'})
    if guard:
        return guard

    name = request.form['name'].strip()
    host_ip = request.form['host_ip'].strip()
    check_port = int(request.form.get('check_port', 80))
    device_role = request.form.get('device_role', 'Core Network').strip()

    status, latency = probe_tcp_host(host_ip, check_port)
    mon = DeviceMonitor(
        name=name,
        host_ip=host_ip,
        check_port=check_port,
        device_role=device_role,
        last_status=status,
        latency_ms=latency,
        last_checked=datetime.now()
    )
    db.session.add(mon)
    log_audit('UptimeMonitor', 'CREATE', f'Menambah target monitor "{name}" ({host_ip}:{check_port}).')
    db.session.commit()

    if status == 'OFFLINE':
        _evaluate_monitor_transition(mon, 'UNKNOWN', 'OFFLINE', latency)

    flash(f'Target monitor "{name}" ditambahkan ({status}).', 'success')
    return redirect(url_for('dashboard', tab='uptime_monitor'))


@operations_bp.route('/ping_monitor/<int:mon_id>', methods=['POST'])
def ping_monitor(mon_id):
    guard = require_perm('uptime_monitor', 'view', is_json=True)
    if guard:
        return guard

    mon = DeviceMonitor.query.get_or_404(mon_id)
    prev_status = mon.last_status
    status, latency = probe_tcp_host(mon.host_ip, mon.check_port)
    mon.last_status = status
    mon.latency_ms = latency
    mon.last_checked = datetime.now()
    db.session.commit()

    _evaluate_monitor_transition(mon, prev_status, status, latency)

    return jsonify({
        'id': mon.id,
        'status': status,
        'latency_ms': latency,
        'last_checked': mon.last_checked.strftime('%H:%M:%S')
    })


@operations_bp.route('/ping_all_monitors', methods=['POST'])
def ping_all_monitors():
    guard = require_perm('uptime_monitor', 'view', is_json=True)
    if guard:
        return guard

    results = []
    transitions = []
    for mon in DeviceMonitor.query.all():
        prev_status = mon.last_status
        status, latency = probe_tcp_host(mon.host_ip, mon.check_port, timeout_sec=1.0)
        mon.last_status = status
        mon.latency_ms = latency
        mon.last_checked = datetime.now()
        transitions.append((mon, prev_status, status, latency))
        results.append({
            'id': mon.id,
            'status': status,
            'latency_ms': latency,
            'last_checked': mon.last_checked.strftime('%H:%M:%S')
        })
    db.session.commit()

    for mon, prev_st, new_st, lat in transitions:
        _evaluate_monitor_transition(mon, prev_st, new_st, lat)

    return jsonify({'results': results})


@operations_bp.route('/delete_monitor/<int:mon_id>')
def delete_monitor(mon_id):
    guard = require_perm('uptime_monitor', 'delete', {'tab': 'uptime_monitor'})
    if guard:
        return guard

    mon = DeviceMonitor.query.get_or_404(mon_id)
    mname = mon.name
    db.session.delete(mon)
    log_audit('UptimeMonitor', 'DELETE', f'Menghapus target monitor "{mname}".')
    db.session.commit()
    flash('Target monitor dihapus.', 'warning')
    return redirect(url_for('dashboard', tab='uptime_monitor'))


# ==========================================
# 2. CHANGE MANAGEMENT / RFC (change_management)
# ==========================================
@operations_bp.route('/add_rfc', methods=['POST'])
def add_rfc():
    guard = require_perm('change_management', 'add', {'tab': 'change_management'})
    if guard:
        return guard

    rfc_code = request.form.get('rfc_code', '').strip().upper() or generate_next_code(ChangeRequest, 'rfc_code', 'RFC-')
    if ChangeRequest.query.filter_by(rfc_code=rfc_code).first():
        flash(f'Kode {rfc_code} sudah ada!', 'warning')
        return redirect(url_for('dashboard', tab='change_management'))

    sched_dt = datetime.strptime(request.form['scheduled_at'], '%Y-%m-%dT%H:%M')
    rfc = ChangeRequest(
        rfc_code=rfc_code,
        title=request.form['title'].strip(),
        system_target=request.form['system_target'].strip(),
        scheduled_at=sched_dt,
        risk_level=request.form.get('risk_level', 'Medium'),
        status=request.form.get('status', 'Approved'),
        pic=request.form['pic'].strip(),
        rollback_plan=request.form.get('rollback_plan', '').strip(),
        notes=request.form.get('notes', '').strip()
    )
    db.session.add(rfc)
    log_audit('ChangeMgmt', 'CREATE', f'Membuat RFC [{rfc_code}] "{rfc.title}" (Risk: {rfc.risk_level}).')
    db.session.commit()
    flash(f'Change Request {rfc_code} berhasil dibuat!', 'success')
    return redirect(url_for('dashboard', tab='change_management'))


@operations_bp.route('/edit_rfc/<int:rfc_id>', methods=['POST'])
def edit_rfc(rfc_id):
    guard = require_perm('change_management', 'edit', {'tab': 'change_management'})
    if guard:
        return guard

    rfc = ChangeRequest.query.get_or_404(rfc_id)
    rfc.title = request.form['title'].strip()
    rfc.system_target = request.form['system_target'].strip()
    rfc.scheduled_at = datetime.strptime(request.form['scheduled_at'], '%Y-%m-%dT%H:%M')
    rfc.risk_level = request.form.get('risk_level', 'Medium')
    rfc.status = request.form.get('status', 'Approved')
    rfc.pic = request.form['pic'].strip()
    rfc.rollback_plan = request.form.get('rollback_plan', '').strip()
    rfc.notes = request.form.get('notes', '').strip()

    log_audit('ChangeMgmt', 'UPDATE', f'Mengupdate RFC [{rfc.rfc_code}] -> Status: {rfc.status}.')
    db.session.commit()
    flash(f'Change Request {rfc.rfc_code} diperbarui!', 'success')
    return redirect(url_for('dashboard', tab='change_management'))


@operations_bp.route('/delete_rfc/<int:rfc_id>')
def delete_rfc(rfc_id):
    guard = require_perm('change_management', 'delete', {'tab': 'change_management'})
    if guard:
        return guard

    rfc = ChangeRequest.query.get_or_404(rfc_id)
    code = rfc.rfc_code
    db.session.delete(rfc)
    log_audit('ChangeMgmt', 'DELETE', f'Menghapus RFC [{code}].')
    db.session.commit()
    flash(f'Change Request {code} dihapus.', 'warning')
    return redirect(url_for('dashboard', tab='change_management'))


# ==========================================
# 3. LICENSES & CONTRACTS (licenses)
# ==========================================
@operations_bp.route('/add_license', methods=['POST'])
def add_license():
    guard = require_perm('licenses', 'add', {'tab': 'licenses'})
    if guard:
        return guard

    code = request.form.get('code', '').strip().upper() or generate_next_code(LicenseContract, 'code', 'LIC-')
    if LicenseContract.query.filter_by(code=code).first():
        flash(f'Kode {code} sudah terdaftar!', 'warning')
        return redirect(url_for('dashboard', tab='licenses'))

    s_date = datetime.strptime(request.form['start_date'], '%Y-%m-%d').date()
    e_date = datetime.strptime(request.form['expiry_date'], '%Y-%m-%d').date()

    lic = LicenseContract(
        code=code,
        item_type=request.form.get('item_type', 'Software License'),
        name=request.form['name'].strip(),
        vendor=request.form['vendor'].strip(),
        license_key_ref=request.form.get('license_key_ref', '').strip() or None,
        seats_qty=request.form.get('seats_qty', '1 Unit').strip(),
        start_date=s_date,
        expiry_date=e_date,
        pic=request.form['pic'].strip(),
        remarks=request.form.get('remarks', '').strip() or None
    )
    db.session.add(lic)
    log_audit('Licenses', 'CREATE', f'Menambah lisensi/kontrak [{code}] "{lic.name}" (Exp: {e_date}).')
    db.session.commit()
    flash(f'Lisensi / Kontrak {code} berhasil ditambahkan!', 'success')
    return redirect(url_for('dashboard', tab='licenses'))


@operations_bp.route('/edit_license/<int:lic_id>', methods=['POST'])
def edit_license(lic_id):
    guard = require_perm('licenses', 'edit', {'tab': 'licenses'})
    if guard:
        return guard

    lic = LicenseContract.query.get_or_404(lic_id)
    lic.item_type = request.form.get('item_type', lic.item_type)
    lic.name = request.form['name'].strip()
    lic.vendor = request.form['vendor'].strip()
    lic.license_key_ref = request.form.get('license_key_ref', '').strip() or None
    lic.seats_qty = request.form.get('seats_qty', '1 Unit').strip()
    lic.start_date = datetime.strptime(request.form['start_date'], '%Y-%m-%d').date()
    lic.expiry_date = datetime.strptime(request.form['expiry_date'], '%Y-%m-%d').date()
    lic.pic = request.form['pic'].strip()
    lic.remarks = request.form.get('remarks', '').strip() or None

    log_audit('Licenses', 'UPDATE', f'Mengedit lisensi [{lic.code}] "{lic.name}".')
    db.session.commit()
    flash(f'Lisensi {lic.code} berhasil diperbarui!', 'success')
    return redirect(url_for('dashboard', tab='licenses'))


@operations_bp.route('/renew_license/<int:lic_id>', methods=['GET', 'POST'])
def renew_license(lic_id):
    guard = require_perm('licenses', 'edit', {'tab': 'licenses'})
    if guard:
        return guard

    lic = LicenseContract.query.get_or_404(lic_id)
    today = datetime.now().date()
    old_expiry = lic.expiry_date

    new_start_raw = (request.form.get('new_start_date') or request.form.get('start_date') or '').strip()
    new_exp_raw = (request.form.get('new_expiry_date') or request.form.get('expiry_date') or '').strip()

    if new_start_raw:
        lic.start_date = datetime.strptime(new_start_raw, '%Y-%m-%d').date()
    elif old_expiry < today:
        lic.start_date = today

    if new_exp_raw:
        lic.expiry_date = datetime.strptime(new_exp_raw, '%Y-%m-%d').date()
    else:
        extend_days_raw = (request.form.get('extend_days') or request.args.get('days') or '').strip()
        extend_months_raw = (request.form.get('extend_months') or request.args.get('months') or '').strip()
        if extend_days_raw.isdigit():
            days = int(extend_days_raw)
        elif extend_months_raw.isdigit():
            days = int(extend_months_raw) * 30
        else:
            days = 365
        base_date = old_expiry if old_expiry >= today else today
        lic.expiry_date = base_date + timedelta(days=days)

    new_key = (request.form.get('license_key_ref') or '').strip()
    if new_key:
        lic.license_key_ref = new_key

    renew_note = (request.form.get('renew_notes') or request.form.get('remarks') or '').strip()
    if renew_note:
        prev = lic.remarks or ''
        lic.remarks = f"{prev}\n[Renew {today}] {renew_note}".strip()

    log_audit('Licenses', 'RENEW', f'Memperpanjang lisensi [{lic.code}] "{lic.name}" ({old_expiry} -> {lic.expiry_date}).')
    db.session.commit()
    flash(f'Lisensi {lic.code} berhasil diperpanjang hingga {lic.expiry_date.strftime("%Y-%m-%d")}!', 'success')
    return redirect(url_for('dashboard', tab='licenses'))


@operations_bp.route('/delete_license/<int:lic_id>')
def delete_license(lic_id):
    guard = require_perm('licenses', 'delete', {'tab': 'licenses'})
    if guard:
        return guard

    lic = LicenseContract.query.get_or_404(lic_id)
    code = lic.code
    db.session.delete(lic)
    log_audit('Licenses', 'DELETE', f'Menghapus lisensi [{code}].')
    db.session.commit()
    flash(f'Lisensi {code} berhasil dihapus.', 'warning')
    return redirect(url_for('dashboard', tab='licenses'))


@operations_bp.route('/export_licenses_excel')
def export_licenses_excel():
    guard = require_perm('licenses', 'view', {'tab': 'licenses'})
    if guard:
        return guard

    items = LicenseContract.query.order_by(LicenseContract.expiry_date.asc()).all()
    wb = Workbook()
    ws = wb.active
    ws.title = "IT Licenses & Contracts"
    ws.append(['Code', 'Type', 'Name', 'Vendor', 'License Key / Contract Ref', 'Seats/Qty', 'Start Date', 'Expiry Date', 'Status', 'PIC', 'Remarks'])
    for item in items:
        st_label, _, st_note = item.get_expiry_status()
        ws.append([
            item.code, item.item_type, item.name, item.vendor, item.license_key_ref or '-',
            item.seats_qty, item.start_date.strftime('%Y-%m-%d'), item.expiry_date.strftime('%Y-%m-%d'),
            f"{st_label} ({st_note})", item.pic, item.remarks or '-'
        ])
    output = io.BytesIO()
    wb.save(output)
    output.seek(0)
    log_audit('Licenses', 'EXPORT', f'Mengekspor {len(items)} data lisensi/kontrak ke Excel.')
    db.session.commit()
    return send_file(
        output,
        as_attachment=True,
        download_name=f"IT_Licenses_Contracts_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx",
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )


# ==========================================
# 4. PREVENTIVE MAINTENANCE (pm_schedule)
# ==========================================
@operations_bp.route('/add_pm', methods=['POST'])
def add_pm():
    guard = require_perm('pm_schedule', 'add', {'tab': 'pm_schedule'})
    if guard:
        return guard

    pm_code = request.form.get('pm_code', '').strip().upper() or generate_next_code(PreventiveMaintenance, 'pm_code', 'PM-')
    if PreventiveMaintenance.query.filter_by(pm_code=pm_code).first():
        flash(f'Kode {pm_code} sudah ada!', 'warning')
        return redirect(url_for('dashboard', tab='pm_schedule'))

    hw_raw = request.form.get('hardware_id', '').strip()
    hardware_id = int(hw_raw) if hw_raw.isdigit() else None
    freq_days = max(int(request.form.get('frequency_days', 30) or 30), 1)
    next_due = datetime.strptime(request.form['next_due_date'], '%Y-%m-%d').date()

    pm = PreventiveMaintenance(
        pm_code=pm_code,
        title=request.form['title'].strip(),
        hardware_id=hardware_id,
        frequency_days=freq_days,
        next_due_date=next_due,
        pic=request.form['pic'].strip(),
        checklist_notes=request.form.get('checklist_notes', '').strip() or None,
        status='Scheduled'
    )
    db.session.add(pm)
    log_audit('PreventiveMaint', 'CREATE', f'Membuat jadwal PM [{pm_code}] "{pm.title}" (Due: {next_due}).')
    db.session.commit()
    flash(f'Jadwal Preventive Maintenance {pm_code} ditambahkan!', 'success')
    return redirect(url_for('dashboard', tab='pm_schedule'))


@operations_bp.route('/complete_pm/<int:pm_id>', methods=['POST'])
def complete_pm(pm_id):
    guard = require_perm('pm_schedule', 'edit', {'tab': 'pm_schedule'})
    if guard:
        return guard

    pm = PreventiveMaintenance.query.get_or_404(pm_id)
    today = datetime.now().date()
    pm.last_done_date = today
    pm.next_due_date = today + timedelta(days=pm.frequency_days)
    pm.status = 'Scheduled'
    note_add = request.form.get('completion_note', '').strip()
    if note_add:
        prev = pm.checklist_notes or ''
        pm.checklist_notes = f"{prev}\n[{today}] Selesai: {note_add}".strip()

    log_audit('PreventiveMaint', 'COMPLETE_CYCLE', f'Menyelesaikan siklus PM [{pm.pm_code}] "{pm.title}". Jadwal berikutnya: {pm.next_due_date}.')
    db.session.commit()
    flash(f'PM {pm.pm_code} selesai! Siklus berikutnya otomatis dijadwalkan pada {pm.next_due_date}.', 'success')
    return redirect(url_for('dashboard', tab='pm_schedule'))


@operations_bp.route('/edit_pm/<int:pm_id>', methods=['POST'])
def edit_pm(pm_id):
    guard = require_perm('pm_schedule', 'edit', {'tab': 'pm_schedule'})
    if guard:
        return guard

    pm = PreventiveMaintenance.query.get_or_404(pm_id)
    hw_raw = request.form.get('hardware_id', '').strip()
    pm.hardware_id = int(hw_raw) if hw_raw.isdigit() else None
    pm.title = request.form['title'].strip()
    pm.frequency_days = max(int(request.form.get('frequency_days', 30) or 30), 1)
    pm.next_due_date = datetime.strptime(request.form['next_due_date'], '%Y-%m-%d').date()
    pm.pic = request.form['pic'].strip()
    pm.checklist_notes = request.form.get('checklist_notes', '').strip() or None

    log_audit('PreventiveMaint', 'UPDATE', f'Mengedit jadwal PM [{pm.pm_code}] "{pm.title}".')
    db.session.commit()
    flash(f'Jadwal PM {pm.pm_code} diperbarui!', 'success')
    return redirect(url_for('dashboard', tab='pm_schedule'))


@operations_bp.route('/delete_pm/<int:pm_id>')
def delete_pm(pm_id):
    guard = require_perm('pm_schedule', 'delete', {'tab': 'pm_schedule'})
    if guard:
        return guard

    pm = PreventiveMaintenance.query.get_or_404(pm_id)
    code = pm.pm_code
    db.session.delete(pm)
    log_audit('PreventiveMaint', 'DELETE', f'Menghapus jadwal PM [{code}].')
    db.session.commit()
    flash(f'Jadwal PM {code} dihapus.', 'warning')
    return redirect(url_for('dashboard', tab='pm_schedule'))


# ==========================================
# 5. IT NOTES & RUNBOOKS (notes)
# ==========================================
@operations_bp.route('/add_note', methods=['POST'])
def add_note():
    guard = require_perm('notes', 'add', {'tab': 'notes'})
    if guard:
        return guard

    title = request.form.get('title', '').strip() or 'Untitled Note.md'
    if not title.endswith('.md'):
        title += '.md'
    note = ItNote(title=title, content=f"# {title[:-3]}\n\nTulis dokumentasi teknis atau SOP di sini...", updated_by=session['username'])
    db.session.add(note)
    log_audit('Notes', 'CREATE', f'Membuat catatan baru "{title}".')
    db.session.commit()
    flash(f'Catatan "{title}" berhasil dibuat!', 'success')
    return redirect(url_for('dashboard', tab='notes'))


@operations_bp.route('/save_note/<int:note_id>', methods=['POST'])
def save_note(note_id):
    guard = require_perm('notes', 'edit', is_json=True)
    if guard:
        return guard

    note = ItNote.query.get_or_404(note_id)
    title = request.form.get('title', '').strip()
    if title:
        note.title = title if title.endswith('.md') else f"{title}.md"
    note.content = request.form.get('content', '')
    note.updated_by = session['username']
    note.updated_at = datetime.now()
    log_audit('Notes', 'UPDATE', f'Menyimpan perubahan catatan "{note.title}".')
    db.session.commit()
    return jsonify({'ok': True, 'title': note.title, 'updated_at': note.updated_at.strftime('%Y-%m-%d %H:%M'), 'updated_by': note.updated_by})


@operations_bp.route('/delete_note/<int:note_id>')
def delete_note(note_id):
    guard = require_perm('notes', 'delete', {'tab': 'notes'})
    if guard:
        return guard

    note = ItNote.query.get_or_404(note_id)
    ntitle = note.title
    db.session.delete(note)
    log_audit('Notes', 'DELETE', f'Menghapus catatan "{ntitle}".')
    db.session.commit()
    flash(f'Catatan "{ntitle}" berhasil dihapus!', 'warning')
    return redirect(url_for('dashboard', tab='notes'))


# ==========================================
# 6. CONTACTS DIRECTORY (contacts)
# ==========================================
@operations_bp.route('/add_contact', methods=['POST'])
def add_contact():
    guard = require_perm('contacts', 'add', {'tab': 'contacts'})
    if guard:
        return guard

    cname = request.form['name'].strip()
    contact = Contact(
        name=cname,
        company=request.form['company'].strip(),
        email=request.form['email'].strip(),
        phone=request.form['phone'].strip(),
        remarks=request.form.get('remarks', '').strip()
    )
    db.session.add(contact)
    log_audit('Contacts', 'CREATE', f'Menambah kontak "{cname}" ({contact.company}).')
    db.session.commit()
    flash('Kontak berhasil ditambahkan!', 'success')
    return redirect(url_for('dashboard', tab='contacts'))


@operations_bp.route('/edit_contact/<int:contact_id>', methods=['POST'])
def edit_contact(contact_id):
    guard = require_perm('contacts', 'edit', {'tab': 'contacts'})
    if guard:
        return guard

    contact = Contact.query.get_or_404(contact_id)
    contact.name = request.form['name'].strip()
    contact.company = request.form['company'].strip()
    contact.email = request.form['email'].strip()
    contact.phone = request.form['phone'].strip()
    contact.remarks = request.form.get('remarks', '').strip()

    log_audit('Contacts', 'UPDATE', f'Mengedit kontak "{contact.name}" ({contact.company}).')
    db.session.commit()
    flash('Data kontak berhasil diperbarui!', 'success')
    return redirect(url_for('dashboard', tab='contacts'))


@operations_bp.route('/delete_contact/<int:contact_id>')
def delete_contact(contact_id):
    guard = require_perm('contacts', 'delete', {'tab': 'contacts'})
    if guard:
        return guard

    contact = Contact.query.get_or_404(contact_id)
    cname = contact.name
    db.session.delete(contact)
    log_audit('Contacts', 'DELETE', f'Menghapus kontak "{cname}".')
    db.session.commit()
    flash('Kontak berhasil dihapus!', 'warning')
    return redirect(url_for('dashboard', tab='contacts'))