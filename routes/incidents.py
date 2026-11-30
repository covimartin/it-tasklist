import csv
import io
from datetime import datetime
from flask import Blueprint, flash, redirect, request, send_file, session, url_for
from openpyxl import Workbook
from extensions import db
from models import (
    Category, HardwareItem, IncidentCategory, IncidentEscalationLevel,
    IncidentLog, IncidentVendor, SlaTarget, Task
)
from utils import (
    build_incident_analytics, dispatch_proactive_alert,
    generate_next_code, log_audit, require_perm
)

incidents_bp = Blueprint('incidents', __name__)


def _parse_dt_local(raw_val: str):
    cleaned = (raw_val or '').strip()
    if not cleaned:
        return None
    for fmt in ('%Y-%m-%dT%H:%M', '%Y-%m-%d %H:%M', '%Y-%m-%dT%H:%M:%S'):
        try:
            return datetime.strptime(cleaned, fmt)
        except ValueError:
            continue
    raise ValueError(f"Format tanggal tidak valid: {cleaned}")


def _sync_hardware_with_incident(inc: IncidentLog, prev_hardware_id=None):
    """Menyinkronkan status kondisi hardware/aset secara aman dengan status insiden."""
    candidate_ids = {cid for cid in (prev_hardware_id, inc.hardware_id) if cid}
    if not candidate_ids:
        return

    for hw_id in candidate_ids:
        hw = None
        if hw_id == inc.hardware_id and getattr(inc, 'hardware', None) is not None:
            hw = inc.hardware
        else:
            hw = HardwareItem.query.get(hw_id)

        if hw is None:
            continue

        active_incs = IncidentLog.query.filter(
            IncidentLog.hardware_id == hw_id,
            IncidentLog.status.in_(['Open', 'In Progress'])
        ).all()

        target_field = None
        for attr_name in ('condition_status', 'condition', 'status', 'asset_status'):
            if hasattr(hw, attr_name):
                target_field = attr_name
                break

        if not target_field:
            continue

        current_val = getattr(hw, target_field)
        if active_incs:
            has_critical = any((x.priority or '').lower() == 'critical' for x in active_incs)
            next_val = 'Rusak' if has_critical else 'Perbaikan'
            if current_val != next_val:
                setattr(hw, target_field, next_val)
                log_audit(
                    'Inventory',
                    'AUTO_STATUS',
                    f'Kondisi perangkat [{hw.get_display_tag()}] {hw.hostname} (#{hw_id}) diubah menjadi "{next_val}" karena insiden aktif [{inc.incident_code}].'
                )
        else:
            if current_val in ('Perbaikan', 'Rusak'):
                setattr(hw, target_field, 'Bagus')
                log_audit(
                    'Inventory',
                    'AUTO_STATUS',
                    f'Kondisi perangkat [{hw.get_display_tag()}] {hw.hostname} (#{hw_id}) dikembalikan menjadi "Bagus" (tidak ada insiden aktif).'
                )


def _build_incidents_pdf_bytes(title, lines):
    def _pdf_escape(txt):
        safe = str(txt).encode('latin-1', 'replace').decode('latin-1')
        return safe.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')

    pages = []
    per_page = 42
    for i in range(0, max(len(lines), 1), per_page):
        pages.append(lines[i:i + per_page])

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
    ]

    page_obj_nums = []
    for p_idx, page_lines in enumerate(pages):
        content_cmds = []
        y = 790
        if p_idx == 0:
            content_cmds.append(f"BT /F2 13 Tf 40 {y} Td ({_pdf_escape(title)}) Tj ET")
            y -= 24
        for line in page_lines:
            is_header = line.startswith('===') or line.startswith('---')
            font_tag = '/F2 9' if is_header else '/F1 8'
            content_cmds.append(f"BT {font_tag} Tf 40 {y} Td ({_pdf_escape(line)}) Tj ET")
            y -= 16

        stream_data = "\n".join(content_cmds).encode('latin-1', 'replace')
        content_obj_num = len(objects) + 1
        objects.append(
            f"<< /Length {len(stream_data)} >>\nstream\n".encode('latin-1')
            + stream_data
            + b"\nendstream"
        )

        page_obj_num = len(objects) + 1
        page_obj_nums.append(page_obj_num)
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
            f"/Contents {content_obj_num} 0 R >>".encode('latin-1')
        )

    kids_str = " ".join(f"{n} 0 R" for n in page_obj_nums)
    objects[1] = f"<< /Type /Pages /Kids [{kids_str}] /Count {len(page_obj_nums)} >>".encode('latin-1')

    buf = io.BytesIO()
    buf.write(b"%PDF-1.4\n")
    offsets = [0]
    for idx, obj_bytes in enumerate(objects, start=1):
        offsets.append(buf.tell())
        buf.write(f"{idx} 0 obj\n".encode('latin-1'))
        buf.write(obj_bytes)
        buf.write(b"\nendobj\n")

    xref_pos = buf.tell()
    buf.write(f"xref\n0 {len(objects) + 1}\n".encode('latin-1'))
    buf.write(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.write(f"{off:010d} 00000 n \n".encode('latin-1'))

    buf.write(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF".encode('latin-1')
    )
    buf.seek(0)
    return buf


@incidents_bp.route('/add_incident', methods=['POST'])
def add_incident():
    guard = require_perm('incidents', 'add', {'tab': 'incident_summary'})
    if guard:
        return guard

    try:
        inc_at = _parse_dt_local(request.form.get('incident_at', '')) or datetime.now()
        solved_raw = request.form.get('solved_at', '').strip()
        solved_at = _parse_dt_local(solved_raw)
    except ValueError:
        flash('Format Incident Date & Time atau Solved Date & Time tidak valid!', 'danger')
        return redirect(url_for('dashboard', tab='incident_summary'))

    if solved_at and solved_at < inc_at:
        flash('Solved Date & Time tidak boleh lebih awal dari Incident Date & Time!', 'danger')
        return redirect(url_for('dashboard', tab='incident_summary'))

    system_app = request.form.get('system_app', '').strip()
    issue_category = request.form.get('issue_category', '').strip()
    issue_description = request.form.get('issue_description', '').strip()
    location = request.form.get('location', '').strip()
    vendor = request.form.get('vendor', '').strip()

    if not system_app or not issue_description:
        flash('System / App dan Issue Description wajib diisi!', 'danger')
        return redirect(url_for('dashboard', tab='incident_summary'))

    status = request.form.get('status', 'Open').strip() or 'Open'
    if status == 'Closed' and not solved_at:
        solved_at = datetime.now()
    elif status != 'Closed' and not solved_raw:
        solved_at = None

    code_input = request.form.get('incident_code', '').strip().upper()
    if not code_input:
        code_input = generate_next_code(IncidentLog, 'incident_code', 'INC-')

    if IncidentLog.query.filter_by(incident_code=code_input).first():
        flash(f'Incident ID "{code_input}" sudah ada!', 'warning')
        return redirect(url_for('dashboard', tab='incident_summary'))

    hw_raw = request.form.get('hardware_id', '').strip()
    hardware_id = int(hw_raw) if hw_raw.isdigit() else None

    inc = IncidentLog(
        incident_code=code_input,
        incident_at=inc_at,
        solved_at=solved_at,
        hardware_id=hardware_id,
        system_app=system_app,
        issue_category=issue_category or 'General',
        issue_description=issue_description,
        location=location or '-',
        vendor=vendor or 'Internal IT Team',
        priority=request.form.get('priority', 'Medium').strip() or 'Medium',
        status=status,
        escalation_level=request.form.get('escalation_level', 'L1 - Internal IT').strip() or 'L1 - Internal IT',
        escalation_pic=request.form.get('escalation_pic', '').strip(),
        escalation_notes=request.form.get('escalation_notes', '').strip(),
        root_cause=request.form.get('root_cause', '').strip(),
        action_taken=request.form.get('action_taken', '').strip(),
        remarks=request.form.get('remarks', '').strip()
    )
    db.session.add(inc)
    db.session.flush()
    _sync_hardware_with_incident(inc)
    log_audit(
        'Incidents',
        'CREATE',
        f'Mencatat incident [{code_input}] "{inc.system_app}" ({inc.priority}, {inc.status}, Asset ID: {hardware_id or "-"}).',
        target_type='IncidentLog',
        target_id=inc.id
    )
    db.session.commit()

    dispatch_proactive_alert(
        'incident',
        f"INCIDENT BARU [{code_input}] - {inc.priority.upper()}: {inc.system_app}",
        [
            f"Kategori: {inc.issue_category} | Lokasi: {inc.location}",
            f"Vendor/PIC: {inc.vendor} | Eskalasi: {inc.escalation_level}",
            f"Status: {inc.status} | Waktu Kejadian: {inc_at.strftime('%Y-%m-%d %H:%M')}",
            f"Deskripsi: {inc.issue_description[:200]}"
        ]
    )

    flash(f'Incident {code_input} berhasil ditambahkan!', 'success')
    return redirect(url_for('dashboard', tab='incident_summary'))


@incidents_bp.route('/edit_incident/<int:inc_id>', methods=['POST'])
def edit_incident(inc_id):
    guard = require_perm('incidents', 'edit', {'tab': 'incident_summary'})
    if guard:
        return guard

    inc = IncidentLog.query.get_or_404(inc_id)
    prev_hw_id = inc.hardware_id

    try:
        inc_at = _parse_dt_local(request.form.get('incident_at', '')) or inc.incident_at or datetime.now()
        solved_raw = request.form.get('solved_at', '').strip()
        solved_at = _parse_dt_local(solved_raw)
    except ValueError:
        flash('Format Incident Date & Time atau Solved Date & Time tidak valid!', 'danger')
        return redirect(url_for('dashboard', tab='incident_summary'))

    if solved_at and solved_at < inc_at:
        flash('Solved Date & Time tidak boleh lebih awal dari Incident Date & Time!', 'danger')
        return redirect(url_for('dashboard', tab='incident_summary'))

    system_app = request.form.get('system_app', '').strip()
    issue_description = request.form.get('issue_description', '').strip()
    if not system_app or not issue_description:
        flash('System / App dan Issue Description wajib diisi!', 'danger')
        return redirect(url_for('dashboard', tab='incident_summary'))

    status = request.form.get('status', 'Open').strip() or 'Open'
    if status == 'Closed' and not solved_at:
        solved_at = datetime.now()
    elif status != 'Closed' and not solved_raw:
        solved_at = None

    hw_raw = request.form.get('hardware_id', '').strip()
    inc.hardware_id = int(hw_raw) if hw_raw.isdigit() else None

    inc.incident_at = inc_at
    inc.solved_at = solved_at
    inc.system_app = system_app
    inc.issue_category = request.form.get('issue_category', inc.issue_category).strip() or inc.issue_category
    inc.issue_description = issue_description
    inc.location = request.form.get('location', inc.location).strip() or inc.location
    inc.vendor = request.form.get('vendor', inc.vendor).strip() or inc.vendor
    inc.priority = request.form.get('priority', 'Medium').strip() or 'Medium'
    inc.status = status
    inc.escalation_level = request.form.get('escalation_level', 'L1 - Internal IT').strip() or 'L1 - Internal IT'
    inc.escalation_pic = request.form.get('escalation_pic', '').strip()
    inc.escalation_notes = request.form.get('escalation_notes', '').strip()
    inc.root_cause = request.form.get('root_cause', '').strip()
    inc.action_taken = request.form.get('action_taken', '').strip()
    inc.remarks = request.form.get('remarks', '').strip()

    db.session.flush()
    _sync_hardware_with_incident(inc, prev_hardware_id=prev_hw_id)
    log_audit(
        'Incidents',
        'UPDATE',
        f'Mengedit incident [{inc.incident_code}] ({inc.status}, Eskalasi: {inc.escalation_level}, Asset ID: {inc.hardware_id or "-"}).',
        target_type='IncidentLog',
        target_id=inc.id
    )
    db.session.commit()
    flash(f'Incident {inc.incident_code} berhasil diperbarui!', 'success')
    return redirect(url_for('dashboard', tab='incident_summary'))


@incidents_bp.route('/incident_to_task/<int:inc_id>', methods=['GET', 'POST'])
def incident_to_task(inc_id):
    guard = require_perm('tasks', 'add', {'tab': 'incident_summary'})
    if guard:
        return guard

    inc = IncidentLog.query.get_or_404(inc_id)
    existing_task = Task.query.filter(
        Task.task_name.like(f"[{inc.incident_code}]%"),
        Task.status != 'Done'
    ).first()
    if existing_task:
        flash(f'Task aktif untuk incident {inc.incident_code} sudah tersedia (#{existing_task.id}).', 'info')
        return redirect(url_for('dashboard', tab='tasks'))

    matched_cat = Category.query.filter_by(name=inc.issue_category).first()
    if not matched_cat:
        matched_cat = Category.query.order_by(Category.id.asc()).first()
    cat_name = matched_cat.name if matched_cat else 'General'

    prio_map = {'Critical': 'High', 'High': 'High', 'Medium': 'Medium', 'Low': 'Low'}
    task_priority = prio_map.get(inc.priority, 'Medium')
    task_status = 'Done' if inc.status == 'Closed' else 'On Progress'
    pic_name = (inc.escalation_pic or inc.vendor or session.get('username', 'IT Support')).strip()
    task_title = f"[{inc.incident_code}] {inc.system_app} - {inc.issue_description[:80]}".strip()

    asset_label = f"[{inc.hardware.get_display_tag()}] {inc.hardware.hostname}" if getattr(inc, 'hardware', None) else ""
    comment_parts = [
        f"Eskalasi dari Incident {inc.incident_code} ({inc.issue_category})",
        f"Aset: {asset_label}" if asset_label else "",
        f"Lokasi: {inc.location}" if inc.location else "",
        f"Detail: {inc.issue_description}" if inc.issue_description else "",
        f"Root Cause: {inc.root_cause}" if inc.root_cause else "",
        f"Action Taken: {inc.action_taken}" if inc.action_taken else "",
    ]
    comments_str = " | ".join(p for p in comment_parts if p)

    new_task = Task(
        task_name=task_title,
        category=cat_name,
        pic=pic_name,
        priority=task_priority,
        status=task_status,
        start_date=inc.incident_at or datetime.now(),
        end_date=inc.solved_at,
        completed_at=datetime.now() if task_status == 'Done' else None,
        comments=comments_str,
        created_by=session.get('username', 'system')
    )
    db.session.add(new_task)
    log_audit(
        'Incidents',
        'ESCALATE_TO_TASK',
        f'Mengonversi incident [{inc.incident_code}] menjadi Task "{task_title}".',
        target_type='IncidentLog',
        target_id=inc.id
    )
    db.session.commit()
    flash(f'Incident {inc.incident_code} berhasil ditambahkan ke Task List!', 'success')
    return redirect(url_for('dashboard', tab='tasks'))


@incidents_bp.route('/delete_incident/<int:inc_id>')
def delete_incident(inc_id):
    guard = require_perm('incidents', 'delete', {'tab': 'incident_summary'})
    if guard:
        return guard

    inc = IncidentLog.query.get_or_404(inc_id)
    code = inc.incident_code
    prev_hw_id = inc.hardware_id
    db.session.delete(inc)
    db.session.flush()

    if prev_hw_id:
        dummy_inc = IncidentLog(hardware_id=prev_hw_id, incident_code=code, priority='Low', status='Closed')
        _sync_hardware_with_incident(dummy_inc, prev_hardware_id=prev_hw_id)

    log_audit('Incidents', 'DELETE', f'Menghapus incident [{code}].', target_type='IncidentLog', target_id=inc_id)
    db.session.commit()
    flash(f'Incident {code} berhasil dihapus!', 'warning')
    return redirect(url_for('dashboard', tab='incident_summary'))


@incidents_bp.route('/export_incidents_excel')
def export_incidents_excel():
    guard = require_perm('incidents', 'view', {'tab': 'incident_summary'})
    if guard:
        return guard

    analytics = build_incident_analytics()
    incidents = analytics['incidents']

    wb = Workbook()
    ws = wb.active
    ws.title = "IT Incident Log"
    ws.append([
        'Incident ID', 'Incident Date & Time', 'Solved Date & Time', 'Asset Tag / Hostname',
        'System / App', 'Issue Category', 'Issue Description', 'Location',
        'Vendor / PIC', 'Priority', 'Status', 'Escalation Level', 'Escalation PIC',
        'Escalation Notes', 'Progress / Duration', 'Resolution Hours',
        'Root Cause', 'Action Taken', 'Remarks'
    ])

    for inc in incidents:
        asset_label = f"[{inc.hardware.get_display_tag()}] {inc.hardware.hostname}" if inc.hardware else '-'
        ws.append([
            inc.incident_code,
            inc.incident_at.strftime('%Y-%m-%d %H:%M') if inc.incident_at else '-',
            inc.solved_at.strftime('%Y-%m-%d %H:%M') if inc.solved_at else 'Belum Solved',
            asset_label,
            inc.system_app,
            inc.issue_category,
            inc.issue_description,
            inc.location,
            inc.vendor,
            inc.priority,
            inc.status,
            inc.escalation_level or 'L1 - Internal IT',
            inc.escalation_pic or '-',
            inc.escalation_notes or '-',
            inc.get_progress_duration(),
            inc.get_resolution_hours(),
            inc.root_cause or '-',
            inc.action_taken or '-',
            inc.remarks or '-'
        ])

    ws_sla = wb.create_sheet(title="SLA Monitoring")
    ws_sla.append([
        'Target SLA Name', 'Scope', 'Target SLA (%)', 'Incidents (High/Crit)',
        'Total Downtime', 'Max Allowed Downtime', 'Remaining Budget', 'Actual Uptime (%)', 'Status SLA'
    ])
    for s in analytics['sla_rows']:
        ws_sla.append([
            s['name'], s['scope_label'], s['sla_percent'], s['incident_count'],
            s['downtime_label'], s['max_allowed_label'], s['remaining_label'],
            s['actual_uptime'], s['sla_status']
        ])

    output = io.BytesIO()
    wb.save(output)
    output.seek(0)
    log_audit('Incidents', 'EXPORT_EXCEL', f'Mengekspor {len(incidents)} data incident & SLA ke Excel.')
    db.session.commit()
    return send_file(
        output,
        as_attachment=True,
        download_name=f"IT_Incident_Report_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx",
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )


@incidents_bp.route('/export_incident_csv')
def export_incident_csv():
    guard = require_perm('incidents', 'view', {'tab': 'incident_summary'})
    if guard:
        return guard

    analytics = build_incident_analytics()
    incidents = analytics['incidents']

    si = io.StringIO()
    writer = csv.writer(si)
    writer.writerow([
        'Incident ID', 'Incident Date & Time', 'Solved Date & Time', 'Asset Tag / Hostname',
        'System / App', 'Issue Category', 'Issue Description', 'Location',
        'Vendor / PIC', 'Priority', 'Status', 'Escalation Level', 'Escalation PIC',
        'Escalation Notes', 'Progress / Duration', 'Resolution Hours',
        'Root Cause', 'Action Taken', 'Remarks'
    ])

    for inc in incidents:
        asset_label = f"[{inc.hardware.get_display_tag()}] {inc.hardware.hostname}" if inc.hardware else '-'
        writer.writerow([
            inc.incident_code,
            inc.incident_at.strftime('%Y-%m-%d %H:%M') if inc.incident_at else '-',
            inc.solved_at.strftime('%Y-%m-%d %H:%M') if inc.solved_at else 'Belum Solved',
            asset_label,
            inc.system_app,
            inc.issue_category,
            inc.issue_description,
            inc.location,
            inc.vendor,
            inc.priority,
            inc.status,
            inc.escalation_level or 'L1 - Internal IT',
            inc.escalation_pic or '-',
            inc.escalation_notes or '-',
            inc.get_progress_duration(),
            inc.get_resolution_hours(),
            inc.root_cause or '-',
            inc.action_taken or '-',
            inc.remarks or '-'
        ])

    mem = io.BytesIO()
    mem.write(si.getvalue().encode('utf-8-sig'))
    mem.seek(0)
    log_audit('Incidents', 'EXPORT_CSV', f'Mengekspor {len(incidents)} data incident ke CSV.')
    db.session.commit()
    return send_file(
        mem,
        as_attachment=True,
        download_name=f"IT_Incident_Report_{datetime.now().strftime('%Y%m%d_%H%M')}.csv",
        mimetype="text/csv"
    )


@incidents_bp.route('/export_incident_pdf')
def export_incident_pdf():
    guard = require_perm('incidents', 'view', {'tab': 'incident_summary'})
    if guard:
        return guard

    analytics = build_incident_analytics()
    incidents = analytics['incidents']
    k = analytics['kpis']
    now_str = datetime.now().strftime('%Y-%m-%d %H:%M')

    lines = [
        f"Exported: {now_str} | Total Incident: {k['total_incidents']} | Open/Progress: {k['open_in_progress']} | Closed: {k['closed_incidents']}",
        "=========================================================================================",
    ]
    for inc in incidents:
        t_str = inc.incident_at.strftime('%Y-%m-%d %H:%M') if inc.incident_at else '-'
        lines.append(
            f"[{inc.incident_code}] ({inc.status}/{inc.priority}) {inc.system_app[:30]} | Cat: {inc.issue_category} | Vendor: {inc.vendor} | {t_str}"
        )

    pdf_buf = _build_incidents_pdf_bytes("IT INCIDENT SUMMARY REPORT", lines)
    log_audit('Incidents', 'EXPORT_PDF', f'Mengekspor {len(incidents)} data incident ke PDF.')
    db.session.commit()
    return send_file(
        pdf_buf,
        as_attachment=True,
        download_name=f"IT_Incident_Report_{datetime.now().strftime('%Y%m%d_%H%M')}.pdf",
        mimetype="application/pdf"
    )


# --- Master Data: Issue Category, Vendor, Escalation Level, SLA Target ---
@incidents_bp.route('/add_incident_category', methods=['POST'])
def add_incident_category():
    guard = require_perm('incidents', 'add', {'tab': 'incident_summary'})
    if guard:
        return guard

    name = (request.form.get('incident_category_name') or request.form.get('name') or '').strip()
    if name:
        if not IncidentCategory.query.filter_by(name=name).first():
            db.session.add(IncidentCategory(name=name))
            log_audit('Incidents', 'ADD_CATEGORY', f'Menambah Issue Category "{name}".')
            db.session.commit()
            flash(f'Issue Category "{name}" ditambahkan!', 'success')
        else:
            flash(f'Issue Category "{name}" sudah ada!', 'warning')
    return redirect(url_for('dashboard', tab='incident_summary'))


@incidents_bp.route('/edit_incident_category/<int:ic_id>', methods=['POST'])
def edit_incident_category(ic_id):
    guard = require_perm('incidents', 'edit', {'tab': 'incident_summary'})
    if guard:
        return guard

    obj = IncidentCategory.query.get_or_404(ic_id)
    new_name = (request.form.get('incident_category_name') or request.form.get('name') or '').strip()
    if not new_name:
        flash('Nama category tidak boleh kosong!', 'danger')
        return redirect(url_for('dashboard', tab='incident_summary'))

    dup = IncidentCategory.query.filter(IncidentCategory.name == new_name, IncidentCategory.id != obj.id).first()
    if dup:
        flash(f'Issue Category "{new_name}" sudah ada!', 'warning')
        return redirect(url_for('dashboard', tab='incident_summary'))

    old_name = obj.name
    obj.name = new_name
    IncidentLog.query.filter_by(issue_category=old_name).update({'issue_category': new_name})
    SlaTarget.query.filter_by(category_name=old_name).update({'category_name': new_name})
    log_audit('Incidents', 'EDIT_CATEGORY', f'Mengubah Issue Category "{old_name}" menjadi "{new_name}".')
    db.session.commit()
    flash(f'Issue Category "{old_name}" diubah menjadi "{new_name}"!', 'success')
    return redirect(url_for('dashboard', tab='incident_summary'))


@incidents_bp.route('/delete_incident_category/<int:ic_id>')
def delete_incident_category(ic_id):
    guard = require_perm('incidents', 'delete', {'tab': 'incident_summary'})
    if guard:
        return guard

    obj = IncidentCategory.query.get_or_404(ic_id)
    if IncidentCategory.query.count() <= 1:
        flash('Minimal harus menyisakan 1 Issue Category!', 'warning')
        return redirect(url_for('dashboard', tab='incident_summary'))

    fallback = IncidentCategory.query.filter(IncidentCategory.id != obj.id).first()
    IncidentLog.query.filter_by(issue_category=obj.name).update({'issue_category': fallback.name})
    old_name = obj.name
    db.session.delete(obj)
    log_audit('Incidents', 'DELETE_CATEGORY', f'Menghapus Issue Category "{old_name}".')
    db.session.commit()
    flash(f'Issue Category "{old_name}" dihapus. Data dialihkan ke "{fallback.name}".', 'info')
    return redirect(url_for('dashboard', tab='incident_summary'))


@incidents_bp.route('/add_incident_vendor', methods=['POST'])
def add_incident_vendor():
    guard = require_perm('incidents', 'add', {'tab': 'incident_summary'})
    if guard:
        return guard

    name = (request.form.get('incident_vendor_name') or request.form.get('name') or '').strip()
    if name:
        if not IncidentVendor.query.filter_by(name=name).first():
            db.session.add(IncidentVendor(name=name))
            log_audit('Incidents', 'ADD_VENDOR', f'Menambah Vendor / PIC "{name}".')
            db.session.commit()
            flash(f'Vendor / PIC "{name}" ditambahkan!', 'success')
        else:
            flash(f'Vendor / PIC "{name}" sudah ada!', 'warning')
    return redirect(url_for('dashboard', tab='incident_summary'))


@incidents_bp.route('/edit_incident_vendor/<int:iv_id>', methods=['POST'])
def edit_incident_vendor(iv_id):
    guard = require_perm('incidents', 'edit', {'tab': 'incident_summary'})
    if guard:
        return guard

    obj = IncidentVendor.query.get_or_404(iv_id)
    new_name = (request.form.get('incident_vendor_name') or request.form.get('name') or '').strip()
    if not new_name:
        flash('Nama Vendor / PIC tidak boleh kosong!', 'danger')
        return redirect(url_for('dashboard', tab='incident_summary'))

    dup = IncidentVendor.query.filter(IncidentVendor.name == new_name, IncidentVendor.id != obj.id).first()
    if dup:
        flash(f'Vendor / PIC "{new_name}" sudah ada!', 'warning')
        return redirect(url_for('dashboard', tab='incident_summary'))

    old_name = obj.name
    obj.name = new_name
    IncidentLog.query.filter_by(vendor=old_name).update({'vendor': new_name})
    SlaTarget.query.filter_by(vendor_name=old_name).update({'vendor_name': new_name})
    log_audit('Incidents', 'EDIT_VENDOR', f'Mengubah Vendor / PIC "{old_name}" menjadi "{new_name}".')
    db.session.commit()
    flash(f'Vendor / PIC "{old_name}" diubah menjadi "{new_name}"!', 'success')
    return redirect(url_for('dashboard', tab='incident_summary'))


@incidents_bp.route('/delete_incident_vendor/<int:iv_id>')
def delete_incident_vendor(iv_id):
    guard = require_perm('incidents', 'delete', {'tab': 'incident_summary'})
    if guard:
        return guard

    obj = IncidentVendor.query.get_or_404(iv_id)
    if IncidentVendor.query.count() <= 1:
        flash('Minimal harus menyisakan 1 Vendor / PIC!', 'warning')
        return redirect(url_for('dashboard', tab='incident_summary'))

    fallback = IncidentVendor.query.filter(IncidentVendor.id != obj.id).first()
    IncidentLog.query.filter_by(vendor=obj.name).update({'vendor': fallback.name})
    old_name = obj.name
    db.session.delete(obj)
    log_audit('Incidents', 'DELETE_VENDOR', f'Menghapus Vendor / PIC "{old_name}".')
    db.session.commit()
    flash(f'Vendor / PIC "{old_name}" dihapus. Data dialihkan ke "{fallback.name}".', 'info')
    return redirect(url_for('dashboard', tab='incident_summary'))


@incidents_bp.route('/add_escalation_level', methods=['POST'])
def add_escalation_level():
    guard = require_perm('incidents', 'add', {'tab': 'incident_summary'})
    if guard:
        return guard

    name = (request.form.get('escalation_level_name') or request.form.get('name') or '').strip()
    badge_color = request.form.get('badge_color', 'secondary').strip()
    if badge_color not in ['secondary', 'info', 'primary', 'warning', 'danger', 'dark', 'success']:
        badge_color = 'secondary'
    if name:
        if not IncidentEscalationLevel.query.filter_by(name=name).first():
            db.session.add(IncidentEscalationLevel(name=name, badge_color=badge_color))
            log_audit('Incidents', 'ADD_ESCALATION', f'Menambah Level Eskalasi "{name}".')
            db.session.commit()
            flash(f'Level Eskalasi "{name}" ditambahkan!', 'success')
        else:
            flash(f'Level Eskalasi "{name}" sudah ada!', 'warning')
    return redirect(url_for('dashboard', tab='incident_summary'))


@incidents_bp.route('/edit_escalation_level/<int:esc_id>', methods=['POST'])
def edit_escalation_level(esc_id):
    guard = require_perm('incidents', 'edit', {'tab': 'incident_summary'})
    if guard:
        return guard

    obj = IncidentEscalationLevel.query.get_or_404(esc_id)
    new_name = (request.form.get('escalation_level_name') or request.form.get('name') or '').strip()
    badge_color = request.form.get('badge_color', obj.badge_color).strip()
    if not new_name:
        flash('Nama Level Eskalasi tidak boleh kosong!', 'danger')
        return redirect(url_for('dashboard', tab='incident_summary'))

    dup = IncidentEscalationLevel.query.filter(IncidentEscalationLevel.name == new_name, IncidentEscalationLevel.id != obj.id).first()
    if dup:
        flash(f'Level Eskalasi "{new_name}" sudah ada!', 'warning')
        return redirect(url_for('dashboard', tab='incident_summary'))

    old_name = obj.name
    obj.name = new_name
    obj.badge_color = badge_color
    IncidentLog.query.filter_by(escalation_level=old_name).update({'escalation_level': new_name})
    log_audit('Incidents', 'EDIT_ESCALATION', f'Mengubah Level Eskalasi "{old_name}" menjadi "{new_name}".')
    db.session.commit()
    flash(f'Level Eskalasi "{old_name}" diperbarui!', 'success')
    return redirect(url_for('dashboard', tab='incident_summary'))


@incidents_bp.route('/delete_escalation_level/<int:esc_id>')
def delete_escalation_level(esc_id):
    guard = require_perm('incidents', 'delete', {'tab': 'incident_summary'})
    if guard:
        return guard

    obj = IncidentEscalationLevel.query.get_or_404(esc_id)
    if IncidentEscalationLevel.query.count() <= 1:
        flash('Minimal harus menyisakan 1 Level Eskalasi!', 'warning')
        return redirect(url_for('dashboard', tab='incident_summary'))

    fallback = IncidentEscalationLevel.query.filter(IncidentEscalationLevel.id != obj.id).first()
    IncidentLog.query.filter_by(escalation_level=obj.name).update({'escalation_level': fallback.name})
    old_name = obj.name
    db.session.delete(obj)
    log_audit('Incidents', 'DELETE_ESCALATION', f'Menghapus Level Eskalasi "{old_name}".')
    db.session.commit()
    flash(f'Level Eskalasi "{old_name}" dihapus. Data dialihkan ke "{fallback.name}".', 'info')
    return redirect(url_for('dashboard', tab='incident_summary'))


@incidents_bp.route('/add_sla_target', methods=['POST'])
def add_sla_target():
    guard = require_perm('incidents', 'add', {'tab': 'incident_summary'})
    if guard:
        return guard

    name = (request.form.get('sla_name') or request.form.get('name') or '').strip()
    target_type = request.form.get('target_type', 'vendor')
    vendor_name = request.form.get('vendor_name', '').strip() or None
    category_name = request.form.get('category_name', '').strip() or None
    try:
        sla_percent = float(request.form.get('sla_percent', 99.5))
    except ValueError:
        sla_percent = 99.5

    sla_percent = min(max(sla_percent, 0.01), 100.0)
    if not name:
        flash('Nama Target SLA wajib diisi!', 'danger')
        return redirect(url_for('dashboard', tab='incident_summary'))

    if SlaTarget.query.filter_by(name=name).first():
        flash(f'Target SLA "{name}" sudah ada!', 'warning')
        return redirect(url_for('dashboard', tab='incident_summary'))

    if target_type == 'vendor':
        category_name = None
    elif target_type == 'category':
        vendor_name = None

    db.session.add(SlaTarget(
        name=name,
        target_type=target_type,
        vendor_name=vendor_name,
        category_name=category_name,
        sla_percent=sla_percent
    ))
    log_audit('Incidents', 'ADD_SLA', f'Menambah Target SLA "{name}" ({sla_percent}%).')
    db.session.commit()
    flash(f'Target SLA "{name}" ({sla_percent}%) ditambahkan!', 'success')
    return redirect(url_for('dashboard', tab='incident_summary'))


@incidents_bp.route('/edit_sla_target/<int:sla_id>', methods=['POST'])
def edit_sla_target(sla_id):
    guard = require_perm('incidents', 'edit', {'tab': 'incident_summary'})
    if guard:
        return guard

    obj = SlaTarget.query.get_or_404(sla_id)
    new_name = (request.form.get('sla_name') or request.form.get('name') or '').strip()
    target_type = request.form.get('target_type', obj.target_type)
    vendor_name = request.form.get('vendor_name', '').strip() or None
    category_name = request.form.get('category_name', '').strip() or None
    try:
        sla_percent = float(request.form.get('sla_percent', obj.sla_percent))
    except ValueError:
        sla_percent = obj.sla_percent

    sla_percent = min(max(sla_percent, 0.01), 100.0)
    if not new_name:
        flash('Nama Target SLA tidak boleh kosong!', 'danger')
        return redirect(url_for('dashboard', tab='incident_summary'))

    dup = SlaTarget.query.filter(SlaTarget.name == new_name, SlaTarget.id != obj.id).first()
    if dup:
        flash(f'Target SLA "{new_name}" sudah ada!', 'warning')
        return redirect(url_for('dashboard', tab='incident_summary'))

    if target_type == 'vendor':
        category_name = None
    elif target_type == 'category':
        vendor_name = None

    obj.name = new_name
    obj.target_type = target_type
    obj.vendor_name = vendor_name
    obj.category_name = category_name
    obj.sla_percent = sla_percent
    log_audit('Incidents', 'EDIT_SLA', f'Mengubah Target SLA "{new_name}" ({sla_percent}%).')
    db.session.commit()
    flash(f'Target SLA "{new_name}" diperbarui!', 'success')
    return redirect(url_for('dashboard', tab='incident_summary'))


@incidents_bp.route('/delete_sla_target/<int:sla_id>')
def delete_sla_target(sla_id):
    guard = require_perm('incidents', 'delete', {'tab': 'incident_summary'})
    if guard:
        return guard

    obj = SlaTarget.query.get_or_404(sla_id)
    old_name = obj.name
    db.session.delete(obj)
    log_audit('Incidents', 'DELETE_SLA', f'Menghapus Target SLA "{old_name}".')
    db.session.commit()
    flash(f'Target SLA "{old_name}" dihapus!', 'warning')
    return redirect(url_for('dashboard', tab='incident_summary'))