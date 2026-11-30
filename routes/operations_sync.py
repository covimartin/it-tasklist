import io
from datetime import datetime, timedelta
from flask import Blueprint, flash, redirect, request, send_file, session, url_for
from openpyxl import Workbook
from extensions import db
from models import (
    AuditLog, ChangeRequest, HardwareItem, IncidentLog,
    LicenseContract, PreventiveMaintenance, Task
)
from utils import log_audit, require_perm

ops_sync_bp = Blueprint('ops_sync', __name__)


def _sync_asset_condition_after_pm(pm: PreventiveMaintenance):
    hw = getattr(pm, 'hardware', None)
    if hw is None and pm.hardware_id:
        hw = HardwareItem.query.get(pm.hardware_id)
    if hw is None:
        return

    active_inc = IncidentLog.query.filter(
        IncidentLog.hardware_id == hw.id,
        IncidentLog.status.in_(['Open', 'In Progress'])
    ).first()

    if not active_inc and getattr(hw, 'condition_status', None) == 'Perbaikan':
        hw.condition_status = 'Bagus'
        log_audit(
            'Inventory',
            'PM_SYNC_ASSET',
            f'Kondisi aset [{hw.get_display_tag()}] {hw.hostname} disetel ke "Bagus" setelah PM [{pm.pm_code}] selesai.'
        )


@ops_sync_bp.route('/complete_pm/<int:pm_id>', methods=['POST'])
def complete_pm(pm_id):
    guard = require_perm('pm_schedule', 'edit', {'tab': 'pm_schedule'})
    if guard:
        return guard

    pm = PreventiveMaintenance.query.get_or_404(pm_id)
    done_raw = request.form.get('done_date', '').strip()
    if done_raw:
        try:
            done_date = datetime.strptime(done_raw, '%Y-%m-%d').date()
        except ValueError:
            flash('Format tanggal selesai PM tidak valid!', 'danger')
            return redirect(url_for('dashboard', tab='pm_schedule'))
    else:
        done_date = datetime.now().date()

    freq_raw = request.form.get('frequency_days', '').strip()
    freq_days = int(freq_raw) if freq_raw.isdigit() and int(freq_raw) > 0 else (pm.frequency_days or 30)
    notes_input = request.form.get('checklist_notes', '').strip()

    pm.frequency_days = freq_days
    pm.last_done_date = done_date
    pm.next_due_date = done_date + timedelta(days=freq_days)
    pm.status = 'Scheduled'
    if notes_input:
        stamp = done_date.strftime('%Y-%m-%d')
        actor = session.get('username', 'system')
        entry = f"[{stamp} - {actor}] {notes_input}"
        pm.checklist_notes = f"{pm.checklist_notes}\n{entry}".strip() if pm.checklist_notes else entry

    db.session.flush()
    _sync_asset_condition_after_pm(pm)
    log_audit(
        'PM',
        'COMPLETE_PM',
        f'Menyelesaikan PM [{pm.pm_code}] "{pm.title}" pada {done_date}; jadwal berikutnya {pm.next_due_date}.'
    )
    db.session.commit()

    flash(f'PM {pm.pm_code} selesai! Jadwal berikutnya: {pm.next_due_date.strftime("%Y-%m-%d")}.', 'success')
    return redirect(url_for('dashboard', tab='pm_schedule'))


@ops_sync_bp.route('/export_ops_summary_excel')
def export_ops_summary_excel():
    guard = require_perm('all_assets', 'view', {'tab': 'hardware'})
    if guard:
        return guard

    wb = Workbook()

    # Sheet 1: Ringkasan KPI & Kondisi Aset
    ws_kpi = wb.active
    ws_kpi.title = "Executive Summary"
    tasks = Task.query.all()
    incidents = IncidentLog.query.all()
    pms = PreventiveMaintenance.query.all()
    assets = HardwareItem.query.all()
    changes = ChangeRequest.query.all()
    licenses = LicenseContract.query.all()

    cond_bagus = sum(1 for a in assets if (a.condition_status or 'Bagus').lower() == 'bagus')
    cond_perbaikan = sum(1 for a in assets if (a.condition_status or '').lower() == 'perbaikan')
    cond_rusak = sum(1 for a in assets if (a.condition_status or '').lower() == 'rusak')

    ws_kpi.append(['Metrik / Kategori', 'Jumlah'])
    ws_kpi.append(['Total IT Tasks', len(tasks)])
    ws_kpi.append(['Tasks On Progress', sum(1 for t in tasks if t.status == 'On Progress')])
    ws_kpi.append(['Tasks Hold', sum(1 for t in tasks if t.status == 'Hold')])
    ws_kpi.append(['Tasks Done', sum(1 for t in tasks if t.status == 'Done')])
    ws_kpi.append(['Total Incidents', len(incidents)])
    ws_kpi.append(['Incidents Open / In Progress', sum(1 for i in incidents if i.status in ('Open', 'In Progress'))])
    ws_kpi.append(['Total PM Schedules', len(pms)])
    ws_kpi.append(['PM Overdue', sum(1 for p in pms if p.get_due_status()[0] == 'OVERDUE')])
    ws_kpi.append(['Total Assets', len(assets)])
    ws_kpi.append(['Asset Condition - Bagus', cond_bagus])
    ws_kpi.append(['Asset Condition - Perbaikan', cond_perbaikan])
    ws_kpi.append(['Asset Condition - Rusak', cond_rusak])
    ws_kpi.append(['Total Change Requests (RFC)', len(changes)])
    ws_kpi.append(['Total Licenses & Contracts', len(licenses)])

    # Sheet 2: Aset & Keterkaitan Insiden / PM
    ws_assets = wb.create_sheet(title="Assets & Health")
    ws_assets.append([
        'Asset Tag', 'Hostname', 'Category', 'IP Address', 'Location',
        'Lifecycle Status', 'Condition Status', 'Linked Incidents', 'Linked PM'
    ])
    for a in assets:
        inc_cnt = len(getattr(a, 'incidents', None) or [])
        pm_cnt = len(getattr(a, 'pm_schedules', None) or [])
        ws_assets.append([
            a.get_display_tag(),
            a.hostname,
            a.category,
            a.ip_address,
            a.location,
            a.lifecycle_status,
            a.condition_status or 'Bagus',
            inc_cnt,
            pm_cnt
        ])

    # Sheet 3: Preventive Maintenance
    ws_pm = wb.create_sheet(title="Preventive Maintenance")
    ws_pm.append([
        'PM Code', 'Title', 'Asset Tag / Hostname', 'PIC',
        'Frequency (Days)', 'Last Done', 'Next Due', 'Due Status'
    ])
    for p in pms:
        asset_str = f"[{p.hardware.get_display_tag()}] {p.hardware.hostname}" if getattr(p, 'hardware', None) else '-'
        st_lbl, _, _ = p.get_due_status()
        ws_pm.append([
            p.pm_code,
            p.title,
            asset_str,
            p.pic,
            p.frequency_days,
            p.last_done_date.strftime('%Y-%m-%d') if p.last_done_date else '-',
            p.next_due_date.strftime('%Y-%m-%d') if p.next_due_date else '-',
            st_lbl
        ])

    out = io.BytesIO()
    wb.save(out)
    out.seek(0)

    log_audit('Reports', 'EXPORT_OPS_EXCEL', 'Mengekspor rekap operasional terpadu (Task, Incident, PM, Aset) ke Excel.')
    db.session.commit()

    return send_file(
        out,
        as_attachment=True,
        download_name=f"IT_Operations_Summary_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx",
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )