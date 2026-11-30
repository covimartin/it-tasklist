import io
import os
import socket
import sqlite3
from datetime import datetime
from flask import Blueprint, current_app, flash, redirect, render_template, request, send_file, session, url_for
from extensions import db
from models import (
    AuditLog, Category, ChangeRequest, Contact, Credential, CredentialCategory,
    DeviceMonitor, HardwareCategory, HardwareItem, IncidentCategory,
    IncidentEscalationLevel, IncidentLog, IncidentVendor, IpamSubnet, ItNote,
    LicenseContract, MENU_PERMISSION_SCHEMA, NetworkDiagram,
    PreventiveMaintenance, SlaTarget, SparepartCategory, SparepartItem, Task, User
)
from utils import (
    build_incident_analytics, build_ipam_grid, generate_next_code,
    get_alert_settings, get_current_user, get_filtered_tasks,
    get_first_allowed_dashboard_params, has_perm, log_audit, normalize_cidr_input
)

dashboard_bp = Blueprint('dashboard', __name__)


def _resolve_sqlite_db_path():
    """Mendeteksi lokasi file database SQLite aktif dari konfigurasi SQLAlchemy."""
    uri = current_app.config.get('SQLALCHEMY_DATABASE_URI', '')
    if not uri.startswith('sqlite:///'):
        return None
    raw_path = uri.replace('sqlite:///', '', 1)
    if os.path.isabs(raw_path):
        return raw_path
    inst_candidate = os.path.join(current_app.instance_path, raw_path)
    if os.path.exists(inst_candidate):
        return inst_candidate
    return os.path.abspath(raw_path)


def _create_sqlite_snapshot(prefix='backup', keep_last=14):
    """Membuat snapshot konsisten database SQLite ke folder backups/ menggunakan sqlite3.backup."""
    src_path = _resolve_sqlite_db_path()
    if not src_path or not os.path.exists(src_path):
        return None

    backup_dir = os.path.join(current_app.root_path, 'backups')
    os.makedirs(backup_dir, exist_ok=True)

    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    dest_filename = f"it_asset_task_{prefix}_{timestamp}.db"
    dest_path = os.path.join(backup_dir, dest_filename)

    src_conn = sqlite3.connect(src_path)
    dst_conn = sqlite3.connect(dest_path)
    try:
        with dst_conn:
            src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()

    all_backups = sorted(
        [os.path.join(backup_dir, f) for f in os.listdir(backup_dir) if f.endswith('.db')],
        key=os.path.getmtime,
        reverse=True
    )
    for old_file in all_backups[keep_last:]:
        try:
            os.remove(old_file)
        except OSError:
            pass

    return dest_path


def _ensure_daily_auto_backup():
    """Memastikan minimal ada 1 file auto-backup harian di folder backups/."""
    try:
        backup_dir = os.path.join(current_app.root_path, 'backups')
        today_tag = f"auto_{datetime.now().strftime('%Y%m%d')}"
        if os.path.exists(backup_dir):
            if any(today_tag in fname for fname in os.listdir(backup_dir)):
                return
        _create_sqlite_snapshot(prefix='auto', keep_last=14)
    except Exception:
        pass


@dashboard_bp.route('/download_db_backup')
def download_db_backup():
    if 'user_id' not in session or session.get('role') != 'super_admin':
        flash('Akses ditolak! Hanya Super Admin yang dapat mengunduh backup database.', 'danger')
        return redirect(url_for('dashboard'))

    backup_path = _create_sqlite_snapshot(prefix='manual', keep_last=14)
    if not backup_path or not os.path.exists(backup_path):
        flash('File database SQLite tidak ditemukan.', 'danger')
        return redirect(url_for('dashboard', tab='audit_logs'))

    log_audit('System', 'BACKUP_DB', f'Mengunduh backup database SQLite ({os.path.basename(backup_path)}).')
    db.session.commit()

    return send_file(
        backup_path,
        as_attachment=True,
        download_name=os.path.basename(backup_path),
        mimetype='application/x-sqlite3'
    )


def _build_simple_pdf_bytes(title, lines):
    """Menghasilkan file PDF valid secara mandiri tanpa dependency eksternal."""
    def _pdf_escape(txt):
        safe = str(txt).encode('latin-1', 'replace').decode('latin-1')
        return safe.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')

    pages = []
    per_page = 42
    for i in range(0, max(len(lines), 1), per_page):
        pages.append(lines[i:i + per_page])

    objects = []
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(b"")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

    page_obj_nums = []
    for p_idx, page_lines in enumerate(pages):
        content_cmds = []
        y = 790
        if p_idx == 0:
            content_cmds.append(f"BT /F2 14 Tf 45 {y} Td ({_pdf_escape(title)}) Tj ET")
            y -= 24
        for line in page_lines:
            is_header = line.startswith('===') or line.startswith('---')
            font_tag = '/F2 10' if is_header else '/F1 9'
            content_cmds.append(f"BT {font_tag} Tf 45 {y} Td ({_pdf_escape(line)}) Tj ET")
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


@dashboard_bp.route('/export_executive_pdf')
def export_executive_pdf():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    now_str = datetime.now().strftime('%Y-%m-%d %H:%M')
    lines = [
        f"Generated At: {now_str} | Generated By: {session.get('username', '-')}",
        "==========================================================================",
    ]

    if has_perm('tasks', 'view'):
        all_tasks = Task.query.all()
        done_c = sum(1 for t in all_tasks if t.status == 'Done')
        prog_c = sum(1 for t in all_tasks if t.status == 'On Progress')
        pend_c = sum(1 for t in all_tasks if t.status in ['Pending', 'Hold'])
        lines.append("=== 1. RINGKASAN IT TASK LIST ===")
        lines.append(f"Total Task: {len(all_tasks)} | Done: {done_c} | On Progress: {prog_c} | Pending/Hold: {pend_c}")
        for t in all_tasks[:12]:
            lines.append(f" - [{t.status}] {t.task_name[:55]} (PIC: {t.pic}, Cat: {t.category})")
        lines.append("")

    if has_perm('incidents', 'view'):
        inc_data = build_incident_analytics()
        k = inc_data['kpis']
        lines.append("=== 2. RINGKASAN INCIDENT & SLA ===")
        lines.append(
            f"Total Incident: {k['total_incidents']} | Open/Progress: {k['open_in_progress']} | "
            f"Closed: {k['closed_incidents']} | Avg Resolution: {k['avg_progress_label']}"
        )
        for s in inc_data['sla_rows']:
            lines.append(f" - SLA {s['name']}: {s['actual_uptime']}% (Target {s['sla_percent']}%) -> {s['sla_status']}")
        lines.append("")

    if has_perm('all_assets', 'view') or has_perm('hardware', 'view') or has_perm('software', 'view'):
        hw_all = HardwareItem.query.all()
        cond_bagus = sum(1 for h in hw_all if (getattr(h, 'condition_status', 'Bagus') or 'Bagus').lower() == 'bagus')
        cond_perbaikan = sum(1 for h in hw_all if (getattr(h, 'condition_status', '') or '').lower() == 'perbaikan')
        cond_rusak = sum(1 for h in hw_all if (getattr(h, 'condition_status', '') or '').lower() == 'rusak')
        lines.append("=== 3. INVENTARIS ASET (HARDWARE & SOFTWARE) ===")
        lines.append(f"Total Terdaftar: {len(hw_all)} Unit | Bagus: {cond_bagus} | Perbaikan: {cond_perbaikan} | Rusak: {cond_rusak}")
        lines.append("")

    if has_perm('licenses', 'view'):
        lics = LicenseContract.query.order_by(LicenseContract.expiry_date.asc()).all()
        lines.append("=== 4. LISENSI & KONTRAK VENDOR ===")
        lines.append(f"Total Lisensi/Kontrak: {len(lics)}")
        for l in lics[:10]:
            st_lbl, _, st_note = l.get_expiry_status()
            lines.append(f" - [{l.code}] {l.name[:45]} | Exp: {l.expiry_date} ({st_lbl} - {st_note})")
        lines.append("")

    if has_perm('uptime_monitor', 'view'):
        mons = DeviceMonitor.query.all()
        online_m = sum(1 for m in mons if m.last_status == 'ONLINE')
        offline_m = sum(1 for m in mons if m.last_status == 'OFFLINE')
        lines.append("=== 5. LIVE UPTIME MONITOR ===")
        lines.append(f"Total Host: {len(mons)} | ONLINE: {online_m} | OFFLINE: {offline_m}")

    pdf_buf = _build_simple_pdf_bytes("IT TASK CENTER - EXECUTIVE SUMMARY REPORT", lines)
    log_audit('Report', 'EXPORT_PDF', 'Mengekspor Executive Summary Report (PDF).')
    db.session.commit()

    return send_file(
        pdf_buf,
        as_attachment=True,
        download_name=f"Executive_Summary_IT_{datetime.now().strftime('%Y%m%d_%H%M')}.pdf",
        mimetype="application/pdf"
    )


@dashboard_bp.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    curr_user = get_current_user()
    if not curr_user:
        session.clear()
        return redirect(url_for('login'))

    active_tab = request.args.get('tab', '').strip()
    role = curr_user.role

    if role == 'super_admin':
        _ensure_daily_auto_backup()

    if not active_tab:
        first_params = get_first_allowed_dashboard_params(curr_user)
        if not first_params:
            active_tab = 'no_access'
        else:
            if first_params.get('tab') != 'tasks' or len(first_params) > 1:
                return redirect(url_for('dashboard', **first_params))
            active_tab = 'tasks'

    if active_tab in ['users', 'audit_logs'] and role != 'super_admin':
        flash('Akses ditolak! Menu Administration hanya untuk Super Admin.', 'danger')
        fallback = get_first_allowed_dashboard_params(curr_user)
        return redirect(url_for('dashboard', **(fallback or {'tab': 'no_access'})))

    selected_hw_section = request.args.get('hw_section', 'All')
    selected_hw_cat = request.args.get('hw_cat', 'All')
    hw_view = request.args.get('hw_view', 'assets')

    required_perm_key = None
    if active_tab == 'tasks':
        required_perm_key = 'tasks'
    elif active_tab == 'incident_summary':
        required_perm_key = 'incidents'
    elif active_tab == 'pm_schedule':
        required_perm_key = 'pm_schedule'
    elif active_tab == 'change_management':
        required_perm_key = 'change_management'
    elif active_tab == 'uptime_monitor':
        required_perm_key = 'uptime_monitor'
    elif active_tab == 'notes':
        required_perm_key = 'notes'
    elif active_tab == 'licenses':
        required_perm_key = 'licenses'
    elif active_tab == 'credentials':
        required_perm_key = 'credentials'
    elif active_tab == 'contacts':
        required_perm_key = 'contacts'
    elif active_tab == 'hardware':
        if hw_view == 'topology':
            required_perm_key = 'topology'
        elif hw_view == 'ipam':
            required_perm_key = 'ipam'
        elif hw_view == 'spareparts':
            required_perm_key = 'spareparts'
        elif selected_hw_section == 'Hardware':
            required_perm_key = 'hardware'
        elif selected_hw_section == 'Software':
            required_perm_key = 'software'
        else:
            required_perm_key = 'all_assets'

    if required_perm_key and not has_perm(required_perm_key, 'view'):
        fallback = get_first_allowed_dashboard_params(curr_user)
        if not fallback:
            active_tab = 'no_access'
        else:
            if request.args.get('tab'):
                flash('Anda tidak memiliki hak akses untuk membuka menu tersebut.', 'warning')
            return redirect(url_for('dashboard', **fallback))

    tasks, active_category, active_status = get_filtered_tasks()

    all_tasks = Task.query.all()
    today_date = datetime.now().date()
    overdue_tasks_count = sum(
        1 for t in all_tasks
        if t.status != 'Done'
        and t.end_date is not None
        and (t.end_date.date() if isinstance(t.end_date, datetime) else t.end_date) < today_date
    )
    status_counts = {
        'Done': sum(1 for t in all_tasks if t.status == 'Done'),
        'On Progress': sum(1 for t in all_tasks if t.status == 'On Progress'),
        'Pending': sum(1 for t in all_tasks if t.status in ['Pending', 'Hold'])
    }

    categories = Category.query.order_by(Category.name.asc()).all()
    category_counts = {cat.name: sum(1 for t in all_tasks if t.category == cat.name) for cat in categories}

    # Credentials
    sparepart_categories = SparepartCategory.query.order_by(SparepartCategory.name.asc()).all()
    cred_categories = CredentialCategory.query.order_by(CredentialCategory.name.asc()).all()
    selected_cred_cat = request.args.get('cred_cat', 'All')
    cred_sort = request.args.get('cred_sort', 'name_asc')
    cred_q = request.args.get('cred_q', '').strip().lower()
    cred_query = Credential.query
    if selected_cred_cat != 'All':
        cred_query = cred_query.filter_by(category=selected_cred_cat)

    cred_overdue_count = 0
    if has_perm('credentials', 'view'):
        raw_creds = cred_query.all()
        if cred_q:
            raw_creds = [
                c for c in raw_creds
                if cred_q in (c.name or '').lower()
                or cred_q in (c.ip_address or '').lower()
                or cred_q in (c.username or '').lower()
                or cred_q in (c.remarks or '').lower()
                or (c.hardware and cred_q in (c.hardware.hostname or '').lower())
            ]
        cred_overdue_count = sum(1 for c in Credential.query.all() if c.get_rotation_status()[0] == 'ROTATION OVERDUE')

        def ip_sort_key(ip_str):
            try:
                return socket.inet_aton((ip_str or '').strip())
            except OSError:
                return b'\xff\xff\xff\xff'

        if cred_sort == 'name_desc':
            credentials = sorted(raw_creds, key=lambda c: (c.name or '').lower(), reverse=True)
        elif cred_sort == 'ip_asc':
            credentials = sorted(raw_creds, key=lambda c: (ip_sort_key(c.ip_address), (c.name or '').lower()))
        elif cred_sort == 'ip_desc':
            credentials = sorted(raw_creds, key=lambda c: (ip_sort_key(c.ip_address), (c.name or '').lower()), reverse=True)
        else:
            cred_sort = 'name_asc'
            credentials = sorted(raw_creds, key=lambda c: (c.name or '').lower())
    else:
        credentials = []

    # Hardware, Topology, IPAM & Spareparts
    hw_sub_categories = HardwareCategory.query.filter_by(section='Hardware').order_by(HardwareCategory.name.asc()).all()
    sw_sub_categories = HardwareCategory.query.filter_by(section='Software').order_by(HardwareCategory.name.asc()).all()
    all_hw_categories = HardwareCategory.query.order_by(HardwareCategory.section.asc(), HardwareCategory.name.asc()).all()

    hw_lifecycle_filter = request.args.get('hw_lifecycle', 'All')
    hw_q = request.args.get('hw_q', '').strip().lower()

    hw_query = HardwareItem.query
    if selected_hw_cat != 'All':
        hw_query = hw_query.filter_by(category=selected_hw_cat)
    elif selected_hw_section in ['Hardware', 'Software']:
        sec_cat_names = [c.name for c in HardwareCategory.query.filter_by(section=selected_hw_section).all()]
        if sec_cat_names:
            hw_query = hw_query.filter(HardwareItem.category.in_(sec_cat_names))
        else:
            hw_query = hw_query.filter(False)
    if hw_lifecycle_filter != 'All':
        hw_query = hw_query.filter_by(lifecycle_status=hw_lifecycle_filter)

    hardware_items = hw_query.order_by(HardwareItem.id.desc()).all()
    if hw_q:
        hardware_items = [
            h for h in hardware_items
            if hw_q in (h.hostname or '').lower()
            or hw_q in (h.ip_address or '').lower()
            or hw_q in (h.serial_number or '').lower()
            or hw_q in (h.mac_address or '').lower()
            or hw_q in (h.location or '').lower()
            or hw_q in (h.get_display_tag() or '').lower()
            or hw_q in (getattr(h, 'condition_status', '') or '').lower()
        ]

    all_hardware_list = HardwareItem.query.order_by(HardwareItem.hostname.asc()).all()
    asset_condition_counts = {
        'Bagus': sum(1 for h in all_hardware_list if (getattr(h, 'condition_status', 'Bagus') or 'Bagus').lower() == 'bagus'),
        'Perbaikan': sum(1 for h in all_hardware_list if (getattr(h, 'condition_status', '') or '').lower() == 'perbaikan'),
        'Rusak': sum(1 for h in all_hardware_list if (getattr(h, 'condition_status', '') or '').lower() == 'rusak'),
    }
    root_topology_devices = [h for h in all_hardware_list if h.parent_id is None]

    topology_diagrams = NetworkDiagram.query.order_by(NetworkDiagram.updated_at.desc()).all()
    selected_diag_id = request.args.get('diag_id', type=int)
    active_diagram = None
    if topology_diagrams:
        active_diagram = next((d for d in topology_diagrams if d.id == selected_diag_id), topology_diagrams[0])

    # IPAM Multi-Subnet & CIDR (/22 - /30)
    ipam_subnets = IpamSubnet.query.order_by(IpamSubnet.name.asc(), IpamSubnet.cidr.asc()).all()
    detected_cidrs = []
    seen_cidrs = {s.cidr for s in ipam_subnets}
    for h in all_hardware_list:
        parts = (h.ip_address or '').strip().split('/')[0].split('.')
        if len(parts) == 4 and all(p.isdigit() for p in parts):
            c_str = f"{'.'.join(parts[:3])}.0/24"
            if c_str not in seen_cidrs:
                seen_cidrs.add(c_str)
                detected_cidrs.append(c_str)

    default_subnet = ipam_subnets[0].cidr if ipam_subnets else (detected_cidrs[0] if detected_cidrs else '192.168.1.0/24')
    raw_ipam_req = request.args.get('ipam_subnet', '').strip()
    ipam_subnet = str(normalize_cidr_input(raw_ipam_req)) if raw_ipam_req else default_subnet
    active_subnet_meta = IpamSubnet.query.filter_by(cidr=ipam_subnet).first()
    ipam_data = build_ipam_grid(ipam_subnet, all_hardware_list, active_subnet_meta)

    spareparts = SparepartItem.query.order_by(SparepartItem.sku_code.asc()).all()
    low_stock_count = sum(1 for s in spareparts if s.quantity <= s.min_stock)

    monitors = DeviceMonitor.query.order_by(DeviceMonitor.name.asc()).all()
    offline_monitors_count = sum(1 for m in monitors if m.last_status == 'OFFLINE')

    change_requests = ChangeRequest.query.order_by(ChangeRequest.scheduled_at.desc()).all()
    upcoming_rfc_count = sum(1 for r in change_requests if r.status in ['Draft', 'Approved'])

    pm_items = PreventiveMaintenance.query.order_by(PreventiveMaintenance.next_due_date.asc()).all()
    pm_overdue_count = sum(1 for p in pm_items if p.get_due_status()[0] == 'OVERDUE')
    pm_due_soon_count = sum(1 for p in pm_items if p.get_due_status()[0] == 'DUE SOON')

    license_items = LicenseContract.query.order_by(LicenseContract.expiry_date.asc()).all() if has_perm('licenses', 'view') else []
    lic_expired_count = sum(1 for l in license_items if l.get_expiry_status()[0] == 'EXPIRED')
    lic_expiring_count = sum(1 for l in license_items if l.get_expiry_status()[0] == 'EXPIRING SOON')

    contacts = Contact.query.order_by(Contact.name.asc()).all() if has_perm('contacts', 'view') else []
    all_users = User.query.order_by(User.id.asc()).all() if role == 'super_admin' else []
    alert_settings = get_alert_settings() if role == 'super_admin' else {}

    notes_objs = ItNote.query.order_by(ItNote.updated_at.desc()).all()
    notes_data = [
        {
            'id': n.id,
            'title': n.title,
            'content': n.content or '',
            'updated_at': n.updated_at.strftime('%Y-%m-%d %H:%M') if n.updated_at else '',
            'updated_by': n.updated_by
        }
        for n in notes_objs
    ]

    audit_module_filter = request.args.get('audit_module', 'All')
    audit_logs = []
    if role == 'super_admin':
        aq = AuditLog.query
        if audit_module_filter != 'All':
            aq = aq.filter_by(module=audit_module_filter)
        audit_logs = aq.order_by(AuditLog.created_at.desc()).limit(200).all()

    inc_analytics = build_incident_analytics()
    inc_start = request.args.get('inc_start', '')
    inc_end = request.args.get('inc_end', '')
    inc_cat = request.args.get('inc_cat', 'All')
    inc_vendor = request.args.get('inc_vendor', 'All')
    inc_month = request.args.get('inc_month', 'All')
    inc_esc = request.args.get('inc_esc', 'All')
    inc_asset = request.args.get('inc_asset', 'All')

    return render_template(
        'dashboard.html',
        username=curr_user.username,
        role=role,
        active_tab=active_tab,
        menu_perm_schema=MENU_PERMISSION_SCHEMA,
        tasks=tasks,
        active_category=active_category,
        active_status=active_status,
        status_counts=status_counts,
        overdue_tasks_count=overdue_tasks_count,
        categories=categories,
        category_counts=category_counts,
        cred_categories=cred_categories,
        selected_cred_cat=selected_cred_cat,
        cred_sort=cred_sort,
        cred_q=cred_q,
        cred_overdue_count=cred_overdue_count,
        credentials=credentials,
        hw_sub_categories=hw_sub_categories,
        sw_sub_categories=sw_sub_categories,
        all_hw_categories=all_hw_categories,
        selected_hw_section=selected_hw_section,
        selected_hw_cat=selected_hw_cat,
        hw_view=hw_view,
        hw_lifecycle_filter=hw_lifecycle_filter,
        hw_q=hw_q,
        hardware_items=hardware_items,
        all_hardware_list=all_hardware_list,
        asset_condition_counts=asset_condition_counts,
        root_topology_devices=root_topology_devices,
        topology_diagrams=topology_diagrams,
        active_diagram=active_diagram,
        ipam_subnets=ipam_subnets,
        detected_cidrs=detected_cidrs,
        ipam_subnet=ipam_subnet,
        ipam_data=ipam_data,
        spareparts=spareparts,
        low_stock_count=low_stock_count,
        monitors=monitors,
        offline_monitors_count=offline_monitors_count,
        change_requests=change_requests,
        upcoming_rfc_count=upcoming_rfc_count,
        next_rfc_code=generate_next_code(ChangeRequest, 'rfc_code', 'RFC-'),
        pm_items=pm_items,
        pm_overdue_count=pm_overdue_count,
        pm_due_soon_count=pm_due_soon_count,
        next_pm_code=generate_next_code(PreventiveMaintenance, 'pm_code', 'PM-'),
        license_items=license_items,
        lic_expired_count=lic_expired_count,
        lic_expiring_count=lic_expiring_count,
        next_lic_code=generate_next_code(LicenseContract, 'code', 'LIC-'),
        contacts=contacts,
        all_users=all_users,
        alert_settings=alert_settings,
        notes_data=notes_data,
        audit_logs=audit_logs,
        audit_module_filter=audit_module_filter,
        inc_analytics=inc_analytics,
        inc_start=inc_start,
        inc_end=inc_end,
        inc_cat=inc_cat,
        inc_vendor=inc_vendor,
        inc_month=inc_month,
        inc_esc=inc_esc,
        inc_asset=inc_asset,
        next_incident_code=generate_next_code(IncidentLog, 'incident_code', 'INC-'),
        incident_category_objs=IncidentCategory.query.order_by(IncidentCategory.name.asc()).all(),
        incident_vendor_objs=IncidentVendor.query.order_by(IncidentVendor.name.asc()).all(),
        incident_escalation_objs=IncidentEscalationLevel.query.order_by(IncidentEscalationLevel.id.asc()).all(),
        sla_target_objs=SlaTarget.query.order_by(SlaTarget.name.asc()).all(),
        sparepart_categories=sparepart_categories,
    )