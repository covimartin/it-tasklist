import csv
import io
from datetime import datetime
from flask import Blueprint, flash, redirect, request, send_file, session, url_for
from openpyxl import Workbook
from extensions import db
from models import Category, Task
from utils import get_filtered_tasks, log_audit, require_perm

tasks_bp = Blueprint('tasks', __name__)


def _build_tasks_pdf_bytes(title, lines):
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


@tasks_bp.route('/add_category', methods=['POST'])
def add_category():
    if session.get('role') != 'super_admin':
        flash('Hanya Super Admin yang dapat menambah kategori!', 'danger')
        return redirect(url_for('dashboard', tab='tasks'))

    cat_name = request.form.get('category_name', '').strip()
    if cat_name:
        if not Category.query.filter_by(name=cat_name).first():
            db.session.add(Category(name=cat_name))
            log_audit('Categories', 'CREATE', f'Menambah kategori task "{cat_name}".')
            db.session.commit()
            flash(f'Kategori "{cat_name}" berhasil ditambahkan!', 'success')
        else:
            flash(f'Kategori "{cat_name}" sudah ada!', 'warning')
    return redirect(url_for('dashboard', tab='tasks'))


@tasks_bp.route('/edit_category/<int:cat_id>', methods=['POST'])
def edit_category(cat_id):
    if session.get('role') != 'super_admin':
        flash('Hanya Super Admin yang dapat mengubah kategori!', 'danger')
        return redirect(url_for('dashboard', tab='tasks'))

    cat = Category.query.get_or_404(cat_id)
    new_name = request.form.get('category_name', '').strip()
    if not new_name:
        flash('Nama kategori tidak boleh kosong!', 'danger')
        return redirect(url_for('dashboard', tab='tasks'))

    existing = Category.query.filter(Category.name == new_name, Category.id != cat.id).first()
    if existing:
        flash(f'Kategori "{new_name}" sudah ada!', 'warning')
        return redirect(url_for('dashboard', tab='tasks'))

    old_name = cat.name
    cat.name = new_name
    Task.query.filter_by(category=old_name).update({'category': new_name})
    log_audit('Categories', 'UPDATE', f'Mengubah kategori task "{old_name}" menjadi "{new_name}".')
    db.session.commit()
    flash(f'Kategori "{old_name}" diubah menjadi "{new_name}"!', 'success')
    return redirect(url_for('dashboard', tab='tasks'))


@tasks_bp.route('/delete_category/<int:cat_id>')
def delete_category(cat_id):
    if session.get('role') != 'super_admin':
        flash('Hanya Super Admin yang dapat menghapus kategori!', 'danger')
        return redirect(url_for('dashboard', tab='tasks'))

    cat = Category.query.get_or_404(cat_id)
    if Category.query.count() <= 1:
        flash('Minimal harus menyisakan 1 kategori!', 'warning')
        return redirect(url_for('dashboard', tab='tasks'))

    fallback_cat = Category.query.filter(Category.id != cat.id).first()
    Task.query.filter_by(category=cat.name).update({'category': fallback_cat.name})
    cat_name = cat.name
    db.session.delete(cat)
    log_audit('Categories', 'DELETE', f'Menghapus kategori task "{cat_name}".')
    db.session.commit()
    flash(f'Kategori "{cat_name}" dihapus. Task dipindah ke "{fallback_cat.name}".', 'info')
    return redirect(url_for('dashboard', tab='tasks'))


@tasks_bp.route('/add_task', methods=['POST'])
def add_task():
    guard = require_perm('tasks', 'add', {'tab': 'tasks'})
    if guard:
        return guard

    start_dt = datetime.strptime(request.form['start_date'], '%Y-%m-%dT%H:%M')
    end_raw = request.form.get('end_date', '').strip()
    end_dt = datetime.strptime(end_raw, '%Y-%m-%dT%H:%M') if end_raw else None

    if end_dt and end_dt < start_dt:
        flash('Target End Date tidak boleh lebih awal dari Start Date!', 'danger')
        return redirect(url_for('dashboard', tab='tasks'))

    status = request.form['status']
    completed_dt = datetime.now() if status == 'Done' else None
    tname = request.form['task_name'].strip()

    new_task = Task(
        task_name=tname,
        category=request.form['category'],
        pic=request.form['pic'].strip(),
        priority=request.form['priority'],
        status=status,
        start_date=start_dt,
        end_date=end_dt,
        completed_at=completed_dt,
        comments=request.form.get('comments', '').strip(),
        created_by=session['username']
    )
    db.session.add(new_task)
    log_audit('Tasks', 'CREATE', f'Menambah task "{tname}" (PIC: {new_task.pic}, Priority: {new_task.priority}).')
    db.session.commit()
    flash('Task berhasil ditambahkan!', 'success')
    return redirect(url_for('dashboard', tab='tasks'))


@tasks_bp.route('/update_status/<int:task_id>', methods=['POST'])
def update_status(task_id):
    guard = require_perm('tasks', 'edit', {'tab': 'tasks'})
    if guard:
        return guard

    task = Task.query.get_or_404(task_id)
    old_status = task.status
    new_status = request.form['status']
    task.status = new_status
    if new_status == 'Done' and not task.completed_at:
        task.completed_at = datetime.now()
    elif new_status != 'Done':
        task.completed_at = None

    log_audit('Tasks', 'UPDATE_STATUS', f'Mengubah status task "{task.task_name}" dari {old_status} ke {new_status}.')
    db.session.commit()
    flash(f'Status "{task.task_name}" diubah menjadi {new_status}!', 'info')
    return redirect(url_for('dashboard', tab='tasks'))


@tasks_bp.route('/quick_status/<int:task_id>/<path:new_status>', methods=['GET', 'POST'])
def quick_status(task_id, new_status):
    guard = require_perm('tasks', 'edit', {'tab': 'tasks'})
    if guard:
        return guard

    task = Task.query.get_or_404(task_id)
    old_status = task.status
    task.status = new_status
    if new_status == 'Done' and not task.completed_at:
        task.completed_at = datetime.now()
    elif new_status != 'Done':
        task.completed_at = None

    log_audit('Tasks', 'QUICK_STATUS', f'Mengubah cepat status task "{task.task_name}" dari {old_status} ke {new_status}.')
    db.session.commit()
    flash(f'Status "{task.task_name}" diubah menjadi {new_status}!', 'info')
    return redirect(url_for('dashboard', tab='tasks'))


@tasks_bp.route('/edit_task/<int:task_id>', methods=['POST'])
def edit_task(task_id):
    guard = require_perm('tasks', 'edit', {'tab': 'tasks'})
    if guard:
        return guard

    task = Task.query.get_or_404(task_id)
    start_dt = datetime.strptime(request.form['start_date'], '%Y-%m-%dT%H:%M')
    end_raw = request.form.get('end_date', '').strip()
    end_dt = datetime.strptime(end_raw, '%Y-%m-%dT%H:%M') if end_raw else None

    if end_dt and end_dt < start_dt:
        flash('Target End Date tidak boleh lebih awal dari Start Date!', 'danger')
        return redirect(url_for('dashboard', tab='tasks'))

    task.task_name = request.form['task_name'].strip()
    task.category = request.form['category']
    task.pic = request.form['pic'].strip()
    task.priority = request.form['priority']
    task.start_date = start_dt
    task.end_date = end_dt
    task.comments = request.form.get('comments', '').strip()

    new_status = request.form['status']
    if new_status == 'Done' and task.status != 'Done':
        task.completed_at = datetime.now()
    elif new_status != 'Done':
        task.completed_at = None
    task.status = new_status

    log_audit('Tasks', 'UPDATE', f'Mengedit detail task "{task.task_name}".')
    db.session.commit()
    flash('Task berhasil diperbarui!', 'success')
    return redirect(url_for('dashboard', tab='tasks'))


@tasks_bp.route('/delete_task/<int:task_id>')
def delete_task(task_id):
    guard = require_perm('tasks', 'delete', {'tab': 'tasks'})
    if guard:
        return guard

    task = Task.query.get_or_404(task_id)
    tname = task.task_name
    db.session.delete(task)
    log_audit('Tasks', 'DELETE', f'Menghapus task "{tname}".')
    db.session.commit()
    flash('Task berhasil dihapus!', 'warning')
    return redirect(url_for('dashboard', tab='tasks'))


@tasks_bp.route('/export_excel')
def export_excel():
    guard = require_perm('tasks', 'view', {'tab': 'tasks'})
    if guard:
        return guard

    tasks, _, _ = get_filtered_tasks()
    wb = Workbook()
    ws = wb.active
    ws.title = "IT Task List"
    ws.append([
        'No', 'Task Name', 'Category', 'PIC', 'Priority', 'Status',
        'Start Date & Time', 'Target End Date & Time', 'Target Durasi',
        'Progress / Waktu Selesai', 'Comments', 'Created By'
    ])

    for idx, t in enumerate(tasks, start=1):
        s_str = t.start_date.strftime('%Y-%m-%d %H:%M') if t.start_date else '-'
        e_str = t.end_date.strftime('%Y-%m-%d %H:%M') if t.end_date else 'Opsional'
        ws.append([
            idx, t.task_name, t.category, t.pic, t.priority, t.status,
            s_str, e_str, t.get_target_duration(), t.get_timeline(),
            t.comments or '-', t.created_by
        ])

    output = io.BytesIO()
    wb.save(output)
    output.seek(0)
    log_audit('Tasks', 'EXPORT_EXCEL', f'Mengekspor {len(tasks)} data task ke Excel.')
    db.session.commit()
    return send_file(
        output,
        as_attachment=True,
        download_name=f"IT_Task_List_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx",
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )


@tasks_bp.route('/export_csv')
def export_csv():
    guard = require_perm('tasks', 'view', {'tab': 'tasks'})
    if guard:
        return guard

    tasks, _, _ = get_filtered_tasks()
    si = io.StringIO()
    writer = csv.writer(si)
    writer.writerow([
        'No', 'Task Name', 'Category', 'PIC', 'Priority', 'Status',
        'Start Date & Time', 'Target End Date & Time', 'Target Durasi',
        'Progress / Waktu Selesai', 'Comments', 'Created By'
    ])

    for idx, t in enumerate(tasks, start=1):
        s_str = t.start_date.strftime('%Y-%m-%d %H:%M') if t.start_date else '-'
        e_str = t.end_date.strftime('%Y-%m-%d %H:%M') if t.end_date else 'Opsional'
        writer.writerow([
            idx, t.task_name, t.category, t.pic, t.priority, t.status,
            s_str, e_str, t.get_target_duration(), t.get_timeline(),
            t.comments or '-', t.created_by
        ])

    mem = io.BytesIO()
    mem.write(si.getvalue().encode('utf-8-sig'))
    mem.seek(0)
    log_audit('Tasks', 'EXPORT_CSV', f'Mengekspor {len(tasks)} data task ke CSV.')
    db.session.commit()
    return send_file(
        mem,
        as_attachment=True,
        download_name=f"IT_Task_List_{datetime.now().strftime('%Y%m%d_%H%M')}.csv",
        mimetype="text/csv"
    )


@tasks_bp.route('/export_pdf')
def export_pdf():
    guard = require_perm('tasks', 'view', {'tab': 'tasks'})
    if guard:
        return guard

    tasks, active_cat, active_status = get_filtered_tasks()
    now_str = datetime.now().strftime('%Y-%m-%d %H:%M')
    lines = [
        f"Exported: {now_str} | Filter Category: {active_cat} | Status: {active_status} | Total: {len(tasks)}",
        "=========================================================================================",
    ]
    for idx, t in enumerate(tasks, start=1):
        s_str = t.start_date.strftime('%Y-%m-%d %H:%M') if t.start_date else '-'
        lines.append(
            f"{idx}. [{t.status}] {t.task_name[:42]} | Cat: {t.category} | PIC: {t.pic} | Prio: {t.priority} | Start: {s_str}"
        )

    pdf_buf = _build_tasks_pdf_bytes("IT TASK LIST REPORT", lines)
    log_audit('Tasks', 'EXPORT_PDF', f'Mengekspor {len(tasks)} data task ke PDF.')
    db.session.commit()
    return send_file(
        pdf_buf,
        as_attachment=True,
        download_name=f"IT_Task_List_{datetime.now().strftime('%Y%m%d_%H%M')}.pdf",
        mimetype="application/pdf"
    )