import io
from datetime import datetime
from xml.sax.saxutils import escape as xml_escape
from flask import Blueprint, flash, jsonify, redirect, request, send_file, session, url_for
from openpyxl import Workbook
from extensions import db
from models import (
    HardwareCategory, HardwareItem, IpamSubnet, NetworkDiagram,
    SparepartCategory, SparepartItem
)
from utils import generate_next_code, has_perm, log_audit, normalize_cidr_input, require_perm

inventory_bp = Blueprint('inventory', __name__)

VALID_CONDITIONS = {'Bagus', 'Perbaikan', 'Rusak'}


def _normalize_condition(raw_val, default='Bagus'):
    val = (raw_val or '').strip()
    if not val:
        return default
    for opt in VALID_CONDITIONS:
        if val.lower() == opt.lower():
            return opt
    return default


def _resolve_asset_perm_key(category_name='', section_hint=''):
    sec = (section_hint or '').strip()
    if not sec and category_name:
        hc = HardwareCategory.query.filter_by(name=category_name).first()
        if hc:
            sec = hc.section
    if sec == 'Hardware':
        return 'hardware'
    elif sec == 'Software':
        return 'software'
    return 'all_assets'


def _has_asset_action(action, category_name='', section_hint=''):
    if has_perm('all_assets', action):
        return True
    specific_key = _resolve_asset_perm_key(category_name, section_hint)
    if specific_key != 'all_assets' and has_perm(specific_key, action):
        return True
    return False


def _build_inventory_topology_xml(items):
    """Menyusun XML mxGraphModel (Draw.io) otomatis dari relasi parent_id & uplink_port aset."""
    if not items:
        return ''

    item_map = {hw.id: hw for hw in items}
    children_map = {hw.id: [] for hw in items}
    roots = []

    for hw in items:
        if hw.parent_id and hw.parent_id in item_map and hw.parent_id != hw.id:
            children_map[hw.parent_id].append(hw)
        else:
            roots.append(hw)

    roots.sort(key=lambda x: (x.category or '', x.hostname or ''))
    for k in children_map:
        children_map[k].sort(key=lambda x: (x.category or '', x.hostname or ''))

    box_w = 210
    box_h = 84
    h_gap = 45
    v_gap = 120
    margin_x = 60
    margin_y = 60

    positions = {}
    visited = set()

    def _subtree_width(node_id):
        kids = [c for c in children_map.get(node_id, []) if c.id not in visited]
        if not kids:
            return box_w
        total = sum(_subtree_width(c.id) for c in kids) + h_gap * (len(kids) - 1)
        return max(box_w, total)

    def _assign_coords(node_id, left_x, depth):
        visited.add(node_id)
        sw = _subtree_width(node_id)
        node_x = int(left_x + (sw - box_w) / 2)
        node_y = int(margin_y + depth * (box_h + v_gap))
        positions[node_id] = (node_x, node_y)

        kids = [c for c in children_map.get(node_id, []) if c.id not in visited]
        curr_x = left_x
        for c in kids:
            cw = _subtree_width(c.id)
            _assign_coords(c.id, curr_x, depth + 1)
            curr_x += cw + h_gap

    cursor_x = margin_x
    for r in roots:
        if r.id not in visited:
            rw = _subtree_width(r.id)
            _assign_coords(r.id, cursor_x, 0)
            cursor_x += rw + h_gap + 30

    for hw in items:
        if hw.id not in positions:
            positions[hw.id] = (cursor_x, margin_y)
            cursor_x += box_w + h_gap

    status_styles = {
        'Active': 'fillColor=#e8f5e9;strokeColor=#2e7d32;fontColor=#1b5e20;',
        'Spare': 'fillColor=#e3f2fd;strokeColor=#1565c0;fontColor=#0d47a1;',
        'In Repair': 'fillColor=#fff8e1;strokeColor=#ef6c00;fontColor=#e65100;',
        'Retired': 'fillColor=#ffebee;strokeColor=#c62828;fontColor=#b71c1c;',
    }

    cells_xml = [
        '<mxCell id="0"/>',
        '<mxCell id="1" parent="0"/>'
    ]

    for hw in items:
        cell_id = f"hw_{hw.id}"
        x, y = positions[hw.id]
        st_css = status_styles.get(hw.lifecycle_status, 'fillColor=#f8fafc;strokeColor=#334155;fontColor=#0f172a;')
        cond_val = getattr(hw, 'condition_status', 'Bagus') or 'Bagus'
        label_html = (
            f"<b>{xml_escape(hw.hostname)}</b><br/>"
            f"<font style='font-size:10px;'>[{xml_escape(hw.category)}] {xml_escape(hw.ip_address)}</font><br/>"
            f"<font style='font-size:9px;color:#475569;'>VLAN {xml_escape(hw.vlan)} • {xml_escape(cond_val)} • {xml_escape(hw.location)}</font>"
        )
        style = (
            f"rounded=1;whiteSpace=wrap;html=1;arcSize=12;strokeWidth=2;{st_css}"
            f"fontFamily=Helvetica;fontSize=11;align=center;verticalAlign=middle;"
        )
        cells_xml.append(
            f'<mxCell id="{cell_id}" value="{xml_escape(label_html)}" style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{box_w}" height="{box_h}" as="geometry"/>'
            f'</mxCell>'
        )

    for hw in items:
        if hw.parent_id and hw.parent_id in item_map and hw.parent_id != hw.id:
            edge_id = f"edge_{hw.parent_id}_{hw.id}"
            port_lbl = xml_escape(hw.uplink_port or 'Uplink')
            edge_style = (
                "edgeStyle=orthogonalEdgeStyle;rounded=1;orthogonalLoop=1;jettySize=auto;"
                "html=1;strokeWidth=2;strokeColor=#475569;endArrow=classic;fontSize=10;"
                "fontColor=#0f172a;labelBackgroundColor=#ffffff;"
            )
            cells_xml.append(
                f'<mxCell id="{edge_id}" value="{port_lbl}" style="{edge_style}" '
                f'edge="1" parent="1" source="hw_{hw.parent_id}" target="hw_{hw.id}">'
                f'<mxGeometry relative="1" as="geometry"/>'
                f'</mxCell>'
            )

    xml_body = "\n        ".join(cells_xml)
    return (
        f'<mxGraphModel dx="1280" dy="760" grid="1" gridSize="10" guides="1" tooltips="1" '
        f'connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="1654" pageHeight="1169" math="0" shadow="0">\n'
        f'  <root>\n        {xml_body}\n  </root>\n'
        f'</mxGraphModel>'
    )


@inventory_bp.route('/add_hw_category', methods=['POST'])
def add_hw_category():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    section = request.form.get('section', 'Hardware').strip()
    if section not in ['Hardware', 'Software']:
        section = 'Hardware'
    if not _has_asset_action('add', section_hint=section):
        flash('Akses ditolak! Anda tidak memiliki izin menambah sub-menu Asset.', 'danger')
        return redirect(url_for('dashboard', tab='hardware'))

    name = request.form.get('hw_cat_name', '').strip()
    if name:
        if not HardwareCategory.query.filter_by(name=name).first():
            db.session.add(HardwareCategory(section=section, name=name))
            log_audit('AssetCategories', 'CREATE', f'Menambah sub-menu {section}: "{name}".')
            db.session.commit()
            flash(f'Sub-menu {section} "{name}" berhasil ditambahkan!', 'success')
        else:
            flash(f'Sub-menu "{name}" sudah ada!', 'warning')
    return redirect(url_for('dashboard', tab='hardware'))


@inventory_bp.route('/edit_hw_category/<int:hc_id>', methods=['POST'])
def edit_hw_category(hc_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    hc = HardwareCategory.query.get_or_404(hc_id)
    if not _has_asset_action('edit', hc.name, hc.section):
        flash('Akses ditolak! Anda tidak memiliki izin mengubah sub-menu Asset.', 'danger')
        return redirect(url_for('dashboard', tab='hardware'))

    new_name = request.form.get('hw_cat_name', '').strip()
    if not new_name:
        flash('Nama sub-menu tidak boleh kosong!', 'danger')
        return redirect(url_for('dashboard', tab='hardware'))

    existing = HardwareCategory.query.filter(HardwareCategory.name == new_name, HardwareCategory.id != hc.id).first()
    if existing:
        flash(f'Sub-menu "{new_name}" sudah ada!', 'warning')
        return redirect(url_for('dashboard', tab='hardware'))

    old_name = hc.name
    hc.name = new_name
    HardwareItem.query.filter_by(category=old_name).update({'category': new_name})
    log_audit('AssetCategories', 'UPDATE', f'Mengubah sub-menu asset "{old_name}" menjadi "{new_name}".')
    db.session.commit()
    flash(f'Sub-menu "{old_name}" diubah menjadi "{new_name}"!', 'success')
    return redirect(url_for('dashboard', tab='hardware'))


@inventory_bp.route('/delete_hw_category/<int:hc_id>')
def delete_hw_category(hc_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    hc = HardwareCategory.query.get_or_404(hc_id)
    if not _has_asset_action('delete', hc.name, hc.section):
        flash('Akses ditolak! Anda tidak memiliki izin menghapus sub-menu Asset.', 'danger')
        return redirect(url_for('dashboard', tab='hardware'))

    if HardwareCategory.query.count() <= 1:
        flash('Minimal harus menyisakan 1 sub-menu Asset!', 'warning')
        return redirect(url_for('dashboard', tab='hardware'))

    fallback = HardwareCategory.query.filter(HardwareCategory.id != hc.id).first()
    HardwareItem.query.filter_by(category=hc.name).update({'category': fallback.name})
    old_name = hc.name
    db.session.delete(hc)
    log_audit('AssetCategories', 'DELETE', f'Menghapus sub-menu asset "{old_name}".')
    db.session.commit()
    flash(f'Sub-menu "{old_name}" dihapus. Item dipindah ke "{fallback.name}".', 'info')
    return redirect(url_for('dashboard', tab='hardware'))


@inventory_bp.route('/add_hardware', methods=['POST'])
def add_hardware():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    category = request.form.get('category', 'Access Point').strip() or 'Access Point'
    if not _has_asset_action('add', category):
        flash('Akses ditolak! Anda tidak memiliki izin menambah Asset pada kategori ini.', 'danger')
        return redirect(url_for('dashboard', tab='hardware'))

    hostname = request.form.get('hostname', '').strip()
    ip_address = request.form.get('ip_address', '').strip()
    if not hostname or not ip_address:
        flash('Hostname dan IP Address wajib diisi!', 'danger')
        return redirect(url_for('dashboard', tab='hardware', hw_view='assets'))

    asset_tag = request.form.get('asset_tag', '').strip() or generate_next_code(HardwareItem, 'asset_tag', 'AST-')

    w_raw = request.form.get('warranty_expiry', '').strip()
    w_date = None
    if w_raw:
        try:
            w_date = datetime.strptime(w_raw, '%Y-%m-%d').date()
        except ValueError:
            w_date = None

    p_raw = request.form.get('parent_id', '').strip()
    parent_id = int(p_raw) if p_raw.isdigit() else None

    lifecycle_status = request.form.get('lifecycle_status', 'Active').strip() or 'Active'
    default_cond = 'Perbaikan' if lifecycle_status == 'In Repair' else 'Bagus'
    condition_status = _normalize_condition(request.form.get('condition_status'), default=default_cond)

    item = HardwareItem(
        asset_tag=asset_tag,
        category=category,
        hostname=hostname,
        hw_type=request.form.get('hw_type', '').strip() or category,
        serial_number=request.form.get('serial_number', '').strip() or None,
        mac_address=request.form.get('mac_address', '').strip() or None,
        location=request.form.get('location', '').strip() or '-',
        ip_address=ip_address,
        vlan=request.form.get('vlan', '').strip() or '-',
        lifecycle_status=lifecycle_status,
        condition_status=condition_status,
        warranty_expiry=w_date,
        parent_id=parent_id,
        uplink_port=request.form.get('uplink_port', '').strip() or None,
        notes=request.form.get('notes', '').strip() or None
    )
    db.session.add(item)
    log_audit('Assets', 'CREATE', f'Menambah asset [{asset_tag}] "{hostname}" ({item.category}, IP: {item.ip_address}, Kondisi: {condition_status}).')
    db.session.commit()
    flash(f'Data Asset [{asset_tag}] berhasil ditambahkan!', 'success')

    return_view = request.form.get('return_view', 'assets').strip()
    if return_view == 'ipam':
        net = normalize_cidr_input(ip_address.split('/')[0])
        return redirect(url_for('dashboard', tab='hardware', hw_view='ipam', ipam_subnet=str(net)))

    return redirect(url_for('dashboard', tab='hardware', hw_view='assets'))


@inventory_bp.route('/edit_hardware/<int:hw_id>', methods=['POST'])
def edit_hardware(hw_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    item = HardwareItem.query.get_or_404(hw_id)
    new_cat = request.form.get('category', item.category).strip() or item.category
    if not (_has_asset_action('edit', item.category) or _has_asset_action('edit', new_cat)):
        flash('Akses ditolak! Anda tidak memiliki izin mengedit Asset ini.', 'danger')
        return redirect(url_for('dashboard', tab='hardware'))

    hostname = request.form.get('hostname', '').strip()
    ip_address = request.form.get('ip_address', '').strip()
    if not hostname or not ip_address:
        flash('Hostname dan IP Address wajib diisi!', 'danger')
        return redirect(url_for('dashboard', tab='hardware', hw_view='assets'))

    item.asset_tag = request.form.get('asset_tag', '').strip() or item.get_display_tag()
    item.category = new_cat
    item.hostname = hostname
    item.hw_type = request.form.get('hw_type', '').strip() or item.hw_type
    item.serial_number = request.form.get('serial_number', '').strip() or None
    item.mac_address = request.form.get('mac_address', '').strip() or None
    item.location = request.form.get('location', '').strip() or item.location
    item.ip_address = ip_address
    item.vlan = request.form.get('vlan', '').strip() or item.vlan
    item.lifecycle_status = request.form.get('lifecycle_status', 'Active').strip() or 'Active'
    item.condition_status = _normalize_condition(
        request.form.get('condition_status'),
        default=getattr(item, 'condition_status', 'Bagus') or 'Bagus'
    )

    w_raw = request.form.get('warranty_expiry', '').strip()
    if w_raw:
        try:
            item.warranty_expiry = datetime.strptime(w_raw, '%Y-%m-%d').date()
        except ValueError:
            pass
    else:
        item.warranty_expiry = None

    p_raw = request.form.get('parent_id', '').strip()
    if p_raw.isdigit() and int(p_raw) != item.id:
        item.parent_id = int(p_raw)
    else:
        item.parent_id = None

    item.uplink_port = request.form.get('uplink_port', '').strip() or None
    item.notes = request.form.get('notes', '').strip() or None

    log_audit('Assets', 'UPDATE', f'Mengedit asset [{item.asset_tag}] "{item.hostname}" (Kondisi: {item.condition_status}).')
    db.session.commit()
    flash('Data Asset berhasil diperbarui!', 'success')
    return redirect(url_for('dashboard', tab='hardware', hw_view='assets'))


@inventory_bp.route('/delete_hardware/<int:hw_id>')
def delete_hardware(hw_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    item = HardwareItem.query.get_or_404(hw_id)
    if not _has_asset_action('delete', item.category):
        flash('Akses ditolak! Anda tidak memiliki izin menghapus Asset ini.', 'danger')
        return redirect(url_for('dashboard', tab='hardware'))

    hname = item.hostname
    tag = item.get_display_tag()
    HardwareItem.query.filter_by(parent_id=item.id).update({'parent_id': None})
    db.session.delete(item)
    log_audit('Assets', 'DELETE', f'Menghapus asset [{tag}] "{hname}".')
    db.session.commit()
    flash('Data Asset berhasil dihapus!', 'warning')
    return redirect(url_for('dashboard', tab='hardware', hw_view='assets'))


@inventory_bp.route('/export_hardware_excel')
def export_hardware_excel():
    if 'user_id' not in session:
        return redirect(url_for('login'))

    selected_hw_section = request.args.get('hw_section', 'All')
    selected_hw_cat = request.args.get('hw_cat', 'All')
    perm_key = _resolve_asset_perm_key(
        selected_hw_cat if selected_hw_cat != 'All' else '',
        selected_hw_section if selected_hw_section != 'All' else ''
    )
    if not (has_perm('all_assets', 'view') or has_perm(perm_key, 'view')):
        flash('Akses ditolak!', 'danger')
        return redirect(url_for('dashboard'))

    hw_query = HardwareItem.query
    if selected_hw_cat != 'All':
        hw_query = hw_query.filter_by(category=selected_hw_cat)
    elif selected_hw_section in ['Hardware', 'Software']:
        sec_cat_names = [c.name for c in HardwareCategory.query.filter_by(section=selected_hw_section).all()]
        hw_query = hw_query.filter(HardwareItem.category.in_(sec_cat_names)) if sec_cat_names else hw_query.filter(False)

    items = hw_query.order_by(HardwareItem.category.asc(), HardwareItem.hostname.asc()).all()

    wb = Workbook()
    ws = wb.active
    ws.title = "Asset Inventory 360"
    ws.append([
        'No', 'Asset Tag', 'Sub-Menu / Category', 'Hostname', 'Type / Model',
        'Serial Number', 'MAC Address', 'Location', 'IP Address', 'VLAN',
        'Lifecycle Status', 'Condition Status', 'Warranty Expiry', 'Uplink Parent', 'Notes'
    ])

    for idx, hw in enumerate(items, start=1):
        parent_label = f"{hw.parent.hostname} ({hw.uplink_port or '-'})" if hw.parent else '-'
        ws.append([
            idx, hw.get_display_tag(), hw.category, hw.hostname, hw.hw_type,
            hw.serial_number or '-', hw.mac_address or '-', hw.location,
            hw.ip_address, hw.vlan, hw.lifecycle_status,
            getattr(hw, 'condition_status', 'Bagus') or 'Bagus',
            hw.warranty_expiry.strftime('%Y-%m-%d') if hw.warranty_expiry else '-',
            parent_label, hw.notes or '-'
        ])

    output = io.BytesIO()
    wb.save(output)
    output.seek(0)
    log_audit('Assets', 'EXPORT', f'Mengekspor {len(items)} data asset ke Excel.')
    db.session.commit()
    return send_file(
        output,
        as_attachment=True,
        download_name=f"Asset_Inventory_360_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx",
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )


@inventory_bp.route('/add_sparepart', methods=['POST'])
def add_sparepart():
    guard = require_perm('spareparts', 'add', {'tab': 'hardware', 'hw_view': 'spareparts'})
    if guard:
        return guard

    sku = request.form.get('sku_code', '').strip().upper() or generate_next_code(SparepartItem, 'sku_code', 'SPR-')
    if SparepartItem.query.filter_by(sku_code=sku).first():
        flash(f'Kode SKU "{sku}" sudah digunakan!', 'warning')
        return redirect(url_for('dashboard', tab='hardware', hw_view='spareparts'))

    name = request.form.get('name', '').strip()
    if not name:
        flash('Nama sparepart wajib diisi!', 'danger')
        return redirect(url_for('dashboard', tab='hardware', hw_view='spareparts'))

    try:
        qty_val = max(int(request.form.get('quantity', 0) or 0), 0)
    except ValueError:
        qty_val = 0
    try:
        min_val = max(int(request.form.get('min_stock', 2) or 2), 0)
    except ValueError:
        min_val = 2

    item = SparepartItem(
        sku_code=sku,
        name=name,
        category=request.form.get('category', 'Network Cable / Patchcord').strip(),
        quantity=qty_val,
        min_stock=min_val,
        unit=request.form.get('unit', 'Pcs').strip() or 'Pcs',
        location=request.form.get('location', 'IT Storage Room').strip(),
        remarks=request.form.get('remarks', '').strip() or None
    )
    db.session.add(item)
    log_audit('Spareparts', 'CREATE', f'Menambah stok sparepart [{sku}] "{item.name}" ({item.quantity} {item.unit}).')
    db.session.commit()
    flash(f'Sparepart [{sku}] berhasil ditambahkan!', 'success')
    return redirect(url_for('dashboard', tab='hardware', hw_view='spareparts'))


@inventory_bp.route('/edit_sparepart/<int:sp_id>', methods=['POST'])
def edit_sparepart(sp_id):
    guard = require_perm('spareparts', 'edit', {'tab': 'hardware', 'hw_view': 'spareparts'})
    if guard:
        return guard

    item = SparepartItem.query.get_or_404(sp_id)
    name = request.form.get('name', '').strip()
    if not name:
        flash('Nama sparepart wajib diisi!', 'danger')
        return redirect(url_for('dashboard', tab='hardware', hw_view='spareparts'))

    try:
        qty_val = max(int(request.form.get('quantity', item.quantity) or 0), 0)
    except ValueError:
        qty_val = item.quantity
    try:
        min_val = max(int(request.form.get('min_stock', item.min_stock) or 2), 0)
    except ValueError:
        min_val = item.min_stock

    item.name = name
    item.category = request.form.get('category', item.category).strip()
    item.quantity = qty_val
    item.min_stock = min_val
    item.unit = request.form.get('unit', 'Pcs').strip() or 'Pcs'
    item.location = request.form.get('location', '').strip()
    item.remarks = request.form.get('remarks', '').strip() or None

    log_audit('Spareparts', 'UPDATE', f'Mengedit sparepart [{item.sku_code}] "{item.name}" (Stok: {item.quantity} {item.unit}).')
    db.session.commit()
    flash('Data sparepart berhasil diperbarui!', 'success')
    return redirect(url_for('dashboard', tab='hardware', hw_view='spareparts'))


@inventory_bp.route('/adjust_sparepart/<int:sp_id>', methods=['POST'])
def adjust_sparepart(sp_id):
    guard = require_perm('spareparts', 'edit', {'tab': 'hardware', 'hw_view': 'spareparts'})
    if guard:
        return guard

    item = SparepartItem.query.get_or_404(sp_id)
    try:
        delta = int(request.form.get('delta', 0) or 0)
    except ValueError:
        delta = 0
    reason = request.form.get('reason', '').strip()
    old_qty = item.quantity
    item.quantity = max(0, item.quantity + delta)
    log_audit('Spareparts', 'STOCK_MOVE', f'Mutasi stok [{item.sku_code}] "{item.name}": {old_qty} -> {item.quantity} {item.unit} ({reason or "Manual adjust"}).')
    db.session.commit()
    flash(f'Stok [{item.sku_code}] diperbarui menjadi {item.quantity} {item.unit}.', 'info')
    return redirect(url_for('dashboard', tab='hardware', hw_view='spareparts'))


@inventory_bp.route('/delete_sparepart/<int:sp_id>')
def delete_sparepart(sp_id):
    guard = require_perm('spareparts', 'delete', {'tab': 'hardware', 'hw_view': 'spareparts'})
    if guard:
        return guard

    item = SparepartItem.query.get_or_404(sp_id)
    sku = item.sku_code
    name = item.name
    db.session.delete(item)
    log_audit('Spareparts', 'DELETE', f'Menghapus item sparepart [{sku}] "{name}".')
    db.session.commit()
    flash('Item sparepart berhasil dihapus!', 'warning')
    return redirect(url_for('dashboard', tab='hardware', hw_view='spareparts'))


@inventory_bp.route('/add_sparepart_category', methods=['POST'])
def add_sparepart_category():
    guard = require_perm('spareparts', 'add', {'tab': 'hardware', 'hw_view': 'spareparts'})
    if guard:
        return guard

    name = request.form.get('sp_cat_name', '').strip()
    if name:
        if not SparepartCategory.query.filter_by(name=name).first():
            db.session.add(SparepartCategory(name=name))
            log_audit('Spareparts', 'CREATE_CAT', f'Menambah kategori sparepart "{name}".')
            db.session.commit()
            flash(f'Kategori sparepart "{name}" berhasil ditambahkan!', 'success')
        else:
            flash(f'Kategori sparepart "{name}" sudah ada!', 'warning')
    return redirect(url_for('dashboard', tab='hardware', hw_view='spareparts'))


@inventory_bp.route('/edit_sparepart_category/<int:cat_id>', methods=['POST'])
def edit_sparepart_category(cat_id):
    guard = require_perm('spareparts', 'edit', {'tab': 'hardware', 'hw_view': 'spareparts'})
    if guard:
        return guard

    sc = SparepartCategory.query.get_or_404(cat_id)
    new_name = request.form.get('sp_cat_name', '').strip()
    if not new_name:
        flash('Nama kategori sparepart tidak boleh kosong!', 'danger')
        return redirect(url_for('dashboard', tab='hardware', hw_view='spareparts'))

    existing = SparepartCategory.query.filter(SparepartCategory.name == new_name, SparepartCategory.id != sc.id).first()
    if existing:
        flash(f'Kategori "{new_name}" sudah ada!', 'warning')
        return redirect(url_for('dashboard', tab='hardware', hw_view='spareparts'))

    old_name = sc.name
    sc.name = new_name
    SparepartItem.query.filter_by(category=old_name).update({'category': new_name})
    log_audit('Spareparts', 'UPDATE_CAT', f'Mengubah kategori sparepart "{old_name}" menjadi "{new_name}".')
    db.session.commit()
    flash(f'Kategori sparepart "{old_name}" diubah menjadi "{new_name}"!', 'success')
    return redirect(url_for('dashboard', tab='hardware', hw_view='spareparts'))


@inventory_bp.route('/delete_sparepart_category/<int:cat_id>')
def delete_sparepart_category(cat_id):
    guard = require_perm('spareparts', 'delete', {'tab': 'hardware', 'hw_view': 'spareparts'})
    if guard:
        return guard

    sc = SparepartCategory.query.get_or_404(cat_id)
    if SparepartCategory.query.count() <= 1:
        flash('Minimal harus menyisakan 1 kategori sparepart!', 'warning')
        return redirect(url_for('dashboard', tab='hardware', hw_view='spareparts'))

    fallback = SparepartCategory.query.filter(SparepartCategory.id != sc.id).first()
    SparepartItem.query.filter_by(category=sc.name).update({'category': fallback.name})
    old_name = sc.name
    db.session.delete(sc)
    log_audit('Spareparts', 'DELETE_CAT', f'Menghapus kategori sparepart "{old_name}".')
    db.session.commit()
    flash(f'Kategori "{old_name}" dihapus. Item dipindah ke "{fallback.name}".', 'info')
    return redirect(url_for('dashboard', tab='hardware', hw_view='spareparts'))


# ==========================================
# IPAM MULTI-SUBNET & CIDR MANAGEMENT
# ==========================================
@inventory_bp.route('/add_ipam_subnet', methods=['POST'])
def add_ipam_subnet():
    guard = require_perm('ipam', 'add', {'tab': 'hardware', 'hw_view': 'ipam'})
    if guard:
        return guard

    name = request.form.get('name', '').strip()
    raw_cidr = request.form.get('cidr', '').strip()
    vlan = request.form.get('vlan', '').strip() or None
    gateway = request.form.get('gateway', '').strip() or None
    description = request.form.get('description', '').strip() or None

    net = normalize_cidr_input(raw_cidr)
    cidr_str = str(net)

    if not name:
        name = f"Subnet {cidr_str}"

    existing = IpamSubnet.query.filter_by(cidr=cidr_str).first()
    if existing:
        existing.name = name
        existing.vlan = vlan
        existing.gateway = gateway
        existing.description = description
        log_audit('IPAM', 'UPDATE_SUBNET', f'Memperbarui subnet IPAM "{name}" ({cidr_str}).')
        db.session.commit()
        flash(f'Subnet {cidr_str} diperbarui!', 'success')
    else:
        sub = IpamSubnet(
            name=name,
            cidr=cidr_str,
            vlan=vlan,
            gateway=gateway,
            description=description
        )
        db.session.add(sub)
        log_audit('IPAM', 'CREATE_SUBNET', f'Menambah subnet IPAM "{name}" ({cidr_str}).')
        db.session.commit()
        flash(f'Subnet "{name}" ({cidr_str}) berhasil disimpan!', 'success')

    return redirect(url_for('dashboard', tab='hardware', hw_view='ipam', ipam_subnet=cidr_str))


@inventory_bp.route('/delete_ipam_subnet/<int:sub_id>')
def delete_ipam_subnet(sub_id):
    guard = require_perm('ipam', 'delete', {'tab': 'hardware', 'hw_view': 'ipam'})
    if guard:
        return guard

    sub = IpamSubnet.query.get_or_404(sub_id)
    sname = sub.name
    scidr = sub.cidr
    db.session.delete(sub)
    log_audit('IPAM', 'DELETE_SUBNET', f'Menghapus subnet IPAM "{sname}" ({scidr}).')
    db.session.commit()
    flash(f'Subnet "{sname}" ({scidr}) dihapus.', 'warning')
    return redirect(url_for('dashboard', tab='hardware', hw_view='ipam'))


# ==========================================
# NETWORK TOPOLOGY DIAGRAM STUDIO (Draw.io Embed)
# ==========================================
@inventory_bp.route('/add_topology_diagram', methods=['POST'])
def add_topology_diagram():
    guard = require_perm('topology', 'add', {'tab': 'hardware', 'hw_view': 'topology'})
    if guard:
        return guard

    title = request.form.get('title', '').strip() or 'Topologi Jaringan Baru'
    description = request.form.get('description', '').strip() or None
    auto_populate = request.form.get('auto_populate') == '1'

    xml_init = ''
    if auto_populate:
        all_hw = HardwareItem.query.order_by(HardwareItem.id.asc()).all()
        xml_init = _build_inventory_topology_xml(all_hw)

    diag = NetworkDiagram(
        title=title,
        description=description,
        xml_data=xml_init,
        updated_by=session.get('username', 'admin')
    )
    db.session.add(diag)
    log_audit('Topology', 'CREATE', f'Membuat kanvas topologi jaringan "{title}"{" (Auto-Generate dari Aset)" if auto_populate else ""}.')
    db.session.commit()
    flash(f'Kanvas topologi "{title}" berhasil dibuat!', 'success')
    return redirect(url_for('dashboard', tab='hardware', hw_view='topology', diag_id=diag.id))


@inventory_bp.route('/generate_topology_from_assets/<int:diag_id>', methods=['POST'])
def generate_topology_from_assets(diag_id):
    guard = require_perm('topology', 'edit', {'tab': 'hardware', 'hw_view': 'topology', 'diag_id': diag_id})
    if guard:
        return guard

    diag = NetworkDiagram.query.get_or_404(diag_id)
    all_hw = HardwareItem.query.order_by(HardwareItem.id.asc()).all()
    if not all_hw:
        flash('Belum ada data perangkat di menu Assets untuk di-generate ke topologi.', 'warning')
        return redirect(url_for('dashboard', tab='hardware', hw_view='topology', diag_id=diag.id))

    diag.xml_data = _build_inventory_topology_xml(all_hw)
    diag.updated_by = session.get('username', 'admin')
    diag.updated_at = datetime.now()
    log_audit('Topology', 'AUTO_GEN', f'Generate ulang diagram "{diag.title}" dari {len(all_hw)} perangkat inventaris.')
    db.session.commit()
    flash(f'Diagram berhasil disusun otomatis dari {len(all_hw)} perangkat inventaris! Silakan rapikan posisi & simpan.', 'success')
    return redirect(url_for('dashboard', tab='hardware', hw_view='topology', diag_id=diag.id))


@inventory_bp.route('/save_topology_diagram/<int:diag_id>', methods=['POST'])
def save_topology_diagram(diag_id):
    guard = require_perm('topology', 'edit', is_json=True)
    if guard:
        return guard

    diag = NetworkDiagram.query.get_or_404(diag_id)
    payload = request.get_json(silent=True) or {}

    new_title = (payload.get('title') or '').strip()
    if new_title:
        diag.title = new_title
    if 'description' in payload:
        diag.description = (payload.get('description') or '').strip() or None
    if 'xml_data' in payload:
        diag.xml_data = payload.get('xml_data') or ''
    if 'preview_svg' in payload and payload.get('preview_svg'):
        diag.preview_svg = payload.get('preview_svg')

    diag.updated_by = session.get('username', 'admin')
    diag.updated_at = datetime.now()
    log_audit('Topology', 'UPDATE', f'Menyimpan diagram topologi jaringan "{diag.title}".')
    db.session.commit()
    return jsonify({
        'ok': True,
        'title': diag.title,
        'updated_at': diag.updated_at.strftime('%Y-%m-%d %H:%M'),
        'updated_by': diag.updated_by
    })


@inventory_bp.route('/delete_topology_diagram/<int:diag_id>')
def delete_topology_diagram(diag_id):
    guard = require_perm('topology', 'delete', {'tab': 'hardware', 'hw_view': 'topology'})
    if guard:
        return guard

    diag = NetworkDiagram.query.get_or_404(diag_id)
    dtitle = diag.title
    db.session.delete(diag)
    log_audit('Topology', 'DELETE', f'Menghapus diagram topologi jaringan "{dtitle}".')
    db.session.commit()
    flash(f'Diagram topologi "{dtitle}" berhasil dihapus!', 'warning')
    return redirect(url_for('dashboard', tab='hardware', hw_view='topology'))