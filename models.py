import json
from datetime import datetime, timedelta
from extensions import db
from utils import decrypt_secret

MENU_PERMISSION_SCHEMA = [
    ('tasks', 'TASK LIST'),
    ('incidents', 'INCIDENT SUMMARY'),
    ('pm_schedule', 'PREVENTIVE SUMMARY'),
    ('change_management', 'CHANGE MGMT'),
    ('uptime_monitor', 'LIVE UPTIME MONITOR'),
    ('notes', 'IT NOTES & RUNBOOKS'),
    ('all_assets', 'ALL ASSET'),
    ('topology', 'NETWORK TOPOLOGY'),
    ('ipam', 'IPAM'),
    ('spareparts', 'SPAREPART & STOK'),
    ('hardware', 'HARDWARE'),
    ('software', 'SOFTWARE'),
    ('licenses', 'LICENSE & CONTRACT'),
    ('credentials', 'ENCRYPT VAULT'),
    ('contacts', 'CONTACT'),
]

PERMISSION_ACTIONS = ('view', 'add', 'edit', 'delete')


def build_default_permissions(role):
    perms = {}
    for key, _ in MENU_PERMISSION_SCHEMA:
        if role in ('super_admin', 'admin'):
            perms[key] = {'view': True, 'add': True, 'edit': True, 'delete': True}
        else:
            if key == 'tasks':
                perms[key] = {'view': True, 'add': True, 'edit': False, 'delete': False}
            else:
                perms[key] = {'view': False, 'add': False, 'edit': False, 'delete': False}
    return perms


class AppSetting(db.Model):
    key = db.Column(db.String(80), primary_key=True)
    value = db.Column(db.String(200), nullable=True)


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime, default=datetime.now, nullable=False)
    username = db.Column(db.String(80), nullable=False)
    role = db.Column(db.String(30), nullable=False)
    module = db.Column(db.String(50), nullable=False)
    action = db.Column(db.String(50), nullable=False)
    description = db.Column(db.Text, nullable=False)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=True)
    password = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), nullable=False, default='user')
    permissions = db.Column(db.Text, nullable=True)
    reset_token = db.Column(db.String(120), nullable=True)
    reset_token_expires = db.Column(db.DateTime, nullable=True)

    def get_permissions_dict(self):
        if self.role == 'super_admin':
            return build_default_permissions('super_admin')
        base = build_default_permissions(self.role)
        if not self.permissions:
            return base
        try:
            parsed = json.loads(self.permissions)
            if isinstance(parsed, dict):
                # Dukung alias lama 'incident_summary' -> 'incidents' jika ada
                if 'incidents' not in parsed and 'incident_summary' in parsed:
                    parsed['incidents'] = parsed['incident_summary']

                result = {}
                for key, _ in MENU_PERMISSION_SCHEMA:
                    item = parsed.get(key, base.get(key, {}))
                    if not isinstance(item, dict):
                        item = {}
                    v_flag = bool(item.get('view', False))
                    a_flag = bool(item.get('add', False))
                    e_flag = bool(item.get('edit', False))
                    d_flag = bool(item.get('delete', False))
                    if a_flag or e_flag or d_flag:
                        v_flag = True
                    result[key] = {
                        'view': v_flag,
                        'add': a_flag,
                        'edit': e_flag,
                        'delete': d_flag,
                    }
                return result
        except Exception:
            pass
        return base

    def has_perm(self, menu_key, action='view'):
        if self.role == 'super_admin':
            return True
        normalized_key = 'incidents' if menu_key == 'incident_summary' else menu_key
        perms = self.get_permissions_dict()
        menu_p = perms.get(normalized_key, {})
        if action == 'view':
            return bool(menu_p.get('view', False))
        return bool(menu_p.get('view', False) and menu_p.get(action, False))


class ItNote(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(180), nullable=False, default='Untitled Note.md')
    content = db.Column(db.Text, nullable=True, default='')
    updated_at = db.Column(db.DateTime, default=datetime.now, onupdate=datetime.now)
    updated_by = db.Column(db.String(80), nullable=False, default='admin')


class Category(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), unique=True, nullable=False)


class Task(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    task_name = db.Column(db.String(200), nullable=False)
    category = db.Column(db.String(80), nullable=False)
    pic = db.Column(db.String(100), nullable=False)
    priority = db.Column(db.String(20), nullable=False)
    status = db.Column(db.String(30), nullable=False, default='Pending')
    start_date = db.Column(db.DateTime, nullable=False)
    end_date = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    comments = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.now)
    created_by = db.Column(db.String(80), nullable=False)

    @staticmethod
    def _format_seconds(total_seconds):
        if total_seconds < 0:
            total_seconds = 0
        days = total_seconds // 86400
        hours = (total_seconds % 86400) // 3600
        minutes = (total_seconds % 3600) // 60
        if days > 0:
            return f"{days}h {hours}j {minutes}m"
        elif hours > 0:
            return f"{hours}j {minutes}m"
        else:
            return f"{minutes}m"

    def get_timeline(self):
        start_ref = self.start_date if isinstance(self.start_date, datetime) else datetime.combine(self.start_date, datetime.min.time())

        if self.status == 'Done' and self.completed_at:
            diff = self.completed_at - start_ref
            total_seconds = int(diff.total_seconds())
            if total_seconds < 0:
                diff = self.completed_at - self.created_at
                total_seconds = max(int(diff.total_seconds()), 0)
            return f"Selesai dlm {self._format_seconds(total_seconds)}"
        else:
            now = datetime.now()
            if now < start_ref:
                wait_sec = int((start_ref - now).total_seconds())
                return f"Mulai dlm {self._format_seconds(wait_sec)}"
            diff = now - start_ref
            total_seconds = int(diff.total_seconds())
            return f"Berjalan {self._format_seconds(total_seconds)}"

    def get_target_duration(self):
        if not self.start_date or not self.end_date:
            return "Belum ditentukan"
        s_ref = self.start_date if isinstance(self.start_date, datetime) else datetime.combine(self.start_date, datetime.min.time())
        e_ref = self.end_date if isinstance(self.end_date, datetime) else datetime.combine(self.end_date, datetime.min.time())
        diff_sec = max(int((e_ref - s_ref).total_seconds()), 0)
        return self._format_seconds(diff_sec)

    def is_overdue(self):
        if self.status == 'Done' or not self.end_date:
            return False
        e_ref = self.end_date if isinstance(self.end_date, datetime) else datetime.combine(self.end_date, datetime.min.time())
        return datetime.now() > e_ref


class HardwareCategory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    section = db.Column(db.String(30), nullable=False, default='Hardware')
    name = db.Column(db.String(100), unique=True, nullable=False)


class HardwareItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    asset_tag = db.Column(db.String(40), nullable=True)
    category = db.Column(db.String(100), nullable=False, default='Access Point')
    hostname = db.Column(db.String(120), nullable=False)
    hw_type = db.Column(db.String(120), nullable=False)
    serial_number = db.Column(db.String(120), nullable=True)
    mac_address = db.Column(db.String(60), nullable=True)
    location = db.Column(db.String(150), nullable=False)
    ip_address = db.Column(db.String(100), nullable=False)
    vlan = db.Column(db.String(50), nullable=False)
    lifecycle_status = db.Column(db.String(30), nullable=False, default='Active')
    condition_status = db.Column(db.String(30), nullable=False, default='Bagus')
    warranty_expiry = db.Column(db.Date, nullable=True)
    parent_id = db.Column(db.Integer, db.ForeignKey('hardware_item.id'), nullable=True)
    uplink_port = db.Column(db.String(60), nullable=True)
    notes = db.Column(db.Text, nullable=True)

    parent = db.relationship('HardwareItem', remote_side=[id], backref=db.backref('children', lazy=True))

    def get_display_tag(self):
        return self.asset_tag or f"AST-{self.id:04d}"

    def get_condition_badge(self):
        cond = (self.condition_status or 'Bagus').strip()
        if cond.lower() == 'rusak':
            return 'danger', 'Rusak'
        if cond.lower() == 'perbaikan':
            return 'warning', 'Perbaikan'
        return 'success', 'Bagus'

    def get_warranty_badge(self):
        if not self.warranty_expiry:
            return 'secondary', 'No Info'
        diff = (self.warranty_expiry - datetime.now().date()).days
        if diff < 0:
            return 'danger', f'Expired ({abs(diff)}d lalu)'
        elif diff <= 30:
            return 'warning', f'Exp {diff}d lagi'
        return 'success', f'Valid ({self.warranty_expiry})'

    def get_recent_incidents(self, limit=5):
        items = getattr(self, 'incidents', None) or []
        return sorted(items, key=lambda x: x.incident_at or datetime.min, reverse=True)[:limit]

    def get_recent_pm(self, limit=5):
        items = getattr(self, 'pm_schedules', None) or []
        return sorted(items, key=lambda x: x.next_due_date or datetime.max.date())[:limit]


class SparepartCategory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), unique=True, nullable=False)


class SparepartItem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    sku_code = db.Column(db.String(40), unique=True, nullable=False)
    name = db.Column(db.String(150), nullable=False)
    category = db.Column(db.String(80), nullable=False, default='Network Cable / Patchcord')
    quantity = db.Column(db.Integer, nullable=False, default=0)
    min_stock = db.Column(db.Integer, nullable=False, default=2)
    unit = db.Column(db.String(30), nullable=False, default='Pcs')
    location = db.Column(db.String(120), nullable=True, default='IT Storage Room')
    remarks = db.Column(db.Text, nullable=True)


class CredentialCategory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(80), unique=True, nullable=False)


class Credential(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    category = db.Column(db.String(80), nullable=False, default='General')
    hardware_id = db.Column(db.Integer, db.ForeignKey('hardware_item.id'), nullable=True)
    name = db.Column(db.String(120), nullable=False)
    ip_address = db.Column(db.String(100), nullable=False)
    access_url = db.Column(db.String(220), nullable=True)
    username = db.Column(db.String(120), nullable=False)
    password = db.Column(db.String(500), nullable=False)
    secret_2fa = db.Column(db.Text, nullable=True)
    criticality = db.Column(db.String(20), nullable=False, default='Standard')
    last_rotated = db.Column(db.Date, nullable=True)
    rotation_days = db.Column(db.Integer, nullable=False, default=90)
    remarks = db.Column(db.Text, nullable=True)

    hardware = db.relationship('HardwareItem', backref=db.backref('credentials', lazy=True))

    def get_plain_password(self):
        return decrypt_secret(self.password)

    def get_plain_secret_2fa(self):
        return decrypt_secret(self.secret_2fa)

    def get_rotation_status(self):
        if not self.last_rotated or not self.rotation_days or self.rotation_days <= 0:
            return 'NO SCHEDULE', 'secondary', 'Belum dijadwalkan'
        due_date = self.last_rotated + timedelta(days=self.rotation_days)
        diff = (due_date - datetime.now().date()).days
        if diff < 0:
            return 'ROTATION OVERDUE', 'danger', f'Lewat {abs(diff)} hari'
        elif diff <= 14:
            return 'ROTATE SOON', 'warning', f'Sisa {diff} hari'
        return 'VALID', 'success', f'Sisa {diff} hari'


class DeviceMonitor(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    host_ip = db.Column(db.String(120), nullable=False)
    check_port = db.Column(db.Integer, nullable=False, default=80)
    device_role = db.Column(db.String(80), nullable=False, default='Core Network')
    last_status = db.Column(db.String(20), nullable=False, default='UNKNOWN')
    latency_ms = db.Column(db.Float, nullable=True)
    last_checked = db.Column(db.DateTime, nullable=True)


class ChangeRequest(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    rfc_code = db.Column(db.String(30), unique=True, nullable=False)
    title = db.Column(db.String(200), nullable=False)
    system_target = db.Column(db.String(150), nullable=False)
    scheduled_at = db.Column(db.DateTime, nullable=False)
    risk_level = db.Column(db.String(20), nullable=False, default='Medium')
    status = db.Column(db.String(30), nullable=False, default='Approved')
    pic = db.Column(db.String(100), nullable=False)
    rollback_plan = db.Column(db.Text, nullable=True)
    notes = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.now)


class LicenseContract(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(30), unique=True, nullable=False)
    item_type = db.Column(db.String(50), nullable=False, default='Software License')
    name = db.Column(db.String(180), nullable=False)
    vendor = db.Column(db.String(120), nullable=False)
    license_key_ref = db.Column(db.String(180), nullable=True)
    seats_qty = db.Column(db.String(50), nullable=True, default='1 Unit')
    start_date = db.Column(db.Date, nullable=False)
    expiry_date = db.Column(db.Date, nullable=False)
    pic = db.Column(db.String(100), nullable=False)
    remarks = db.Column(db.Text, nullable=True)

    def get_expiry_status(self):
        today = datetime.now().date()
        diff = (self.expiry_date - today).days
        if diff < 0:
            return 'EXPIRED', 'danger', f"Kedaluwarsa {abs(diff)} hari lalu"
        elif diff <= 30:
            return 'EXPIRING SOON', 'warning', f"Sisa {diff} hari" if diff > 0 else "Habis hari ini"
        else:
            return 'ACTIVE', 'success', f"Sisa {diff} hari"


class PreventiveMaintenance(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    pm_code = db.Column(db.String(30), unique=True, nullable=False)
    title = db.Column(db.String(200), nullable=False)
    hardware_id = db.Column(db.Integer, db.ForeignKey('hardware_item.id'), nullable=True)
    frequency_days = db.Column(db.Integer, nullable=False, default=30)
    last_done_date = db.Column(db.Date, nullable=True)
    next_due_date = db.Column(db.Date, nullable=False)
    pic = db.Column(db.String(100), nullable=False)
    checklist_notes = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(30), nullable=False, default='Scheduled')
    created_at = db.Column(db.DateTime, default=datetime.now)

    hardware = db.relationship('HardwareItem', backref=db.backref('pm_schedules', lazy=True))

    def get_due_status(self):
        today = datetime.now().date()
        diff = (self.next_due_date - today).days
        if diff < 0:
            return 'OVERDUE', 'danger', f"Terlambat {abs(diff)} hari"
        elif diff <= 7:
            return 'DUE SOON', 'warning', f"{diff} hari lagi" if diff > 0 else "Hari ini"
        else:
            return 'ON SCHEDULE', 'success', f"{diff} hari lagi"


class Contact(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    company = db.Column(db.String(150), nullable=False)
    email = db.Column(db.String(150), nullable=False)
    phone = db.Column(db.String(60), nullable=False)
    remarks = db.Column(db.Text, nullable=True)


class IncidentCategory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), unique=True, nullable=False)


class IncidentVendor(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), unique=True, nullable=False)


class IncidentEscalationLevel(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), unique=True, nullable=False)
    badge_color = db.Column(db.String(30), nullable=False, default='secondary')


class SlaTarget(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), unique=True, nullable=False)
    target_type = db.Column(db.String(20), nullable=False, default='vendor')
    vendor_name = db.Column(db.String(120), nullable=True)
    category_name = db.Column(db.String(120), nullable=True)
    sla_percent = db.Column(db.Float, nullable=False, default=99.5)


class IncidentLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    incident_code = db.Column(db.String(30), unique=True, nullable=False)
    incident_at = db.Column(db.DateTime, nullable=False)
    solved_at = db.Column(db.DateTime, nullable=True)
    hardware_id = db.Column(db.Integer, db.ForeignKey('hardware_item.id'), nullable=True)
    system_app = db.Column(db.String(120), nullable=False)
    issue_category = db.Column(db.String(120), nullable=False)
    issue_description = db.Column(db.Text, nullable=False)
    location = db.Column(db.String(150), nullable=False)
    vendor = db.Column(db.String(120), nullable=False)
    priority = db.Column(db.String(30), nullable=False, default='Medium')
    status = db.Column(db.String(30), nullable=False, default='Open')
    escalation_level = db.Column(db.String(80), nullable=True, default='L1 - Internal IT')
    escalation_pic = db.Column(db.String(120), nullable=True)
    escalation_notes = db.Column(db.Text, nullable=True)
    root_cause = db.Column(db.String(150), nullable=True)
    action_taken = db.Column(db.Text, nullable=True)
    remarks = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.now)

    hardware = db.relationship('HardwareItem', backref=db.backref('incidents', lazy=True))

    def get_end_reference(self):
        return self.solved_at if self.solved_at else datetime.now()

    def get_duration_seconds(self):
        if not self.incident_at:
            return 0
        end_ref = self.get_end_reference()
        diff_sec = int((end_ref - self.incident_at).total_seconds())
        return max(diff_sec, 0)

    def get_progress_duration(self):
        sec = self.get_duration_seconds()
        days = sec // 86400
        hours = (sec % 86400) // 3600
        minutes = (sec % 3600) // 60
        if days > 0:
            return f"{days}h {hours}j {minutes}m"
        elif hours > 0:
            return f"{hours}j {minutes}m"
        else:
            return f"{minutes}m"

    def get_resolution_hours(self):
        sec = self.get_duration_seconds()
        return round(sec / 3600.0, 2)


class NetworkDiagram(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(180), nullable=False, default='Main Network Topology')
    description = db.Column(db.String(255), nullable=True)
    xml_data = db.Column(db.Text, nullable=True, default='')
    preview_svg = db.Column(db.Text, nullable=True)
    updated_at = db.Column(db.DateTime, default=datetime.now, onupdate=datetime.now)
    updated_by = db.Column(db.String(80), nullable=False, default='admin')


class IpamSubnet(db.Model):
    __tablename__ = 'ipam_subnet'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    cidr = db.Column(db.String(50), unique=True, nullable=False)
    vlan = db.Column(db.String(30), nullable=True)
    gateway = db.Column(db.String(50), nullable=True)
    description = db.Column(db.String(200), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.now)