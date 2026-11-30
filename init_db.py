import json
from datetime import datetime
from sqlalchemy import text
from werkzeug.security import generate_password_hash
from extensions import db
from models import (
    User, ItNote, Category, HardwareCategory, HardwareItem,
    SparepartCategory, SparepartItem, CredentialCategory, Credential,
    DeviceMonitor, IncidentCategory, IncidentVendor,
    IncidentEscalationLevel, SlaTarget, build_default_permissions
)
from utils import encrypt_secret


def init_database(app):
    with app.app_context():
        db.create_all()

        # Migrasi Task: ubah kolom end_date agar boleh NULL (opsional) di SQLite
        task_info = db.session.execute(text("PRAGMA table_info(task)")).fetchall()
        end_date_col = next((row for row in task_info if row[1] == 'end_date'), None)
        if end_date_col and end_date_col[3] == 1:
            db.session.execute(text("PRAGMA foreign_keys=OFF"))
            db.session.execute(text("""
                CREATE TABLE task_new (
                    id INTEGER NOT NULL PRIMARY KEY,
                    task_name VARCHAR(200) NOT NULL,
                    category VARCHAR(80) NOT NULL,
                    pic VARCHAR(100) NOT NULL,
                    priority VARCHAR(20) NOT NULL,
                    status VARCHAR(30) NOT NULL,
                    start_date DATETIME NOT NULL,
                    end_date DATETIME,
                    completed_at DATETIME,
                    comments TEXT,
                    created_at DATETIME,
                    created_by VARCHAR(80) NOT NULL
                )
            """))
            db.session.execute(text("""
                INSERT INTO task_new (id, task_name, category, pic, priority, status, start_date, end_date, completed_at, comments, created_at, created_by)
                SELECT id, task_name, category, pic, priority, status, start_date, end_date, completed_at, comments, created_at, created_by FROM task
            """))
            db.session.execute(text("DROP TABLE task"))
            db.session.execute(text("ALTER TABLE task_new RENAME TO task"))
            db.session.execute(text("PRAGMA foreign_keys=ON"))

        # Migrasi IncidentLog
        inc_cols = [row[1] for row in db.session.execute(text("PRAGMA table_info(incident_log)")).fetchall()]
        if 'created_at' not in inc_cols:
            db.session.execute(text("ALTER TABLE incident_log ADD COLUMN created_at DATETIME"))
            db.session.execute(text("UPDATE incident_log SET created_at = incident_at WHERE created_at IS NULL"))
        if 'escalation_level' not in inc_cols:
            db.session.execute(text("ALTER TABLE incident_log ADD COLUMN escalation_level VARCHAR(80) DEFAULT 'L1 - Internal IT'"))
            db.session.execute(text("UPDATE incident_log SET escalation_level = 'L1 - Internal IT' WHERE escalation_level IS NULL"))
        if 'escalation_pic' not in inc_cols:
            db.session.execute(text("ALTER TABLE incident_log ADD COLUMN escalation_pic VARCHAR(120)"))
        if 'escalation_notes' not in inc_cols:
            db.session.execute(text("ALTER TABLE incident_log ADD COLUMN escalation_notes TEXT"))
        if 'hardware_id' not in inc_cols:
            db.session.execute(text("ALTER TABLE incident_log ADD COLUMN hardware_id INTEGER"))

        # Migrasi User (termasuk kolom permissions matriks 15 menu)
        user_cols = [row[1] for row in db.session.execute(text("PRAGMA table_info(user)")).fetchall()]
        if 'email' not in user_cols:
            db.session.execute(text("ALTER TABLE user ADD COLUMN email VARCHAR(150)"))
        if 'permissions' not in user_cols:
            db.session.execute(text("ALTER TABLE user ADD COLUMN permissions TEXT"))
        if 'reset_token' not in user_cols:
            db.session.execute(text("ALTER TABLE user ADD COLUMN reset_token VARCHAR(120)"))
        if 'reset_token_expires' not in user_cols:
            db.session.execute(text("ALTER TABLE user ADD COLUMN reset_token_expires DATETIME"))

        # Migrasi Contact
        contact_cols = [row[1] for row in db.session.execute(text("PRAGMA table_info(contact)")).fetchall()]
        if 'remarks' not in contact_cols:
            db.session.execute(text("ALTER TABLE contact ADD COLUMN remarks TEXT"))

        # Migrasi HardwareItem
        hw_cols = [row[1] for row in db.session.execute(text("PRAGMA table_info(hardware_item)")).fetchall()]
        if 'asset_tag' not in hw_cols:
            db.session.execute(text("ALTER TABLE hardware_item ADD COLUMN asset_tag VARCHAR(40)"))
        if 'serial_number' not in hw_cols:
            db.session.execute(text("ALTER TABLE hardware_item ADD COLUMN serial_number VARCHAR(120)"))
        if 'mac_address' not in hw_cols:
            db.session.execute(text("ALTER TABLE hardware_item ADD COLUMN mac_address VARCHAR(60)"))
        if 'lifecycle_status' not in hw_cols:
            db.session.execute(text("ALTER TABLE hardware_item ADD COLUMN lifecycle_status VARCHAR(30) DEFAULT 'Active'"))
            db.session.execute(text("UPDATE hardware_item SET lifecycle_status = 'Active' WHERE lifecycle_status IS NULL"))
        if 'condition_status' not in hw_cols:
            db.session.execute(text("ALTER TABLE hardware_item ADD COLUMN condition_status VARCHAR(30) DEFAULT 'Bagus'"))
            db.session.execute(text("UPDATE hardware_item SET condition_status = 'Bagus' WHERE condition_status IS NULL"))
        if 'warranty_expiry' not in hw_cols:
            db.session.execute(text("ALTER TABLE hardware_item ADD COLUMN warranty_expiry DATE"))
        if 'parent_id' not in hw_cols:
            db.session.execute(text("ALTER TABLE hardware_item ADD COLUMN parent_id INTEGER"))
        if 'uplink_port' not in hw_cols:
            db.session.execute(text("ALTER TABLE hardware_item ADD COLUMN uplink_port VARCHAR(60)"))
        if 'notes' not in hw_cols:
            db.session.execute(text("ALTER TABLE hardware_item ADD COLUMN notes TEXT"))

        # Migrasi Credential
        cred_cols = [row[1] for row in db.session.execute(text("PRAGMA table_info(credential)")).fetchall()]
        if 'hardware_id' not in cred_cols:
            db.session.execute(text("ALTER TABLE credential ADD COLUMN hardware_id INTEGER"))
        if 'access_url' not in cred_cols:
            db.session.execute(text("ALTER TABLE credential ADD COLUMN access_url VARCHAR(220)"))
        if 'secret_2fa' not in cred_cols:
            db.session.execute(text("ALTER TABLE credential ADD COLUMN secret_2fa TEXT"))
        if 'criticality' not in cred_cols:
            db.session.execute(text("ALTER TABLE credential ADD COLUMN criticality VARCHAR(20) DEFAULT 'Standard'"))
            db.session.execute(text("UPDATE credential SET criticality = 'Standard' WHERE criticality IS NULL"))
        if 'last_rotated' not in cred_cols:
            db.session.execute(text("ALTER TABLE credential ADD COLUMN last_rotated DATE"))
        if 'rotation_days' not in cred_cols:
            db.session.execute(text("ALTER TABLE credential ADD COLUMN rotation_days INTEGER DEFAULT 90"))
            db.session.execute(text("UPDATE credential SET rotation_days = 90 WHERE rotation_days IS NULL"))

        db.session.commit()

        # Auto-enkripsi kredensial lama & isi asset_tag / condition_status
        for c_item in Credential.query.all():
            changed = False
            if c_item.password and not c_item.password.startswith('ENC::'):
                c_item.password = encrypt_secret(c_item.password)
                changed = True
            if c_item.secret_2fa and not c_item.secret_2fa.startswith('ENC::'):
                c_item.secret_2fa = encrypt_secret(c_item.secret_2fa)
                changed = True
            if not c_item.last_rotated:
                c_item.last_rotated = datetime.now().date()
                changed = True
            if changed:
                db.session.add(c_item)

        for hw_item in HardwareItem.query.all():
            hw_changed = False
            if not hw_item.asset_tag:
                hw_item.asset_tag = f"AST-{hw_item.id:04d}"
                hw_changed = True
            if not getattr(hw_item, 'condition_status', None):
                hw_item.condition_status = 'Bagus'
                hw_changed = True
            if hw_changed:
                db.session.add(hw_item)

        db.session.commit()

        # Seed Users
        legacy_admin = User.query.filter_by(username='admin').first()
        if legacy_admin:
            if legacy_admin.role == 'admin':
                legacy_admin.role = 'super_admin'
            if not legacy_admin.email:
                legacy_admin.email = 'admin@example.com'
            if not legacy_admin.permissions:
                legacy_admin.permissions = json.dumps(build_default_permissions('super_admin'))
        else:
            db.session.add(User(
                username='admin',
                email='admin@example.com',
                password=generate_password_hash('admin123'),
                role='super_admin',
                permissions=json.dumps(build_default_permissions('super_admin'))
            ))

        if not User.query.filter_by(username='admin_biasa').first():
            db.session.add(User(
                username='admin_biasa',
                email=None,
                password=generate_password_hash('admin123'),
                role='admin',
                permissions=json.dumps(build_default_permissions('admin'))
            ))

        if not User.query.filter_by(username='staff').first():
            db.session.add(User(
                username='staff',
                email=None,
                password=generate_password_hash('staff123'),
                role='user',
                permissions=json.dumps(build_default_permissions('user'))
            ))

        # Pastikan semua user existing punya JSON permissions default
        for u_item in User.query.all():
            if not u_item.permissions:
                u_item.permissions = json.dumps(build_default_permissions(u_item.role))
                db.session.add(u_item)

        if ItNote.query.count() == 0:
            db.session.add_all([
                ItNote(
                    title='SOP Failover Internet & Mikrotik.md',
                    content='# SOP Failover Internet Utama\n\n1. Cek status interface WAN1 (Biznet) & WAN2 (Telkom) pada Mikrotik Core.\n2. Jalankan Ping Test pada menu **Live Uptime Monitor**.\n3. Jika packet loss > 15% selama 5 menit, aktifkan route failover manual.',
                    updated_by='admin'
                )
            ])

        if SparepartItem.query.count() == 0:
            db.session.add_all([
                SparepartItem(
                    sku_code='SPR-001',
                    name='Patchcord Cat6 UTP 2 Meter (Blue)',
                    category='Network Cable / Patchcord',
                    quantity=14,
                    min_stock=5,
                    unit='Pcs',
                    location='IT Storage Rack A1',
                    remarks='Stok standar untuk penggantian meja kasir / FO.'
                ),
                SparepartItem(
                    sku_code='SPR-002',
                    name='SFP Transceiver 10G LR Single-Mode',
                    category='Optic / SFP Module',
                    quantity=1,
                    min_stock=2,
                    unit='Unit',
                    location='IT Safe Box',
                    remarks='Segera order cadangan minimal 2 unit.'
                ),
                SparepartItem(
                    sku_code='SPR-003',
                    name='Thermal Paper Roll 80mm POS',
                    category='Printer Consumables',
                    quantity=25,
                    min_stock=10,
                    unit='Roll',
                    location='IT Storage Rack B2',
                    remarks='Untuk printer kasir Resto & Front Office.'
                )
            ])

        default_cats = ['Network', 'Server', 'Hardware', 'CCTV', 'Printer', 'Software', 'Lainnya']
        for c in default_cats:
            if not Category.query.filter_by(name=c).first():
                db.session.add(Category(name=c))

        default_cred_cats = ['Server', 'Mikrotik', 'Access Controller', 'CCTV', 'Switch', 'Firewall', 'Email / Cloud']
        for cc in default_cred_cats:
            if not CredentialCategory.query.filter_by(name=cc).first():
                db.session.add(CredentialCategory(name=cc))

        default_hw_cats = [
            ('Hardware', 'Access Point'),
            ('Hardware', 'PC / Workstation'),
            ('Hardware', 'PRINTER'),
            ('Hardware', 'Switch'),
            ('Software', 'OS & Server App'),
        ]
        for sec, hname in default_hw_cats:
            existing_hc = HardwareCategory.query.filter_by(name=hname).first()
            if not existing_hc:
                db.session.add(HardwareCategory(section=sec, name=hname))
            else:
                existing_hc.section = sec

        default_sp_cats = [
            'Network Cable / Patchcord',
            'Optic / SFP Module',
            'Storage / RAM / Komponen PC',
            'Power / Adapter / UPS Battery',
            'Printer Consumables',
            'Tools & Lainnya'
        ]
        for sc in default_sp_cats:
            if not SparepartCategory.query.filter_by(name=sc).first():
                db.session.add(SparepartCategory(name=sc))

        default_inc_cats = [
            'PMS / Rhapsody Issue',
            'Network / Internet Down',
            'POS / Payment Gateway',
            'Hardware / Printer Failure',
            'Email / Active Directory',
            'Security / Access / CCTV',
            'Database / Backup / Server',
        ]
        for ic in default_inc_cats:
            if not IncidentCategory.query.filter_by(name=ic).first():
                db.session.add(IncidentCategory(name=ic))

        default_inc_vendors = [
            'Rhapsody Support',
            'ISP / Telkom / Biznet',
            'Internal IT Team',
            'POS Vendor',
            'Hardware Vendor',
            'Cloud / Microsoft Support',
        ]
        for iv in default_inc_vendors:
            if not IncidentVendor.query.filter_by(name=iv).first():
                db.session.add(IncidentVendor(name=iv))

        if IncidentEscalationLevel.query.count() == 0:
            default_esc_levels = [
                ('L1 - Internal IT', 'secondary'),
                ('L2 - IT Manager', 'info'),
                ('L3 - External Vendor', 'danger'),
                ('L4 - Management / Principal', 'dark'),
            ]
            for ename, ecolor in default_esc_levels:
                db.session.add(IncidentEscalationLevel(name=ename, badge_color=ecolor))

        if SlaTarget.query.count() == 0:
            db.session.add_all([
                SlaTarget(name='Internet & Network SLA (ISP)', target_type='vendor', vendor_name='ISP / Telkom / Biznet', sla_percent=99.5),
                SlaTarget(name='PMS / Rhapsody Core SLA', target_type='category', category_name='PMS / Rhapsody Issue', sla_percent=99.0),
            ])

        if DeviceMonitor.query.count() == 0:
            db.session.add_all([
                DeviceMonitor(name='Localhost Task Center', host_ip='127.0.0.1', check_port=9090, device_role='Application Server', last_status='UNKNOWN'),
                DeviceMonitor(name='Google Public DNS (WAN Check)', host_ip='8.8.8.8', check_port=53, device_role='Internet Gateway', last_status='UNKNOWN'),
            ])

        db.session.commit()