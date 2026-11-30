import os
import threading
import time
from datetime import datetime
from flask import Flask
from extensions import db
from init_db import init_database
from models import DeviceMonitor, MENU_PERMISSION_SCHEMA
from routes import register_blueprints
from utils import (
    dispatch_proactive_alert, get_alert_settings, get_current_user,
    has_perm, probe_tcp_host, run_daily_digest_check
)

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'rahasia_super_aman_ganti_dengan_random_key')
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'sqlite:///it_tasks.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

# Konfigurasi SMTP Email untuk Lupa Password (Khusus Super Admin)
app.config['MAIL_SERVER'] = os.environ.get('MAIL_SERVER', 'smtp.gmail.com')
app.config['MAIL_PORT'] = int(os.environ.get('MAIL_PORT', '587'))
app.config['MAIL_USE_TLS'] = os.environ.get('MAIL_USE_TLS', 'true').lower() in ('1', 'true', 'yes')
app.config['MAIL_USERNAME'] = os.environ.get('MAIL_USERNAME', 'email_pengirim@gmail.com')
app.config['MAIL_PASSWORD'] = os.environ.get('MAIL_PASSWORD', 'app_password_16_karakter')
app.config['MAIL_DEFAULT_SENDER'] = os.environ.get('MAIL_DEFAULT_SENDER', app.config['MAIL_USERNAME'])

db.init_app(app)
init_database(app)
register_blueprints(app)


@app.context_processor
def inject_permission_helpers():
    u = get_current_user()
    return {
        'current_user': u,
        'has_perm': has_perm,
        'user_perms': u.get_permissions_dict() if u else {},
        'menu_perm_schema': MENU_PERMISSION_SCHEMA,
    }


def _register_legacy_aliases(flask_app):
    seen_short_endpoints = set(flask_app.view_functions.keys())
    rules_to_add = []

    for rule in list(flask_app.url_map.iter_rules()):
        if '.' not in rule.endpoint:
            continue
        short_name = rule.endpoint.split('.', 1)[1]
        if short_name in seen_short_endpoints:
            continue

        view_fn = flask_app.view_functions.get(rule.endpoint)
        if not view_fn:
            continue

        methods = [m for m in (rule.methods or ()) if m not in ('HEAD', 'OPTIONS')]
        rules_to_add.append((rule.rule, short_name, view_fn, methods))
        seen_short_endpoints.add(short_name)

    for url_rule, endpoint_name, view_fn, methods in rules_to_add:
        flask_app.add_url_rule(
            url_rule,
            endpoint=endpoint_name,
            view_func=view_fn,
            methods=methods
        )


_register_legacy_aliases(app)


def _should_start_worker(flask_app) -> bool:
    if os.environ.get('DISABLE_BG_WORKER', '').lower() in ('1', 'true', 'yes'):
        return False
    # Dalam mode debug Werkzeug, hanya jalankan worker di reloader child process
    if flask_app.debug and not app.testing:
        return os.environ.get('WERKZEUG_RUN_MAIN') == 'true'
    return True


def _start_proactive_alert_worker(flask_app):
    """Worker latar belakang untuk mengecek Live Uptime Monitor & Daily Digest secara otomatis."""
    if not _should_start_worker(flask_app):
        return

    def _worker_loop():
        time.sleep(12)
        while True:
            sleep_sec = 300
            try:
                with flask_app.app_context():
                    cfg = get_alert_settings()
                    sleep_sec = max(int(cfg.get('bg_interval_sec', 300)), 60)

                    transitions = []
                    for mon in DeviceMonitor.query.all():
                        prev_st = mon.last_status
                        new_st, lat = probe_tcp_host(mon.host_ip, mon.check_port, timeout_sec=1.5)
                        mon.last_status = new_st
                        mon.latency_ms = lat
                        mon.last_checked = datetime.now()
                        if prev_st != new_st:
                            transitions.append((mon.name, mon.host_ip, mon.check_port, mon.device_role, prev_st, new_st, lat))
                    db.session.commit()

                    for m_name, m_ip, m_port, m_role, prev_st, new_st, lat in transitions:
                        if new_st == 'OFFLINE':
                            dispatch_proactive_alert(
                                'uptime',
                                f"HOST DOWN / OFFLINE: {m_name}",
                                [f"Target: {m_ip}:{m_port}", f"Role: {m_role}", f"Status: {prev_st} -> OFFLINE"]
                            )
                        elif new_st == 'ONLINE' and prev_st == 'OFFLINE':
                            dispatch_proactive_alert(
                                'uptime',
                                f"HOST RECOVERED / ONLINE: {m_name}",
                                [f"Target: {m_ip}:{m_port}", f"Role: {m_role}", f"Latency: {lat} ms (Pulih dari OFFLINE)"]
                            )

                    run_daily_digest_check(force=False)
            except Exception as exc:
                flask_app.logger.warning("ProactiveAlertWorker error: %s", exc)
            time.sleep(sleep_sec)

    t = threading.Thread(target=_worker_loop, daemon=True, name='ProactiveAlertWorker')
    t.start()


_start_proactive_alert_worker(app)


if __name__ == '__main__':
    app.run(host='0.0.0.0', debug=True, port=9090)
