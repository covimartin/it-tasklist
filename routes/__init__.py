from routes.auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.tasks import tasks_bp
from routes.inventory import inventory_bp
from routes.credentials import credentials_bp
from routes.incidents import incidents_bp
from routes.operations import operations_bp
from routes.operations_sync import ops_sync_bp


def register_blueprints(app):
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(tasks_bp)
    app.register_blueprint(inventory_bp)
    app.register_blueprint(credentials_bp)
    app.register_blueprint(incidents_bp)
    app.register_blueprint(operations_bp)
    app.register_blueprint(ops_sync_bp)