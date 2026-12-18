from routes.threat_intelligence import threat_bp
from flask import Flask, jsonify
from flask_cors import CORS

from config import Config
from database import db
from models import Incident, Investigation, Evidence
from routes.incidents import incidents_bp
from routes.severity import severity_bp
from routes.investigations import investigations_bp
from routes.evidence import evidence_bp

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    CORS(app, resources={r"/api/*": {"origins": [
        "http://localhost:5500",
        "http://127.0.0.1:5500",
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ]}})
    db.init_app(app)  # <-- Add this line
    app.register_blueprint(incidents_bp)
    app.register_blueprint(threat_bp)
    app.register_blueprint(severity_bp)
    app.register_blueprint(investigations_bp)
    app.register_blueprint(evidence_bp)

    @app.route("/api/health", methods=["GET"])
    def health_check():
        return jsonify({"status": "success", "application": "CyberReport", "message": "Backend is running successfully"}), 200

    with app.app_context():
        db.create_all()
    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)