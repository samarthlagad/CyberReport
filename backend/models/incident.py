from datetime import datetime
from database import db


class Incident(db.Model):
    __tablename__ = "incidents"

    id = db.Column(db.Integer, primary_key=True)
    incident_code = db.Column(db.String(20), unique=True, nullable=False)
    title = db.Column(db.String(150), nullable=False)
    incident_type = db.Column(db.String(50), nullable=False)
    description = db.Column(db.Text, nullable=False)
    severity = db.Column(db.String(20), default="Low", nullable=False)
    status = db.Column(db.String(30), default="Open", nullable=False)
    impact = db.Column(db.Integer, default=1, nullable=False)
    urgency = db.Column(db.Integer, default=1, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "incident_code": self.incident_code,
            "title": self.title,
            "incident_type": self.incident_type,
            "description": self.description,
            "severity": self.severity,
            "status": self.status,
            "impact": self.impact,
            "urgency": self.urgency,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat()
        }
