from datetime import datetime

from database import db


class Evidence(db.Model):
    __tablename__ = "evidence"

    id = db.Column(db.Integer, primary_key=True)

    incident_id = db.Column(
        db.Integer,
        db.ForeignKey("incidents.id"),
        nullable=False
    )

    filename = db.Column(
        db.String(255),
        nullable=False
    )

    evidence_type = db.Column(
        db.String(50),
        nullable=False
    )

    notes = db.Column(
        db.Text,
        nullable=True
    )

    collected_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )

    incident = db.relationship(
        "Incident",
        backref=db.backref(
            "evidence_items",
            lazy=True,
            cascade="all, delete-orphan"
        )
    )

    def to_dict(self):
        return {
            "id": self.id,
            "incident_id": self.incident_id,
            "filename": self.filename,
            "evidence_type": self.evidence_type,
            "notes": self.notes,
            "collected_at": self.collected_at.isoformat()
        }
