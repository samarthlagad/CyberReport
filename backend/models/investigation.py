from datetime import datetime

from database import db


class Investigation(db.Model):
    __tablename__ = "investigations"

    id = db.Column(db.Integer, primary_key=True)

    incident_id = db.Column(
        db.Integer,
        db.ForeignKey("incidents.id"),
        nullable=False
    )

    tool_name = db.Column(
        db.String(50),
        nullable=False
    )

    indicator = db.Column(
        db.String(500),
        nullable=True
    )

    result = db.Column(
        db.JSON,
        nullable=True
    )

    status = db.Column(
        db.String(20),
        default="Manual",
        nullable=False
    )

    investigated_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        nullable=False
    )

    incident = db.relationship(
        "Incident",
        backref=db.backref(
            "investigations",
            lazy=True,
            cascade="all, delete-orphan"
        )
    )

    def to_dict(self):
        return {
            "id": self.id,
            "incident_id": self.incident_id,
            "tool_name": self.tool_name,
            "indicator": self.indicator,
            "result": self.result,
            "status": self.status,
            "investigated_at": self.investigated_at.isoformat()
        }
