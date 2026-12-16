import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

class Config:
    SECRET_KEY = os.getenv(
        "SECRET_KEY",
        "development-key-change-before-deployment"
    )

    SQLALCHEMY_DATABASE_URI = (
        f"sqlite:///{BASE_DIR / 'cyberreport.db'}"
    )

    SQLALCHEMY_TRACK_MODIFICATIONS = False
