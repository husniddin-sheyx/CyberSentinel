"""SQLAlchemy ORM models for CyberSentinel SOC & Anomaly Monitoring."""
from datetime import datetime, timezone
from sqlalchemy import (
    create_engine, Column, Integer, String, Float, Boolean, DateTime, Text, ForeignKey, JSON
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
from backend.config import DATABASE_URL

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)
Base = declarative_base()


def utcnow():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(128), unique=True, nullable=False)
    password_hash = Column(String(256), nullable=False)
    role = Column(String(24), default="analyst", nullable=False)  # admin | analyst | viewer
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class Dataset(Base):
    __tablename__ = "datasets"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(128), nullable=False)
    source = Column(String(128), default="lab_synthetic")
    license_info = Column(String(128), default="Synthetic / Lab Authorized")
    row_count = Column(Integer, default=0)
    attack_ratio = Column(Float, default=0.0)
    quality_report = Column(JSON, default=dict)
    file_path = Column(String(256), nullable=False)
    uploaded_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class ModelVersion(Base):
    __tablename__ = "model_versions"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(64), nullable=False)  # rule_based | isolation_forest | supervised_rf
    version = Column(String(32), nullable=False)
    dataset_id = Column(Integer, ForeignKey("datasets.id"), nullable=True)
    metrics = Column(JSON, default=dict)  # precision, recall, f1, fpr, roc_auc
    artifact_path = Column(String(256), nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class TelemetryEvent(Base):
    __tablename__ = "telemetry_events"
    id = Column(Integer, primary_key=True, index=True)
    flow_id = Column(String(64), index=True, nullable=False)
    timestamp = Column(DateTime(timezone=True), default=utcnow, index=True)
    src_ip = Column(String(45), nullable=False, index=True)
    dst_ip = Column(String(45), nullable=False, index=True)
    src_port = Column(Integer, nullable=False)
    dst_port = Column(Integer, nullable=False)
    protocol = Column(String(16), nullable=False)
    duration_ms = Column(Float, default=0.0)
    fwd_packets = Column(Integer, default=0)
    bwd_packets = Column(Integer, default=0)
    bytes_per_sec = Column(Float, default=0.0)
    packets_per_sec = Column(Float, default=0.0)
    syn_flag_count = Column(Integer, default=0)
    ack_flag_count = Column(Integer, default=0)
    rst_flag_count = Column(Integer, default=0)
    true_label = Column(String(48), default="UNKNOWN")
    predicted_label = Column(String(48), default="BENIGN")
    anomaly_score = Column(Float, default=0.0)
    model_confidence = Column(Float, default=0.0)
    is_anomaly = Column(Boolean, default=False)


class Case(Base):
    __tablename__ = "cases"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(160), nullable=False)
    status = Column(String(24), default="new", index=True)  # new | investigating | closed
    severity = Column(String(16), default="medium")  # low | medium | high | critical
    assigned_to = Column(Integer, ForeignKey("users.id"), nullable=True)
    summary = Column(Text, default="")
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    alerts = relationship("Alert", back_populates="case")


class Alert(Base):
    __tablename__ = "alerts"
    id = Column(Integer, primary_key=True, index=True)
    dedup_key = Column(String(160), index=True, nullable=False)
    src_ip = Column(String(45), nullable=False, index=True)
    dst_ip = Column(String(45), nullable=False)
    dst_port = Column(Integer, nullable=False)
    protocol = Column(String(16), nullable=False)
    threat_type = Column(String(64), nullable=False)
    severity = Column(String(16), default="medium", index=True)  # low | medium | high | critical
    confidence = Column(Float, default=0.0)
    hit_count = Column(Integer, default=1)
    status = Column(String(24), default="open", index=True)  # open | acknowledged | false_positive | confirmed
    analyst_feedback = Column(String(32), nullable=True)  # confirmed_threat | false_positive
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=True)
    first_seen = Column(DateTime(timezone=True), default=utcnow)
    last_seen = Column(DateTime(timezone=True), default=utcnow)
    case = relationship("Case", back_populates="alerts")


class BotLink(Base):
    __tablename__ = "bot_links"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    telegram_chat_id = Column(String(64), unique=True, nullable=True)
    link_code = Column(String(32), unique=True, nullable=False)
    is_verified = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    username = Column(String(64), default="system")
    action = Column(String(64), nullable=False)
    target_type = Column(String(48), default="")
    target_id = Column(String(64), default="")
    details = Column(JSON, default=dict)
    created_at = Column(DateTime(timezone=True), default=utcnow, index=True)


def init_db():
    Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
