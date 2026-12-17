"""FastAPI backend for CyberSentinel — Multi-Layer Network Anomaly Monitoring & SOC Platform."""
import io
import secrets
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

import pandas as pd
from fastapi import (
    Depends,
    FastAPI,
    File,
    HTTPException,
    Query,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.config import CORS_ORIGINS, SAMPLES_DIR
from backend.database import (
    Alert,
    AuditLog,
    BotLink,
    Case,
    Dataset,
    ModelVersion,
    SessionLocal,
    TelemetryEvent,
    User,
    get_db,
    init_db,
)
from backend.schemas import (
    AlertActionIn,
    BotLinkVerifyIn,
    CaseUpdateIn,
    SimulateStreamIn,
    TelemetryIn,
    TokenPair,
    UserLogin,
    UserRegister,
)
from backend.security import (
    create_token,
    get_current_user,
    hash_password,
    rate_limit_guard,
    record_audit,
    require_roles,
    verify_password,
)
from ml.correlation import process_anomaly_to_alert_and_case
from ml.dataset_gen import generate_lab_dataset, generate_single_event
from ml.models import (
    MODEL_BUNDLE_PATH,
    compute_drift_metrics,
    load_model_bundle,
    score_single_event,
    train_and_compare_models,
)
from ml.pipeline import audit_dataset, normalize_schema


class ConnectionManager:
    def __init__(self):
        self.active: list[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, message: dict):
        dead = []
        for ws in self.active:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


ws_manager = ConnectionManager()


def _bootstrap_defaults():
    init_db()
    db = SessionLocal()
    try:
        if db.query(User).count() == 0:
            admin = User(
                username="admin",
                email="admin@cybersentinel.local",
                password_hash=hash_password("Admin123!"),
                role="admin",
            )
            analyst = User(
                username="analyst",
                email="analyst@cybersentinel.local",
                password_hash=hash_password("Analyst123!"),
                role="analyst",
            )
            db.add_all([admin, analyst])
            db.commit()

        default_csv = SAMPLES_DIR / "lab_telemetry_default.csv"
        if db.query(Dataset).count() == 0:
            df = generate_lab_dataset(n_rows=900, seed=42)
            df.to_csv(default_csv, index=False)
            report = audit_dataset(df)
            ds = Dataset(
                name="Lab_CIC_IDS_Synthetic_v1",
                source="synthetic_lab_generator",
                license_info="Authorized Lab Synthetic Telemetry",
                row_count=report["row_count"],
                attack_ratio=report["attack_ratio"],
                quality_report=report,
                file_path=str(default_csv),
            )
            db.add(ds)
            db.commit()
            db.refresh(ds)

            bundle = train_and_compare_models(df, MODEL_BUNDLE_PATH)
            for m_name, metrics in bundle["metrics"].items():
                db.add(
                    ModelVersion(
                        name=m_name,
                        version="v1.0",
                        dataset_id=ds.id,
                        metrics=metrics,
                        artifact_path=str(MODEL_BUNDLE_PATH),
                        is_active=(m_name == "supervised_rf"),
                    )
                )
            db.commit()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    _bootstrap_defaults()
    yield


app = FastAPI(
    title="CyberSentinel SOC & Anomaly Monitoring API",
    version="1.0.0",
    description="Defensive network telemetry anomaly detection, multi-layer ML scoring, alert correlation & SOC workflow.",
    lifespan=lifespan,
    dependencies=[Depends(rate_limit_guard)],
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_origin_regex=r"https://.*\.vercel\.app",
    allow_credentials=("*" not in CORS_ORIGINS),
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/v1/health")
def health_check():
    return {
        "status": "ok",
        "service": "CyberSentinel",
        "model_loaded": MODEL_BUNDLE_PATH.exists(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


# ---------------- Auth & RBAC ----------------
@app.post("/api/v1/auth/register", response_model=TokenPair)
def register(payload: UserRegister, db: Session = Depends(get_db)):
    if db.query(User).filter((User.username == payload.username) | (User.email == payload.email)).first():
        raise HTTPException(status_code=400, detail="Username yoki email band")
    user = User(
        username=payload.username,
        email=payload.email,
        password_hash=hash_password(payload.password),
        role=payload.role,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    record_audit(db, "user_register", user=user, target_type="user", target_id=str(user.id))
    return TokenPair(
        access_token=create_token(user, "access"),
        refresh_token=create_token(user, "refresh"),
        role=user.role,
        username=user.username,
    )


@app.post("/api/v1/auth/login", response_model=TokenPair)
def login(payload: UserLogin, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == payload.username).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Login yoki parol noto'g'ri")
    record_audit(db, "user_login", user=user, target_type="user", target_id=str(user.id))
    return TokenPair(
        access_token=create_token(user, "access"),
        refresh_token=create_token(user, "refresh"),
        role=user.role,
        username=user.username,
    )


@app.get("/api/v1/auth/me")
def me(user: User = Depends(get_current_user)):
    return {"id": user.id, "username": user.username, "email": user.email, "role": user.role}


# ---------------- Datasets & Audit ----------------
@app.get("/api/v1/datasets")
def list_datasets(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rows = db.query(Dataset).order_by(desc(Dataset.created_at)).all()
    return [
        {
            "id": d.id,
            "name": d.name,
            "source": d.source,
            "license_info": d.license_info,
            "row_count": d.row_count,
            "attack_ratio": d.attack_ratio,
            "quality_report": d.quality_report,
            "created_at": d.created_at.isoformat() if d.created_at else None,
        }
        for d in rows
    ]


@app.post("/api/v1/datasets/upload")
async def upload_dataset(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Faqat CSV fayl qabul qilinadi")
    raw = await file.read()
    if len(raw) > 25 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Fayl hajmi 25MB dan oshmasligi kerak")
    try:
        df = pd.read_csv(io.BytesIO(raw))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"CSV o'qishda xatolik: {exc}")

    norm = normalize_schema(df)
    report = audit_dataset(df)
    out_path = SAMPLES_DIR / f"upload_{uuid.uuid4().hex[:8]}.csv"
    norm.to_csv(out_path, index=False)

    ds = Dataset(
        name=file.filename,
        source="user_upload",
        license_info="User Authorized Lab Dataset",
        row_count=report["row_count"],
        attack_ratio=report["attack_ratio"],
        quality_report=report,
        file_path=str(out_path),
        uploaded_by=user.id,
    )
    db.add(ds)
    db.commit()
    db.refresh(ds)
    record_audit(db, "dataset_upload", user=user, target_type="dataset", target_id=str(ds.id), details={"rows": ds.row_count})
    return {"id": ds.id, "name": ds.name, "quality_report": report}


# ---------------- Models & Drift ----------------
@app.get("/api/v1/models")
def list_models(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rows = db.query(ModelVersion).order_by(desc(ModelVersion.created_at)).limit(12).all()
    return [
        {
            "id": m.id,
            "name": m.name,
            "version": m.version,
            "dataset_id": m.dataset_id,
            "metrics": m.metrics,
            "is_active": m.is_active,
            "created_at": m.created_at.isoformat() if m.created_at else None,
        }
        for m in rows
    ]


@app.post("/api/v1/models/train")
def retrain_models(
    dataset_id: Optional[int] = None,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    ds = db.get(Dataset, dataset_id) if dataset_id else db.query(Dataset).order_by(desc(Dataset.created_at)).first()
    if not ds:
        raise HTTPException(status_code=404, detail="Dataset topilmadi")
    df = pd.read_csv(ds.file_path)
    bundle = train_and_compare_models(df, MODEL_BUNDLE_PATH)
    version = f"v1.{db.query(ModelVersion).count() + 1}"
    for m_name, metrics in bundle["metrics"].items():
        db.add(
            ModelVersion(
                name=m_name,
                version=version,
                dataset_id=ds.id,
                metrics=metrics,
                artifact_path=str(MODEL_BUNDLE_PATH),
                is_active=(m_name == "supervised_rf"),
            )
        )
    db.commit()
    record_audit(db, "models_retrain", user=user, target_type="dataset", target_id=str(ds.id), details={"version": version})
    return {"version": version, "metrics": bundle["metrics"]}


@app.get("/api/v1/monitoring/drift")
def get_drift(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    events = db.query(TelemetryEvent).order_by(desc(TelemetryEvent.timestamp)).limit(200).all()
    rows = [
        {
            "bytes_per_sec": e.bytes_per_sec,
            "packets_per_sec": e.packets_per_sec,
            "duration_ms": e.duration_ms,
            "syn_flag_count": e.syn_flag_count,
        }
        for e in events
    ]
    bundle = load_model_bundle(MODEL_BUNDLE_PATH)
    return compute_drift_metrics(rows, bundle)


# ---------------- Telemetry Ingestion & Streaming ----------------
def _ingest_one(db: Session, event_dict: dict, bundle: dict | None) -> dict:
    pred = score_single_event(event_dict, bundle)
    flow_id = event_dict.get("flow_id") or f"FL-{uuid.uuid4().hex[:10]}"
    ev = TelemetryEvent(
        flow_id=flow_id,
        src_ip=event_dict["src_ip"],
        dst_ip=event_dict["dst_ip"],
        src_port=int(event_dict["src_port"]),
        dst_port=int(event_dict["dst_port"]),
        protocol=event_dict.get("protocol", "TCP"),
        duration_ms=float(event_dict["duration_ms"]),
        fwd_packets=int(event_dict["fwd_packets"]),
        bwd_packets=int(event_dict["bwd_packets"]),
        bytes_per_sec=float(event_dict["bytes_per_sec"]),
        packets_per_sec=float(event_dict["packets_per_sec"]),
        syn_flag_count=int(event_dict.get("syn_flag_count", 0)),
        ack_flag_count=int(event_dict.get("ack_flag_count", 0)),
        rst_flag_count=int(event_dict.get("rst_flag_count", 0)),
        true_label=event_dict.get("label", event_dict.get("true_label", "UNKNOWN")),
        predicted_label=pred["predicted_label"],
        anomaly_score=pred["anomaly_score"],
        model_confidence=pred["model_confidence"],
        is_anomaly=pred["is_anomaly"],
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)

    alert_info = None
    if pred["is_anomaly"]:
        alert, is_new = process_anomaly_to_alert_and_case(db, event_dict, pred)
        alert_info = {
            "id": alert.id,
            "severity": alert.severity,
            "threat_type": alert.threat_type,
            "hit_count": alert.hit_count,
            "is_new": is_new,
            "case_id": alert.case_id,
        }

    return {
        "id": ev.id,
        "flow_id": ev.flow_id,
        "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
        "src_ip": ev.src_ip,
        "dst_ip": ev.dst_ip,
        "dst_port": ev.dst_port,
        "protocol": ev.protocol,
        "predicted_label": ev.predicted_label,
        "is_anomaly": ev.is_anomaly,
        "anomaly_score": ev.anomaly_score,
        "model_confidence": ev.model_confidence,
        "layer_votes": pred["layer_votes"],
        "alert": alert_info,
    }


@app.post("/api/v1/telemetry/ingest")
async def ingest_telemetry(
    payload: TelemetryIn,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    bundle = load_model_bundle(MODEL_BUNDLE_PATH)
    res = _ingest_one(db, payload.model_dump(), bundle)
    await ws_manager.broadcast({"type": "telemetry", "data": res})
    return res


@app.post("/api/v1/telemetry/simulate")
async def simulate_stream(
    payload: SimulateStreamIn,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    bundle = load_model_bundle(MODEL_BUNDLE_PATH)
    results = []
    for _ in range(payload.count):
        ev = generate_single_event(attack_ratio=payload.attack_ratio)
        res = _ingest_one(db, ev, bundle)
        results.append(res)
        await ws_manager.broadcast({"type": "telemetry", "data": res})
    record_audit(
        db,
        "stream_simulate",
        user=user,
        target_type="telemetry",
        details={"count": payload.count, "anomalies": sum(1 for r in results if r["is_anomaly"])},
    )
    return {"processed": len(results), "anomalies": sum(1 for r in results if r["is_anomaly"]), "events": results[:10]}


@app.get("/api/v1/telemetry/recent")
def recent_telemetry(limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rows = db.query(TelemetryEvent).order_by(desc(TelemetryEvent.id)).limit(limit).all()
    return [
        {
            "id": e.id,
            "flow_id": e.flow_id,
            "timestamp": e.timestamp.isoformat() if e.timestamp else None,
            "src_ip": e.src_ip,
            "dst_ip": e.dst_ip,
            "dst_port": e.dst_port,
            "protocol": e.protocol,
            "bytes_per_sec": e.bytes_per_sec,
            "packets_per_sec": e.packets_per_sec,
            "predicted_label": e.predicted_label,
            "is_anomaly": e.is_anomaly,
            "anomaly_score": e.anomaly_score,
            "model_confidence": e.model_confidence,
        }
        for e in rows
    ]


@app.websocket("/ws/telemetry")
async def websocket_telemetry(ws: WebSocket):
    await ws_manager.connect(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(ws)


# ---------------- Alerts, Feedback & Cases ----------------
@app.get("/api/v1/alerts")
def list_alerts(
    severity: Optional[str] = None,
    status_filter: Optional[str] = Query(None, alias="status"),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    q = db.query(Alert)
    if severity:
        q = q.filter(Alert.severity == severity)
    if status_filter:
        q = q.filter(Alert.status == status_filter)
    rows = q.order_by(desc(Alert.last_seen)).limit(100).all()
    return [
        {
            "id": a.id,
            "src_ip": a.src_ip,
            "dst_ip": a.dst_ip,
            "dst_port": a.dst_port,
            "protocol": a.protocol,
            "threat_type": a.threat_type,
            "severity": a.severity,
            "confidence": a.confidence,
            "hit_count": a.hit_count,
            "status": a.status,
            "analyst_feedback": a.analyst_feedback,
            "case_id": a.case_id,
            "first_seen": a.first_seen.isoformat() if a.first_seen else None,
            "last_seen": a.last_seen.isoformat() if a.last_seen else None,
        }
        for a in rows
    ]


@app.patch("/api/v1/alerts/{alert_id}")
def update_alert(
    alert_id: int,
    payload: AlertActionIn,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert topilmadi")
    alert.status = payload.status
    if payload.analyst_feedback:
        alert.analyst_feedback = payload.analyst_feedback
    elif payload.status == "false_positive":
        alert.analyst_feedback = "false_positive"
    elif payload.status == "confirmed":
        alert.analyst_feedback = "confirmed_threat"
    db.commit()
    record_audit(
        db,
        "alert_update",
        user=user,
        target_type="alert",
        target_id=str(alert.id),
        details={"status": alert.status, "feedback": alert.analyst_feedback},
    )
    return {"id": alert.id, "status": alert.status, "analyst_feedback": alert.analyst_feedback}


@app.get("/api/v1/cases")
def list_cases(status_filter: Optional[str] = Query(None, alias="status"), db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    q = db.query(Case)
    if status_filter:
        q = q.filter(Case.status == status_filter)
    rows = q.order_by(desc(Case.updated_at)).limit(100).all()
    return [
        {
            "id": c.id,
            "title": c.title,
            "status": c.status,
            "severity": c.severity,
            "summary": c.summary,
            "alert_count": len(c.alerts),
            "created_at": c.created_at.isoformat() if c.created_at else None,
            "updated_at": c.updated_at.isoformat() if c.updated_at else None,
        }
        for c in rows
    ]


@app.patch("/api/v1/cases/{case_id}")
def update_case(
    case_id: int,
    payload: CaseUpdateIn,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("admin", "analyst")),
):
    case = db.get(Case, case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case topilmadi")
    case.status = payload.status
    if payload.summary is not None:
        case.summary = payload.summary
    db.commit()
    record_audit(
        db,
        "case_update",
        user=user,
        target_type="case",
        target_id=str(case.id),
        details={"status": case.status},
    )
    return {"id": case.id, "status": case.status, "summary": case.summary}


# ---------------- Dashboard & Audit ----------------
@app.get("/api/v1/dashboard/summary")
def dashboard_summary(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    total_flows = db.query(TelemetryEvent).count()
    anomaly_flows = db.query(TelemetryEvent).filter(TelemetryEvent.is_anomaly == True).count()
    open_alerts = db.query(Alert).filter(Alert.status == "open").count()
    total_alerts = db.query(Alert).count()
    fp_alerts = db.query(Alert).filter(Alert.analyst_feedback == "false_positive").count()
    reviewed_alerts = db.query(Alert).filter(Alert.analyst_feedback.isnot(None)).count()
    open_cases = db.query(Case).filter(Case.status != "closed").count()

    sev_counts = {}
    for sev in ("critical", "high", "medium", "low"):
        sev_counts[sev] = db.query(Alert).filter(Alert.severity == sev).count()

    return {
        "total_flows": total_flows,
        "anomaly_flows": anomaly_flows,
        "open_alerts": open_alerts,
        "total_alerts": total_alerts,
        "open_cases": open_cases,
        "analyst_fpr": round(fp_alerts / reviewed_alerts, 4) if reviewed_alerts > 0 else 0.0,
        "severity_breakdown": sev_counts,
    }


@app.get("/api/v1/audit-logs")
def get_audit_logs(limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rows = db.query(AuditLog).order_by(desc(AuditLog.created_at)).limit(limit).all()
    return [
        {
            "id": r.id,
            "username": r.username,
            "action": r.action,
            "target_type": r.target_type,
            "target_id": r.target_id,
            "details": r.details,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


# ---------------- Telegram Bot Integration ----------------
@app.post("/api/v1/bot/link-code")
def create_bot_link_code(db: Session = Depends(get_db), user: User = Depends(require_roles("admin", "analyst"))):
    code = f"CS-{secrets.token_hex(3).upper()}"
    link = BotLink(user_id=user.id, link_code=code, is_verified=False)
    db.add(link)
    db.commit()
    record_audit(db, "bot_link_code_created", user=user, target_type="bot_link", target_id=code)
    return {"link_code": code}


@app.post("/api/v1/bot/verify-link")
def verify_bot_link(payload: BotLinkVerifyIn, db: Session = Depends(get_db)):
    link = db.query(BotLink).filter(BotLink.link_code == payload.link_code).first()
    if not link:
        raise HTTPException(status_code=404, detail="Link kodi topilmadi")
    link.telegram_chat_id = payload.telegram_chat_id
    link.is_verified = True
    db.commit()
    user = db.get(User, link.user_id)
    record_audit(db, "bot_linked", user=user, target_type="bot_link", target_id=payload.telegram_chat_id)
    return {"status": "linked", "username": user.username if user else "operator", "role": user.role if user else "analyst"}


@app.get("/api/v1/bot/high-alerts")
def bot_high_alerts(telegram_chat_id: str, db: Session = Depends(get_db)):
    link = db.query(BotLink).filter(BotLink.telegram_chat_id == telegram_chat_id, BotLink.is_verified == True).first()
    if not link:
        raise HTTPException(status_code=403, detail="Ruxsat berilmagan operator")
    alerts = (
        db.query(Alert)
        .filter(Alert.severity.in_(["high", "critical"]), Alert.status == "open")
        .order_by(desc(Alert.last_seen))
        .limit(10)
        .all()
    )
    return [
        {
            "id": a.id,
            "severity": a.severity,
            "threat_type": a.threat_type,
            "src_ip": a.src_ip,
            "dst_ip": a.dst_ip,
            "dst_port": a.dst_port,
            "hit_count": a.hit_count,
            "case_id": a.case_id,
        }
        for a in alerts
    ]


@app.post("/api/v1/bot/ack/{alert_id}")
def bot_ack_alert(alert_id: int, telegram_chat_id: str, db: Session = Depends(get_db)):
    link = db.query(BotLink).filter(BotLink.telegram_chat_id == telegram_chat_id, BotLink.is_verified == True).first()
    if not link:
        raise HTTPException(status_code=403, detail="Ruxsat berilmagan operator")
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert topilmadi")
    alert.status = "acknowledged"
    db.commit()
    user = db.get(User, link.user_id)
    record_audit(db, "bot_alert_ack", user=user, target_type="alert", target_id=str(alert.id))
    return {"id": alert.id, "status": alert.status}
