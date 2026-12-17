# CyberSentinel — Multi-Layer Network Anomaly Monitoring & SOC Platform

**2-PDF #8 loyiha:** Ruxsatli laboratoriya datasetlari va simulyatsiya qilingan tarmoq oqimlaridan normal bo'lmagan faoliyatni aniqlovchi himoyaviy SOC platforma.

## Xavfsizlik va Cheklovlar
- Tarmoq hujumi amalga oshirilmaydi va begona tizimlar skanerlanmaydi.
- Faqat laboratoriya/sintetik telemetriya va ruxsatli CSV datasetlar bilan ishlaydi.

## Arxitektura
- **ML & Data Engineering (`ml/`):** Schema normalizatsiyasi, leakage/imbalance auditi, Rule-based baseline + Isolation Forest + Supervised Random Forest taqqoslash, drift monitoring, alert deduplikatsiyasi va case korrelyatsiyasi.
- **Backend (`backend/`):** FastAPI REST API + OpenAPI (`/docs`), JWT + bcrypt autentifikatsiya, RBAC (`admin`, `analyst`, `viewer`), rate limiting, WebSocket (`/ws/telemetry`), SQLAlchemy (`users`, `datasets`, `model_versions`, `telemetry_events`, `alerts`, `cases`, `bot_links`, `audit_logs`).
- **Frontend (`frontend/`):** React 18 + TypeScript SOC Dashboard (Alert queue, Case management, ML & Drift taqqoslash, Dataset audit, Audit log, Jonli WebSocket oqimi).
- **Telegram Bot (`bot/`):** Async `python-telegram-bot` (`/start`, `/link`, `/alerts`, `/ack`, `/status`, `/help`).

## Ishga tushirish

1. **Backend:**
   ```powershell
   cd CyberSentinel
   pip install -r requirements.txt
   uvicorn backend.main:app --reload --port 8000
   ```
   Swagger hujjatlar: `http://127.0.0.1:8000/docs`
   Demo login: `admin` / `Admin123!` yoki `analyst` / `Analyst123!`

2. **Frontend:**
   ```powershell
   cd CyberSentinel\frontend
   npm install
   npm run dev
   ```

3. **Telegram Bot (ixtiyoriy):**
   `.env.example` dan `.env` yarating va `TELEGRAM_BOT_TOKEN` kiriting:
   ```powershell
   python -m bot.main
   ```

4. **Testlar:**
   ```powershell
   python -m unittest discover -s tests -v
   ```
