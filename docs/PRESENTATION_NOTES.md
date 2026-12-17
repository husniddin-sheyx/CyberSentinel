# CyberSentinel — Taqdimot (Himoya) Qo'llanmasi

## 1. Dastur nima qiladi? (Oddiy tushuntirish)
**TrafficVision** (1-dastur) yo'l-transport hodisalarini tahlil qilganidek, **CyberSentinel** (2-dastur) kompyuter tarmog'idagi trafikni (kim qayerga, qaysi portga, qancha tezlikda paket yuborayotganini) tekshiradi va **hujum/anomaliyalarni** real vaqtda aniqlaydi.

## 2. Qaysi muammoni hal qiladi?
- Tarmoqda sekundiga ko'plab ulanishlar bo'ladi.
- Oddiy qoidalar (masalan, "tezlik > 300 bo'lsa hujum") yangi hujumlarni o'tkazib yuboradi yoki ko'p yolg'on signal beradi.
- **CyberSentinel** esa 3 ta qatlamni birlashtiradi:
  1. **Rule-based** (tezkor qoidalar)
  2. **Isolation Forest** (noma'lum g'alati xatti-harakatni tutadi)
  3. **Supervised Random Forest** (hujum turini aniq aytadi: `DoS_Hulk`, `PortScan`, `BruteForce`, `Botnet_C2`)

## 3. Taqdimotda ko'rsatish tartibi (2 daqiqa)
1. Brauzerda `http://localhost:5173` ni oching va `admin / Admin123!` bilan kiring.
2. **`+20 Stream Simulyatsiya`** tugmasini bosing — tizim 20 ta tarmoq oqimini yaratib, ML modellar orqali tekshiradi va xavflilarini **Alert Queue** ga chiqaradi.
3. Biror alertda **`Ack`** yoki **`FP`** (False Positive) ni bosing — yuqorida `Analyst FPR` yangilanadi.
4. **`Caselar`** tabida o'zaro bog'liq alertlar bitta Case ga birlashganini ko'rsating (`new` -> `investigating` -> `closed`).
5. **`ML & Drift`** tabida 3 ta modelning Precision, Recall, F1, FPR ko'rsatkichlari va Drift holatini ko'rsating.
6. **`Audit Log`** tabida operatorning har bir harakati yozib borilganini ko'rsating.
