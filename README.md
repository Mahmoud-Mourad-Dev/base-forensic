# Base Forensic

أداة جنائية للقراءة فقط لتحليل معاملات Base التاريخية والحية. لا تنشر عقوداً، ولا ترسل معاملات، ولا تستخدم مفاتيح خاصة، ولا تشارك أي شيفرة أو حالة مع Base Bot.

ينقسم العمل إلى Discovery ثم ترتيب Bot Candidates ثم Reverse Engineering. تبقى وظيفة التحقق الصارم من المسابح والـtrace والربح موجودة بوصفها طبقة ثقة لاحقة، ولا تمنع اكتشاف معاملة لمجرد أن اسم DEX أو factory أو التمويل أو الربح غير معروف.

## البناء والتشغيل

يتطلب المشروع Rust 1.94.1 أو أحدث وNode.js لواجهة Next.js.

```bash
cargo build --release
export BASE_RPC_URL=https://your-base-rpc.example

./target/release/base-forensic --analysis-mode logs-only analyze --block 33000000
./target/release/base-forensic --analysis-mode trace-verified analyze --block 33000000 --to 33000100 --workers 8
./target/release/base-forensic --analysis-mode logs-only stream --workers 8 --poll-seconds 2
```

يحاول `trace-verified` استخدام `debug_traceTransaction` ثم `trace_transaction`. إذا لم يدعمهما المزود، ينتقل بأمان إلى `logs-only` ويسجل السبب ولا يعرض النتيجة كأنها متحققة بالـtrace.

## الخادم والواجهة

```bash
cp .env.example .env
cargo run --bin server

cd web
npm install
npm run dev
```

الخادم على `127.0.0.1:4000` والواجهة على `127.0.0.1:3000` افتراضياً. الواجهة باللغة الإنجليزية وبها تبويبات Discovery وBot Candidates وReverse Engineering.

أهم المسارات:

- `POST /api/analyze`
- `GET /api/reports`
- `GET /api/reports/export.json`
- `GET /api/reports/export.xlsx`
- `GET /api/reports/export.zip`
- `GET /api/bots` و`GET /api/leaderboard` لترتيب مرشحي الهندسة العكسية
- `POST /api/reverse-engineering/start` و`POST /api/reverse-engineering/stop`
- `GET /api/reverse-engineering/{address}`
- `GET /api/reverse-engineering/{address}/export.zip`
- `POST /api/stream/start` و`POST /api/stream/stop`
- `WS /ws/blocks`

## مخطط الأدلة والربح

كل تقرير قانوني يحمل `report_schema_version = 2.0.0`. الملفات القديمة بلا إصدار تُرفض صراحة، والإصدارات غير المتوافقة أو التالفة تُحجر بدلاً من تفسيرها بصمت.

تُسنَد كل قفزة بواسطة عنوان المسبح و`token0/token1` ومقادير Swap ومقادير Transfer و`logIndex` والمجال المنطقي للقفزة. تحفظ القفزة سجلات Transfer الداعمة وحالة `verified/inferred/ambiguous/unsupported` ومعرف إطار trace إن توفر. لا يمكن لمسار فيه قفزة غامضة أن يصبح `Verified Arbitrage`.

الحقول المالية منفصلة: `gross_trade_profit`، و`financing_cost`، و`protocol_fees`، و`builder_payment`، و`l2_execution_fee`، و`l1_data_fee`، و`verified_net_profit`. القيمة المجهولة ليست صفراً، ولا تُطرح كميات أصول مختلفة. تحفظ قيم wei كسلاسل عشرية كاملة ولا تحولها الواجهة إلى JavaScript `Number`.

لكل معاملة أيضًا `discovery_classification` و`arbitrage_score` و`detection_reasons` و`score_breakdown`. التصنيفات هي `likely_arbitrage` و`possible_arbitrage` و`unlikely_arbitrage` و`not_arbitrage`. يبقى التصنيف الصارم القديم وحالة الأدلة منفصلين.

## التخزين والتصدير

يحفظ الخادم البيانات محلياً في `data/base-forensic.sqlite3` باستخدام SQLite/WAL، مع إزالة تكرار المعاملات حسب hash، واستئناف البث، وحجر المخططات غير المتوافقة، وحد لذاكرة التقارير النشطة. يمكن تغيير المسار عبر `BASE_FORENSIC_DB`.

حزمة Discovery الحتمية تضم:

`candidates.json`, `bot_candidates.json`, `routes.json`, `pools.json`, و`discovery.xlsx`.

حزمة Reverse Engineering لعنوان محدد تضم:

`bot-summary.json`, `transactions.json`, `calldata-analysis.json`, `selectors.json`, `routes.json`, `pools.json`, `bytecode-analysis.json`, `funding-analysis.json`, `timing-analysis.json`, `methodology.md`, و`reverse-engineering.xlsx`.

تخزن العناوين والـhashes وقيم wei وcalldata كنصوص كاملة.

## التحقق والمنهجية

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
cargo build --release

cd web
npx tsc --noEmit
npm run lint
npm run build
```

راجع [تدقيق التنفيذ](docs/forensic-audit.md)، و[المنهجية](docs/methodology.md)، و[انحدار النطاق 48982560–48982759](docs/regression-48982560-48982759.md).
