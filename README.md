# base-forensic

أداة Rust غير متزامنة لتحليل معاملات المراجحة الذرية الدورية على Base في أزواج
Uniswap V2 المتوافقة، مثل Aerodrome Classic.

## البناء

يتطلب المشروع Rust 1.94.1 أو أحدث. إصدارات Alloy مثبتة ومتوافقة في `Cargo.toml`.

```bash
cargo build --release
```

## تحليل كتلة أو نطاق

```bash
export BASE_RPC_URL=https://your-base-rpc.example

./target/release/base-forensic analyze --block 33000000
./target/release/base-forensic analyze --block 33000000 --to 33000100 --workers 8
```

## متابعة الكتل الجديدة

```bash
./target/release/base-forensic stream --workers 8 --poll-seconds 2
```

يمكن تمرير `--from BLOCK` إلى `stream` لاستئناف التحليل من كتلة تاريخية. تستخدم المتابعة
HTTP polling حتى تعمل مع مزودي RPC الذين لا يوفرون WebSocket.

## التقارير ومنهج الإثبات

تكتب كل عملية ملف JSON تلقائيًا داخل `./reports/`. يمكن تغيير المجلد عبر الخيار العام
`--reports-dir` قبل الأمر الفرعي.

- يفك Alloy أحداث `Swap` و`Transfer` حسب ABI ويتحقق من Topic0.
- يُسنَد رمز الإدخال إلى آخر Transfer داخل إلى الزوج قبل Swap، ورمز الإخراج إلى أول Transfer
  خارج منه بعده.
- يجب أن تتصل قفزتان أو أكثر وأن يعود الرمز الأخير إلى الأول.
- الربح الإجمالي هو صافي تدفق WETH الموجب إلى عقد التنفيذ `receipt.to`.
- التكلفة الكلية هي `gasUsed × effectiveGasPrice + l1Fee`؛ يحتفظ `AnyNetwork` بحقل Base
  الإضافي `l1Fee`.

التحليل محافظ عمدًا: التحويلات الأصلية ETH لا تنتج أحداث ERC-20، ولذلك لا تُخمّن الأداة ربحًا
غير مثبت دون `debug_traceTransaction`.

## واجهة الويب وAPI

يشغّل خادم Axum واجهات REST وWebSocket على المنفذ `4000`، وتعمل واجهة Next.js على `3000`:

```bash
cp .env.example .env
# ضع مفاتيح Alchemy / Infura / QuickNode / Chainstack داخل .env
cargo run --bin server

cd web
npm install
npm run dev
```

أهم المسارات: `GET/PUT /api/config/rpc`، و`POST /api/config/rpc/test`، و
`POST /api/analyze`، و`GET /api/reports`، و`GET /api/bots`، و`GET /api/leaderboard`،
و`POST /api/stream/start|stop`، إضافة إلى `WS /ws/blocks`.

يدعم Alloy عناوين `http(s)://` و`ws(s)://`. يقرأ الخادم المزودين المسماة من
`ALCHEMY_BASE_WSS` و`INFURA_BASE_WSS` و`QUICKNODE_BASE_WSS` و`CHAINSTACK_BASE_WSS`،
ويعرضها في نافذة RPC دون إرسال المفاتيح الكاملة إلى المتصفح. ملف `.env` مستبعد من Git.
