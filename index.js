const express = require("express");
const crypto = require("crypto");

const app = express();

// Webflow imza doğrulaması ham body üzerinden yapıldığı için raw body saklıyoruz
app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf;
    },
  })
);

const WEBFLOW_API_TOKEN = "561c600e3bb569544d462ce3eb2aa2b7cd2413cb08cc5c727410885f6f44cb8e",
  WEBFLOW_WEBHOOK_SECRET = "1e0af3cfdedda6ee53fa0616c8f68fe1a9cf32208f901b4ac9031e79aeac5313",
  TARGET_COLLECTION_ID = "6a86d5ab14f245290802e9d1",
  DECISION_FIELD_SLUG = "republish-decision",
  MEANINGFUL_DATE_FIELD_SLUG = "meaningful-last-updated",
  DECISION_YES_VALUE = "yes"

const WEBFLOW_API_BASE = "https://api.webflow.com/v2";

// ---------- 1. Webhook imza doğrulama ----------
// Webflow her istekte x-webflow-timestamp ve x-webflow-signature header'ları gönderir.
// signature = HMAC_SHA256(secret, `${timestamp}:${rawBody}`)
function isValidWebflowSignature(req) {
  const timestamp = req.header("x-webflow-timestamp");
  const signature = req.header("x-webflow-signature");
  if (!timestamp || !signature) return false;

  // Replay saldırılarına karşı: 5 dakikadan eski istekleri reddet
  const age = Date.now() - Number(timestamp);
  if (Number.isNaN(age) || age > 5 * 60 * 1000) return false;

  const expected = crypto
    .createHmac("sha256", WEBFLOW_WEBHOOK_SECRET)
    .update(`${timestamp}:${req.rawBody}`)
    .digest("hex");

  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(signature));
}

// ---------- 2. Webflow API yardımcıları ----------
async function webflowFetch(path, options = {}) {
  const res = await fetch(`${WEBFLOW_API_BASE}${path}`, {
    ...options,
    headers: {
      Authorization: `Bearer ${WEBFLOW_API_TOKEN}`,
      "Content-Type": "application/json",
      "accept-version": "2.0.0",
      ...options.headers,
    },
  });
  if (!res.ok) {
    const body = await res.text();
    throw new Error(`Webflow API ${res.status}: ${body}`);
  }
  return res.status === 204 ? null : res.json();
}

function patchItem(collectionId, itemId, fieldData) {
  return webflowFetch(`/collections/${collectionId}/items/${itemId}`, {
    method: "PATCH",
    body: JSON.stringify({ fieldData }),
  });
}

app.post("/", async (req, res) => {
  // Önce ack veriyoruz, işi arkada bitiriyoruz (Webflow zaman aşımına duyarlı)
  res.status(200).send("ok");

  try {
    if (!isValidWebflowSignature(req)) {
      console.error("Geçersiz Webflow imzası, istek reddedildi");
      return;
    }

    const payload = req.body;

    if (payload.triggerType !== "collection_item_changed") return;
    if (payload.collectionId !== TARGET_COLLECTION_ID) return;

    const itemId = payload.id ?? payload.payload?.id;
    const fieldData = payload.payload?.fieldData ?? payload.fieldData;
    if (!itemId || !fieldData) return;

    const decision = fieldData[DECISION_FIELD_SLUG];

    // KRİTİK: Karar alanı zaten boşsa hiçbir şey yapma.
    // Bu satır olmazsa, aşağıda field'ı resetlerken tetiklenen yeni
    // collection_item_changed eventi bu handler'ı sonsuz döngüye sokar.
    if (decision === null || decision === undefined || decision === "") {
      return;
    }

    const isMeaningful =
      String(decision).toLowerCase() === DECISION_YES_VALUE.toLowerCase();

    const updatePayload = {
      [DECISION_FIELD_SLUG]: null, // her zaman resetle
    };

    if (isMeaningful) {
      updatePayload[MEANINGFUL_DATE_FIELD_SLUG] = new Date().toISOString();
    }

    await patchItem(TARGET_COLLECTION_ID, itemId, updatePayload);

    console.log(
      `Item ${itemId}: decision=${decision} -> reset edildi${
        isMeaningful ? ", meaningful date güncellendi" : ""
      }`
    );
  } catch (err) {
    // Prod'da burada retry/alerting (Sentry, Slack webhook vb.) tetiklenmeli
    console.error("Republish decision webhook hatası:", err);
  }
});

const PORT = 9283
app.listen(PORT, () => console.log(`Listening on :${PORT}`));

module.exports = app;
