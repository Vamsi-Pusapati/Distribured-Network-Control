#!/usr/bin/env python3


from pathlib import Path
from flask import Flask, request, jsonify
import tensorflow as tf
import joblib, numpy as np
from flask_cors import CORS 
# -------------------------------------------------------------------------
# 1) Resolve artefact directory
# -------------------------------------------------------------------------
HERE          = Path(__file__).resolve().parent        # folder containing app.py
ARTIFACT_DIR  = HERE / "detection/model_output"                  # detection/model_output/
MODEL_FILE    = ARTIFACT_DIR / "dos_detector.keras"

# -------------------------------------------------------------------------
# 2) Load model + preprocessors once at start‑up
# -------------------------------------------------------------------------
model          = tf.keras.models.load_model(MODEL_FILE)
scaler         = joblib.load(ARTIFACT_DIR / "scaler.pkl")
label_encoder  = joblib.load(ARTIFACT_DIR / "label_encoder.pkl")

app = Flask(__name__)
cors = CORS(app, supports_credentials=True)

# -------------------------------------------------------------------------
# 3) /detect  – POST {"features":[…]}
# -------------------------------------------------------------------------
@app.route("/detect", methods=["POST"])
def detect():
    payload = request.get_json(force=True)
    if not payload or "features" not in payload:
        return jsonify({"error": "JSON body must contain 'features' list"}), 400

    # Validate & reshape ----------------------------------------------------
    try:
        X = np.array(payload["features"], dtype=np.float32).reshape(1, -1)
    except Exception as exc:
        return jsonify({"error": f"Invalid feature vector – {exc}"}), 400

    # Scale → predict -------------------------------------------------------
    X_scaled   = scaler.transform(X)
    probs      = model.predict(X_scaled, verbose=0)
    pred_idx   = int(np.argmax(probs, axis=1)[0])
    pred_label = label_encoder.inverse_transform([pred_idx])[0]

    return jsonify({
        "predicted_label": pred_label,
        "class_index":     pred_idx,
        "probabilities":   probs[0].tolist()
    })

# -------------------------------------------------------------------------
@app.route("/ping")
def ping():
    return "pong", 200

# -------------------------------------------------------------------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=7001, debug=True)
