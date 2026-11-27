
import os
import json
import joblib
import pandas as pd

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from feature_extraction import extract_features


# ==================================================
# 1. FILE PATHS
# ==================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

MODEL_PATH = os.path.join(
    BASE_DIR, "models", "phishing_model.pkl"
)

EVALUATION_PATH = os.path.join(
    BASE_DIR, "reports", "model_evaluation.json"
)

FEATURE_IMPORTANCE_PATH = os.path.join(
    BASE_DIR, "reports", "feature_importance.csv"
)


# ==================================================
# 2. INITIALIZE FASTAPI
# ==================================================

app = FastAPI(
    title="AI Phishing Detection ML API",
    description="Machine Learning Based URL Phishing Detection Service",
    version="1.2.0"
)
# CORS CONFIGURATION

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

# ==================================================
# 3. LOAD TRAINED MODEL
# ==================================================

if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError(
        "Trained model not found. Run python train_model.py first."
    )

model_data = joblib.load(MODEL_PATH)

model = model_data["model"]
feature_names = model_data["feature_names"]


# ==================================================
# 4. REQUEST MODEL
# ==================================================

class URLRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


# ==================================================
# 5. HOME API
# ==================================================

@app.get("/")
def home():

    return {
        "message": "AI Phishing Detection ML Service is running",
        "status": "ACTIVE"
    }


# ==================================================
# 6. HEALTH CHECK API
# ==================================================

@app.get("/health")
def health_check():

    return {
        "status": "UP",
        "model_loaded": True
    }


# ==================================================
# 7. MODEL EVALUATION API
# ==================================================

@app.get("/model/evaluation")
def get_model_evaluation():

    try:

        if not os.path.exists(EVALUATION_PATH):
            raise HTTPException(
                status_code=404,
                detail="Model evaluation report not found"
            )

        with open(EVALUATION_PATH, "r") as file:
            evaluation_data = json.load(file)

        return evaluation_data

    except HTTPException:
        raise

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=str(error)
        )


# ==================================================
# 8. FEATURE IMPORTANCE API
# ==================================================

@app.get("/model/feature-importance")
def get_feature_importance():

    try:

        if not os.path.exists(FEATURE_IMPORTANCE_PATH):
            raise HTTPException(
                status_code=404,
                detail="Feature importance report not found"
            )

        data = pd.read_csv(FEATURE_IMPORTANCE_PATH)

        data = data.sort_values(
            by="Importance",
            ascending=False
        )

        top_features = data.head(10)

        features = []

        for _, row in top_features.iterrows():

            features.append({
                "feature": str(row["Feature"]),
                "importance": round(
                    float(row["Importance"]), 6
                )
            })

        return {
            "totalFeatures": len(data),
            "topFeatures": features
        }

    except HTTPException:
        raise

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=str(error)
        )


# ==================================================
# 9. URL PREDICTION API
# ==================================================

@app.post("/predict")
def predict_url(request: URLRequest):

    try:

        url = request.url.strip()

        if not url:
            raise HTTPException(
                status_code=400,
                detail="URL cannot be empty"
            )

        # Extract URL features
        features = extract_features(url)

        # Prepare input for model
        input_data = pd.DataFrame(
            [[features[name] for name in feature_names]],
            columns=feature_names
        )

        # Predict class
        prediction = int(model.predict(input_data)[0])

        # Calculate prediction probabilities
        probabilities = model.predict_proba(input_data)[0]

        classes = list(model.classes_)

        # Calculate phishing probability
        if 1 in classes:

            phishing_index = classes.index(1)

            phishing_probability = (
                float(probabilities[phishing_index]) * 100
            )

        else:
            phishing_probability = 0.0

        # Calculate prediction confidence
        prediction_index = classes.index(prediction)

        confidence = (
            float(probabilities[prediction_index]) * 100
        )

        # Determine prediction result
        if prediction == 1:

            result = "PHISHING"
            risk_level = "HIGH"

        else:

            result = "LEGITIMATE"
            risk_level = "LOW"

        # Return prediction response
        return {
            "url": url,
            "prediction": result,
            "label": prediction,
            "riskLevel": risk_level,
            "confidence": round(confidence, 2),
            "phishingProbability": round(
                phishing_probability, 2
            ),
            "features": features,
            "model": "Random Forest"
        }

    except HTTPException:
        raise

    except Exception as error:
        raise HTTPException(
            status_code=500,
            detail=str(error)
        )