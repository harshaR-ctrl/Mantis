"""AI risk engine. Advisory only: it returns a 0-100 score and reason codes; the gateway
consults it after every hard check has passed, so it can raise CHALLENGE but never grant."""
import logging
import os
from datetime import datetime

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

PURPOSE_SIMILARITY_MIN = 0.35
SPLIT_WINDOW_COUNT = 2  # earlier committed transactions in the window that make this one look split



def risk_hour(now=None):
    """Local hour of day (with minutes as a fraction). MANTIS_RISK_HOUR pins it, so tests and recorded demos give the
    same result at any time."""
    pinned = os.environ.get("MANTIS_RISK_HOUR")
    if pinned is not None:
        return float(pinned)
    now = (now or datetime.now()).astimezone()
    return now.hour + now.minute / 60


class RiskEngine:
    def __init__(self, threshold=60, model_path=None, pubkey_path=None):
        from . import train
        self.threshold = threshold
        try:
            models, info = train.load(model_path or train.MODEL_PATH, pubkey_path or train.PUB_PATH)
            self.forest, self.amount_forest = models["pattern"], models.get("amount_time")
            self.explainers = models.get("explainers")  # SHAP TreeExplainers, built at training time
            self.model_info = {"source": "trained", "signature_verified": True, **info}
        except (ValueError, OSError) as e:
            # Advisory-only model: fall back to training in memory rather than refusing to start.
            logging.getLogger("mantis").warning("AI risk model not loaded (%s); training a fresh one in memory", e)
            self.forest, info = train.fit(threshold)
            self.amount_forest = self.explainers = None  # the real-data model and SHAP need the trained file
            self.model_info = {"source": "built-in", "signature_verified": False, "note": f"{e}; trained in memory", **info}

    @staticmethod
    def purpose_similarity(authorized: str, requested: str) -> float:
        vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), lowercase=True).fit([authorized, requested])
        m = vec.transform([authorized, requested])
        return float(cosine_similarity(m[0], m[1])[0, 0])

    def assess(self, *, amount, budget, authorized_purpose, purpose, recent_count, minutes_since_last, hour=None):
        share = amount / budget if budget else 1.0
        gap = min(minutes_since_last if minutes_since_last is not None else 1440, 1440)
        from .train import real_points as train_real_points, risk_points
        model_points = float(risk_points(self.forest, [[share, recent_count, gap]], self.model_info["cut"], self.threshold)[0])
        similarity = self.purpose_similarity(authorized_purpose, purpose)

        parts = {"model_anomaly": int(model_points)}
        reasons, extra = [], {}
        if self.amount_forest is not None:
            real = self.model_info["real_data"]
            hour = risk_hour() if hour is None else hour
            amount_eur = amount / 100 / real["inr_per_eur"]
            parts["amount_time_anomaly"] = int(train_real_points(self.amount_forest, [amount_eur], [hour], real["cut"], self.threshold)[0])
            extra = {"hour": int(hour), "amount_eur": round(amount_eur, 2)}
            if parts["amount_time_anomaly"] >= self.threshold:
                reasons.append("UNUSUAL_AMOUNT_FOR_TIME")
        if similarity < PURPOSE_SIMILARITY_MIN:
            parts["purpose_drift"] = int(70 + (PURPOSE_SIMILARITY_MIN - similarity) * 80)
            reasons.append("PURPOSE_DRIFT")
        if recent_count >= SPLIT_WINDOW_COUNT:
            parts["velocity"] = 65
            reasons.append("BUDGET_SPLITTING_SUSPECTED")
        if share > 0.8:
            parts["budget_share"] = 50
            reasons.append("LARGE_SHARE_OF_BUDGET")
        if parts["model_anomaly"] >= self.threshold:
            reasons.append("ANOMALOUS_PATTERN")
        score = min(100, max(parts.values()))
        explanation = self._explain(share, recent_count, minutes_since_last, gap, amount, parts, extra) if self.explainers else None
        return {
            "score": score,
            "reasons": reasons,
            "signals": {"purpose_similarity_pct": int(similarity * 100), "budget_share_pct": int(share * 100),
                        "recent_transactions": recent_count, **extra, **parts},
            "explanation": explanation,
        }

    def _explain(self, share, recent_count, minutes_since_last, gap, amount, parts, extra):
        """SHAP values for each model's score, in plain words. Display only: a failure here never changes a decision."""
        from . import train
        try:
            out = []
            push = train.grouped_push(self.explainers["pattern"](np.array([[share, recent_count, gap]], dtype=float)).values[0], train.PATTERN_GROUPS)
            shown = {"Share of the budget": f"{share * 100:.0f}%", "Other payments in the last 10 minutes": str(recent_count),
                     "Time since the last payment": "none in the last day" if minutes_since_last is None else f"{minutes_since_last:.0f} min"}
            out.append({"model": "repeat-payment model", "score": parts["model_anomaly"],
                        "factors": [{"feature": k, "value": shown[k], "push": push[k]} for k in train.PATTERN_GROUPS]})
            if self.amount_forest is not None and "amount_eur" in extra:
                x = train.real_features([extra["amount_eur"]], [extra["hour"]])
                push = train.grouped_push(self.explainers["amount_time"](x).values[0], train.REAL_GROUPS)
                shown = {"Amount": f"€{extra['amount_eur']:,.0f} (₹{amount / 100:,.0f})", "Time of day": f"{extra['hour']:02d}:00"}
                out.append({"model": "real-data model", "score": parts["amount_time_anomaly"],
                            "factors": [{"feature": k, "value": shown[k], "push": push[k]} for k in train.REAL_GROUPS]})
            return {"method": "SHAP (TreeExplainer): each input's share of the push toward unusual (+) or normal (-)", "models": out}
        except Exception as e:  # advisory display only
            logging.getLogger("mantis").warning("SHAP explanation failed: %s", e)
            return None
