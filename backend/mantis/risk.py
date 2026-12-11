"""AI risk engine. Advisory only: it returns a 0-100 score and reason codes; the gateway
consults it after every hard check has passed, so it can raise CHALLENGE but never grant."""
import logging

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

PURPOSE_SIMILARITY_MIN = 0.35
SPLIT_WINDOW_COUNT = 2  # earlier committed transactions in the window that make this one look split



class RiskEngine:
    def __init__(self, threshold=60, model_path=None, pubkey_path=None):
        from . import train
        self.threshold = threshold
        try:
            self.forest, info = train.load(model_path or train.MODEL_PATH, pubkey_path or train.PUB_PATH)
            self.model_info = {"source": "trained", "signature_verified": True, **info}
        except (ValueError, OSError) as e:
            # Advisory-only model: fall back to training in memory rather than refusing to start.
            logging.getLogger("mantis").warning("AI risk model not loaded (%s); training a fresh one in memory", e)
            self.forest, info = train.fit(threshold)
            self.model_info = {"source": "built-in", "signature_verified": False, "note": f"{e}; trained in memory", **info}

    @staticmethod
    def purpose_similarity(authorized: str, requested: str) -> float:
        vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), lowercase=True).fit([authorized, requested])
        m = vec.transform([authorized, requested])
        return float(cosine_similarity(m[0], m[1])[0, 0])

    def assess(self, *, amount, budget, authorized_purpose, purpose, recent_count, minutes_since_last):
        share = amount / budget if budget else 1.0
        gap = min(minutes_since_last if minutes_since_last is not None else 1440, 1440)
        from .train import risk_points
        model_points = float(risk_points(self.forest, [[share, recent_count, gap]], self.model_info["cut"], self.threshold)[0])
        similarity = self.purpose_similarity(authorized_purpose, purpose)

        parts = {"model_anomaly": int(model_points)}
        reasons = []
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
        return {
            "score": score,
            "reasons": reasons,
            "signals": {"purpose_similarity_pct": int(similarity * 100), "budget_share_pct": int(share * 100),
                        "recent_transactions": recent_count, **parts},
        }
