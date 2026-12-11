"""AI risk engine. Advisory only: it returns a 0-100 score and reason codes; the gateway
consults it after every hard check has passed, so it can raise CHALLENGE but never grant."""
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

PURPOSE_SIMILARITY_MIN = 0.35
SPLIT_WINDOW_COUNT = 2  # earlier committed transactions in the window that make this one look split


def _synthetic_normal_history(n=600, seed=7):
    """Deterministic synthetic 'normal' behaviour: moderate budget share, low velocity, long gaps."""
    rng = np.random.default_rng(seed)
    share = rng.uniform(0.02, 0.6, n)
    velocity = rng.poisson(0.3, n).clip(0, 3)
    gap_min = rng.uniform(30, 1440, n)
    return np.column_stack([share, velocity, gap_min])


class RiskEngine:
    def __init__(self, threshold=60):
        self.threshold = threshold
        self.forest = IsolationForest(n_estimators=150, contamination=0.02, random_state=7).fit(_synthetic_normal_history())

    @staticmethod
    def purpose_similarity(authorized: str, requested: str) -> float:
        vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), lowercase=True).fit([authorized, requested])
        m = vec.transform([authorized, requested])
        return float(cosine_similarity(m[0], m[1])[0, 0])

    def assess(self, *, amount, budget, authorized_purpose, purpose, recent_count, minutes_since_last):
        share = amount / budget if budget else 1.0
        gap = min(minutes_since_last if minutes_since_last is not None else 1440, 1440)
        anomaly = float(-self.forest.decision_function([[share, recent_count, gap]])[0])  # >0 = outlier
        similarity = self.purpose_similarity(authorized_purpose, purpose)

        parts = {"model_anomaly": int(np.clip(50 + anomaly * 250, 0, 100))}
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
