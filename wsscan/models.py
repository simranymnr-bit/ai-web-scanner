"""The two models and the risk score shown to users."""

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

SEED = 42
MODEL_NAMES = ["logistic_regression", "random_forest"]


def make_model(name):
    if name == "logistic_regression":
        return make_pipeline(
            StandardScaler(),
            LogisticRegression(class_weight="balanced", max_iter=2000, random_state=SEED),
        )
    if name == "random_forest":
        return RandomForestClassifier(n_estimators=300, class_weight="balanced",
                                      random_state=SEED, n_jobs=-1)
    raise ValueError(f"Unknown model: {name}")


def fit_predict(name, X_train, y_train, X_test):
    """Probability that each test finding is real.

    If the training part holds only one class there is nothing to learn, so
    that class is predicted for everything (and reported, not hidden).
    """
    classes = np.unique(y_train)
    if len(classes) < 2:
        return np.full(len(X_test), float(classes[0]))
    model = make_model(name).fit(X_train, y_train)
    return model.predict_proba(X_test)[:, 1]


def risk_score(severity, probability):
    return severity * probability


def risk_level(score):
    if score >= 0.6:
        return "high"
    if score >= 0.3:
        return "medium"
    return "low"
