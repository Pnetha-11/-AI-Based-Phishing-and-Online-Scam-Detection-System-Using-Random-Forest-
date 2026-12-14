"""TF-IDF feature extraction wrapper.

The vectorizer is fit on training data in the training stage and persisted with
joblib; at prediction time the same artifact is loaded to avoid data leakage.
In Stage 1 (no model yet) this module reports availability honestly.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

import config


def vectorizer_exists() -> bool:
    return Path(config.TFIDF_VECTORIZER_PATH).exists()


def load_vectorizer():
    """Load the persisted TF-IDF vectorizer, or None if not trained yet."""
    if not vectorizer_exists():
        return None
    import joblib
    return joblib.load(config.TFIDF_VECTORIZER_PATH)


def transform(texts: list[str]):
    """Transform raw texts using the persisted vectorizer."""
    vec = load_vectorizer()
    if vec is None:
        return None
    return vec.transform(texts)