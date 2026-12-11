"""Privacy-preserving Federated Averaging (FedAvg) store for collective model weights.

Stores ONLY clipped, aggregated 2064-dim adaptive residual weights + bias in SQLite.
Never stores raw SMS text, phone numbers, URLs, or per-user raw feature vectors.
"""

from __future__ import annotations

import json
import math
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Tuple

import numpy as np

FEATURE_DIM = 2064
MAX_DELTA_L2_NORM = 4.0
MAX_ABS_BIAS = 1.5
MAX_WEIGHT_MAGNITUDE = 3.0


class FederatedModelStore:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS global_adaptive_model (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    model_version INTEGER NOT NULL,
                    total_samples INTEGER NOT NULL,
                    total_contributors INTEGER NOT NULL,
                    bias REAL NOT NULL,
                    weights_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            row = conn.execute("SELECT id FROM global_adaptive_model WHERE id = 1").fetchone()
            if row is None:
                zeros = json.dumps([0.0] * FEATURE_DIM)
                conn.execute(
                    """
                    INSERT INTO global_adaptive_model
                    (id, model_version, total_samples, total_contributors, bias, weights_json, updated_at)
                    VALUES (1, 1, 0, 0, 0.0, ?, ?)
                    """,
                    (zeros, datetime.now(timezone.utc).isoformat()),
                )
            conn.commit()

    def get_global_weights(self) -> dict:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM global_adaptive_model WHERE id = 1").fetchone()
            return {
                "model_version": int(row["model_version"]),
                "total_samples": int(row["total_samples"]),
                "total_contributors": int(row["total_contributors"]),
                "bias": float(row["bias"]),
                "weights": json.loads(row["weights_json"]),
                "updated_at": row["updated_at"],
            }

    def apply_federated_update(
        self,
        delta_weights: List[float],
        delta_bias: float,
        sample_count: int,
        user_corrections: int,
    ) -> dict:
        if len(delta_weights) != FEATURE_DIM:
            raise ValueError(f"Expected {FEATURE_DIM} weights, got {len(delta_weights)}")

        arr = np.asarray(delta_weights, dtype=np.float64)
        if not np.all(np.isfinite(arr)) or not math.isfinite(delta_bias):
            raise ValueError("Non-finite weights or bias rejected")

        # Anti-poisoning L2 norm clipping
        norm = float(np.linalg.norm(arr))
        if norm > MAX_DELTA_L2_NORM:
            arr = arr * (MAX_DELTA_L2_NORM / norm)
        clipped_bias = max(-0.8, min(0.8, float(delta_bias)))

        eff_samples = max(1, min(500, int(sample_count))) + min(50, max(0, int(user_corrections)) * 5)

        with self._connect() as conn:
            row = conn.execute("SELECT * FROM global_adaptive_model WHERE id = 1").fetchone()
            cur_ver = int(row["model_version"])
            cur_samples = int(row["total_samples"])
            cur_contrib = int(row["total_contributors"])
            cur_bias = float(row["bias"])
            cur_weights = np.asarray(json.loads(row["weights_json"]), dtype=np.float64)

            # Bounded FedAvg step so no single contributor can hijack the global model
            if cur_samples == 0:
                alpha = 0.50
            else:
                alpha = min(0.22, max(0.03, eff_samples / (cur_samples + eff_samples)))

            new_weights = np.clip(
                cur_weights + alpha * arr,
                -MAX_WEIGHT_MAGNITUDE,
                MAX_WEIGHT_MAGNITUDE,
            )
            new_bias = max(-MAX_ABS_BIAS, min(MAX_ABS_BIAS, cur_bias + alpha * clipped_bias))
            now = datetime.now(timezone.utc).isoformat()

            conn.execute(
                """
                UPDATE global_adaptive_model
                SET model_version = ?, total_samples = ?, total_contributors = ?, bias = ?, weights_json = ?, updated_at = ?
                WHERE id = 1
                """,
                (
                    cur_ver + 1,
                    cur_samples + eff_samples,
                    cur_contrib + 1,
                    float(new_bias),
                    json.dumps([round(float(x), 6) for x in new_weights]),
                    now,
                ),
            )
            conn.commit()

        return self.get_global_weights()
