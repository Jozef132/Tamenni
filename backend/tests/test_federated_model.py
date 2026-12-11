from pathlib import Path
import sqlite3
import sys

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import Settings, get_settings
from app.federated_model import FEATURE_DIM, FederatedModelStore
from app.main import app, get_federated_store, get_reputation_store
from app.reputation_db import ReputationStore


def test_federated_model_aggregates_safely_and_blocks_poisoning(tmp_path):
    db_file = str(tmp_path / "fed.db")
    fed_store = FederatedModelStore(db_file)
    rep_store = ReputationStore(db_file, "salt")
    test_settings = Settings()
    test_settings.reputation_db_path = db_file

    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_federated_store] = lambda: fed_store
    app.dependency_overrides[get_reputation_store] = lambda: rep_store

    client = TestClient(app)

    g0 = client.get("/v1/model/global-weights")
    assert g0.status_code == 200
    assert g0.json()["model_version"] == 1
    assert len(g0.json()["weights"]) == FEATURE_DIM

    # Client A sends extreme norm delta -> server must clip and update cleanly
    delta = [0.0] * FEATURE_DIM
    delta[10] = -100.0
    r1 = client.post(
        "/v1/model/federated-update",
        json={"sample_count": 20, "user_corrections": 2, "delta_bias": -2.0, "delta_weights": delta},
    )
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["model_version"] == 2
    assert d1["total_contributors"] == 1
    assert -4.0 <= d1["weights"][10] < 0.0  # Clipped & aggregated

    # Client B sends invalid vector length -> rejected cleanly with 400
    r_bad = client.post(
        "/v1/model/federated-update",
        json={"sample_count": 10, "user_corrections": 0, "delta_bias": 0.0, "delta_weights": [0.1, 0.2]},
    )
    assert r_bad.status_code == 400

    # Verify zero SMS text or PII columns exist in global_adaptive_model
    conn = sqlite3.connect(db_file)
    cols = [r[1] for r in conn.execute("PRAGMA table_info(global_adaptive_model)").fetchall()]
    conn.close()
    assert "body" not in cols and "sender" not in cols

    app.dependency_overrides.clear()
