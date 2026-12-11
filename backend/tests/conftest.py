import json
import os
import sys
import warnings

import pytest

warnings.filterwarnings("ignore")

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BACKEND_DIR)
sys.path.insert(0, os.path.join(BACKEND_DIR, "scripts"))

FIXTURES = os.path.join(BACKEND_DIR, "tests", "fixtures")

# Reference samples copied from attack_examples.txt (one per class).
REFERENCE_SAMPLES = {
    "DDoS": [16986, 0, 0, 229, 250.9200401, 1162.7, 72, 1982, 486241.2178, 23879, 5840, 0, 376.3800602, 3, 1],
    "DoS": [82900000, 0, 969, 235, 0.07227157, 854.5714286, 220, 1, 144.1095111, 144526, 4344, 0, 0.156588402, 7, 0],
    "Port Scanning": [29, 6, 0, 0, 34482.75862, 3.333333333, 24, 0, 275862.069, 0, 6, 2, 68965.51724, 1, 1],
    "Normal Traffic": [5036429, 0, 0, 17922, 0.195249235, 2.4, 72, 85230, 2.342990816, 0, 6, 0, 0.780996939, 3, 1],
}


@pytest.fixture(scope="session")
def baseline():
    with open(os.path.join(FIXTURES, "baseline.json")) as f:
        return json.load(f)


@pytest.fixture(scope="session")
def bundle():
    from core import artifacts
    return artifacts.load_bundle(use_override=False)


@pytest.fixture(scope="session", autouse=True)
def isolated_runtime_dir(tmp_path_factory):
    """Redirect all runtime state (weights override, SQLite DB) to a temp dir for the whole session."""
    from core import artifacts
    d = tmp_path_factory.mktemp("runtime")
    artifacts.DATA_DIR = str(d)
    artifacts.WEIGHTS_OVERRIDE_PATH = str(d / "aggregation_weights_override.json")
    os.environ["FEDXAI_DATA_DIR"] = str(d)
    yield d


@pytest.fixture(scope="session")
def client(isolated_runtime_dir):
    from fastapi.testclient import TestClient
    import main
    with TestClient(main.app) as c:
        yield c
