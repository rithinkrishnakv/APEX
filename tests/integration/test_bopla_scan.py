import json
import pathlib

from apex.config.settings import ScanConfig
from apex.engine import ApexEngine
from apex.models.findings import FindingType


def _spec():
    return json.loads(pathlib.Path("examples/openapi.json").read_text())

def test_bopla_confirms_mass_assignment_not_enforced(role_sessions, tmp_path):
    cfg = ScanConfig(output_dir=str(tmp_path/"ev"), database_path=str(tmp_path/"db.sqlite"),
                     rate_limit=1000, mutation_enabled=True, repeats=2)
    result = ApexEngine(cfg).scan(_spec(), role_sessions)
    bopla = [f for f in result.findings if f.type is FindingType.BOPLA]
    assert len(bopla) == 4
    assert all(f.state.value == "CONFIRMED" for f in bopla)
    assert {f.property.field for f in bopla} == {"role", "is_admin"}
    assert {f.property.mode for f in bopla} == {"create", "update"}
    assert all(f.endpoint.startswith("/api/notes") for f in bopla)
    assert all(f.property.cleanup_status == "deleted" for f in bopla)
    assert result.leftover_resources == []

def test_bopla_off_without_mutation_opt_in(role_sessions, tmp_path):
    cfg = ScanConfig(output_dir=str(tmp_path/"ev"), database_path=str(tmp_path/"db.sqlite"),
                     rate_limit=1000)
    result = ApexEngine(cfg).scan(_spec(), role_sessions)
    assert [f for f in result.findings if f.type is FindingType.BOPLA] == []
    assert result.property_candidates == 0
