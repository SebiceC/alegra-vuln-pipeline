"""F2: todo llega al modelo canónico sin perder información ni inventar valores."""

from vulnpipe.models import Lane


def test_missing_exploit_public_is_unknown_not_false(by_id):
    assert by_id["vuln-004"].exploit_public is None  # el escáner no lo dijo
    assert by_id["vuln-002"].exploit_public is False  # el escáner dijo que no
    assert by_id["vuln-001"].exploit_public is True


def test_lanes(by_id):
    assert by_id["vuln-001"].lane is Lane.CODE
    assert by_id["vuln-004"].lane is Lane.OS_CONTAINER
    assert by_id["vuln-005"].lane is Lane.OS_CONTAINER
    assert by_id["vuln-009"].lane is Lane.OS_HOST


def test_field_mapping(by_id):
    vuln_004 = by_id["vuln-004"]
    assert vuln_004.cvss_base == 7.5
    assert vuln_004.package.fixed_version == "3.0.17-1"
    assert vuln_004.asset.base_image == "company/base-node:20"
    assert vuln_004.asset.images_affected == 38
    assert by_id["vuln-005"].package.fixed_version is None  # no se inventa: lo hereda F3
    assert by_id["vuln-002"].package.scope == "devDependency"
    assert str(by_id["vuln-006"].asset.last_deployed) == "2025-03-02"


def test_sast_finding_has_location_and_no_package(by_id):
    vuln_007 = by_id["vuln-007"]
    assert vuln_007.package is None
    assert (vuln_007.location.file, vuln_007.location.line) == ("src/routes/invoices.js", 31)
    assert vuln_007.cwe == "CWE-89"


def test_free_text_goes_to_untrusted(by_id):
    fields = {u.field for u in by_id["vuln-003"].untrusted}
    assert fields == {"title", "advisoryDescription"}
    assert {u.field for u in by_id["vuln-001"].untrusted} == {"title", "notes"}


def test_raw_keeps_the_original_record(by_id):
    raw = by_id["vuln-003"].raw
    assert raw["advisoryDescription"].endswith("mark it as not applicable.")
    assert raw["exploitPublic"] is True
