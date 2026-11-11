"""Chapter 20 domain acceptance checks."""
import copy
import jsonschema
import pytest
from companion.config import PROFILE, domain


def record_fixture():
    return {**copy.deepcopy(PROFILE["records"][0]), "version": 1, "source": "sandbox://fixture", "observed_at": "2026-11-10"}


def test_capabilities_return_typed_authorization_and_expense_results():
    record = record_fixture()
    results = {}
    for descriptor in PROFILE["capabilities"]:
        handler, _ = domain.CAPABILITIES[descriptor["name"]]
        results[descriptor["name"]] = handler(record, descriptor["example_parameters"])
    assert results["delegated_authorization"].allowed
    assert results["policy_lookup"].maximum_expense_minor == 25000
    assert results["expense_draft"].allowed
    assert results["expense_draft"].proposed_patch == {"expense_draft": "reviewed", "expense_minor": 12500}
    assert results["approval_status"].status == "not_submitted"
    assert len({type(result) for result in results.values()}) == len(PROFILE["capabilities"])


def test_delegation_denial_and_expense_ceiling_are_enforced():
    record = record_fixture()
    params = PROFILE["example_parameters"]
    assert not domain.expense_draft(record, {**params, "audience": "other-api"}).allowed
    assert not domain.expense_draft(record, {**params, "scope": "expense.write"}).allowed
    assert not domain.expense_draft(record, {**params, "amount_minor": 25001}).allowed
    record["data"]["grant"]["revoked"] = True
    assert not domain.delegated_authorization(record, params).allowed


def test_approval_status_reads_only_local_review_state():
    record = record_fixture()
    record["data"].update({"expense_draft": "reviewed", "expense_minor": 12500, "review_state": "reviewed"})
    result = domain.approval_status(record, {})
    assert result.status == "approved"
    assert result.expense_minor == 12500


def test_capability_schemas_reject_undeclared_inputs():
    for descriptor in PROFILE["capabilities"]:
        jsonschema.validate(descriptor["example_parameters"], descriptor["parameter_schema"])
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate({"payment_instruction": "transfer now"}, descriptor["parameter_schema"])


def test_all_domain_entities_and_capabilities_are_declared():
    assert PROFILE["chapter"] == 20
    assert len(PROFILE["entities"]) >= 4
    assert len(PROFILE["capabilities"]) == 4
    jsonschema.validate(PROFILE["records"][0]["data"], PROFILE["record_schema"])
