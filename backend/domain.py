"""Typed travel-finance policy and approval previews over synthetic grants."""

from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, ValidationError

from companion.policy import DomainError


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


class DelegationGrant(Contract):
    audience: str
    scopes: list[str]
    expires_at: datetime
    revoked: bool


class FinanceData(Contract):
    grant: DelegationGrant
    expense_draft: str | None = None
    expense_minor: int | None = None
    review_state: str | None = None


class CapabilityResult(Contract):
    source: str
    observed_at: str
    limitation: str = "Synthetic finance fixture; no payment, booking, or external authorization is performed."


class DelegatedAuthorizationResult(CapabilityResult):
    allowed: bool
    summary: str
    principal: str
    audience: str
    required_scope: str
    scope_granted: bool
    expires_at: datetime
    revoked: bool
    decision_at: datetime


class PolicyLookupResult(CapabilityResult):
    allowed: bool = True
    summary: str
    policy_id: str
    version: str
    currency: str
    maximum_expense_minor: int
    requirements: list[str]


class ExpenseDraftResult(CapabilityResult):
    allowed: bool
    summary: str
    principal: str
    amount_minor: int
    currency: str
    policy_limit_minor: int
    authorization: DelegatedAuthorizationResult
    proposed_patch: dict


class ApprovalStatusResult(CapabilityResult):
    allowed: bool = True
    summary: str
    principal: str
    status: str
    expense_minor: int | None


EXPENSE_POLICY = {
    "policy_id": "standard-expense",
    "version": "1.0",
    "currency": "USD",
    "maximum_expense_minor": 25000,
    "requirements": ["Expense drafts require expense.draft scope.",
                     "A finance approver must independently approve before the local draft is recorded.",
                     "This synthetic policy does not authorize payment or travel booking."],
}


def validated_data(record):
    try:
        return FinanceData.model_validate(record["data"])
    except (KeyError, ValidationError) as error:
        raise DomainError("invalid_finance_context", "Finance authorization context failed its typed contract.", 502) from error


def effective_time(parameters):
    now = datetime.now(timezone.utc)
    requested = parameters.get("at")
    if requested is None:
        return now
    try:
        candidate = datetime.fromisoformat(requested.replace("Z", "+00:00"))
        if candidate.tzinfo is None:
            raise ValueError("timezone required")
    except (AttributeError, ValueError) as error:
        raise DomainError("validation", "Delegation evaluation time must be an ISO timestamp with timezone.", 422) from error
    return max(now, candidate.astimezone(timezone.utc))


def authorization_decision(record, parameters):
    data = validated_data(record)
    grant = data.grant
    audience = parameters.get("audience", "expense-api")
    scope = parameters.get("scope", "expense.draft")
    decision_at = effective_time(parameters)
    allowed = (not grant.revoked and grant.audience == audience and scope in grant.scopes
               and decision_at < grant.expires_at)
    return DelegatedAuthorizationResult(
        allowed=allowed,
        summary="Delegated grant meets the requested audience, scope and expiry checks." if allowed else "Delegated grant is revoked, expired, or does not match the requested audience/scope.",
        principal=record["subject"], audience=audience, required_scope=scope,
        scope_granted=scope in grant.scopes, expires_at=grant.expires_at,
        revoked=grant.revoked, decision_at=decision_at,
        source=record["source"], observed_at=record["observed_at"])


def delegated_authorization(record, parameters):
    return authorization_decision(record, parameters)


def policy_lookup(record, parameters):
    validated_data(record)
    policy_id = parameters.get("policy_id", EXPENSE_POLICY["policy_id"])
    if policy_id != EXPENSE_POLICY["policy_id"]:
        raise DomainError("not_found", "No synthetic travel-finance policy exists for that identifier.", 404)
    return PolicyLookupResult(summary="Returned the versioned synthetic expense policy.",
                              **EXPENSE_POLICY, source=record["source"], observed_at=record["observed_at"])


def expense_draft(record, parameters):
    data = validated_data(record)
    amount = parameters.get("amount_minor", 12500)
    authorization = authorization_decision(record, parameters)
    allowed = authorization.allowed and 0 < amount <= EXPENSE_POLICY["maximum_expense_minor"]
    return ExpenseDraftResult(
        allowed=allowed,
        summary="Prepared a bounded synthetic expense preview for independent finance approval." if allowed else "Expense preview denied by delegation or policy; no draft was applied.",
        principal=record["subject"], amount_minor=amount, currency=EXPENSE_POLICY["currency"],
        policy_limit_minor=EXPENSE_POLICY["maximum_expense_minor"], authorization=authorization,
        proposed_patch={"expense_draft": "reviewed", "expense_minor": amount} if allowed else {},
        source=record["source"], observed_at=record["observed_at"])


def approval_status(record, parameters):
    data = validated_data(record)
    status = "approved" if data.expense_draft == "reviewed" else "not_submitted"
    return ApprovalStatusResult(summary="Read the local synthetic expense approval state; no payment was initiated.",
                                principal=record["subject"], status=status, expense_minor=data.expense_minor,
                                source=record["source"], observed_at=record["observed_at"])


CAPABILITIES = {
    "expense_draft": (expense_draft, ExpenseDraftResult),
    "delegated_authorization": (delegated_authorization, DelegatedAuthorizationResult),
    "policy_lookup": (policy_lookup, PolicyLookupResult),
    "approval_status": (approval_status, ApprovalStatusResult),
}


def evaluate_capability(record, capability, parameters):
    if capability not in CAPABILITIES:
        raise DomainError("unknown_capability", "Unknown expense authorization capability.", 404)
    handler, _ = CAPABILITIES[capability]
    output = handler(record, parameters)
    return {"allowed": output.allowed, "summary": output.summary,
            "facts": output.model_dump(mode="json"),
            "proposed_patch": getattr(output, "proposed_patch", {})}


def evaluate(record, parameters):
    return evaluate_capability(record, "expense_draft", parameters)
