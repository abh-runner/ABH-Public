"""Pure work-state transition rules; persistence and authorization are external."""

from dataclasses import replace
from datetime import datetime

from .models import WorkItem, WorkState, WorkTransition


class InvalidTransition(ValueError):
    """Raised when a requested work-state transition is not permitted."""


_ALLOWED: dict[WorkState, frozenset[WorkState]] = {
    WorkState.DRAFT: frozenset({WorkState.READY, WorkState.CANCELLED}),
    WorkState.READY: frozenset({WorkState.PLANNED, WorkState.BLOCKED, WorkState.CANCELLED, WorkState.EXPIRED}),
    WorkState.PLANNED: frozenset({WorkState.IN_PROGRESS, WorkState.BLOCKED, WorkState.CANCELLED, WorkState.EXPIRED}),
    WorkState.IN_PROGRESS: frozenset({WorkState.TESTING, WorkState.BLOCKED, WorkState.FAILED, WorkState.CANCELLED}),
    WorkState.TESTING: frozenset({WorkState.IN_PROGRESS, WorkState.REVIEW, WorkState.BLOCKED, WorkState.FAILED}),
    WorkState.REVIEW: frozenset({WorkState.IN_PROGRESS, WorkState.READY_TO_SUBMIT, WorkState.BLOCKED, WorkState.CANCELLED}),
    WorkState.READY_TO_SUBMIT: frozenset({WorkState.SUBMITTED, WorkState.BLOCKED, WorkState.CANCELLED}),
    WorkState.SUBMITTED: frozenset({WorkState.ACCEPTED, WorkState.REJECTED, WorkState.DISPUTED, WorkState.INDETERMINATE}),
    WorkState.ACCEPTED: frozenset({WorkState.CLOSED, WorkState.DISPUTED}),
    WorkState.REJECTED: frozenset({WorkState.IN_PROGRESS, WorkState.CLOSED, WorkState.DISPUTED}),
    WorkState.DISPUTED: frozenset({WorkState.ACCEPTED, WorkState.REJECTED, WorkState.CLOSED}),
    WorkState.BLOCKED: frozenset({
        WorkState.READY, WorkState.PLANNED, WorkState.IN_PROGRESS, WorkState.TESTING,
        WorkState.REVIEW, WorkState.READY_TO_SUBMIT, WorkState.CANCELLED, WorkState.EXPIRED,
    }),
    WorkState.FAILED: frozenset({WorkState.IN_PROGRESS, WorkState.CANCELLED}),
    WorkState.EXPIRED: frozenset({WorkState.CLOSED}),
    WorkState.INDETERMINATE: frozenset({
        WorkState.SUBMITTED, WorkState.ACCEPTED, WorkState.REJECTED, WorkState.DISPUTED, WorkState.BLOCKED,
    }),
    WorkState.CANCELLED: frozenset(),
    WorkState.CLOSED: frozenset(),
}


def transition_work_item(
    item: WorkItem,
    target: WorkState,
    *,
    actor: str,
    reason: str,
    occurred_at: datetime,
    reconciled: bool = False,
    evidence_refs: tuple[str, ...] = (),
) -> tuple[WorkItem, WorkTransition]:
    """Validate and apply one in-memory transition, returning its audit record.

    Callers must persist the updated item and transition atomically. This
    function does not authorize the actor or perform external side effects.
    """
    if not isinstance(target, WorkState):
        raise InvalidTransition("target must be a WorkState")
    if target not in _ALLOWED[item.state]:
        raise InvalidTransition(f"transition {item.state.value} -> {target.value} is not allowed")
    if item.state == WorkState.INDETERMINATE and not reconciled:
        raise InvalidTransition("INDETERMINATE must be reconciled before leaving that state")
    if item.state != WorkState.INDETERMINATE and reconciled:
        raise InvalidTransition("reconciled may only be set when leaving INDETERMINATE")
    if target == WorkState.READY and not item.acceptance_criteria:
        raise InvalidTransition("READY requires at least one acceptance criterion")
    if target == WorkState.READY and item.budget_limit is None:
        raise InvalidTransition("READY requires an explicit budget limit, including zero")
    if target in {WorkState.SUBMITTED, WorkState.ACCEPTED, WorkState.REJECTED, WorkState.DISPUTED} and not evidence_refs:
        raise InvalidTransition(f"{target.value} requires at least one evidence reference")

    transition = WorkTransition(
        task_id=item.task_id,
        from_state=item.state,
        to_state=target,
        actor=actor,
        reason=reason,
        occurred_at=occurred_at,
        reconciled=reconciled,
        evidence_refs=evidence_refs,
    )
    if transition.occurred_at < item.updated_at:
        raise InvalidTransition("transition time cannot be earlier than the item's updated_at")
    updated = replace(item, state=target, updated_at=transition.occurred_at)
    return updated, transition
