"""Attribute-based authorization primitives.

This module provides a small experiment for evaluating authorization requests
that include subject, resource, and request-context attributes. It deliberately
keeps policy ownership with the registering application.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol

from attrs import define, field


@define(frozen=True)
class AttributeAuthorizationRequest:
    """The attributes supplied to an attribute-based policy."""

    subject: Mapping[str, Any]
    action: str
    resource: Mapping[str, Any]
    context: Mapping[str, Any] = field(factory=dict)


class AttributePolicy(Protocol):
    """Evaluate one attribute-based authorization request."""

    def __call__(self, request: AttributeAuthorizationRequest) -> bool:
        """Return whether the policy allows the request."""


@define
class AttributePolicyRegistry:
    """Registry for opt-in attribute policies.

    A policy is selected by resource type and action. Unknown combinations
    deny by default. Policy exceptions are allowed to propagate so callers do
    not receive a success-shaped fallback for a broken policy.
    """

    _policies: dict[tuple[str, str], AttributePolicy] = field(factory=dict)

    def register(
        self,
        resource_type: str,
        action: str,
        policy: AttributePolicy,
    ) -> None:
        """Register or replace the policy for a resource type and action."""
        if not resource_type:
            raise ValueError("resource_type must not be empty")
        if not action:
            raise ValueError("action must not be empty")
        self._policies[(resource_type, action)] = policy

    def evaluate(self, request: AttributeAuthorizationRequest) -> bool:
        """Evaluate a request, denying when no policy is registered."""
        resource_type = request.resource.get("type")
        policy = self._policies.get((resource_type, request.action))
        if policy is None:
            return False
        return bool(policy(request))


attribute_policy_registry = AttributePolicyRegistry()


def register_attribute_policy(
    resource_type: str,
    action: str,
    policy: AttributePolicy,
) -> None:
    """Register a policy on the default attribute policy registry."""
    attribute_policy_registry.register(resource_type, action, policy)


def is_attribute_allowed(
    subject: Mapping[str, Any],
    action: str,
    resource: Mapping[str, Any],
    *,
    context: Mapping[str, Any] | None = None,
    registry: AttributePolicyRegistry | None = None,
) -> bool:
    """Evaluate an attribute-based authorization request."""
    request = AttributeAuthorizationRequest(
        subject=subject,
        action=action,
        resource=resource,
        context=context or {},
    )
    active_registry = registry or attribute_policy_registry
    return active_registry.evaluate(request)


__all__ = [
    "AttributeAuthorizationRequest",
    "AttributePolicy",
    "AttributePolicyRegistry",
    "attribute_policy_registry",
    "is_attribute_allowed",
    "register_attribute_policy",
]
