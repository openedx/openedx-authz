# TODO: Replace this proof of concept with Casbin-native relationship data.
# Model each resource-to-scope edge as a ``g3`` grouping policy, for example
# ``g3, lti-config^passport-123, course-v1^course-key, management_parent``.
# Resource authorization could then join ``g3(resource, scope, relationship)``
# with the existing scoped ``g`` role assignment instead of resolving parent
# scopes and parsing namespaced strings in Python. The owning adapter must keep
# those rows synchronized with its source-of-truth data, including creation,
# deletion, and context changes. Decide separately how resource-action to
# parent-action mappings should be represented, and preserve deny precedence,
# before removing this resolver and matcher path.
"""Resource-aware authorization helpers.

This module provides a small proof of concept for separating managed resources
from the authorization scopes that govern them. A resource resolver maps a
resource to one or more scopes for a named relationship, such as
``management_parent``. The existing scoped RBAC API then evaluates permissions
on those scopes.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Protocol

from attrs import define, field

from openedx_authz.api.data import ActionData
from openedx_authz.api.users import is_user_allowed

MANAGEMENT_PARENT = "management_parent"


@define(frozen=True)
class ResourceRef:
    """Reference to a domain resource managed outside openedx-authz."""

    resource_type: str
    resource_id: str


@define(frozen=True)
class ResourceScopeRelation:
    """Relationship between a resource and an authorization scope."""

    relationship: str
    scope_external_key: str


class ResourceRelationshipResolver(Protocol):
    """Resolve authorization-scope relationships for one resource type."""

    def get_scopes(
        self,
        resource: ResourceRef,
        relationship: str,
    ) -> Iterable[ResourceScopeRelation]:
        """Return the scopes related to ``resource`` for ``relationship``."""


@define
class ResourceRelationshipRegistry:
    """Registry of resource-type-specific relationship resolvers."""

    # TODO: Revisit action mappings when resource relationships move to g3.
    # A g3 edge expresses resource-to-scope membership, but not which parent
    # action authorizes a resource action. Keep that mapping separate or model
    # it explicitly rather than overloading g2's action implications.
    _resolvers: dict[str, ResourceRelationshipResolver] = field(factory=dict)
    _action_mappings: dict[tuple[str, str], set[str]] = field(factory=dict)

    def register(
        self,
        resource_type: str,
        resolver: ResourceRelationshipResolver,
    ) -> None:
        """Register a resolver for a resource type.

        A resource type has one authoritative resolver in this proof of concept.
        Re-registering it replaces the previous resolver so application startup
        configuration can be reloaded deterministically.
        """
        if not resource_type:
            raise ValueError("resource_type must not be empty")
        self._resolvers[resource_type] = resolver

    def get_scopes(
        self,
        resource: ResourceRef,
        relationship: str,
    ) -> tuple[ResourceScopeRelation, ...]:
        """Resolve relationships for ``resource``.

        Unknown resource types have no relationships and therefore cannot be
        authorized through this API.
        """
        resolver = self._resolvers.get(resource.resource_type)
        if resolver is None:
            return ()

        relations = tuple(resolver.get_scopes(resource, relationship))
        return tuple(
            relation
            for relation in relations
            if relation.relationship == relationship
        )

    def register_action_mapping(
        self,
        resource_type: str,
        resource_action: str,
        parent_action: str,
    ) -> None:
        """Allow ``parent_action`` to authorize ``resource_action``."""
        self._action_mappings.setdefault((resource_type, resource_action), set()).add(parent_action)

    def get_parent_actions(self, resource: ResourceRef, resource_action: str) -> tuple[str, ...]:
        """Return parent actions that can authorize an action on ``resource``."""
        configured_actions = self._action_mappings.get((resource.resource_type, resource_action))
        if configured_actions is None:
            return (resource_action,)
        return tuple(configured_actions)


resource_relationship_registry = ResourceRelationshipRegistry()


def register_resource_relationship_resolver(
    resource_type: str,
    resolver: ResourceRelationshipResolver,
) -> None:
    """Register a resolver on the default resource relationship registry."""
    resource_relationship_registry.register(resource_type, resolver)


def get_authorization_scopes(
    resource: ResourceRef,
    relationship: str = MANAGEMENT_PARENT,
    *,
    registry: ResourceRelationshipRegistry | None = None,
) -> tuple[str, ...]:
    """Return unique scope keys governing ``resource`` for ``relationship``."""
    active_registry = registry or resource_relationship_registry
    relations = active_registry.get_scopes(resource, relationship)
    return tuple(dict.fromkeys(relation.scope_external_key for relation in relations))


def is_resource_allowed(
    user_external_key: str,
    action_external_key: str,
    resource: ResourceRef,
    *,
    relationship: str = MANAGEMENT_PARENT,
    registry: ResourceRelationshipRegistry | None = None,
    scope_checker: Callable[[str, str, str], bool] | None = None,
) -> bool:
    """Check a permission on the scopes related to a resource.

    This proof of concept deliberately keeps the existing RBAC decision as the
    source of truth. The new behavior is only the resolution of a resource's
    authorization scopes and any configured parent-action mappings before
    calling ``is_user_allowed``.
    """
    checker = scope_checker or is_user_allowed
    active_registry = registry or resource_relationship_registry
    namespaced_action = ActionData(external_key=action_external_key).namespaced_key
    parent_actions = active_registry.get_parent_actions(resource, namespaced_action)
    return any(
        checker(
            user_external_key,
            ActionData(namespaced_key=parent_action).external_key,
            scope_external_key,
        )
        for parent_action in parent_actions
        for scope_external_key in get_authorization_scopes(
            resource,
            relationship,
            registry=active_registry,
        )
    )


__all__ = [
    "MANAGEMENT_PARENT",
    "ResourceRef",
    "ResourceRelationshipRegistry",
    "ResourceRelationshipResolver",
    "ResourceScopeRelation",
    "get_authorization_scopes",
    "is_resource_allowed",
    "register_resource_relationship_resolver",
    "resource_relationship_registry",
]
