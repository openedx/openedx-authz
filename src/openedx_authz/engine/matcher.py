"""Custom condition checkers used by the Casbin matcher."""

from __future__ import annotations

from collections.abc import Callable

from casbin.util import key_match_func
from opaque_keys import InvalidKeyError

from openedx_authz.api.data import (
    ContentLibraryData,
    CourseOverviewData,
    OrgContentLibraryGlobData,
    OrgCourseOverviewGlobData,
    PlatformContentLibraryGlobData,
    PlatformCourseOverviewGlobData,
    ScopeData,
    UserData,
)
from openedx_authz.utils import is_user_staff_or_superuser

SCOPES_WITH_ADMIN_OR_SUPERUSER_CHECK = {
    (ContentLibraryData.NAMESPACE, ContentLibraryData),
    (CourseOverviewData.NAMESPACE, CourseOverviewData),
    (OrgContentLibraryGlobData.NAMESPACE, OrgContentLibraryGlobData),
    (OrgCourseOverviewGlobData.NAMESPACE, OrgCourseOverviewGlobData),
    (PlatformContentLibraryGlobData.NAMESPACE, PlatformContentLibraryGlobData),
    (PlatformCourseOverviewGlobData.NAMESPACE, PlatformCourseOverviewGlobData),
}

def is_admin_or_superuser_check(request_user: str, request_action: str, request_scope: str) -> bool:  # pylint: disable=unused-argument
    """
    Evaluates custom, non-role-based conditions for authorization checks.

    Checks attribute-based conditions that don't rely on role assignments.
    Currently handles ContentLibraryData and CourseOverviewData scopes by granting access to staff
    and superusers.

    Args:
        request_user (str): Namespaced user key (format: "user::<username>")
        request_action (str): Namespaced action key (format: "action::<action_name>")
        request_scope (str): Namespaced scope key (format: "scope_type::<scope_id>")

    Returns:
        bool: True if the condition is satisfied (user is staff/superuser for
              ContentLibraryData and CourseOverviewData scopes), False otherwise (including when user
              doesn't exist or scope type is not supported)
    """

    try:
        scope = ScopeData(namespaced_key=request_scope)
        username = UserData(namespaced_key=request_user).external_key
    except (InvalidKeyError, ValueError):
        return False

    # TODO: This special case for superuser and staff users is currently only for
    # content libraries and course overviews. See: https://github.com/openedx/openedx-authz/issues/87
    if (scope.NAMESPACE, type(scope)) not in SCOPES_WITH_ADMIN_OR_SUPERUSER_CHECK:
        return False

    return is_user_staff_or_superuser(username)


def make_resource_parent_matcher(
    enforcer,
    *,
    registry=None,
    relationship: str = "management_parent",
) -> Callable[[str, str, str, str, str, str], bool]:
    """Create an optional matcher for resource-to-scope relationships.

    The matcher is deliberately opt-in: resources without a configured
    relationship resolver never match this branch. Normal Casbin action,
    scope-pattern, and deny-effect evaluation remains responsible for the
    rest of the decision.
    """
    from openedx_authz.api.data import ScopeData
    from openedx_authz.api.resources import (
        ResourceRef,
        get_authorization_scopes,
        resource_relationship_registry,
    )

    active_registry = registry or resource_relationship_registry

    def resource_parent_match(
        request_user: str,
        policy_role: str,
        request_action: str,
        request_resource: str,
        policy_action: str,
        policy_scope: str,
    ) -> bool:
        if "^" not in request_resource:
            return False

        resource_type, resource_key = request_resource.split("^", 1)
        if not resource_type or not resource_key:
            return False

        # TODO: Replace manual Casbin key parsing with shared namespace/key helpers.
        resource_prefix = f"{resource_type}:"
        # A parent scope can share the resource type namespace (for example,
        # ``lti-config:Org:*``). It is already the scope being checked, not a
        # resource request that should be resolved again.
        if resource_key.startswith(resource_prefix) and resource_key.endswith(":*"):
            return False
        resource_id = (
            resource_key[len(resource_prefix) :]
            if resource_key.startswith(resource_prefix)
            else resource_key
        )
        resource = ResourceRef(resource_type, resource_id)
        if policy_action not in active_registry.get_parent_actions(resource, request_action):
            return False

        for parent_external_key in get_authorization_scopes(
            resource,
            relationship,
            registry=active_registry,
        ):
            parent_scope = (
                "*"
                if parent_external_key == "*"
                else _namespaced_scope(parent_external_key, ScopeData)
            )
            if parent_scope is None or not key_match_func(parent_scope, policy_scope):
                continue
            if enforcer.get_role_manager().has_link(request_user, policy_role, parent_scope):
                return True

        return False

    return resource_parent_match


def _namespaced_scope(scope_external_key: str, scope_data_class) -> str | None:
    """Convert a resolver's external scope key to Casbin's namespaced key."""
    try:
        return scope_data_class(external_key=scope_external_key).namespaced_key
    except (InvalidKeyError, ValueError):
        return None


__all__ = [
    "is_admin_or_superuser_check",
    "make_resource_parent_matcher",
]
