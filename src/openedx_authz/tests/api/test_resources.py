"""Tests for resource-to-scope authorization relationships."""

from attrs import define

from openedx_authz.api.resources import (
    MANAGEMENT_PARENT,
    ResourceRef,
    ResourceRelationshipRegistry,
    ResourceScopeRelation,
    get_authorization_scopes,
    is_resource_allowed,
)


@define
class StaticResolver:
    relations_by_resource: dict[str, tuple[ResourceScopeRelation, ...]]

    def get_scopes(self, resource, relationship):
        return tuple(
            relation
            for relation in self.relations_by_resource.get(resource.resource_id, ())
            if relation.relationship == relationship
        )


def make_registry():
    registry = ResourceRelationshipRegistry()
    registry.register(
        "lti_config",
        StaticResolver(
            {
                "A": (
                    ResourceScopeRelation(
                        MANAGEMENT_PARENT,
                        "course-v1:MIT+Physics+2026",
                    ),
                ),
                "B": (
                    ResourceScopeRelation(
                        MANAGEMENT_PARENT,
                        "organization:MIT",
                    ),
                    ResourceScopeRelation(
                        "available_in",
                        "course-v1:MIT+Physics+2026",
                    ),
                ),
                "D": (
                    ResourceScopeRelation(
                        MANAGEMENT_PARENT,
                        "site:default",
                    ),
                ),
            }
        ),
    )
    registry.register(
        "asset",
        StaticResolver(
            {
                "intro-video": (
                    ResourceScopeRelation(
                        MANAGEMENT_PARENT,
                        "course-v1:MIT+Physics+2026",
                    ),
                ),
            }
        ),
    )
    return registry


def test_get_authorization_scopes_returns_only_requested_relationship():
    registry = make_registry()

    scopes = get_authorization_scopes(
        ResourceRef("lti_config", "B"),
        relationship="available_in",
        registry=registry,
    )

    assert scopes == ("course-v1:MIT+Physics+2026",)


def test_course_contained_resource_uses_its_management_parent():
    registry = make_registry()
    checked_scopes = []

    allowed = is_resource_allowed(
        "john",
        "lti_config.manage_config",
        ResourceRef("lti_config", "A"),
        registry=registry,
        scope_checker=lambda user, action, scope: checked_scopes.append(scope) or scope
        == "course-v1:MIT+Physics+2026",
    )

    assert allowed is True
    assert checked_scopes == ["course-v1:MIT+Physics+2026"]


def test_available_resource_does_not_use_availability_as_management_parent():
    registry = make_registry()
    checked_scopes = []

    allowed = is_resource_allowed(
        "john",
        "lti_config.manage_config",
        ResourceRef("lti_config", "B"),
        registry=registry,
        scope_checker=lambda user, action, scope: checked_scopes.append(scope) or scope
        == "course-v1:MIT+Physics+2026",
    )

    assert allowed is False
    assert checked_scopes == ["organization:MIT"]


def test_resource_types_can_share_the_same_containment_behavior():
    registry = make_registry()
    checked_scopes = []

    allowed = is_resource_allowed(
        "john",
        "assets.edit_asset",
        ResourceRef("asset", "intro-video"),
        registry=registry,
        scope_checker=lambda user, action, scope: checked_scopes.append((action, scope)) or True,
    )

    assert allowed is True
    assert checked_scopes == [
        ("assets.edit_asset", "course-v1:MIT+Physics+2026"),
    ]


def test_resource_action_can_be_authorized_by_a_mapped_parent_action():
    registry = make_registry()
    registry.register_action_mapping(
        "lti_config",
        "act^lti_config.manage_config",
        "act^courses.edit_course_content",
    )
    checked_actions = []

    allowed = is_resource_allowed(
        "john",
        "lti_config.manage_config",
        ResourceRef("lti_config", "A"),
        registry=registry,
        scope_checker=lambda user, action, scope: checked_actions.append(action) or action
        == "courses.edit_course_content",
    )

    assert allowed is True
    assert checked_actions == ["courses.edit_course_content"]


def test_unknown_resource_type_is_denied():
    checked = False

    def scope_checker(user, action, scope):
        nonlocal checked
        checked = True
        return True

    allowed = is_resource_allowed(
        "john",
        "lti_config.manage_config",
        ResourceRef("unknown", "A"),
        scope_checker=scope_checker,
    )

    assert allowed is False
    assert checked is False


def test_missing_management_parent_is_denied():
    registry = ResourceRelationshipRegistry()
    registry.register("lti_config", StaticResolver({"orphan": ()}))

    allowed = is_resource_allowed(
        "john",
        "lti_config.manage_config",
        ResourceRef("lti_config", "orphan"),
        registry=registry,
        scope_checker=lambda user, action, scope: True,
    )

    assert allowed is False
