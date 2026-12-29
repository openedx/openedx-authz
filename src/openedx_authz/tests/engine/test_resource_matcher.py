"""Tests for the optional resource-to-scope Casbin matcher."""

import os

import casbin

from openedx_authz import ROOT_DIRECTORY
from openedx_authz.api.resources import (
    MANAGEMENT_PARENT,
    ResourceRef,
    ResourceRelationshipRegistry,
    ResourceScopeRelation,
)
from openedx_authz.engine.matcher import (
    is_admin_or_superuser_check,
    make_resource_parent_matcher,
)


class StaticResolver:
    def get_scopes(self, resource, relationship):
        if resource.resource_id == "config-a" and relationship == MANAGEMENT_PARENT:
            return (
                ResourceScopeRelation(
                    MANAGEMENT_PARENT,
                    "course-v1:MIT+Physics+2026",
                ),
            )
        return ()


class RejectParentScopeResolver:
    def get_scopes(self, resource, relationship):
        if resource.resource_id.startswith("lti-config:"):
            raise AssertionError("a parent scope must not be resolved as a resource")
        return ()


def make_enforcer(registry=None):
    model_file = os.path.join(ROOT_DIRECTORY, "engine", "config", "model.conf")
    enforcer = casbin.Enforcer(model_file)
    enforcer.add_function("is_staff_or_superuser", is_admin_or_superuser_check)
    enforcer.add_function(
        "resource_parent_match",
        make_resource_parent_matcher(enforcer, registry=registry),
    )
    enforcer.add_named_domain_matching_func("g", casbin.util.key_match_func)
    return enforcer


def test_resource_matcher_is_noop_without_a_configured_relationship():
    enforcer = make_enforcer()
    enforcer.add_policy(
        "role^course_editor",
        "act^courses.edit_course_content",
        "course-v1^course-v1:*",
        "allow",
    )
    enforcer.add_named_grouping_policy(
        "g",
        "user^alice",
        "role^course_editor",
        "course-v1^course-v1:MIT+Physics+2026",
    )

    assert not enforcer.enforce(
        "user^alice",
        "act^lti_config_manage",
        "lti-config^config-a",
    )


def test_resource_matcher_uses_configured_management_parent():
    registry = ResourceRelationshipRegistry()
    registry.register("lti-config", StaticResolver())
    registry.register_action_mapping(
        "lti-config",
        "act^lti_config.manage_config",
        "act^courses.edit_course_content",
    )
    enforcer = make_enforcer(registry)
    enforcer.add_policy(
        "role^course_editor",
        "act^courses.edit_course_content",
        "course-v1^course-v1:*",
        "allow",
    )
    enforcer.add_named_grouping_policy(
        "g",
        "user^alice",
        "role^course_editor",
        "course-v1^course-v1:MIT+Physics+2026",
    )

    assert enforcer.enforce(
        "user^alice",
        "act^lti_config.manage_config",
        "lti-config^config-a",
    )


def test_resource_matcher_does_not_resolve_a_same_namespace_parent_scope():
    registry = ResourceRelationshipRegistry()
    registry.register("lti-config", RejectParentScopeResolver())
    enforcer = make_enforcer(registry)
    enforcer.add_policy(
        "role^lti_manager",
        "act^lti_config.manage_config",
        "lti-config^lti-config:*",
        "allow",
    )
    enforcer.add_named_grouping_policy(
        "g",
        "user^alice",
        "role^lti_manager",
        "lti-config^lti-config:MIT:*",
    )

    assert enforcer.enforce(
        "user^alice",
        "act^lti_config.manage_config",
        "lti-config^lti-config:MIT:*",
    )


def test_resource_matcher_does_not_bypass_a_deny_policy():
    registry = ResourceRelationshipRegistry()
    registry.register("lti-config", StaticResolver())
    registry.register_action_mapping(
        "lti-config",
        "act^lti_config.manage_config",
        "act^courses.edit_course_content",
    )
    enforcer = make_enforcer(registry)
    enforcer.add_policy(
        "role^course_editor",
        "act^courses.edit_course_content",
        "course-v1^course-v1:*",
        "allow",
    )
    enforcer.add_policy(
        "role^course_editor",
        "act^courses.edit_course_content",
        "course-v1^course-v1:MIT+Physics+2026",
        "deny",
    )
    enforcer.add_named_grouping_policy(
        "g",
        "user^alice",
        "role^course_editor",
        "course-v1^course-v1:MIT+Physics+2026",
    )

    assert not enforcer.enforce(
        "user^alice",
        "act^lti_config.manage_config",
        "lti-config^config-a",
    )
