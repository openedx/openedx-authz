"""Realistic reusable LTI authorization scenarios from the proposal."""

import os

import casbin

from openedx_authz import ROOT_DIRECTORY
from openedx_authz.api.data import (
    LTIConfigurationData,
    OrgLTIConfigurationGlobData,
    PlatformLTIConfigurationGlobData,
)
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

CONFIGURATIONS = {
    "MIT:A": ("course-v1:MIT+Physics+2026",),
    "MIT:B": ("organization:MIT",),
    "MIT:C": ("course-v1:MIT+Biology+2026",),
    "D": ("site:default",),
    "WGU:E": ("organization:WGU",),
    "WGU:F": ("course-v1:WGU+History+2026",),
}


class LTIConfigurationResolver:
    def get_scopes(self, resource, relationship):
        if relationship != MANAGEMENT_PARENT:
            return ()
        return tuple(
            ResourceScopeRelation(MANAGEMENT_PARENT, scope)
            for scope in CONFIGURATIONS.get(resource.resource_id, ())
        )


def make_lti_enforcer():
    registry = ResourceRelationshipRegistry()
    registry.register("lti-config", LTIConfigurationResolver())
    registry.register_action_mapping(
        "lti-config",
        "act^lti_config.manage_config",
        "act^courses.edit_course_content",
    )

    model_file = os.path.join(ROOT_DIRECTORY, "engine", "config", "model.conf")
    enforcer = casbin.Enforcer(model_file)
    enforcer.add_function("is_staff_or_superuser", is_admin_or_superuser_check)
    enforcer.add_function(
        "resource_parent_match",
        make_resource_parent_matcher(enforcer, registry=registry),
    )
    enforcer.add_named_domain_matching_func("g", casbin.util.key_match_func)

    enforcer.add_policy(
        "role^course_editor",
        "act^courses.edit_course_content",
        "course-v1^course-v1:*",
        "allow",
    )
    enforcer.add_policy(
        "role^lti_manager",
        "act^lti_config.manage_config",
        "lti-config^lti-config:*",
        "allow",
    )
    enforcer.add_named_grouping_policy(
        "g",
        "user^john",
        "role^course_editor",
        "course-v1^course-v1:MIT+Physics+2026",
    )
    enforcer.add_named_grouping_policy(
        "g",
        "user^mina",
        "role^course_editor",
        "course-v1^course-v1:WGU+History+2026",
    )
    enforcer.add_named_grouping_policy(
        "g",
        "user^sara",
        "role^lti_manager",
        "lti-config^lti-config:MIT:*",
    )
    enforcer.add_named_grouping_policy(
        "g",
        "user^sara",
        "role^lti_manager",
        "lti-config^lti-config:WGU:*",
    )
    enforcer.add_named_grouping_policy(
        "g",
        "user^alex",
        "role^lti_manager",
        "lti-config^lti-config:*",
    )
    return enforcer


def manage(enforcer, user, resource_key):
    return enforcer.enforce(
        f"user^{user}",
        "act^lti_config.manage_config",
        f"lti-config^lti-config:{resource_key}",
    )


def test_lti_manager_scenarios_match_the_proposal():
    enforcer = make_lti_enforcer()

    assert manage(enforcer, "john", "MIT:A")
    assert not manage(enforcer, "john", "MIT:B")
    assert not manage(enforcer, "john", "D")

    assert manage(enforcer, "sara", "MIT:A")
    assert manage(enforcer, "sara", "MIT:B")
    assert manage(enforcer, "sara", "MIT:C")
    assert not manage(enforcer, "sara", "D")
    assert manage(enforcer, "sara", "WGU:E")

    assert manage(enforcer, "alex", "MIT:A")
    assert manage(enforcer, "alex", "MIT:B")
    assert manage(enforcer, "alex", "D")


def test_course_author_can_manage_a_course_configuration_in_their_course():
    enforcer = make_lti_enforcer()

    assert enforcer.enforce(
        "user^mina",
        "act^lti_config.manage_config",
        "lti-config^lti-config:WGU:F",
    )


def test_lti_scope_keys_support_resource_org_and_site_assignments():
    assert LTIConfigurationData(external_key="lti-config:MIT:A").namespaced_key == (
        "lti-config^lti-config:MIT:A"
    )
    assert OrgLTIConfigurationGlobData(external_key="lti-config:MIT:*").namespaced_key == (
        "lti-config^lti-config:MIT:*"
    )
    assert PlatformLTIConfigurationGlobData(external_key="lti-config:*").namespaced_key == (
        "lti-config^lti-config:*"
    )
    assert LTIConfigurationData(external_key="lti-config:D").org is None
