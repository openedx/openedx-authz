"""Real-stack integration tests for resource-aware LTI authorization."""

from __future__ import annotations

import uuid

import pytest
from django.contrib.auth import get_user_model
from django.test import TestCase

from openedx_authz.api.resources import (
    MANAGEMENT_PARENT,
    ResourceRef,
    ResourceScopeRelation,
    resource_relationship_registry,
)
from openedx_authz.api.users import (
    assign_role_to_user_in_scope,
    is_user_allowed,
    unassign_role_from_user,
)
from openedx_authz.engine.enforcer import AuthzEnforcer
from openedx_authz.tests.test_utils import seed_static_authorization_policies

User = get_user_model()

LTI_MANAGE = "lti_config.manage_config"
COURSE_EDITOR = "course_editor"
LTI_MANAGER = "lti_manager"


class IntegrationLTIResourceResolver:
    """Resolve the test-owned LTI resources to authorization parents."""

    def __init__(self, parents, availability_only=(), domain_resolver=None):
        self.parents = parents
        self.availability_only = set(availability_only)
        self.domain_resolver = domain_resolver

    def get_scopes(self, resource: ResourceRef, relationship: str):
        if relationship == MANAGEMENT_PARENT:
            synthetic_parents = self.parents.get(resource.resource_id)
            if synthetic_parents is not None:
                return tuple(ResourceScopeRelation(MANAGEMENT_PARENT, scope) for scope in synthetic_parents)
            if self.domain_resolver is None:
                return ()
            return self.domain_resolver.get_scopes(resource, relationship)
        if resource.resource_id in self.availability_only:
            return (ResourceScopeRelation("available_in", "course-v1:Unavailable+Course+2026"),)
        return ()


@pytest.mark.integration
class TestLTIResourceAuthorization(TestCase):
    """Exercise LTI resource authorization through the real database-backed enforcer."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.enforcer = AuthzEnforcer.get_enforcer()
        cls.enforcer.load_policy()
        seed_static_authorization_policies(cls.enforcer)

        cls.org = f"AuthzIntegration{uuid.uuid4().hex[:8]}"
        cls.course = f"course-v1:{cls.org}+Physics+2026"
        cls.other_course = f"course-v1:OtherOrg+Physics+2026"
        try:
            from lti_consumer.models import ReusableLtiConfiguration
        except ImportError:
            cls.reusable_lti_model = None
        else:
            cls.reusable_lti_model = ReusableLtiConfiguration
            from lti_consumer.authz import ReusableLtiConfigurationResolver

            cls.reusable_lti_resolver = ReusableLtiConfigurationResolver()
        cls.parents = {
            "course-config": (cls.course,),
            "other-course-config": (cls.other_course,),
            "org-config": (f"lti-config:{cls.org}:*",),
            "other-org-config": ("lti-config:OtherOrg:*",),
            "site-config": ("lti-config:*",),
        }
        resource_relationship_registry.register(
            "lti-config",
            IntegrationLTIResourceResolver(
                cls.parents,
                availability_only=("available-only-config",),
                domain_resolver=getattr(cls, "reusable_lti_resolver", None),
            ),
        )
        resource_relationship_registry.register_action_mapping(
            "lti-config",
            "act^lti_config.manage_config",
            "act^courses.edit_course_content",
        )
        resource_relationship_registry.register_action_mapping(
            "lti-config",
            "act^lti_config.manage_config",
            "act^lti_config.manage_config",
        )

    def setUp(self):
        self.created_users = []
        self.assignments = []

    def tearDown(self):
        for username, role, scope in self.assignments:
            unassign_role_from_user(username, role, scope)
        for user in self.created_users:
            user.delete()

    def _create_user(self, label):
        username = f"lti_{label}_{uuid.uuid4().hex[:8]}"
        user = User.objects.create_user(username=username, email=f"{username}@example.com")
        self.created_users.append(user)
        return user.username

    def _assign(self, username, role, scope):
        self.assertTrue(assign_role_to_user_in_scope(username, role, scope))
        self.assignments.append((username, role, scope))

    @staticmethod
    def _resource(config_id):
        return f"lti-config:{config_id}"

    def _can_manage(self, username, config_id):
        return is_user_allowed(username, LTI_MANAGE, self._resource(config_id))

    def test_course_editor_can_manage_only_a_course_contained_configuration(self):
        username = self._create_user("course_editor")
        self._assign(username, COURSE_EDITOR, self.course)

        self.assertTrue(self._can_manage(username, "course-config"))
        self.assertFalse(self._can_manage(username, "other-course-config"))
        self.assertFalse(self._can_manage(username, "org-config"))
        self.assertFalse(self._can_manage(username, "site-config"))

    def test_organization_lti_manager_can_manage_org_resources_not_site_resources(self):
        username = self._create_user("org_manager")
        org_scope = f"lti-config:{self.org}:*"
        self._assign(username, LTI_MANAGER, org_scope)

        self.assertTrue(self._can_manage(username, "course-config"))
        self.assertTrue(self._can_manage(username, "org-config"))
        self.assertFalse(self._can_manage(username, "other-org-config"))
        self.assertFalse(self._can_manage(username, "site-config"))

    def test_platform_lti_manager_can_manage_all_resolved_resources(self):
        username = self._create_user("platform_manager")
        self._assign(username, LTI_MANAGER, "lti-config:*")

        self.assertTrue(self._can_manage(username, "course-config"))
        self.assertTrue(self._can_manage(username, "other-course-config"))
        self.assertTrue(self._can_manage(username, "org-config"))
        self.assertTrue(self._can_manage(username, "site-config"))

    def test_availability_relationship_does_not_authorize_management(self):
        username = self._create_user("availability_only")
        self._assign(username, LTI_MANAGER, "course-v1:Unavailable+Course+2026")

        self.assertFalse(self._can_manage(username, "available-only-config"))

    def test_unassigning_the_role_revokes_live_resource_access(self):
        username = self._create_user("revocation")
        org_scope = f"lti-config:{self.org}:*"
        self._assign(username, LTI_MANAGER, org_scope)

        self.assertTrue(self._can_manage(username, "org-config"))

        self.assertTrue(unassign_role_from_user(username, LTI_MANAGER, org_scope))
        self.assignments.remove((username, LTI_MANAGER, org_scope))

        self.assertFalse(self._can_manage(username, "org-config"))

    def test_reusable_lti_configuration_contexts_drive_real_resource_authorization(self):
        if self.reusable_lti_model is None:
            self.skipTest("The Tutor environment does not provide ReusableLtiConfiguration.")

        from lti_consumer.models import LtiConfiguration

        course_config = self.reusable_lti_model.objects.create(
            name="Course configuration",
            version="lti_1p1",
            context_type="course",
            context_key=self.course,
        )
        organization_config = self.reusable_lti_model.objects.create(
            name="Organization configuration",
            version="lti_1p1",
            context_type="organization",
            context_key=self.org,
        )
        site_config = self.reusable_lti_model.objects.create(
            name="Site configuration",
            version="lti_1p1",
            context_type="site",
            context_key="",
        )
        placement = LtiConfiguration.objects.create(
            version="lti_1p1",
            config_store=LtiConfiguration.CONFIG_ON_DB,
            reusable_configuration=course_config,
        )

        self.assertEqual(placement.reusable_configuration_id, course_config.pk)

        course_editor = self._create_user("real_course_editor")
        organization_manager = self._create_user("real_org_manager")
        platform_manager = self._create_user("real_platform_manager")
        self._assign(course_editor, COURSE_EDITOR, self.course)
        self._assign(organization_manager, LTI_MANAGER, f"lti-config:{self.org}:*")
        self._assign(platform_manager, LTI_MANAGER, "lti-config:*")

        course_resource = str(course_config.passport_id)
        organization_resource = str(organization_config.passport_id)
        site_resource = str(site_config.passport_id)

        self.assertTrue(self._can_manage(course_editor, course_resource))
        self.assertFalse(self._can_manage(course_editor, organization_resource))
        self.assertFalse(self._can_manage(course_editor, site_resource))

        self.assertTrue(self._can_manage(organization_manager, course_resource))
        self.assertTrue(self._can_manage(organization_manager, organization_resource))
        self.assertFalse(self._can_manage(organization_manager, site_resource))

        self.assertTrue(self._can_manage(platform_manager, course_resource))
        self.assertTrue(self._can_manage(platform_manager, organization_resource))
        self.assertTrue(self._can_manage(platform_manager, site_resource))
