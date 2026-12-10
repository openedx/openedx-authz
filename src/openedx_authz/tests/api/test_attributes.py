"""Tests for the attribute-based authorization experiment."""

from unittest import TestCase

from openedx_authz.api.attributes import (
    AttributeAuthorizationRequest,
    AttributePolicyRegistry,
    is_attribute_allowed,
)


class AttributePolicyRegistryTests(TestCase):
    """The registry evaluates opt-in policies and denies unknown requests."""

    def test_unknown_resource_type_denies_by_default(self):
        registry = AttributePolicyRegistry()

        self.assertFalse(
            is_attribute_allowed(
                {"username": "alice"},
                "lti_config.manage_config",
                {"type": "lti-config"},
                registry=registry,
            ),
        )

    def test_registered_policy_receives_all_request_attributes(self):
        requests = []
        registry = AttributePolicyRegistry()
        registry.register(
            "lti-config",
            "lti_config.manage_config",
            lambda request: requests.append(request) or True,
        )

        self.assertTrue(
            is_attribute_allowed(
                {"username": "alice"},
                "lti_config.manage_config",
                {"type": "lti-config", "context_type": "course"},
                context={"operation": "update"},
                registry=registry,
            ),
        )

        self.assertEqual(
            requests,
            [
                AttributeAuthorizationRequest(
                    subject={"username": "alice"},
                    action="lti_config.manage_config",
                    resource={"type": "lti-config", "context_type": "course"},
                    context={"operation": "update"},
                ),
            ],
        )

    def test_policy_result_is_normalized_to_bool(self):
        registry = AttributePolicyRegistry()
        registry.register("asset", "edit", lambda _request: 1)

        self.assertTrue(
            is_attribute_allowed(
                {"username": "alice"},
                "edit",
                {"type": "asset"},
                registry=registry,
            ),
        )

    def test_registration_replaces_policy_for_same_resource_and_action(self):
        registry = AttributePolicyRegistry()
        registry.register("asset", "edit", lambda _request: False)
        registry.register("asset", "edit", lambda _request: True)

        self.assertTrue(
            is_attribute_allowed(
                {"username": "alice"},
                "edit",
                {"type": "asset"},
                registry=registry,
            ),
        )

    def test_invalid_registration_is_rejected(self):
        registry = AttributePolicyRegistry()

        with self.assertRaises(ValueError):
            registry.register("", "edit", lambda _request: True)

        with self.assertRaises(ValueError):
            registry.register("asset", "", lambda _request: True)
