"""LTI configuration permission and role constants."""

from openedx_authz.data import ActionData, PermissionData, RoleData

LTI_CONFIG_NAMESPACE = "lti_config"
LTI_CONFIG_SCOPE_NAMESPACE = "lti-config"

LTI_CONFIG_CREATE_CONFIG = PermissionData(
    action=ActionData(external_key=f"{LTI_CONFIG_NAMESPACE}.create_config"),
    effect="allow",
)

LTI_CONFIG_MANAGE_CONFIG = PermissionData(
    action=ActionData(external_key=f"{LTI_CONFIG_NAMESPACE}.manage_config"),
    effect="allow",
)

LTI_MANAGER = RoleData(external_key="lti_manager")

__all__ = [
    "LTI_CONFIG_CREATE_CONFIG",
    "LTI_CONFIG_MANAGE_CONFIG",
    "LTI_CONFIG_NAMESPACE",
    "LTI_CONFIG_SCOPE_NAMESPACE",
    "LTI_MANAGER",
]
