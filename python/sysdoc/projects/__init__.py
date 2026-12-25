"""SysDoc Developer Environment Manager (`sysdoc.projects` standard-library Python layer)."""

from __future__ import annotations

from sysdoc.projects.errors import ProjectError, ProjectValidationError
from sysdoc.projects.profiles import (
    ALLOWED_C_STANDARDS,
    ALLOWED_CPP_STANDARDS,
    ALLOWED_PROFILE_KEYS,
    BUILTIN_PROFILES,
    ProjectProfile,
    list_builtin_profiles,
    load_profile_file,
    resolve_profile,
    validate_profile_for_stack,
    validate_profile_mapping,
)
from sysdoc.projects.scaffold import (
    ScaffoldFileRecord,
    ScaffoldResult,
    ToolStepRecord,
    load_template_text,
    render_template_text,
    scaffold_project,
)
from sysdoc.projects.toolchain import (
    SUPPORTED_STACKS,
    EnvCheckReport,
    StackReadiness,
    ToolProbeResult,
    check_environment,
)
from sysdoc.projects.validation import (
    ValidatedProjectNames,
    is_symlink_or_reparse_point,
    preflight_verify_planned_destinations,
    validate_project_name,
    validate_target_directory,
)

__all__ = [
    "ALLOWED_CPP_STANDARDS",
    "ALLOWED_C_STANDARDS",
    "ALLOWED_PROFILE_KEYS",
    "BUILTIN_PROFILES",
    "EnvCheckReport",
    "ProjectError",
    "ProjectProfile",
    "ProjectValidationError",
    "SUPPORTED_STACKS",
    "ScaffoldFileRecord",
    "ScaffoldResult",
    "StackReadiness",
    "ToolProbeResult",
    "ToolStepRecord",
    "ValidatedProjectNames",
    "check_environment",
    "is_symlink_or_reparse_point",
    "list_builtin_profiles",
    "load_profile_file",
    "load_template_text",
    "preflight_verify_planned_destinations",
    "render_template_text",
    "resolve_profile",
    "scaffold_project",
    "validate_profile_for_stack",
    "validate_profile_mapping",
    "validate_project_name",
    "validate_target_directory",
]
