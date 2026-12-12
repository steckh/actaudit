"""The detection rules, in report order."""

from __future__ import annotations

from .artifact_poisoning import ArtifactPoisoning
from .base import Options, Rule, RuleInfo
from .bot_check import SpoofableBotCheck
from .cache_poisoning import CachePoisoning
from .credential_persistence import CredentialPersistence
from .dependencies import MutableDependencyChain, PinCommentMismatch
from .env_injection import EnvInjection
from .hardcoded_secrets import HardcodedSecret
from .permissions import ExcessivePermissions
from .remote_script import RemoteScriptExecution
from .secrets_exposure import SecretsExposure
from .self_hosted import SelfHostedRunner
from .template_injection import TemplateInjection
from .unpinned_uses import UnpinnedUses
from .untrusted_checkout import UntrustedCheckout

RULES: tuple[Rule, ...] = (
    TemplateInjection(),
    UntrustedCheckout(),
    ArtifactPoisoning(),
    EnvInjection(),
    UnpinnedUses(),
    ExcessivePermissions(),
    SecretsExposure(),
    SelfHostedRunner(),
    CredentialPersistence(),
    HardcodedSecret(),
    SpoofableBotCheck(),
    MutableDependencyChain(),
    PinCommentMismatch(),
    CachePoisoning(),
    RemoteScriptExecution(),
)


def find_rule(key: str) -> Rule | None:
    """Look a rule up by id (`AA001`) or name (`template-injection`), case-insensitively."""
    wanted = key.strip().lower()
    for rule in RULES:
        if wanted in (rule.info.id.lower(), rule.info.name):
            return rule
    return None


__all__ = ["RULES", "Options", "Rule", "RuleInfo", "find_rule"]
