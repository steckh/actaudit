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


def _all_rules() -> tuple[Rule, ...]:
    from ..code.rules import CODE_RULES  # the code rules build on this package

    return (*RULES, *CODE_RULES)


def find_rule(key: str) -> Rule | None:
    """Look a rule up by id (`AA001`) or name (`template-injection`), case-insensitively."""
    wanted = key.strip().lower()
    for rule in _all_rules():
        if wanted in (rule.info.id.lower(), rule.info.name):
            return rule
    return None


def __getattr__(name: str) -> tuple[Rule, ...]:
    if name == "ALL_RULES":  # workflow rules, then code rules (resolved lazily: the code rules import this package)
        return _all_rules()
    raise AttributeError(name)


__all__ = ["ALL_RULES", "RULES", "Options", "Rule", "RuleInfo", "find_rule"]
