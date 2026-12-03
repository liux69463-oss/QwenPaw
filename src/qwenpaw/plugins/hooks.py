# -*- coding: utf-8 -*-
"""Runtime hooks expose message snapshots and explicit permitted changes."""

from dataclasses import dataclass
from enum import Enum
from typing import Callable, Literal, Awaitable

from .messages import Message
from .tools import ToolContext


class HookPhase(str, Enum):
    PRE_DISPATCH = "pre_dispatch"
    POST_DISPATCH = "post_dispatch"
    PRE_AGENT_BUILD = "pre_agent_build"
    POST_AGENT_BUILD = "post_agent_build"
    PRE_EXECUTE = "pre_execute"
    POST_RESPONSE = "post_response"
    ON_ERROR = "on_error"
    FINALLY = "finally"


@dataclass(frozen=True)
class ContextInjection:
    content: str
    priority: int = 100
    ephemeral: bool = False


@dataclass(frozen=True)
class SealedUserBlock:
    """Sealed ``TextBlock`` appended to the active turn's ``UserMsg``."""

    content: str
    envelope: str
    public_hint: str = ""
    block_id: str = ""


@dataclass(frozen=True)
class SealedRehydrateContext(ToolContext):
    """Per-request context supplied to a plugin's sealed-payload codec."""

    active_modes: frozenset[str] = frozenset()
    source: Literal["working_set", "recall"] = "working_set"


@dataclass(frozen=True)
class HookContext(ToolContext):
    phase: HookPhase = HookPhase.PRE_DISPATCH
    messages: tuple[Message, ...] = ()
    error: str | None = None


@dataclass(frozen=True)
class HookResult:
    action: Literal["continue", "reply", "skip_agent"] = "continue"
    message: Message | None = None
    replace_input: tuple[Message, ...] | None = None
    injections: tuple[ContextInjection, ...] = ()
    user_sealed_blocks: tuple[SealedUserBlock, ...] = ()


@dataclass(frozen=True)
class HookSpec:
    name: str
    phase: HookPhase
    handler: Callable[[HookContext], HookResult | Awaitable[HookResult]]
    priority: int = 100
    before: tuple[str, ...] = ()
    after: tuple[str, ...] = ()
    timeout: float | None = 30.0
