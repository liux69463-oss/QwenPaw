# -*- coding: utf-8 -*-
"""Session load/save lifecycle hooks.

Loads persisted session state into ``ctx.session_state`` (PRE_AGENT_BUILD)
so the builder can inject it into the newly-constructed agent. Saves
agent state back to session storage after the response completes.
"""

from __future__ import annotations

import asyncio
import logging

from ..base import LifecycleHook
from ..cron.cron_hook import restore_cron_context
from ...agents.acp.meta import ACP_EPHEMERAL_META_KEY
from ...runtime._state_utils import StateProxy
from ...runtime.console_turn_state import (
    prepare_console_regeneration,
    repair_invalid_history_images,
    stamp_console_turn,
)
from ...runtime.hooks import HookContext, HookResult
from ...runtime.phases import Phase
from .signals import SESSION_SAVE_SUCCEEDED_KEY

logger = logging.getLogger(__name__)


def _is_ephemeral_request(ctx: HookContext) -> bool:
    request = ctx.request
    request_context = getattr(request, "request_context", None)
    if isinstance(request_context, dict):
        value = request_context.get(ACP_EPHEMERAL_META_KEY)
        if value is True:
            return True
        if isinstance(value, str) and value.lower() in {"1", "true", "yes"}:
            return True
    return False


class SessionLoadHook(LifecycleHook):
    """Load persisted session state before agent construction."""

    phase = Phase.PRE_AGENT_BUILD
    name = "session_load"
    priority = 10

    async def run(self, ctx: HookContext) -> HookResult:
        if _is_ephemeral_request(ctx):
            return HookResult()
        if ctx.workspace is None:
            return HookResult()
        plugins = getattr(ctx.workspace, "plugins", None)
        hook_registry = getattr(plugins, "hook_registry", None)
        hooks_for_fn = getattr(hook_registry, "hooks_for", None)
        register_fn = getattr(hook_registry, "register", None)
        if (
            callable(hooks_for_fn)
            and callable(register_fn)
            and not any(
                h.name == SessionRehydrateHook.name
                for h in hooks_for_fn(Phase.POST_AGENT_BUILD)
            )
        ):
            register_fn(SessionRehydrateHook())
        session = getattr(ctx.workspace, "session", None)
        if session is None:
            return HookResult()
        try:
            request = ctx.request
            user_id = getattr(request, "user_id", "") or ctx.session_id
            channel = getattr(request, "channel", "") or ""

            proxy = StateProxy()
            await session.load_session_state(
                session_id=ctx.session_id,
                user_id=user_id,
                channel=channel,
                agent=proxy,
            )
            if proxy.data:
                ctx.session_state = proxy.data
                mode_state = proxy.data.get("mode_state")
                if isinstance(mode_state, dict):
                    loaded_mode_state = dict(mode_state)
                    loaded_mode_state.update(ctx.mode_state)
                    ctx.mode_state = loaded_mode_state
        except KeyError as e:
            logger.debug(
                "session_load: skipped (schema mismatch): %s",
                e,
            )
        except Exception:
            logger.debug("session_load: failed", exc_info=True)
        if ctx.session_state:
            prepare_console_regeneration(ctx.session_state, ctx.request)
            if getattr(ctx.request, "channel", None) == "console":
                await asyncio.to_thread(
                    repair_invalid_history_images,
                    ctx.session_state,
                )
        return HookResult()


class SessionSaveHook(LifecycleHook):
    """Persist agent state after response completion."""

    phase = Phase.POST_RESPONSE
    name = "session_save"
    priority = 90

    async def run(self, ctx: HookContext) -> HookResult:
        ctx.extras[SESSION_SAVE_SUCCEEDED_KEY] = False
        if _is_ephemeral_request(ctx):
            return HookResult()
        if ctx.workspace is None or ctx.agent is None:
            return HookResult()
        session = getattr(ctx.workspace, "session", None)
        if session is None:
            return HookResult()
        try:
            request = ctx.request
            user_id = getattr(request, "user_id", "") or ctx.session_id
            channel = getattr(request, "channel", "") or ""

            from ...runtime.session_sanitize import (
                sanitize_state_for_persistence,
            )

            restore_cron_context(ctx)
            proxy = StateProxy()
            proxy.data = sanitize_state_for_persistence(
                ctx.agent.state_dict(),
                no_persist_tools=ctx.extras.get("_qp_no_persist_tools"),
            )
            stamp_console_turn(proxy.data, request, "completed")
            proxy.data["mode_state"] = ctx.mode_state
            await session.save_session_state(
                session_id=ctx.session_id,
                user_id=user_id,
                channel=channel,
                agent=proxy,
            )
            ctx.extras[SESSION_SAVE_SUCCEEDED_KEY] = True
        except Exception:
            logger.debug("session_save: failed", exc_info=True)
        return HookResult()


class SessionRehydrateHook(LifecycleHook):
    """Rehydrate unfolded ``_qp_sealed_blocks`` before Scroll compression."""

    phase = Phase.POST_AGENT_BUILD
    name = "session_rehydrate"
    priority = 10

    def __init__(self, registry: object | None = None) -> None:
        self._registry = registry

    async def run(self, ctx: HookContext) -> HookResult:
        if _is_ephemeral_request(ctx) or ctx.agent is None:
            return HookResult()
        state = getattr(ctx.agent, "state", None)
        messages = getattr(state, "context", None)
        if not isinstance(messages, list) or not messages:
            return HookResult()

        from ...runtime.sealed_payload import (
            RehydrateContext,
            SealedPayloadRegistry,
            resolve_sealed_registry,
        )
        from ...runtime.session_sanitize import rehydrate_messages_in_place

        registry = (
            self._registry
            if isinstance(self._registry, SealedPayloadRegistry)
            else resolve_sealed_registry(ctx.workspace)
        )
        session_id = getattr(ctx, "session_id", "") or ""
        try:
            active_modes = ctx.extras.get("_qp_active_modes")
            if active_modes is None:
                plugins = getattr(ctx.workspace, "plugins", None)
                active_mode_fn = getattr(plugins, "active_mode_names", None)
                active_modes = (
                    frozenset(active_mode_fn(ctx))
                    if callable(active_mode_fn)
                    else frozenset()
                )
            else:
                active_modes = frozenset(active_modes)

            rctx = RehydrateContext(
                workspace_id=getattr(ctx, "agent_id", "") or "default",
                session_id=session_id,
                active_modes=active_modes,
                source="working_set",
            )
            rehydrated_count = await rehydrate_messages_in_place(
                messages,
                registry,
                rctx,
            )
            if rehydrated_count:
                logger.debug(
                    "session_rehydrate: restored %d sealed block(s) "
                    "(session=%s)",
                    rehydrated_count,
                    session_id,
                )
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception(
                "session_rehydrate: failed (session=%s)",
                session_id,
            )
        return HookResult()


__all__ = ["SessionLoadHook", "SessionRehydrateHook", "SessionSaveHook"]
