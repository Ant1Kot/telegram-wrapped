"""Verbatim security-audit excerpt from analyzer.py (Telegram Wrapped 2026).

Demonstrates:
1. Strictly read-only MTProto usage (iter_messages / get_dialogs only; zero writes/sends).
2. Strict 2026 UTC cutoff (`PERIOD_START = 2026-01-01 00:00:00 UTC`).
3. Organic message filtering (excludes bots, Saved Messages, forwards, and inline-bot messages).
4. In-memory aggregation without persisting raw chat histories or calling external LLM APIs.

All Rights Reserved — published strictly for security & privacy transparency.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from telethon import TelegramClient
from telethon.tl import types

PERIOD_START = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)


def is_organic_user_message(
    msg: types.Message,
    is_bot: bool,
    is_saved: bool,
    is_group: bool,
) -> bool:
    """True for outgoing messages authored by the user (in DMs or groups, excluding bots/Saved/forwards)."""
    is_authored = True if is_group else bool(msg.out)
    return (
        is_authored
        and not is_bot
        and not is_saved
        and msg.fwd_from is None
        and getattr(msg, "via_bot_id", None) is None
    )


async def audit_readonly_dialog_scan(
    client: TelegramClient,
    entity: Any,
    is_group_dialog: bool,
    me_id: int,
) -> int:
    """Exact read-only message iteration loop for a single dialog since 2026-01-01 UTC."""
    counted = 0
    if is_group_dialog:
        # In groups/supergroups, only the user's own messages are queried (from_user=me).
        async for msg in client.iter_messages(entity, from_user=me_id, wait_time=0):
            msg_date = msg.date.astimezone(timezone.utc) if msg.date else None
            if msg_date is None or msg_date < PERIOD_START:
                break
            if isinstance(msg, types.Message):
                counted += 1
    else:
        # In DMs, messages are read strictly in-memory for counters and discarded immediately.
        async for msg in client.iter_messages(entity, wait_time=0):
            msg_date = msg.date.astimezone(timezone.utc) if msg.date else None
            if msg_date is None or msg_date < PERIOD_START:
                break
            if isinstance(msg, types.Message):
                counted += 1
    return counted
