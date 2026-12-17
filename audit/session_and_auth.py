"""Verbatim security-audit excerpt from app.py (Telegram Wrapped 2026).

Demonstrates:
1. In-memory Telethon StringSession() — no .session files ever written to disk.
2. Guaranteed `client.log_out()` + `disconnect()` in `finally` on completion, error, or cancellation.
3. Cryptographic HMAC-SHA256 validation of Telegram WebApp `initData` and 403 ownership check.
4. Zero logging of phone numbers, verification codes, 2FA passwords, or message contents.

All Rights Reserved — published strictly for security & privacy transparency.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import time
import traceback
import urllib.parse
import uuid
from typing import Any

from fastapi import HTTPException, Request
from telethon import TelegramClient
from telethon.errors import (
    ApiIdInvalidError,
    FloodWaitError,
    PasswordHashInvalidError,
    PhoneCodeExpiredError,
    PhoneCodeInvalidError,
    PhoneNumberBannedError,
    PhoneNumberInvalidError,
    SessionPasswordNeededError,
)
from telethon.sessions import StringSession


async def _safe_disconnect(client: TelegramClient) -> None:
    try:
        await client.disconnect()
    except Exception:
        pass


async def _safe_logout_and_disconnect(client: TelegramClient) -> bool:
    logged_out = False
    try:
        if await client.is_user_authorized():
            logged_out = bool(await client.log_out())
    except Exception:
        logged_out = False
    finally:
        await _safe_disconnect(client)
    return logged_out


def _verify_tg_init_data(init_data: str | None, bot_token: str) -> dict[str, Any] | None:
    """Validate Telegram WebApp initData HMAC-SHA256 signature and return user dict."""
    if not init_data or not bot_token:
        return None
    try:
        pairs = urllib.parse.parse_qsl(init_data, keep_blank_values=True)
        params = dict(pairs)
        recv_hash = params.pop("hash", None)
        if not recv_hash:
            return None

        auth_date_str = params.get("auth_date")
        if auth_date_str:
            auth_date = int(auth_date_str)
            if abs(time.time() - auth_date) > 86400 * 2:
                return None

        data_check_string = "\n".join(f"{k}={v}" for k, v in sorted(params.items()))
        secret_key = hmac.new(b"WebAppData", bot_token.encode("utf-8"), hashlib.sha256).digest()
        calc_hash = hmac.new(secret_key, data_check_string.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(calc_hash, recv_hash):
            return None

        raw_user = params.get("user")
        if not raw_user:
            return None
        user_obj = json.loads(raw_user)
        if isinstance(user_obj, dict) and isinstance(user_obj.get("id"), int):
            return user_obj
    except Exception:
        return None
    return None


def _resolve_authorized_chat_id(
    job_id: str | None,
    init_data: str | None,
    bot_token: str,
    scan_jobs: dict[str, Any],
    load_wrap_from_disk: Any,
) -> int:
    """Strictly derive target Telegram chat_id from signed initData or valid job_id."""
    verified_user = _verify_tg_init_data(init_data, bot_token)
    verified_uid = int(verified_user["id"]) if verified_user else None

    job_uid: int | None = None
    if job_id:
        cached_job = scan_jobs.get(job_id) or load_wrap_from_disk(job_id)
        if cached_job and cached_job.user_id:
            job_uid = int(cached_job.user_id)

    if verified_uid is not None:
        if job_uid is not None and job_uid != verified_uid:
            raise HTTPException(
                status_code=403,
                detail="Нельзя отправить чужую карточку через бота.",
            )
        return verified_uid

    if job_uid is not None:
        return job_uid

    raise HTTPException(
        status_code=403,
        detail="Отправка в бота доступна только для ваших собранных итогов внутри Telegram.",
    )


async def audit_send_code_flow(phone_raw: str, api_id: int, api_hash: str) -> tuple[TelegramClient, Any]:
    """Exact MTProto client initialization: StringSession() in RAM only."""
    raw_phone = re.sub(r"[^\d+]", "", phone_raw.strip())
    if raw_phone and not raw_phone.startswith("+"):
        raw_phone = "+" + raw_phone
    if len(raw_phone) < 8:
        raise HTTPException(status_code=400, detail="Некорректный номер телефона.")

    client = TelegramClient(
        StringSession(),
        api_id,
        api_hash,
        device_model="Telegram Wrapped 2026",
        system_version="WebApp 1.0",
        app_version="1.0.0",
    )
    try:
        await client.connect()
        sent = await client.send_code_request(raw_phone)
        return client, sent
    except (
        PhoneNumberInvalidError,
        PhoneNumberBannedError,
        ApiIdInvalidError,
        FloodWaitError,
        Exception,
    ):
        await _safe_disconnect(client)
        raise


async def audit_scan_lifecycle(
    client: TelegramClient,
    scan_semaphore: asyncio.Semaphore,
    collect_fn: Any,
) -> tuple[dict[str, Any] | None, bool]:
    """Exact scan lifecycle: guaranteed `log_out()` inside `finally` even on crash/cancel."""
    result: dict[str, Any] | None = None
    try:
        async with scan_semaphore:
            result = await collect_fn(client)
    except asyncio.CancelledError:
        raise
    finally:
        try:
            logged_out = await asyncio.wait_for(
                asyncio.shield(_safe_logout_and_disconnect(client)),
                timeout=8.0,
            )
        except Exception:
            logged_out = False
    return result, logged_out
