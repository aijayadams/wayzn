"""Requests to a local door, encrypted if its firmware can (Noise; docs/API.md in aijayadams/wayzn-afterlife).

A door that can't gets them as before, over plain HTTP with its key in a header. Once a door has spoken encrypted
(``secure``), nothing is ever sent to it in plain any more: whoever makes it look like an older door gets no key.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any, Dict, Optional, Tuple

import aiohttp
from noise.connection import NoiseConnection
from noise.exceptions import NoiseInvalidMessage

try:
    from cryptography.exceptions import InvalidTag
except ImportError:  # pragma: no cover - noise needs it too
    InvalidTag = NoiseInvalidMessage

_KEY = (b"Noise_NNpsk0_25519_ChaChaPoly_SHA256", b"wayzn door key 1")
_CLAIM = (b"Noise_NN_25519_ChaChaPoly_SHA256", b"wayzn door claim 1")
_BROKEN = (NoiseInvalidMessage, InvalidTag, ValueError)

Answer = Tuple[int, Dict[str, Any]]


class NotEncrypted(aiohttp.ClientError):
    """A door that spoke encrypted before doesn't now: an older firmware, or something else at its address."""


def _json(text: str) -> Dict[str, Any]:
    try:
        body = json.loads(text)
    except ValueError:  # an older or foreign web server
        return {}
    return body if isinstance(body, dict) else {}


class DoorLink:
    """One conversation with a door, one request at a time.

    key: the door's key; None = only to claim it. secure: True = never in plain, None = find out.
    """

    def __init__(self, session, host: str, key: Optional[str], secure: Optional[bool] = None, timeout: float = 5):
        self._session, self._base, self._key = session, f"http://{host}", key
        self.secure = secure
        self._timeout = aiohttp.ClientTimeout(total=timeout)
        self._lock = asyncio.Lock()
        self._id = ""
        self._noise: Optional[NoiseConnection] = None

    def look_again(self) -> None:
        """The door's firmware has changed: it may speak encrypted now."""
        if self.secure is False:
            self.secure = None

    async def request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Answer:
        """The code and the JSON of the answer. Raises aiohttp.ClientError or asyncio.TimeoutError."""
        async with self._lock:
            if self.secure is False:
                return await self._plain(method, path, body)
            for _ in range(2):
                if self._noise is None:
                    refused = await self._start()
                    if self.secure is False:
                        return await self._plain(method, path, body)
                    if refused:
                        return refused
                answer = await self._talk(method, path, body)
                if answer:
                    return answer
                # The door doesn't know this conversation any more (it restarted): once more, in a new one.
            raise aiohttp.ClientError("the door forgets the conversation")

    async def _post(self, path: str, data: str) -> Tuple[int, str]:
        async with self._session.request("POST", self._base + path, data=data, timeout=self._timeout) as resp:
            return resp.status, await resp.text()

    async def _start(self) -> Optional[Answer]:
        """Starts a conversation, or says how the door refused."""
        (name, prologue), path = (_KEY, "/noise/key") if self._key else (_CLAIM, "/noise/claim")
        noise = NoiseConnection.from_name(name)
        noise.set_as_initiator()
        noise.set_prologue(prologue)
        if self._key:
            noise.set_psks(psk=hashlib.sha256(self._key.encode()).digest())
        noise.start_handshake()
        status, text = await self._post(path, bytes(noise.write_message()).hex())
        if status != 200:
            body = _json(text)
            if status == 404 or (status == 401 and "noise" not in body):  # it doesn't know the path
                if self.secure:
                    raise NotEncrypted("the door doesn't speak encrypted any more")
                self.secure = False
                return None
            return status, body
        try:
            noise.read_message(bytes.fromhex(text[8:]))
        except _BROKEN as e:  # not the door that has our key
            raise aiohttp.ClientError("the door's answer can't be right") from e
        self._id, self._noise, self.secure = text[:8], noise, True
        return None

    async def _talk(self, method: str, path: str, body: Optional[Dict[str, Any]]) -> Optional[Answer]:
        """None = start again. Until an answer is read the conversation counts as lost: both sides count messages."""
        noise, self._noise = self._noise, None
        text = f"{method} {path}" + ("" if body is None else "\n" + json.dumps(body))
        status, answer = await self._post("/noise/talk", self._id + bytes(noise.encrypt(text.encode())).hex())
        if status == 410:
            return None
        if status != 200:
            raise aiohttp.ClientError(f"HTTP {status}")
        try:
            code, _, rest = bytes(noise.decrypt(bytes.fromhex(answer))).decode().partition("\n")
            result = int(code), _json(rest)
        except _BROKEN as e:
            raise aiohttp.ClientError("the door's answer can't be read") from e
        self._noise = noise
        return result

    async def _plain(self, method: str, path: str, body: Optional[Dict[str, Any]]) -> Answer:
        headers = {"Authorization": f"Bearer {self._key}"} if self._key else {}
        more = {} if body is None else {"json": body}
        async with self._session.request(
            method, self._base + path, headers=headers, timeout=self._timeout, **more
        ) as resp:
            try:
                answer = await resp.json(content_type=None)
            except (aiohttp.ContentTypeError, ValueError):
                answer = {}
            return resp.status, answer if isinstance(answer, dict) else {}
