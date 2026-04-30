"""X402 Payment Middleware for Bindu."""

from __future__ import annotations

import json
import time
from typing import Tuple

from web3 import Web3
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from x402.common import x402_VERSION, find_matching_payment_requirements
from x402.encoding import safe_base64_decode
from x402.facilitator import FacilitatorClient, FacilitatorConfig
from x402.types import (
    PaymentPayload,
    PaymentRequirements,
    x402PaymentRequiredResponse,
)

from bindu.utils.logging import get_logger
from bindu.extensions.x402 import X402AgentExtension
from bindu.settings import app_settings
from bindu.common.models import AgentManifest, VerifyResponse

logger = get_logger("bindu.server.middleware.x402")

PROTECTED_PATH = "/"
PROTECTED_METHOD = "POST"
SUPPORTED_X402_VERSION = 1
SUPPORTED_PAYMENT_SCHEME = "exact"


class X402Middleware(BaseHTTPMiddleware):
    """Middleware enforcing x402 payment validation."""

    def __init__(
        self,
        app,
        manifest: AgentManifest,
        facilitator_config: FacilitatorConfig,
        x402_ext: X402AgentExtension | None,
        payment_requirements: list[PaymentRequirements],
    ):
        """Initialize x402 middleware with payment configuration."""
        super().__init__(app)
        self.manifest = manifest
        self.x402_ext = x402_ext
        self.facilitator = FacilitatorClient(config=facilitator_config)
        self._payment_requirements = payment_requirements
        self.protected_path = PROTECTED_PATH
        self._web3_connections: dict[str, Web3] = {}

        # ✅ Instance-level replay cache: (payer, nonce) → expiry
        self._used_nonces: dict[Tuple[str, str], float] = {}

    def _get_web3_connection(self, network: str) -> tuple[Web3 | None, str | None]:
        """Get Web3 connection with RPC fallback and timeout."""
        if network in self._web3_connections:
            return self._web3_connections[network], None

        rpc_urls = app_settings.x402.rpc_urls_by_network.get(network)
        if not rpc_urls:
            return None, "No RPC configured"

        last_error = None

        for rpc_url in rpc_urls:
            try:
                w3 = Web3(
                    Web3.HTTPProvider(
                        rpc_url,
                        request_kwargs={
                            "timeout": app_settings.x402.rpc_timeout_seconds
                        },
                    )
                )

                if w3.is_connected():
                    self._web3_connections[network] = w3
                    return w3, None

            except Exception as e:
                last_error = str(e)

        return None, last_error or "All RPCs failed"

    async def dispatch(self, request: Request, call_next) -> Response:
        """Intercept requests and enforce x402 payment validation."""
        if (
            not self.x402_ext
            or request.url.path != self.protected_path
            or request.method != PROTECTED_METHOD
        ):
            return await call_next(request)

        # 🔥 Fail CLOSED on malformed body
        try:
            body = await request.body()
            data = json.loads(body.decode("utf-8"))
            method = data.get("method", "")

            from starlette.requests import Request as StarletteRequest

            async def receive():
                return {"type": "http.request", "body": body}

            request = StarletteRequest(request.scope, receive)

            if method not in app_settings.x402.protected_methods:
                return await call_next(request)

        except Exception:
            return self._create_402_response("Invalid request body")

        payment_header = request.headers.get("X-PAYMENT", "")
        if not payment_header:
            return self._create_402_response("Missing payment")

        try:
            decoded = json.loads(safe_base64_decode(payment_header))
            payment_payload = PaymentPayload.model_validate(decoded)
        except Exception:
            return self._create_402_response("Invalid payment header")

        selected = find_matching_payment_requirements(
            self._payment_requirements, payment_payload
        )
        if not selected:
            return self._create_402_response("No matching requirements")

        valid, reason = await self._validate_payment_manually(payment_payload, selected)
        if not valid:
            return self._create_402_response(reason or "Invalid payment")

        # ✅ Required for settlement
        request.state.payment_payload = payment_payload
        request.state.payment_requirements = selected
        request.state.verify_response = VerifyResponse(
            is_valid=True,
            invalid_reason=None,
        )

        return await call_next(request)

    async def _validate_payment_manually(
        self,
        payment_payload: PaymentPayload,
        payment_requirements: PaymentRequirements,
    ) -> tuple[bool, str | None]:
        """Validate payment payload and prevent replay attacks."""
        try:
            if (
                payment_payload.x402_version != SUPPORTED_X402_VERSION
                or payment_payload.scheme != SUPPORTED_PAYMENT_SCHEME
            ):
                return False, "Invalid scheme"

            if not hasattr(payment_payload.payload, "authorization"):
                return False, "Missing authorization"

            auth = payment_payload.payload.authorization
            now = time.time()

            # 🔐 Replay protection
            nonce = getattr(auth, "nonce", None)
            payer = getattr(auth, "from_", None)

            nonce_key: tuple[str, str] | None = None

            if nonce and payer:
                nonce_key = (str(payer), str(nonce))

                expiry = self._used_nonces.get(nonce_key)

                if expiry:
                    if expiry > now:
                        return False, "Replay attack detected"
                    else:
                        # 🔥 Evict expired entry
                        self._used_nonces.pop(nonce_key, None)

            # ✅ Amount validation
            payment_value = int(auth.value)
            required_value = int(payment_requirements.max_amount_required)

            if payment_value < required_value:
                return False, "Insufficient amount"

            # ✅ Network validation
            if payment_payload.network != payment_requirements.network:
                return False, "Network mismatch"

            # ✅ RPC connectivity
            w3, _ = self._get_web3_connection(payment_payload.network)
            if w3 is None:
                return False, "Network unavailable"

            # 🔥 Opportunistic cleanup (bounded)
            if len(self._used_nonces) > 1000:
                now_ts = time.time()
                for k in list(self._used_nonces.keys())[:100]:
                    if self._used_nonces.get(k, 0) <= now_ts:
                        self._used_nonces.pop(k, None)

            # 🔥 Mark nonce AFTER validation
            if nonce_key:
                expires_at = getattr(auth, "validBefore", None)

                if expires_at:
                    expires_at = float(expires_at)

                    if expires_at <= now:
                        return False, "Authorization expired"

                    self._used_nonces[nonce_key] = expires_at
                else:
                    self._used_nonces[nonce_key] = (
                        now + app_settings.x402.replay_ttl_seconds
                    )

            return True, None

        except Exception as e:
            logger.error(f"Validation error: {e}")
            return False, "Validation failed"

    def _create_402_response(self, error: str) -> JSONResponse:
        """Create HTTP 402 Payment Required response."""
        response = x402PaymentRequiredResponse(
            x402_version=x402_VERSION,
            accepts=self._payment_requirements,
            error=error,
        ).model_dump(by_alias=True)

        return JSONResponse(content=response, status_code=402)
