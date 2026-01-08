# Implementation Plan: Porting Antigravity OAuth Provider to LLM Council Plus

**Version**: 1.0
**Date**: January 7, 2026
**Target**: Add Google Antigravity OAuth support to llm-council-plus

---

## Executive Summary

This document provides a detailed plan to port PI Coding Agent's Google Antigravity OAuth provider to llm-council-plus. Antigravity provides free access to premium AI models (Gemini 3, Claude 4.5, GPT-OSS) through Google's OAuth 2.0 flow.

**Estimated Effort**: 3-5 days for full implementation
**Risk Level**: Medium (involves OAuth security, SSE streaming, token management)
**Dependencies**: Python 3.9+, existing llm-council-plus architecture

---

## Table of Contents

1. [Architecture Overview](#architecture-overview)
2. [Phase 1: Backend OAuth Infrastructure](#phase-1-backend-oauth-infrastructure)
3. [Phase 2: Antigravity Provider](#phase-2-antigravity-provider)
4. [Phase 3: Token Management](#phase-3-token-management)
5. [Phase 4: Settings Integration](#phase-4-settings-integration)
6. [Phase 5: Frontend OAuth UI](#phase-5-frontend-oauth-ui)
7. [Phase 6: Council Integration](#phase-6-council-integration)
8. [Phase 7: Testing & Validation](#phase-7-testing--validation)
9. [Phase 8: Documentation](#phase-8-documentation)
10. [Implementation Checklist](#implementation-checklist)

---

## Architecture Overview

### Current Architecture

```
Frontend (React)
    ↓ HTTP/SSE
FastAPI Backend
    ↓ Provider Routing
LLMProvider Interface
    ↓ API Calls
External APIs (OpenRouter, Groq, etc.)
```

### Target Architecture (with Antigravity)

```
Frontend (React)
    ↓ HTTP/SSE
FastAPI Backend
    ├─→ OAuth Token Manager (NEW)
    ├─→ Antigravity Provider (NEW)
    └─→ Provider Routing (UPDATED)
           ↓ Bearer Tokens
           Google Cloud Code Assist API
           (Sandbox Endpoint)
```

### Key Components

| Component | Description | Files |
|-----------|-------------|--------|
| **OAuth Infrastructure** | PKCE, local server, token exchange | `backend/oauth/` (NEW) |
| **Token Manager** | Storage, refresh, auto-expiry | `backend/oauth_manager.py` (NEW) |
| **Antigravity Provider** | Query, models, validation | `backend/providers/google_antigravity.py` (NEW) |
| **Settings Extension** | OAuth tokens, provider toggle | `backend/settings.py` (UPDATED) |
| **Frontend OAuth UI** | Login flow, status display | `frontend/src/components/settings/` (UPDATED) |
| **API Endpoints** | OAuth callbacks, token refresh | `backend/main.py` (UPDATED) |

---

## Phase 1: Backend OAuth Infrastructure

### 1.1 Create OAuth Module Structure

**Location**: `backend/oauth/`

**Files to Create**:
```
backend/oauth/
├── __init__.py
├── pkce.py           # PKCE utilities
├── antigravity.py    # Antigravity OAuth flow
└── exceptions.py      # OAuth-specific exceptions
```

#### 1.1.1 PKCE Utilities (`backend/oauth/pkce.py`)

**Purpose**: Generate code verifier and challenge for PKCE security

**Implementation**:

```python
"""PKCE (Proof Key for Code Exchange) utilities."""

import hashlib
import base64
import secrets
import string


def generate_code_verifier(length: int = 64) -> str:
    """
    Generate a random code verifier.

    RFC 7636 recommends 43-128 characters.
    Uses unreserved characters: A-Z, a-z, 0-9, -, ., _, ~
    """
    chars = string.ascii_letters + string.digits + "-._~"
    return ''.join(secrets.choice(chars) for _ in range(length))


def generate_code_challenge(code_verifier: str) -> str:
    """
    Generate SHA-256 code challenge from verifier.

    Returns base64url-encoded hash.
    """
    digest = hashlib.sha256(code_verifier.encode('utf-8')).digest()
    return base64.urlsafe_b64encode(digest).decode('utf-8').rstrip('=')


def generate_pkce_pair() -> tuple[str, str]:
    """Generate PKCE verifier and challenge pair."""
    verifier = generate_code_verifier()
    challenge = generate_code_challenge(verifier)
    return verifier, challenge


def validate_state(received: str, expected: str) -> bool:
    """Validate OAuth state parameter (CSRF protection)."""
    return secrets.compare_digest(received, expected)


def generate_random_state(length: int = 32) -> str:
    """Generate random state string for OAuth flow."""
    return generate_code_verifier(length)
```

**Tests**: `tests/test_pkce.py`

```python
import pytest
from backend.oauth.pkce import generate_pkce_pair, validate_state

def test_pkce_generation():
    verifier, challenge = generate_pkce_pair()
    assert len(verifier) >= 43
    assert len(challenge) > 0
    assert verifier != challenge

def test_state_validation():
    state = generate_random_state()
    assert validate_state(state, state)
    assert not validate_state(state, "wrong")
```

#### 1.1.2 Antigravity OAuth (`backend/oauth/antigravity.py`)

**Purpose**: Complete OAuth 2.0 flow with PKCE for Antigravity

**Constants** (from PI's implementation):

```python
"""Google Antigravity OAuth flow."""

import asyncio
import httpx
from typing import Optional, Callable
from urllib.parse import urlencode

# OAuth configuration (decoded from PI's base64)
CLIENT_ID = "1071006060591-tmhsin2h21lcre235vtolojoh4g403ec.apps.googleusercontent.com"
CLIENT_SECRET = "GOCSPX-K58FR486LdLJ1mLBC8sXCz6qDAf"

REDIRECT_URI = "http://localhost:51121/oauth-callback"
CALLBACK_PORT = 51121

# OAuth endpoints
AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"

# Required scopes
SCOPES = [
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/cclog",
    "https://www.googleapis.com/auth/experimentsandconfigs",
]

# Project discovery endpoints
CLOUDCODE_API_URL = "https://cloudcode-pa.googleapis.com"
SANDBOX_API_URL = "https://daily-cloudcode-pa.sandbox.googleapis.com"

# Fallback project ID
DEFAULT_PROJECT_ID = "rising-fact-p41fc"

# Antigravity-specific headers
ANTIGRAVITY_HEADERS = {
    "User-Agent": "antigravity/1.11.5 darwin/arm64",
    "X-Goog-Api-Client": "google-cloud-sdk vscode_cloudshelleditor/0.1",
    "Client-Metadata": json.dumps({
        "ideType": "IDE_UNSPECIFIED",
        "platform": "PLATFORM_UNSPECIFIED",
        "pluginType": "GEMINI",
    }),
}
```

**Main Functions**:

```python
class AntigravityOAuth:
    """Handles Antigravity OAuth flow."""

    def __init__(self):
        self.server: Optional[asyncio.Server] = None
        self.callback_received: asyncio.Future = None

    async def start_callback_server(self) -> None:
        """
        Start local HTTP server for OAuth callback.

        Server listens on 127.0.0.1:51121
        Expects GET /oauth-callback?code=...&state=...
        """
        async def handle_request(reader, writer):
            request_line = await reader.readline()
            if not request_line:
                return

            # Parse request
            try:
                method, path, _ = request_line.decode().strip().split(' ')
            except ValueError:
                writer.close()
                return

            # Handle callback
            if path.startswith('/oauth-callback?'):
                # Parse query parameters
                try:
                    query = path.split('?')[1]
                    params = dict(p.split('=', 1) for p in query.split('&'))
                    code = params.get('code')
                    state = params.get('state')
                    error = params.get('error')
                except Exception:
                    error = 'invalid_params'

                # Send response
                if error:
                    response = (
                        b'HTTP/1.1 400 Bad Request\r\n'
                        b'Content-Type: text/html\r\n\r\n'
                        b'<html><body>'
                        b'<h1>Authentication Failed</h1>'
                        f'<p>Error: {error}</p>'
                        b'<p>You can close this window.</p>'
                        b'</body></html>'
                    )
                elif code and state:
                    response = (
                        b'HTTP/1.1 200 OK\r\n'
                        b'Content-Type: text/html\r\n\r\n'
                        b'<html><body>'
                        b'<h1>Authentication Successful</h1>'
                        b'<p>You can close this window and return to terminal.</p>'
                        b'</body></html>'
                    )
                    # Resolve the future
                    if not self.callback_received.done():
                        self.callback_received.set_result({'code': code, 'state': state})
                else:
                    response = (
                        b'HTTP/1.1 400 Bad Request\r\n'
                        b'Content-Type: text/html\r\n\r\n'
                        b'<html><body>'
                        b'<h1>Authentication Failed</h1>'
                        b'<p>Missing code or state parameter.</p>'
                        b'</body></html>'
                    )

                writer.write(response)
                await writer.drain()
                writer.close()
            else:
                # 404 for other paths
                response = b'HTTP/1.1 404 Not Found\r\n\r\n'
                writer.write(response)
                await writer.drain()
                writer.close()

        # Start server
        server = await asyncio.start_server(
            handle_request,
            host='127.0.0.1',
            port=CALLBACK_PORT
        )
        self.server = server
        self.callback_received = asyncio.Future()

    async def stop_callback_server(self) -> None:
        """Stop the callback server."""
        if self.server:
            self.server.close()
            await self.server.wait_closed()

    def build_auth_url(self, verifier: str, challenge: str) -> str:
        """Build OAuth authorization URL."""
        params = {
            'client_id': CLIENT_ID,
            'response_type': 'code',
            'redirect_uri': REDIRECT_URI,
            'scope': ' '.join(SCOPES),
            'code_challenge': challenge,
            'code_challenge_method': 'S256',
            'state': verifier,  # Use verifier as state
            'access_type': 'offline',
            'prompt': 'consent',
        }
        return f"{AUTH_URL}?{urlencode(params)}"

    async def exchange_code_for_tokens(
        self,
        code: str,
        verifier: str
    ) -> dict:
        """
        Exchange authorization code for access and refresh tokens.

        Returns:
            Dict with: access_token, refresh_token, expires_in, scope
        """
        params = {
            'client_id': CLIENT_ID,
            'client_secret': CLIENT_SECRET,
            'code': code,
            'grant_type': 'authorization_code',
            'redirect_uri': REDIRECT_URI,
            'code_verifier': verifier,
        }

        async with httpx.AsyncClient() as client:
            response = await client.post(
                TOKEN_URL,
                data=params,
                headers={'Content-Type': 'application/x-www-form-urlencoded'}
            )
            response.raise_for_status()
            return response.json()

    async def discover_project(
        self,
        access_token: str
    ) -> str:
        """
        Discover or provision Google Cloud project for Antigravity.

        Tries production endpoint first, then sandbox.
        Falls back to DEFAULT_PROJECT_ID.
        """
        headers = {
            'Authorization': f'Bearer {access_token}',
            'Content-Type': 'application/json',
            **ANTIGRAVITY_HEADERS,
        }

        load_payload = {
            'metadata': {
                'ideType': 'IDE_UNSPECIFIED',
                'platform': 'PLATFORM_UNSPECIFIED',
                'pluginType': 'GEMINI',
            }
        }

        # Try production first
        for endpoint in [CLOUDCODE_API_URL, SANDBOX_API_URL]:
            try:
                async with httpx.AsyncClient(timeout=10.0) as client:
                    response = await client.post(
                        f'{endpoint}/v1internal:loadCodeAssist',
                        headers=headers,
                        json=load_payload
                    )
                    if response.status_code == 200:
                        data = response.json()
                        # Extract project ID from response
                        if 'cloudaicompanionProject' in data:
                            project = data['cloudaicompanionProject']
                            if isinstance(project, str):
                                return project
                            if isinstance(project, dict) and 'id' in project:
                                return project['id']
            except Exception:
                continue

        # Fallback to default
        return DEFAULT_PROJECT_ID

    async def get_user_email(self, access_token: str) -> Optional[str]:
        """Get user's email address from access token."""
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(
                'https://www.googleapis.com/oauth2/v1/userinfo',
                params={'alt': 'json'},
                headers={'Authorization': f'Bearer {access_token}'}
            )
            if response.status_code == 200:
                data = response.json()
                return data.get('email')
            return None

    async def login(
        self,
        on_progress: Optional[Callable[[str], None]] = None
    ) -> dict:
        """
        Complete OAuth login flow.

        Returns:
            Dict with: access_token, refresh_token, expires_at, project_id, email
        """
        # Generate PKCE pair
        verifier, challenge = generate_pkce_pair()

        # Start callback server
        on_progress?.('Starting local server for OAuth callback...')
        await self.start_callback_server()

        try:
            # Build auth URL
            auth_url = self.build_auth_url(verifier, challenge)

            # Return auth URL to caller (frontend will open in browser)
            on_progress?.('Waiting for OAuth callback...')

            # Wait for callback (with timeout)
            try:
                result = await asyncio.wait_for(
                    self.callback_received,
                    timeout=300.0  # 5 minutes
                )
            except asyncio.TimeoutError:
                raise Exception('OAuth callback timeout - please try again')

            # Validate state (CSRF protection)
            if not validate_state(result.get('state', ''), verifier):
                raise Exception('OAuth state mismatch - possible CSRF attack')

            code = result.get('code')
            if not code:
                raise Exception('No authorization code received')

            # Exchange code for tokens
            on_progress?.('Exchanging authorization code for tokens...')
            tokens = await self.exchange_code_for_tokens(code, verifier)

            if 'refresh_token' not in tokens:
                raise Exception('No refresh token received - please try again')

            # Get user email
            on_progress?.('Getting user info...')
            email = await self.get_user_email(tokens['access_token'])

            # Discover project
            on_progress?.('Discovering project...')
            project_id = await self.discover_project(tokens['access_token'])

            # Calculate expiry (5 minute buffer)
            expires_at = (
                time.time() +
                tokens.get('expires_in', 3600) -
                5 * 60
            )

            return {
                'access_token': tokens['access_token'],
                'refresh_token': tokens['refresh_token'],
                'expires_at': expires_at,
                'project_id': project_id,
                'email': email,
            }

        finally:
            await self.stop_callback_server()

    async def refresh_token(self, refresh_token: str, project_id: str) -> dict:
        """
        Refresh access token using refresh token.

        Returns:
            Dict with: access_token, refresh_token, expires_at, project_id
        """
        params = {
            'client_id': CLIENT_ID,
            'client_secret': CLIENT_SECRET,
            'refresh_token': refresh_token,
            'grant_type': 'refresh_token',
        }

        async with httpx.AsyncClient() as client:
            response = await client.post(
                TOKEN_URL,
                data=params,
                headers={'Content-Type': 'application/x-www-form-urlencoded'}
            )
            response.raise_for_status()
            tokens = response.json()

        # Calculate expiry (5 minute buffer)
        expires_at = (
            time.time() +
            tokens.get('expires_in', 3600) -
            5 * 60
        )

        return {
            'access_token': tokens['access_token'],
            'refresh_token': tokens.get('refresh_token', refresh_token),
            'expires_at': expires_at,
            'project_id': project_id,
        }
```

#### 1.1.3 OAuth Exceptions (`backend/oauth/exceptions.py`)

```python
"""OAuth-specific exceptions."""


class OAuthError(Exception):
    """Base OAuth exception."""
    pass


class OAuthCallbackTimeout(OAuthError):
    """OAuth callback not received within timeout."""
    pass


class OAuthStateMismatch(OAuthError):
    """OAuth state parameter mismatch (CSRF)."""
    pass


class OAuthTokenExchangeFailed(OAuthError):
    """Failed to exchange code for tokens."""
    pass


class OAuthRefreshFailed(OAuthError):
    """Failed to refresh access token."""
    pass
```

#### 1.1.4 OAuth Module Init (`backend/oauth/__init__.py`)

```python
"""OAuth module for Google Antigravity."""

from .pkce import (
    generate_code_verifier,
    generate_code_challenge,
    generate_pkce_pair,
    validate_state,
)
from .antigravity import AntigravityOAuth
from .exceptions import (
    OAuthError,
    OAuthCallbackTimeout,
    OAuthStateMismatch,
    OAuthTokenExchangeFailed,
    OAuthRefreshFailed,
)

__all__ = [
    'generate_code_verifier',
    'generate_code_challenge',
    'generate_pkce_pair',
    'validate_state',
    'AntigravityOAuth',
    'OAuthError',
    'OAuthCallbackTimeout',
    'OAuthStateMismatch',
    'OAuthTokenExchangeFailed',
    'OAuthRefreshFailed',
]
```

---

## Phase 2: Antigravity Provider

### 2.1 Create Provider File

**Location**: `backend/providers/google_antigravity.py`

**Purpose**: Implement LLMProvider interface for Antigravity models

**Implementation**:

```python
"""Google Antigravity provider implementation."""

import httpx
import json
import time
from typing import List, Dict, Any, Optional
from .base import LLMProvider
from ..settings import get_settings
from ..oauth import AntigravityOAuth, OAuthRefreshFailed

# Antigravity API endpoint
BASE_URL = "https://daily-cloudcode-pa.sandbox.googleapis.com/v1internal"

# Antigravity-specific headers
ANTIGRAVITY_HEADERS = {
    "User-Agent": "antigravity/1.11.5 darwin/arm64",
    "X-Goog-Api-Client": "google-cloud-sdk vscode_cloudshelleditor/0.1",
    "Client-Metadata": json.dumps({
        "ideType": "IDE_UNSPECIFIED",
        "platform": "PLATFORM_UNSPECIFIED",
        "pluginType": "GEMINI",
    }),
}


class GoogleAntigravityProvider(LLMProvider):
    """Google Antigravity API provider."""

    def _get_oauth_creds(self) -> dict:
        """
        Get OAuth credentials from settings.

        Returns:
            Dict with: access_token, refresh_token, expires_at, project_id

        Raises:
            Exception if not configured
        """
        settings = get_settings()

        # Check if Antigravity is configured
        if not hasattr(settings, 'google_antigravity') or not settings.google_antigravity:
            raise Exception("Google Antigravity not configured. Please complete OAuth login.")

        creds = settings.google_antigravity

        # Check if token needs refresh
        if time.time() >= creds.get('expires_at', 0):
            # Refresh token
            oauth = AntigravityOAuth()
            try:
                new_creds = await oauth.refresh_token(
                    creds['refresh_token'],
                    creds['project_id']
                )
                # Update settings
                from ..settings import update_settings
                update_settings(google_antigravity=new_creds)
                return new_creds
            except OAuthRefreshFailed as e:
                raise Exception(f"Failed to refresh Antigravity token: {e}")

        return creds

    async def query(
        self,
        model_id: str,
        messages: List[Dict[str, str]],
        timeout: float = 120.0,
        temperature: float = 0.7
    ) -> Dict[str, Any]:
        """Query Antigravity API with OAuth authentication."""

        try:
            # Get OAuth credentials (auto-refresh if needed)
            creds = self._get_oauth_creds()

            # Remove provider prefix from model_id
            model = model_id.removeprefix("google-antigravity:")

            # Convert messages to Gemini format
            contents = []
            system_instruction = None

            for msg in messages:
                if msg["role"] == "system":
                    system_instruction = {"parts": [{"text": msg["content"]}]}
                elif msg["role"] == "user":
                    contents.append({"role": "user", "parts": [{"text": msg["content"]}]})
                elif msg["role"] == "assistant":
                    contents.append({"role": "model", "parts": [{"text": msg["content"]}]})

            # Build request payload
            payload = {
                "contents": contents,
                "generationConfig": {
                    "temperature": temperature
                }
            }

            if system_instruction:
                payload["system_instruction"] = system_instruction

            async with httpx.AsyncClient(timeout=timeout) as client:
                response = await client.post(
                    f"{BASE_URL}:streamGenerateContent?alt=sse",
                    params={"project": creds["project_id"], "model": model},
                    headers={
                        "Authorization": f"Bearer {creds['access_token']}",
                        "Content-Type": "application/json",
                        "Accept": "text/event-stream",
                        **ANTIGRAVITY_HEADERS
                    },
                    json=payload
                )

                if response.status_code != 200:
                    error_text = response.text
                    # Check for rate limit
                    if response.status_code == 429:
                        # Try to extract retry delay from error
                        retry_delay = self._extract_retry_delay(error_text)
                        if retry_delay:
                            return {
                                "error": True,
                                "error_message": f"Rate limited. Retry after {retry_delay} seconds."
                            }
                    return {
                        "error": True,
                        "error_message": f"Antigravity API error: {response.status_code} - {error_text}"
                    }

                # Parse SSE response
                content = ""
                for chunk in self._parse_sse(response):
                    if "text" in chunk:
                        content += chunk["text"]

                return {"content": content, "error": False}

        except Exception as e:
            # Check if it's a configuration error
            if "not configured" in str(e):
                return {
                    "error": True,
                    "error_message": "Antigravity not configured. Please log in via Settings."
                }
            return {"error": True, "error_message": str(e)}

    def _extract_retry_delay(self, error_text: str) -> Optional[float]:
        """
        Extract retry delay from rate limit error.

        Pattern: "Your quota will reset after 39s"
        Pattern: "retryDelay": "34.074824224s"
        """
        import re

        # Pattern 1: "Your quota will reset after X[s|m|h]"
        match = re.search(r'reset after (?:(\d+)h)?(?:(\d+)m)?(\d+(?:\.\d+)?)s', error_text)
        if match:
            hours = int(match.group(1)) if match.group(1) else 0
            minutes = int(match.group(2)) if match.group(2) else 0
            seconds = float(match.group(3))
            return hours * 3600 + minutes * 60 + seconds

        # Pattern 2: "retryDelay": "X.XXs"
        match = re.search(r'"retryDelay":\s*"([0-9.]+)s"', error_text)
        if match:
            return float(match.group(1))

        # Pattern 3: "Please retry in X[ms|s]"
        match = re.search(r'Please retry in ([0-9.]+)(ms|s)', error_text)
        if match:
            value = float(match.group(1))
            unit = match.group(2)
            return value if unit == 's' else value / 1000

        return None

    def _parse_sse(self, response: httpx.Response) -> List[Dict[str, Any]]:
        """
        Parse Server-Sent Events response.

        Yields chunks of data.
        """
        buffer = ""
        for line in response.iter_lines():
            line = line.decode('utf-8') if isinstance(line, bytes) else line

            if line.startswith("data: "):
                buffer = line[6:].strip()
                try:
                    data = json.loads(buffer)
                    # Extract from response structure
                    if "response" in data:
                        response_data = data["response"]
                        if "candidates" in response_data:
                            for candidate in response_data["candidates"]:
                                if "content" in candidate:
                                    for part in candidate["content"].get("parts", []):
                                        if "text" in part:
                                            yield {"text": part["text"]}
                except json.JSONDecodeError:
                    continue
            elif line == "":
                # Empty line resets buffer
                buffer = ""

    async def get_models(self) -> List[Dict[str, Any]]:
        """
        Return available Antigravity models.

        These are hardcoded as Antigravity doesn't expose a models endpoint.
        """
        return [
            {
                "id": "google-antigravity:claude-opus-4-5-thinking",
                "name": "Claude Opus 4.5 Thinking (Antigravity)",
                "provider": "Antigravity",
                "context_length": 200000,
                "reasoning": True,
                "multimodal": True
            },
            {
                "id": "google-antigravity:claude-sonnet-4-5",
                "name": "Claude Sonnet 4.5 (Antigravity)",
                "provider": "Antigravity",
                "context_length": 200000,
                "reasoning": False,
                "multimodal": True
            },
            {
                "id": "google-antigravity:claude-sonnet-4-5-thinking",
                "name": "Claude Sonnet 4.5 Thinking (Antigravity)",
                "provider": "Antigravity",
                "context_length": 200000,
                "reasoning": True,
                "multimodal": True
            },
            {
                "id": "google-antigravity:gemini-3-flash",
                "name": "Gemini 3 Flash (Antigravity)",
                "provider": "Antigravity",
                "context_length": 1048576,
                "reasoning": True,
                "multimodal": True
            },
            {
                "id": "google-antigravity:gemini-3-pro-high",
                "name": "Gemini 3 Pro High (Antigravity)",
                "provider": "Antigravity",
                "context_length": 1048576,
                "reasoning": True,
                "multimodal": True
            },
            {
                "id": "google-antigravity:gemini-3-pro-low",
                "name": "Gemini 3 Pro Low (Antigravity)",
                "provider": "Antigravity",
                "context_length": 1048576,
                "reasoning": True,
                "multimodal": True
            },
            {
                "id": "google-antigravity:gpt-oss-120b-medium",
                "name": "GPT-OSS 120B Medium (Antigravity)",
                "provider": "Antigravity",
                "context_length": 131072,
                "reasoning": False,
                "multimodal": False
            },
        ]

    async def validate_key(self, api_key: str) -> Dict[str, Any]:
        """
        Validate Antigravity OAuth credentials.

        Unlike other providers, Antigravity uses OAuth, not API keys.
        This method is called during initial OAuth setup.
        """
        # For Antigravity, validation happens during OAuth flow
        # This is a placeholder for interface compatibility
        return {
            "success": True,
            "message": "OAuth credentials validated during login flow"
        }
```

### 2.2 Register Provider

**Location**: `backend/providers/__init__.py`

```python
"""Provider registry."""

from .base import LLMProvider
from .openrouter import OpenRouterProvider
from .groq import GroqProvider
from .ollama import OllamaProvider
from .openai import OpenAIProvider
from .anthropic import AnthropicProvider
from .google import GoogleProvider
from .mistral import MistralProvider
from .deepseek import DeepSeekProvider
from .custom_openai import CustomOpenAIProvider
from .google_antigravity import GoogleAntigravityProvider  # NEW

# Provider mapping
PROVIDERS: dict[str, LLMProvider] = {
    "openrouter": OpenRouterProvider(),
    "groq": GroqProvider(),
    "ollama": OllamaProvider(),
    "openai": OpenAIProvider(),
    "anthropic": AnthropicProvider(),
    "google": GoogleProvider(),
    "mistral": MistralProvider(),
    "deepseek": DeepSeekProvider(),
    "custom": CustomOpenAIProvider(),
    "google-antigravity": GoogleAntigravityProvider(),  # NEW
}

__all__ = ['LLMProvider', 'PROVIDERS']
```

---

## Phase 3: Token Management

### 3.1 Extend Settings Model

**Location**: `backend/settings.py`

**Add to Settings class**:

```python
# After existing API Keys, add OAuth section
# OAuth Credentials (for providers that use OAuth)
google_antigravity: Optional[dict] = None
# Structure:
# {
#     "access_token": str,
#     "refresh_token": str,
#     "expires_at": float (Unix timestamp),
#     "project_id": str,
#     "email": str
# }
```

**Add to DEFAULT_ENABLED_PROVIDERS**:

```python
DEFAULT_ENABLED_PROVIDERS = {
    "openrouter": True,
    "ollama": False,
    "groq": False,
    "direct": False,
    "custom": False,
    "google-antigravity": False,  # NEW
}
```

**Add Antigravity models to AVAILABLE_MODELS**:

```python
# After existing Google models, add:
# Google Antigravity (free, OAuth required)
{
    "id": "google-antigravity:gemini-3-flash",
    "name": "Gemini 3 Flash (Antigravity)",
    "provider": "Antigravity",
    "source": "google-antigravity",
    "is_free": True,
    "requires_oauth": True
},
{
    "id": "google-antigravity:gemini-3-pro-high",
    "name": "Gemini 3 Pro High (Antigravity)",
    "provider": "Antigravity",
    "source": "google-antigravity",
    "is_free": True,
    "requires_oauth": True
},
{
    "id": "google-antigravity:gemini-3-pro-low",
    "name": "Gemini 3 Pro Low (Antigravity)",
    "provider": "Antigravity",
    "source": "google-antigravity",
    "is_free": True,
    "requires_oauth": True
},
{
    "id": "google-antigravity:claude-opus-4-5-thinking",
    "name": "Claude Opus 4.5 Thinking (Antigravity)",
    "provider": "Antigravity",
    "source": "google-antigravity",
    "is_free": True,
    "requires_oauth": True
},
{
    "id": "google-antigravity:claude-sonnet-4-5",
    "name": "Claude Sonnet 4.5 (Antigravity)",
    "provider": "Antigravity",
    "source": "google-antigravity",
    "is_free": True,
    "requires_oauth": True
},
{
    "id": "google-antigravity:claude-sonnet-4-5-thinking",
    "name": "Claude Sonnet 4.5 Thinking (Antigravity)",
    "provider": "Antigravity",
    "source": "google-antigravity",
    "is_free": True,
    "requires_oauth": True
},
{
    "id": "google-antigravity:gpt-oss-120b-medium",
    "name": "GPT-OSS 120B Medium (Antigravity)",
    "provider": "Antigravity",
    "source": "google-antigravity",
    "is_free": True,
    "requires_oauth": True
},
```

---

## Phase 4: Settings Integration

### 4.1 Add OAuth Endpoint to FastAPI

**Location**: `backend/main.py`

**Add endpoint for OAuth login initiation**:

```python
from backend.oauth import AntigravityOAuth, OAuthCallbackTimeout, OAuthStateMismatch

# OAuth state storage (in-memory for simplicity, could be Redis)
oauth_flows: Dict[str, dict] = {}

class OAuthLoginRequest(BaseModel):
    """Request to initiate OAuth login."""
    provider: str


class OAuthPollRequest(BaseModel):
    """Request to poll OAuth status."""
    flow_id: str


@app.post("/api/oauth/login")
async def initiate_oauth_login(request: OAuthLoginRequest):
    """
    Initiate OAuth login for a provider.

    Returns flow_id for frontend to poll.
    """
    if request.provider != "google-antigravity":
        raise HTTPException(status_code=400, detail=f"Unsupported provider: {request.provider}")

    # Generate flow ID
    flow_id = str(uuid.uuid4())

    # Start OAuth flow in background
    oauth = AntigravityOAuth()

    async def oauth_task():
        try:
            # Run login with progress callback
            async def on_progress(message: str):
                # Update flow status
                oauth_flows[flow_id]["progress"] = message

            creds = await oauth.login(on_progress=on_progress)

            # Store credentials
            settings = get_settings()
            settings.google_antigravity = creds

            # Update enabled providers
            if not settings.enabled_providers:
                settings.enabled_providers = {}
            settings.enabled_providers["google-antigravity"] = True

            save_settings(settings)

            # Mark flow as complete
            oauth_flows[flow_id] = {
                "status": "complete",
                "email": creds.get("email"),
                "progress": "Authentication successful"
            }
        except Exception as e:
            # Mark flow as failed
            oauth_flows[flow_id] = {
                "status": "failed",
                "error": str(e),
                "progress": f"Failed: {str(e)}"
            }

    # Initialize flow
    oauth_flows[flow_id] = {
        "status": "pending",
        "progress": "Initializing..."
    }

    # Start background task
    asyncio.create_task(oauth_task())

    # Return flow ID and auth URL
    # Note: Auth URL is generated during login, so we need to get it
    # For simplicity, let's modify AntigravityOAuth to return URL first
    return {"flow_id": flow_id}


@app.get("/api/oauth/status/{flow_id}")
async def get_oauth_status(flow_id: str):
    """Get OAuth flow status."""
    if flow_id not in oauth_flows:
        raise HTTPException(status_code=404, detail="OAuth flow not found")

    return oauth_flows[flow_id]


@app.post("/api/oauth/logout")
async def logout_oauth(provider: str):
    """Logout from OAuth provider."""
    if provider != "google-antigravity":
        raise HTTPException(status_code=400, detail=f"Unsupported provider: {provider}")

    settings = get_settings()
    settings.google_antigravity = None
    if settings.enabled_providers:
        settings.enabled_providers.pop("google-antigravity", None)

    save_settings(settings)

    return {"status": "logged_out"}
```

### 4.2 Update Settings API

**Update `/api/settings` endpoint**:

```python
# In get_app_settings(), add:
"google_antigravity_set": bool(settings.google_antigravity),
"google_antigravity_email": settings.google_antigravity.get("email") if settings.google_antigravity else None,
```

---

## Phase 5: Frontend OAuth UI

### 5.1 Add Antigravity Section to Provider Settings

**Location**: `frontend/src/components/settings/ProviderSettings.jsx`

**Add new section**:

```jsx
// Add Antigravity icon import (or create placeholder)
import googleAntigravityIcon from '../../assets/icons/google.svg';  // Reuse or create new

// Update component props:
const ProviderSettings = ({
    // ... existing props
    googleAntigravitySet,
    handleLoginAntigravity,
    isLoggingInAntigravity,
    antigravityLoginResult,
    antigravityEmail,
}) => { ... }

// In component, add after Groq section:

{/* Google Antigravity (OAuth) */}
<form className="api-key-section" onSubmit={e => e.preventDefault()}>
    <label>
        <img src={googleAntigravityIcon} alt="" className="provider-icon" />
        Google Antigravity (OAuth)
    </label>
    {googleAntigravitySet && antigravityEmail && (
        <div className="key-status set">
            ✓ Logged in as <strong>{antigravityEmail}</strong>
        </div>
    )}
    {googleAntigravitySet && !antigravityEmail && (
        <div className="key-status set">✓ Connected</div>
    )}
    {!googleAntigravitySet && (
        <div className="key-status not-set">Not configured</div>
    )}
    <div className="api-key-input-row">
        <button
            className="test-button oauth-button"
            onClick={handleLoginAntigravity}
            disabled={isLoggingInAntigravity || googleAntigravitySet}
        >
            {isLoggingInAntigravity ? 'Connecting...' : (googleAntigravitySet ? 'Logout' : 'Login with Google')}
        </button>
    </div>
    {antigravityLoginResult && (
        <div className={`test-result ${antigravityLoginResult.success ? 'success' : 'error'}`}>
            {antigravityLoginResult.message}
        </div>
    )}
    <p className="api-key-hint">
        Free access to Gemini 3, Claude 4.5, GPT-OSS via Google account.
        <br />
        <a href="https://cloud.google.com" target="_blank" rel="noopener noreferrer">
            Manage Google account
        </a>
    </p>
</form>
```

### 5.2 Create OAuth Login Component

**Location**: `frontend/src/components/settings/OAuthLoginModal.jsx` (NEW)

```jsx
import React, { useState, useEffect } from 'react';

export default function OAuthLoginModal({
    isOpen,
    onClose,
    provider,
    flowId,
}) {
    const [status, setStatus] = useState(null);
    const [progress, setProgress] = useState('');

    // Poll for OAuth status
    useEffect(() => {
        if (!isOpen || !flowId) return;

        const pollInterval = setInterval(async () => {
            try {
                const response = await fetch(`/api/oauth/status/${flowId}`);
                const data = await response.json();
                setStatus(data.status);
                setProgress(data.progress || '');

                // If complete or failed, stop polling
                if (data.status === 'complete') {
                    clearInterval(pollInterval);
                    setTimeout(() => {
                        window.location.reload();  // Refresh to update UI
                    }, 1000);
                } else if (data.status === 'failed') {
                    clearInterval(pollInterval);
                }
            } catch (error) {
                console.error('Failed to poll OAuth status:', error);
            }
        }, 1000);  // Poll every second

        return () => clearInterval(pollInterval);
    }, [isOpen, flowId]);

    // Initiate OAuth login when modal opens
    useEffect(() => {
        if (isOpen && !flowId) {
            initiateLogin();
        }
    }, [isOpen]);

    const initiateLogin = async () => {
        try {
            const response = await fetch('/api/oauth/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ provider }),
            });
            const data = await response.json();

            // Open auth URL in new tab
            if (data.auth_url) {
                window.open(data.auth_url, '_blank');
            }
        } catch (error) {
            setStatus('failed');
            setProgress(`Failed to initiate login: ${error.message}`);
        }
    };

    if (!isOpen) return null;

    return (
        <div className="modal-overlay">
            <div className="oauth-login-modal">
                <h2>Connecting to {provider}</h2>

                {status === 'pending' && (
                    <div className="oauth-status pending">
                        <div className="spinner"></div>
                        <p>{progress}</p>
                        <p className="hint">
                            Browser should open automatically. If not,{' '}
                            <button onClick={initiateLogin}>click here</button>
                        </p>
                    </div>
                )}

                {status === 'complete' && (
                    <div className="oauth-status complete">
                        <div className="success-icon">✓</div>
                        <p>Authentication successful!</p>
                        <p>Redirecting...</p>
                    </div>
                )}

                {status === 'failed' && (
                    <div className="oauth-status failed">
                        <div className="error-icon">✗</div>
                        <p>Authentication failed</p>
                        <p className="error-detail">{progress}</p>
                        <button onClick={onClose}>Close</button>
                    </div>
                )}

                <button className="modal-close" onClick={onClose}>×</button>
            </div>
        </div>
    );
}
```

### 5.3 Update Settings Component

**Location**: `frontend/src/components/settings/ProviderSettings.jsx`

**Add state management**:

```jsx
// In Settings.jsx, add:
const [googleAntigravitySet, setGoogleAntigravitySet] = useState(false);
const [antigravityEmail, setAntigravityEmail] = useState(null);
const [isLoggingInAntigravity, setIsLoggingInAntigravity] = useState(false);
const [antigrativityLoginResult, setAntigravityLoginResult] = useState(null);
const [oauthModalOpen, setOAuthModalOpen] = useState(false);
const [oauthFlowId, setOAuthFlowId] = useState(null);

// In useEffect, load initial state:
useEffect(() => {
    setGoogleAntigravitySet(settings?.google_antigravity_set || false);
    setAntigravityEmail(settings?.google_antigravity_email || null);
}, [settings]);

// Add handler:
const handleLoginAntigravity = async () => {
    if (googleAntigravitySet) {
        // Logout
        try {
            const response = await fetch('/api/oauth/logout', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ provider: 'google-antigravity' }),
            });
            setGoogleAntigravitySet(false);
            setAntigravityEmail(null);
            setAntigrativityLoginResult({ success: true, message: 'Logged out successfully' });
        } catch (error) {
            setAntigrativityLoginResult({
                success: false,
                message: `Logout failed: ${error.message}`
            });
        }
    } else {
        // Login - open OAuth modal
        setOAuthModalOpen(true);
    }
};

// Pass props to ProviderSettings:
<ProviderSettings
    // ... existing props
    googleAntigravitySet={googleAntigravitySet}
    handleLoginAntigravity={handleLoginAntigravity}
    isLoggingInAntigravity={isLoggingInAntigravity}
    antigravityLoginResult={antigravityLoginResult}
    antigravityEmail={antigravityEmail}
/>

// Add OAuth modal:
{oauthModalOpen && (
    <OAuthLoginModal
        isOpen={oauthModalOpen}
        onClose={() => setOAuthModalOpen(false)}
        provider="Google Antigravity"
        flowId={oauthFlowId}
    />
)}
```

### 5.4 Add CSS Styling

**Location**: `frontend/src/App.css` or create `OAuthLoginModal.css`

```css
/* OAuth modal styles */
.modal-overlay {
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    bottom: 0;
    background: rgba(0, 0, 0, 0.7);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 1000;
}

.oauth-login-modal {
    background: var(--card-bg);
    border-radius: 12px;
    padding: 2rem;
    max-width: 400px;
    width: 90%;
    position: relative;
    box-shadow: 0 10px 40px rgba(0, 0, 0, 0.3);
}

.oauth-login-modal h2 {
    margin-top: 0;
    margin-bottom: 1.5rem;
    color: var(--text-primary);
}

.oauth-status {
    text-align: center;
    padding: 2rem 0;
}

.oauth-status.pending .spinner {
    width: 40px;
    height: 40px;
    border: 3px solid var(--border-color);
    border-top-color: var(--accent-color);
    border-radius: 50%;
    animation: spin 1s linear infinite;
    margin: 0 auto 1rem;
}

@keyframes spin {
    to { transform: rotate(360deg); }
}

.oauth-status.complete .success-icon {
    font-size: 3rem;
    color: #10b981;
    margin-bottom: 1rem;
}

.oauth-status.failed .error-icon {
    font-size: 3rem;
    color: #ef4444;
    margin-bottom: 1rem;
}

.hint {
    font-size: 0.9rem;
    color: var(--text-muted);
}

.hint button {
    background: none;
    border: none;
    color: var(--accent-color);
    text-decoration: underline;
    cursor: pointer;
    padding: 0;
}

.modal-close {
    position: absolute;
    top: 1rem;
    right: 1rem;
    background: none;
    border: none;
    font-size: 1.5rem;
    color: var(--text-muted);
    cursor: pointer;
    padding: 0.5rem;
    line-height: 1;
}

.modal-close:hover {
    color: var(--text-primary);
}

.oauth-button {
    background: var(--accent-color) !important;
}

.api-key-section.oauth button {
    width: auto;
    padding-left: 1.5rem;
    padding-right: 1.5rem;
}
```

---

## Phase 6: Council Integration

### 6.1 Update Provider Routing

**Location**: `backend/council.py`

**Already implemented** - `get_provider_for_model()` handles prefix-based routing. Antigravity models use `google-antigravity:` prefix, so no changes needed.

### 6.2 Update Model Filtering

**Location**: `frontend/src/utils/modelHelpers.js`

**Add Antigravity to source filtering**:

```javascript
// Update getProviderInfo or add:
export const getProviderInfo = (modelId) => {
    const id = modelId.toLowerCase();

    if (id.startsWith('google-antigravity:')) {
        return {
            name: 'Antigravity',
            icon: 'google.svg',
            source: 'google-antigravity',
            isFree: true,
            requiresOAuth: true
        };
    }

    // ... existing logic
};
```

---

## Phase 7: Testing & Validation

### 7.1 Unit Tests

**Location**: `tests/test_oauth_antigravity.py` (NEW)

```python
import pytest
import asyncio
from backend.oauth import (
    generate_pkce_pair,
    validate_state,
    AntigravityOAuth
)
from backend.oauth.exceptions import OAuthStateMismatch


class TestPKCE:
    def test_generate_verifier(self):
        verifier = generate_code_verifier()
        assert len(verifier) >= 43
        assert all(c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~' for c in verifier)

    def test_generate_challenge(self):
        verifier = generate_code_verifier()
        challenge = generate_code_challenge(verifier)
        assert len(challenge) > 0
        assert verifier != challenge

    def test_validate_state_valid(self):
        state = generate_code_verifier()
        assert validate_state(state, state)

    def test_validate_state_invalid(self):
        state1 = generate_code_verifier()
        state2 = generate_code_verifier()
        assert not validate_state(state1, state2)


class TestAntigravityOAuth:
    @pytest.mark.asyncio
    async def test_build_auth_url(self):
        oauth = AntigravityOAuth()
        verifier, challenge = generate_pkce_pair()
        url = oauth.build_auth_url(verifier, challenge)

        assert 'accounts.google.com' in url
        assert 'code_challenge=' + challenge in url
        assert 'state=' + verifier in url
        assert 'access_type=offline' in url

    @pytest.mark.asyncio
    async def test_callback_server_start_stop(self):
        oauth = AntigravityOAuth()
        await oauth.start_callback_server()
        assert oauth.server is not None
        await oauth.stop_callback_server()

    @pytest.mark.asyncio
    async def test_extract_retry_delay(self):
        from backend.providers.google_antigravity import GoogleAntigravityProvider
        provider = GoogleAntigravityProvider()

        # Test various error formats
        assert provider._extract_retry_delay("Your quota will reset after 39s") == 39.0
        assert provider._extract_retry_delay("retryDelay: 34.074824224s") == 34.074824224
        assert provider._extract_retry_delay("Please retry in 500ms") == 0.5
        assert provider._extract_retry_delay("no delay here") is None


class TestProviderIntegration:
    @pytest.mark.asyncio
    async def test_get_models(self):
        from backend.providers.google_antigravity import GoogleAntigravityProvider
        provider = GoogleAntigravityProvider()
        models = await provider.get_models()

        assert len(models) == 7
        model_ids = [m['id'] for m in models]
        assert 'google-antigravity:gemini-3-flash' in model_ids
        assert 'google-antigravity:claude-sonnet-4-5' in model_ids
```

### 7.2 Integration Tests

**Test Scenario 1: OAuth Login Flow**

```python
# tests/test_oauth_integration.py
import pytest
import httpx


@pytest.mark.asyncio
async def test_oauth_login_flow():
    """Test complete OAuth login flow."""
    # This test requires manual intervention or mocked responses
    # For automated testing, mock the HTTP requests

    from backend.oauth import AntigravityOAuth
    from unittest.mock import AsyncMock, patch

    oauth = AntigravityOAuth()

    # Mock callback server
    with patch.object(oauth, 'start_callback_server', new=AsyncMock()):
        with patch.object(oauth, 'stop_callback_server', new=AsyncMock()):
            # Mock HTTP responses
            async with httpx.AsyncClient() as client:
                # ... mock implementations

            # Run login (would normally block for browser)
            # For testing, skip actual login
            pass
```

**Test Scenario 2: Token Refresh**

```python
@pytest.mark.asyncio
async def test_token_refresh():
    """Test token refresh logic."""
    from backend.providers.google_antigravity import GoogleAntigravityProvider
    from backend.settings import update_settings

    provider = GoogleAntigravityProvider()

    # Set up expired token
    expired_creds = {
        'access_token': 'expired_token',
        'refresh_token': 'valid_refresh_token',
        'expires_at': time.time() - 100,  # Expired 100s ago
        'project_id': 'test-project'
    }

    update_settings(google_antigravity=expired_creds)

    # Mock refresh API
    with patch('backend.oauth.AntigravityOAuth.refresh_token') as mock_refresh:
        mock_refresh.return_value = {
            'access_token': 'new_token',
            'refresh_token': 'new_refresh_token',
            'expires_at': time.time() + 3600,
            'project_id': 'test-project'
        }

        # Call query - should trigger refresh
        # (In real implementation, this happens automatically)

        # Verify new token saved
        settings = get_settings()
        assert settings.google_antigravity['access_token'] == 'new_token'
```

### 7.3 Manual Testing Checklist

**Before Merge**:

- [ ] OAuth login completes successfully
- [ ] Access token is stored in settings.json
- [ ] Refresh token works after expiry
- [ ] Models appear in dropdown
- [ ] Can query Antigravity models
- [ ] Rate limit errors handled gracefully
- [ ] Logout removes credentials
- [ ] Multiple concurrent requests work
- [ ] SSE streaming works correctly

**Browser Testing**:

- [ ] Chrome
- [ ] Firefox
- [ ] Safari
- [ ] Edge

**Security Testing**:

- [ ] State parameter validated (CSRF protection)
- [ ] Token only accessible from localhost
- [ ] Credentials not sent to frontend (only status)
- [ ] HTTPS used for all OAuth requests

---

## Phase 8: Documentation

### 8.1 Update README.md

**Add to "LLM API Keys" section**:

```markdown
| Provider | Get API Key / Auth |
|----------|-------------------|
| OpenRouter | [openrouter.ai/keys](https://openrouter.ai/keys) |
| Groq | [console.groq.com/keys](https://console.groq.com/keys) |
| OpenAI | [platform.openai.com/api-keys](https://platform.openai.com/api-keys) |
| Anthropic | [console.anthropic.com](https://console.anthropic.com/) |
| Google AI | [aistudio.google.com/apikey](https://aistudio.google.com/apikey) |
| Mistral | [console.mistral.ai/api-keys/](https://console.mistral.ai/api-keys/) |
| DeepSeek | [platform.deepseek.com](https://platform.deepseek.com/) |
| **Google Antigravity** | **OAuth via Settings** (Free) |
```

**Add new section**:

```markdown
### Google Antigravity (Free)

Antigravity provides free access to premium AI models through your Google account:

**Available Models:**
- Gemini 3 Flash (1M context, reasoning)
- Gemini 3 Pro High/Low (1M context, reasoning)
- Claude 4.5 Sonnet (200K context, multimodal)
- Claude 4.5 Sonnet Thinking (200K context, reasoning)
- Claude 4.5 Opus Thinking (200K context, reasoning)
- GPT-OSS 120B Medium (131K context)

**Setup:**
1. Go to **Settings** → **LLM API Keys**
2. Click **Login with Google** (Antigravity section)
3. Authenticate with your Google account in the browser
4. Grant permissions to Cloud Code Assist
5. Select Antigravity models in council configuration

**Rate Limits:**
Antigravity is a sandbox environment with rate limits. If you encounter 429 errors, wait for the quota to reset (error message shows approximate time).

**Troubleshooting:**
- **Port 51121 in use**: OAuth callback uses localhost:51121. Close conflicting process or the system will handle it.
- **Token expired**: Re-login to refresh credentials.
- **Rate limited**: Wait for quota reset or use alternative provider.
```

### 8.2 Add Changelog Entry

**Location**: `CHANGELOG.md` (if exists) or create

```markdown
## [Unreleased]

### Added
- **Google Antigravity OAuth provider**: Free access to Gemini 3, Claude 4.5, GPT-OSS models via Google account
- OAuth 2.0 with PKCE security
- Automatic token refresh
- 7 new models with up to 1M token context
- Multimodal support (text + images)

### Changed
- Updated provider routing to support `google-antigravity:` prefix
- Enhanced model filtering for OAuth-required providers
- Improved rate limit error handling with retry delay extraction
```

### 8.3 Add API Documentation

**Location**: `docs/api.md` or add to existing

```markdown
## OAuth Endpoints

### POST /api/oauth/login

Initiate OAuth login for a provider.

**Request:**
```json
{
  "provider": "google-antigravity"
}
```

**Response:**
```json
{
  "flow_id": "uuid-string"
}
```

### GET /api/oauth/status/{flow_id}

Poll OAuth login status.

**Response (pending):**
```json
{
  "status": "pending",
  "progress": "Waiting for OAuth callback..."
}
```

**Response (complete):**
```json
{
  "status": "complete",
  "email": "user@example.com",
  "progress": "Authentication successful"
}
```

**Response (failed):**
```json
{
  "status": "failed",
  "error": "OAuth state mismatch",
  "progress": "Failed: ..."
}
```

### POST /api/oauth/logout

Logout from OAuth provider and clear credentials.

**Request:**
```json
{
  "provider": "google-antigravity"
}
```

**Response:**
```json
{
  "status": "logged_out"
}
```
```

---

## Implementation Checklist

### Backend Tasks

#### OAuth Infrastructure
- [ ] Create `backend/oauth/` module structure
- [ ] Implement `pkce.py` utilities
- [ ] Implement `antigravity.py` OAuth flow
- [ ] Implement `exceptions.py` for OAuth errors
- [ ] Add OAuth module to `backend/providers/__init__.py`

#### Provider Implementation
- [ ] Create `backend/providers/google_antigravity.py`
- [ ] Implement `query()` with OAuth auth
- [ ] Implement `get_models()` with Antigravity models
- [ ] Implement `validate_key()` (placeholder for OAuth)
- [ ] Add SSE streaming support
- [ ] Add rate limit detection and retry delay extraction
- [ ] Register provider in `PROVIDERS` dict

#### Settings Integration
- [ ] Add `google_antigravity` field to Settings class
- [ ] Add `google-antigravity` to DEFAULT_ENABLED_PROVIDERS
- [ ] Add Antigravity models to AVAILABLE_MODELS
- [ ] Add OAuth endpoints to FastAPI
- [ ] Update `/api/settings` endpoint with Antigravity status
- [ ] Add token refresh logic to provider

### Frontend Tasks

#### Components
- [ ] Create `OAuthLoginModal.jsx`
- [ ] Add Antigravity section to `ProviderSettings.jsx`
- [ ] Add OAuth status polling logic
- [ ] Add OAuth button click handlers
- [ ] Add logout functionality

#### Styling
- [ ] Add OAuth modal CSS
- [ ] Add OAuth button styles
- [ ] Add status indicator styles
- [ ] Add spinner/loading animation

#### Integration
- [ ] Update Settings.jsx state management
- [ ] Connect OAuth flow to API endpoints
- [ ] Add OAuth status to settings display
- [ ] Update model filtering for Antigravity
- [ ] Add Antigravity icon to provider icons

### Testing Tasks
- [ ] Write unit tests for PKCE utilities
- [ ] Write unit tests for OAuth flow
- [ ] Write unit tests for provider
- [ ] Write integration tests for token refresh
- [ ] Manual OAuth login testing
- [ ] Manual model query testing
- [ ] Rate limit handling testing
- [ ] Cross-browser testing
- [ ] Security audit (state validation, localhost-only)

### Documentation Tasks
- [ ] Update README.md with Antigravity setup
- [ ] Add OAuth troubleshooting section
- [ ] Document API endpoints
- [ ] Add changelog entry
- [ ] Update provider comparison table
- [ ] Add rate limit documentation

### Security Tasks
- [ ] Verify PKCE implementation
- [ ] Verify state parameter validation
- [ ] Verify localhost-only callback server
- [ ] Verify credentials not exposed to frontend
- [ ] Verify HTTPS for all OAuth requests
- [ ] Verify token storage in `data/` (gitignored)

---

## Potential Issues & Mitigation

### Issue 1: Port 51121 Conflict

**Problem**: Another process using port 51121

**Mitigation**:
1. Check if port is in use before starting server
2. Provide manual code input fallback (as PI does)
3. Use alternative port (e.g., 51122) with dynamic redirect URI

**Implementation**:

```python
# In antigravity.py, try multiple ports
for port in [51121, 51122, 51123]:
    try:
        server = await asyncio.start_server(..., port=port)
        break
    except OSError:
        continue
```

### Issue 2: Concurrent Token Refresh

**Problem**: Multiple requests try to refresh token simultaneously

**Mitigation**:
1. Use file locking (like PI does)
2. Use in-memory token refresh semaphore
3. Cache active token during refresh

**Implementation**:

```python
# Add to AntigravityProvider
from threading import Lock

class GoogleAntigravityProvider(LLMProvider):
    def __init__(self):
        self._refresh_lock = Lock()

    async def _get_oauth_creds(self):
        with self._refresh_lock:
            # Only one refresh at a time
            # ... existing refresh logic
```

### Issue 3: SSE Parsing Edge Cases

**Problem**: SSE events may span multiple lines or have incomplete JSON

**Mitigation**:
1. Buffer incomplete JSON
2. Handle empty data: events
3. Skip comment lines (starting with `:`)

**Implementation**:

```python
def _parse_sse(self, response):
    buffer = ""
    for line in response.iter_lines():
        line = line.decode('utf-8') if isinstance(line, bytes) else line

        if line.startswith("data: "):
            buffer += line[6:].strip()
            if line == "":  # Empty line ends event
                try:
                    data = json.loads(buffer)
                    yield data
                    buffer = ""
                except json.JSONDecodeError:
                    continue
```

### Issue 4: Rate Limit Message Formats

**Problem**: Error messages may change over time

**Mitigation**:
1. Extract delays with multiple regex patterns
2. Fall back to default retry if no delay found
3. Log unknown error formats for improvement

---

## Estimated Timeline

| Phase | Tasks | Effort | Days |
|--------|---------|-------|
| **Phase 1**: OAuth Infrastructure | 4 files, ~500 LOC | 1.0 |
| **Phase 2**: Antigravity Provider | 1 file, ~400 LOC | 0.75 |
| **Phase 3**: Token Management | Settings updates | 0.25 |
| **Phase 4**: Settings Integration | API endpoints, settings model | 0.75 |
| **Phase 5**: Frontend OAuth UI | 2 components, ~300 LOC | 1.0 |
| **Phase 6**: Council Integration | Minor updates | 0.25 |
| **Phase 7**: Testing & Validation | Unit + integration tests | 0.75 |
| **Phase 8**: Documentation | README, API docs | 0.5 |
| **Total** | **22+ files, ~1500 LOC** | **5.25 days** |

---

## Success Criteria

The implementation is complete when:

1. ✅ Users can log in to Antigravity via OAuth in Settings
2. ✅ Antigravity models appear in model selection dropdown
3. ✅ Users can query Antigravity models in council
4. ✅ Tokens automatically refresh when expired
5. ✅ Rate limits are handled gracefully
6. ✅ Users can logout and clear credentials
7. ✅ SSE streaming works for long responses
8. ✅ All unit tests pass
9. ✅ Documentation is updated
10. ✅ Manual testing across browsers succeeds

---

## References

- [PI Coding Agent Antigravity OAuth Implementation](/tmp/pi-oauth-antigravity-research.md)
- [OAuth 2.0 RFC 6749](https://tools.ietf.org/html/rfc6749)
- [PKCE RFC 7636](https://tools.ietf.org/html/rfc7636)
- [Google Cloud Code Assist API](https://cloud.google.com/developer-tools)
- [llm-council-plus Architecture](/home/will/tools/llm-council-plus/README.md)

---

**Document Version**: 1.0
**Last Updated**: January 7, 2026
**Author**: AI Research & Planning Module
