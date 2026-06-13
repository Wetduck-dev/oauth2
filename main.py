#!/usr/bin/env python3
"""
ATU CAS OAuth2 Client
Secure GitHub-ready version.

This script authenticates against a CAS server using the OAuth 2.0
Authorization Code Flow and retrieves user profile attributes.

Configuration is loaded from environment variables.
"""

import os
import sys
import json
import base64
import hashlib
from datetime import datetime
from urllib.parse import urlparse, parse_qs, urljoin

import requests
from bs4 import BeautifulSoup
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import getpass


# ==========================================================
# Configuration (Loaded from Environment Variables)
# ==========================================================

CAS_BASE_URL = os.getenv("CAS_BASE_URL")
CLIENT_ID = os.getenv("CLIENT_ID")
REDIRECT_URI = os.getenv("REDIRECT_URI")
CLIENT_SECRET_ENV = os.getenv("CLIENT_SECRET")

if not CAS_BASE_URL:
    print("❌ CAS_BASE_URL environment variable is required.")
    sys.exit(1)

if not CLIENT_ID:
    print("❌ CLIENT_ID environment variable is required.")
    sys.exit(1)

if not REDIRECT_URI:
    print("❌ REDIRECT_URI environment variable is required.")
    sys.exit(1)


# ==========================================================
# Utility Functions
# ==========================================================

def derive_key(password: str, salt: bytes) -> bytes:
    """Derive encryption key using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))


def encrypt_data(data: dict, password: str) -> dict:
    """Encrypt JSON data using Fernet symmetric encryption."""
    salt = os.urandom(16)
    key = derive_key(password, salt)
    fernet = Fernet(key)

    encrypted = fernet.encrypt(json.dumps(data, indent=2).encode())

    return {
        "encrypted_data": base64.b64encode(encrypted).decode(),
        "salt": base64.b64encode(salt).decode(),
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": 100000
    }


def decrypt_data(package: dict, password: str) -> dict | None:
    """Decrypt encrypted JSON package."""
    try:
        salt = base64.b64decode(package["salt"])
        encrypted_data = base64.b64decode(package["encrypted_data"])
        key = derive_key(password, salt)
        fernet = Fernet(key)
        decrypted = fernet.decrypt(encrypted_data)
        return json.loads(decrypted.decode())
    except Exception as e:
        print(f"❌ Decryption failed: {e}")
        return None


# ==========================================================
# CAS OAuth2 Client
# ==========================================================

class CASClient:
    """
    CAS OAuth2 Client implementing Authorization Code Flow.
    """

    def __init__(self, base_url, client_id, client_secret, redirect_uri):
        self.base_url = base_url.rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.session = requests.Session()

    def login_and_get_profile(self, username: str, password: str) -> dict | None:
        """Perform OAuth2 Authorization Code Flow and fetch user profile."""

        print("🔹 Step 1: Request authorization page")

        auth_url = f"{self.base_url}/cas/oauth2.0/authorize"
        auth_params = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": "profile"
        }

        try:
            response = self.session.get(auth_url, params=auth_params, timeout=30)
        except requests.exceptions.RequestException as e:
            print(f"❌ Connection error: {e}")
            return None

        soup = BeautifulSoup(response.text, "html.parser")
        execution = soup.find("input", {"name": "execution"})

        if not execution:
            print("❌ Execution token not found.")
            return None

        execution_value = execution.get("value")

        print("🔹 Step 2: Submit login form")

        form = soup.find("form")
        login_url = urljoin(response.url, form.get("action"))

        login_data = {
            "username": username,
            "password": password,
            "execution": execution_value,
            "_eventId": "submit"
        }

        response = self.session.post(login_url, data=login_data, allow_redirects=False)

        if response.status_code == 200:
            print("❌ Login failed.")
            return None

        print("🔹 Step 3: Extract authorization code")

        auth_code = None
        while response.is_redirect:
            location = response.headers.get("Location")
            parsed = urlparse(location)
            params = parse_qs(parsed.query)

            if "code" in params:
                auth_code = params["code"][0]
                break

            response = self.session.get(location, allow_redirects=False)

        if not auth_code:
            print("❌ Authorization code not found.")
            return None

        print("🔹 Step 4: Exchange code for access token")

        token_url = f"{self.base_url}/cas/oauth2.0/token"
        token_data = {
            "grant_type": "authorization_code",
            "code": auth_code,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "redirect_uri": self.redirect_uri
        }

        response = self.session.post(token_url, data=token_data)

        if response.status_code != 200:
            print("❌ Failed to retrieve access token.")
            return None

        token_json = response.json()
        access_token = token_json.get("access_token")

        print("🔹 Step 5: Retrieve user profile")

        profile_url = f"{self.base_url}/cas/oauth2.0/profile"
        headers = {"Authorization": f"Bearer {access_token}"}

        response = self.session.get(profile_url, headers=headers)

        if response.status_code != 200:
            print("❌ Failed to retrieve profile.")
            return None

        return {
            "profile": response.json(),
            "token_response": token_json,
            "timestamp": datetime.utcnow().isoformat()
        }


# ==========================================================
# Main CLI
# ==========================================================

def main():
    print("=== ATU CAS OAuth2 Client ===\n")

    client_secret = CLIENT_SECRET_ENV or getpass.getpass("Client Secret: ")
    username = input("Username: ")
    password = getpass.getpass("Password: ")

    client = CASClient(
        CAS_BASE_URL,
        CLIENT_ID,
        client_secret,
        REDIRECT_URI
    )

    result = client.login_and_get_profile(username, password)

    if not result:
        print("❌ Authentication failed.")
        return

    print("\n✅ Authentication successful.")
    print(json.dumps(result["profile"], indent=2))

    print("\n🔐 Save encrypted output? (y/n)")
    if input().lower() == "y":
        enc_pass = getpass.getpass("Encryption password: ")
        package = encrypt_data(result, enc_pass)

        with open("user_attributes_encrypted.json", "w") as f:
            json.dump(package, f, indent=2)

        print("✅ Encrypted file saved.")


if __name__ == "__main__":
    main()
