#  CAS OAuth2 Client

A Python script for authenticating against a CAS server using the OAuth 2.0 Authorization Code Flow and retrieving user profile attributes.

## Features

- Authenticate users via CAS login page
- Retrieve OAuth 2.0 authorization code
- Exchange authorization code for access token
- Fetch user profile attributes
- Encrypt and securely store retrieved data
- Read and decrypt previously saved encrypted files
- Includes signature and watermark metadata for attribution/integrity tracking

## Requirements

- Python 3.8+
- A valid CAS OAuth2 client configuration
- Internet access to the CAS server

## Installation

Clone the repository:
```bash
git clone https://github.com/your-username/oauth2.git
cd atu-cas-oauth2-client
