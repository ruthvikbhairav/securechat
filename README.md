# SecureChat

SecureChat is a browser-based, end-to-end encrypted messaging demo built with
Flask, SQLite, and the native Web Crypto API.

The browser encrypts message content before it is sent to the server. The
server acts as a relay and stores ciphertext plus encrypted message keys; it
does not receive message plaintext or private keys.

> **Important:** This is an educational/demo application. It has not been
> independently audited and should not be used for sensitive production
> communication without additional security work.

## Features

- Account registration and session-based login.
- Browser-generated RSA key pair for every registered account.
- Hybrid message encryption using RSA-OAEP and AES-GCM.
- A fresh AES key and random IV for every message.
- Each AES key is wrapped for both the recipient and the sender.
- Private keys stored locally in the browser's IndexedDB.
- Contact list with unread-message badges.
- Incoming messages and unread counts refreshed every 2 seconds.
- Thread deletion.
- Responsive public homepage and chat application.

## Encryption flow

```text
Sender browser                         Flask server             Recipient browser
--------------                         ------------             -----------------
Generate AES-256 key                   Store ciphertext          Fetch ciphertext
Encrypt message with AES-GCM           Store IV                  Unwrap AES key
Wrap AES key with recipient public key  Store recipient wrapper   Decrypt locally
Wrap AES key with sender public key     Store sender wrapper
Send encrypted payload
```

### Cryptographic primitives

- **Asymmetric encryption:** RSA-OAEP, 2048-bit modulus, SHA-256.
- **Symmetric encryption:** AES-GCM, 256-bit key.
- **Initialization vector:** 96 random bits per message.
- **Public-key format:** Base64-encoded SPKI.
- **Private-key storage:** Browser IndexedDB, keyed by username.

The server stores public keys and encrypted message data only. Passwords are
used for authentication and are stored as Werkzeug password hashes; they are
not used to encrypt messages.

## Requirements

- Python 3.9 or newer.
- A modern browser with Web Crypto API and IndexedDB support.
- Flask 3 or newer, installed from `requirements.txt`.

## Installation and development

From the project directory:

```bash
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\\Scripts\\activate
python -m pip install -r requirements.txt
python app.py
```

Open the public homepage at:

```text
http://127.0.0.1:5000/
```

Select **Launch App** or open the chat application directly at:

```text
http://127.0.0.1:5000/app
```

The SQLite database is created automatically from `schema.sql` the first time
the application starts. The local database has been removed from this
repository so a fresh checkout starts empty.

## Configuration

Environment variables supported by the application:

| Variable | Default | Purpose |
|---|---|---|
| `SECURECHAT_SECRET` | Demo fallback value | Flask session signing secret. Set a long random value outside local development. |
| `SECURECHAT_DB` | `./securechat.db` | SQLite database path. |
| `PORT` | `5000` | Port used by the Flask development server. |
| `FLASK_DEBUG` | `0` | Set to `1` to enable Flask debug mode during development only. |

Example:

```bash
export SECURECHAT_SECRET="replace-with-a-long-random-secret"
export PORT=5000
python app.py
```

## Using the application

1. Open the homepage and launch the app.
2. Register an account. The browser generates the account's RSA key pair.
3. Open the app in a second browser profile or private window.
4. Register a second account.
5. Select the other account from the contact list and send a message.
6. The recipient sees an unread badge beside the sender. The badge is cleared
   when that conversation is opened.

A private key is device-local. Logging in from a different browser or device
will fail unless that device has its own key for the account; there is no key
backup or recovery mechanism.

## HTTP API

The API uses the Flask session cookie created during login. All endpoints
except registration and login require an authenticated session.

| Method | Path | Description | Auth |
|---|---|---|---|
| `POST` | `/api/register` | Create an account and save its public key. | No |
| `POST` | `/api/login` | Authenticate and create a session. | No |
| `POST` | `/api/logout` | End the current session. | Yes |
| `GET` | `/api/me` | Return the current user's ID and username. | Yes |
| `GET` | `/api/users` | List other users and their unread message counts. | Yes |
| `GET` | `/api/users/<username>/pubkey` | Return a user's public key. | Yes |
| `POST` | `/api/messages` | Store an encrypted message payload. | Yes |
| `GET` | `/api/messages/<peer_id>` | Return a conversation using the requesting user's wrapped keys. | Yes |
| `POST` | `/api/messages/<peer_id>/read` | Mark received messages from that contact as read. | Yes |
| `DELETE` | `/api/messages/<peer_id>` | Delete both directions of a conversation. | Yes |

An encrypted message submitted to `/api/messages` contains:

- `recipientId`
- `ciphertext`
- `iv`
- `wrappedKey` — AES key wrapped for the recipient.
- `senderWrappedKey` — AES key wrapped for the sender.

The server does not decrypt or validate the cryptographic contents of these
blobs; the browser performs encryption and decryption.

## Project structure

```text
.
├── app.py
├── requirements.txt
├── schema.sql
├── templates/
│   ├── landing.html       # Public homepage
│   └── index.html         # Chat application UI
└── static/
    ├── css/
    │   ├── landing.css
    │   └── styles.css
    └── js/
        ├── app.js          # UI, API calls, polling, and key storage
        └── crypto.js       # Web Crypto encryption and decryption
```

## Security and production limitations

Before using a deployment beyond local development, at minimum:

- Serve the application over HTTPS.
- Set a strong, unique `SECURECHAT_SECRET`.
- Use a persistent, access-controlled database location.
- Add CSRF protection, rate limiting, security headers, and stronger request
  validation.
- Use a production WSGI server instead of Flask's development server.
- Review session-cookie settings and deployment proxy configuration.
- Add key rotation, key verification, forward secrecy, and a secure key
  backup/recovery design if those properties are required.
- Add automated tests and perform an independent cryptographic/security audit.

Deleting a conversation removes the server's ciphertext rows, but it cannot
recover messages that have already been copied by another party. Clearing
browser storage removes the local private key and makes messages on that
browser impossible to decrypt.
