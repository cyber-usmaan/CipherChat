```text
 ██████╗██╗██████╗ ██╗  ██╗███████╗██████╗  ██████╗██╗  ██╗ █████╗ ████████╗
██╔════╝██║██╔══██╗██║  ██║██╔════╝██╔══██╗██╔════╝██║  ██║██╔══██╗╚══██╔══╝
██║     ██║██████╔╝███████║█████╗  ██████╔╝██║     ███████║███████║   ██║
██║     ██║██╔═══╝ ██╔══██║██╔══╝  ██╔══██╗██║     ██╔══██║██╔══██║   ██║
╚██████╗██║██║     ██║  ██║███████╗██║  ██║╚██████╗██║  ██║██║  ██║   ██║
 ╚═════╝╚═╝╚═╝     ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝
```
<p align="center">
  <strong>Private messaging. Secure file sharing. Your local network.</strong>
</p>

<p align="center">
  A lightweight, end-to-end encrypted communication platform built for local networks and laptop hotspots.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Node.js-18%2B-73ED02?style=flat-square&logo=nodedotjs&logoColor=black" />
  <img src="https://img.shields.io/badge/Encryption-AES--256--GCM-73ED02?style=flat-square" />
  <img src="https://img.shields.io/badge/Network-Local%20Only-73ED02?style=flat-square" />
  <img src="https://img.shields.io/badge/Frontend-Vanilla%20JS-73ED02?style=flat-square&logo=javascript&logoColor=black" />
</p>

---

## 01. Overview

**CipherChat** is a local-network messaging and file-sharing application built around cryptographic key agreement and symmetric encryption.

The application uses **X25519 (Elliptic-Curve Diffie–Hellman)** to establish shared secrets between users and **AES-256-GCM** to encrypt messages and files.

The server handles authentication, communication, and ciphertext storage. Encryption and decryption take place in the users' browsers.

### Core features

- **Private messaging:** End-to-end encrypted one-to-one conversations.
- **Key exchange:** X25519 Diffie–Hellman key agreement.
- **Key derivation:** HKDF-SHA256.
- **Message encryption:** AES-256-GCM with authenticated additional data.
- **File transfer:** Encrypted 256 KB chunks with SHA-256 integrity verification.
- **Message history:** Up to 500 encrypted messages per conversation.
- **Offline delivery:** Temporary queue for text messages.
- **Drops:** Public file sharing with automatic seven-day expiration.
- **Account management:** Administrator-controlled approval, suspension, and revocation.
- **Transport security:** Optional HTTPS for local network connections.

> **Project status:** Functional application for trusted local networks and laptop hotspots. Not designed for public internet deployment.

---

## 02. Cryptographic Architecture

The main purpose of CipherChat is to demonstrate how two users can establish a common encryption key without directly transmitting that key.

### Cryptographic workflow

```text
       ALICE                                  BOB
  ┌───────────────┐                     ┌───────────────┐
  │ Private Key A │                     │ Private Key B │
  │  Public Key A │                     │  Public Key B │
  └───────┬───────┘                     └───────┬───────┘
          │                                     │
          └──────── X25519 KEY EXCHANGE ────────┘
                          │
                   SHARED SECRET
                          │
                    HKDF-SHA256
                          │
                  SHARED AES KEY
                          │
                   AES-256-GCM
                          │
                  ENCRYPTED MESSAGE
                          │
                    LOCAL SERVER
                          │
                  ENCRYPTED MESSAGE
                          │
                    AES-256-GCM
                          │
                  ORIGINAL MESSAGE
```

### Cryptographic algorithms

| Purpose | Algorithm | Parameters |
|---|---|---|
| Key agreement | X25519 (ECDH) | 256-bit keys |
| Key derivation | HKDF-SHA256 | 256-bit output |
| Message encryption | AES-256-GCM | 256-bit key |
| File encryption | AES-256-GCM | Fresh IV per chunk |
| Authentication | GCM authentication tag | 128 bits |
| Message integrity | GCM + AAD | Authenticated encryption |
| File integrity | SHA-256 | 256-bit digest |
| Private key protection | PBKDF2-HMAC-SHA256 | 200,000 iterations |
| Password hashing | Scrypt | N=16384, r=8, p=1 |
| Session generation | Cryptographically secure random | 256 bits |

---

## 03. Installation and Setup

### Requirements

- Node.js 18 or newer.
- npm.
- Modern browser with WebCrypto X25519 support.
- OpenSSL for HTTPS certificate generation.
- Windows, macOS, or Linux.

### Step 1. Install dependencies

Open a terminal inside the CipherChat project directory.

```bash
npm install
```

### Step 2. Create user accounts

Create an account:

```bash
node admin.js add alice "Alice Example" "a-long-password-1"
```

Create another account:

```bash
node admin.js add bob "Bob Example" "another-long-password-2"
```

### Step 3. Approve accounts

```bash
node admin.js approve alice
node admin.js approve bob
```

### Step 4. Start the server

```bash
npm start
```

The server listens on port 3000.

### Step 5. Open the application

```text
http://localhost:3000
```

Sign in using Alice's or Bob's credentials.

---

## 04. Running on a Laptop Hotspot

HTTPS is required for WebCrypto encryption when accessing the application from other devices.

The following instructions use Windows PowerShell.

### Step 1. Enable Mobile Hotspot

Navigate to:

`Settings → Network & internet → Mobile hotspot`

Find the hotspot adapter's IPv4 address:

```powershell
ipconfig
```

The default Windows hotspot address is commonly:

```text
192.168.137.1
```

### Step 2. Generate an HTTPS certificate

Ensure the `data` directory exists, then execute:

```powershell
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout data\key.pem -out data\cert.pem -subj "/CN=cipherchat" -addext "subjectAltName=IP:192.168.137.1,DNS:localhost"
```

Replace the IP address if necessary.

### Step 3. Start the HTTPS server

```powershell
$env:TLS_CERT="data\cert.pem"
$env:TLS_KEY="data\key.pem"
npm start
```

### Step 4. Connect devices

| Device | URL |
|---|---|
| Host laptop | `https://localhost:3000` |
| Connected phones | `https://192.168.137.1:3000` |

A self-signed certificate warning is expected. For proper certificate validation, install a trusted certificate on each device.

### Step 5. Stop the server

Press:

```text
CTRL + C
```

Or execute:

```bash
npm run stop
```

---

## 05. Administration Commands

All commands must be executed from the project directory.

| Command | Purpose |
|---|---|
| `node admin.js add <username> "<name>" <password>` | Create account |
| `node admin.js approve <username>` | Approve or restore account |
| `node admin.js suspend <username>` | Temporarily disable account |
| `node admin.js revoke <username>` | Permanently revoke account |
| `node admin.js list` | Display registered accounts |
| `node admin.js passwd <username> <current> <new>` | Change password |
| `node admin.js stop` | Stop server |

### Account rules

- Usernames: 3–32 lowercase letters, numbers, underscores, dots, or hyphens.
- Passwords: Minimum 10 characters.
- New accounts require administrator approval.
- Suspended accounts can be restored.
- Revoked accounts cannot be restored.

A password change requires the current password because the user's encrypted private key must be re-encrypted.

---

## 06. Using CipherChat

### Private messaging

1. Sign in using an approved account.
2. Select a contact.
3. Write a message and press Enter.
4. Use Shift+Enter for a new line.
5. Messages are encrypted before transmission.
6. The recipient decrypts messages locally.

### File transfer

1. Open a conversation.
2. Select the attachment icon.
3. Choose a file.
4. The application splits it into 256 KB chunks.
5. Each chunk is encrypted before transmission.
6. The recipient verifies the complete file and downloads it.

Both users must be online.

### Public Drops

1. Sign in.
2. Open the Drops panel.
3. Upload a file.
4. Share the public Drops page.

Drops are not encrypted and can be downloaded by anyone on the network.

---

## 07. Technical Specifications

### Application limits

| Feature | Limit |
|---|---|
| Message length | 4,000 characters |
| Stored history loaded | 500 messages per conversation |
| Offline queue | 500 messages per recipient |
| Live file transfer | 100 MB |
| File chunk size | 256 KB |
| Public Drop size | 500 MB |
| Total Drops storage | 5 GB |
| Drop expiration | 7 days |
| Session lifetime | 2 hours |
| Login failures | 10 per IP / 15 minutes |

### API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/login` | Authentication |
| POST | `/api/logout` | Logout |
| GET | `/api/me` | Current profile |
| GET | `/api/contacts` | Contact list |
| GET | `/api/history/:peer` | Encrypted history |
| PUT | `/api/drops` | Upload file |
| GET | `/api/drops` | List Drops |
| GET | `/api/drops/:id/download` | Download file |
| DELETE | `/api/drops/:id` | Delete file |

Socket.IO handles real-time message relaying, presence, file transfers, and account updates.

### Project structure

```text
CipherChat/
│
├── package.json
├── package-lock.json
├── server.js
├── admin.js
│
├── lib/
│   ├── store.js
│   └── drops.js
│
├── public/
│   ├── index.html
│   ├── app.js
│   ├── style.css
│   ├── drops.html
│   ├── drops.js
│   └── stack.html
│
├── test/
│   ├── crypto-check.js
│   ├── drops-check.js
│   └── account-check.js
│
├── data/
│   ├── db.json
│   ├── messages.jsonl
│   ├── drops.json
│   └── drops/
│
└── README.md
```

---

## 08. Testing

CipherChat includes automated tests for cryptographic operations, account management, and file sharing.

### Cryptography tests

```bash
node test/crypto-check.js
```

Tests include:

- Password hashing.
- Private key encryption and unlocking.
- Alice-to-Bob encryption and decryption.
- Bob-to-Alice encryption and decryption.
- Fresh IV generation.
- Modified AAD rejection.
- Ciphertext tampering detection.
- Third-party decryption rejection.

### Drops tests

```powershell
$env:DROP_TEST_USER="alice"
$env:DROP_TEST_PASS="a-long-password-1"
node test/drops-check.js
```

### Account tests

Use a dedicated test account:

```powershell
$env:ACCOUNT_TEST_USER="testuser"
$env:ACCOUNT_TEST_PASS="password"
node test/account-check.js
```

### Manual testing

Test the following using two connected devices:

- Real-time messaging.
- Message history after reloading.
- Typing indicators and unread counters.
- Live file transfer.
- Account suspension and revocation.

---

## 09. Security Considerations

CipherChat demonstrates important cryptographic concepts, but it is not a fully hardened secure communication platform.

| Protection | Limitation |
|---|---|
| X25519 key agreement | No independent public-key verification |
| AES-256-GCM | Requires unique IVs for each encryption under a key |
| Encrypted message history | Long-term keys provide no forward secrecy |
| Encrypted private keys | Server receives passwords during authentication |
| HTTPS | Self-signed certificates require trust configuration |
| SHA-256 file hashing | Detects corruption, not malicious replacement of the expected hash |
| Access control | Does not protect against a malicious server administrator |

**Important limitations:**

- The server stores encrypted private keys and receives the account password during login. A malicious server operator could compromise key confidentiality.
- There is no forward secrecy. Compromise of a long-term private key can expose historical messages.
- Public-key fingerprints are displayed but not independently verified.
- The server can observe communication metadata.
- Drops are publicly accessible and unencrypted.
- Sessions and offline queues are stored in memory.

CipherChat is intended for educational use and small trusted teams, not for protecting sensitive information against the server operator.

---

# 10. Cryptographic Working: Step-by-Step Explanation

This section explains the cryptographic process behind CipherChat, from account creation to message encryption and decryption.

## 10.1 Diffie–Hellman Key Exchange (X25519)

The fundamental problem in secure communication is:

**How can Alice and Bob establish the same secret key without sending that secret key over the network?**

CipherChat solves this using X25519, an elliptic-curve Diffie–Hellman key agreement algorithm.

Traditional Diffie–Hellman uses modular arithmetic over finite fields. X25519 performs the corresponding key agreement using Curve25519 elliptic-curve mathematics.

### Step 1. Generate private keys

Alice generates a private key:

```text
Private Key A = a
```

Bob generates a private key:

```text
Private Key B = b
```

These private keys are randomly generated and kept secret.

### Step 2. Generate public keys

Each user calculates a public key from their private key.

Conceptually:

\[
A = aG
\]

\[
B = bG
\]

Where:

- \(a\) = Alice's private key.
- \(b\) = Bob's private key.
- \(G\) = Curve25519 base point.
- \(A\) = Alice's public key.
- \(B\) = Bob's public key.

The public keys can safely be shared.

```text
Alice                         Bob
  |                            |
  |------ Public Key A ------->|
  |<----- Public Key B --------|
  |                            |
```

### Step 3. Calculate the shared secret

Alice combines her private key with Bob's public key:

\[
S_A = aB
\]

Bob combines his private key with Alice's public key:

\[
S_B = bA
\]

Because of the mathematical properties of elliptic-curve scalar multiplication:

\[
a(bG) = b(aG)
\]

Therefore:

\[
\boxed{S_A = S_B}
\]

Both users independently calculate the same shared secret.

<text color="success" weight="semibold" size="sm">Result: Both users now possess the same secret without transmitting it.</text>

The server only relays the public keys and does not receive the shared secret.

---

## 10.2 HKDF-SHA256: Deriving the AES Key

The raw X25519 shared secret is not used directly as the message encryption key.

Instead, CipherChat uses HKDF (HMAC-based Key Derivation Function) with SHA-256.

Its purpose is to transform the shared secret into a suitable cryptographic encryption key.

The HKDF process has two stages:

**1. Extract**

\[
PRK = HMAC\text{-}SHA256(Salt,S)
\]

**2. Expand**

\[
K = HKDF\text{-}Expand(PRK,Info,32)
\]

Where:

- \(S\) = X25519 shared secret.
- `Salt` = the implementation's sorted conversation identifiers.
- `Info` = `lan-chat/v2 AES-256-GCM`.
- 32 bytes = 256-bit AES key.

Both Alice and Bob use the same shared secret, salt, and info value.

Therefore:

\[
\boxed{K_A = K_B}
\]

The result is a 256-bit AES encryption key.

**Why use HKDF?**

- Converts shared secret material into a cryptographic key.
- Produces a fixed-length output.
- Separates keys by purpose using the info parameter.
- Provides a standard, well-studied derivation process.

---

## 10.3 AES-256-GCM: Encrypting Messages

After deriving the common AES key, CipherChat uses AES-256-GCM to encrypt messages.

AES is a symmetric encryption algorithm.

Unlike Diffie–Hellman, which establishes a shared secret, AES uses that shared secret to encrypt and decrypt actual data.

### AES-256 parameters

| Parameter | Value |
|---|---|
| Algorithm | AES |
| Key size | 256 bits |
| Block size | 128 bits |
| Mode | GCM |
| IV/Nonce | 96 bits |
| Authentication tag | 128 bits |

### Step 1. Alice writes a message

Suppose Alice sends:

```text
Hello Bob, this is a secret message.
```

The browser obtains the conversation's AES key.

### Step 2. Generate a random IV

A fresh random 96-bit IV is generated for the encryption operation.

```text
IV = Random 96-bit value
```

The IV does not need to be secret, so it can accompany the ciphertext.

However, it must not be reused with the same AES-GCM key.

### Step 3. Create Additional Authenticated Data

CipherChat uses AAD to bind a message to its context.

Conceptually:

```text
msg|sender|recipient|messageId|timestamp
```

AAD is not encrypted, but it is authenticated.

This helps prevent a ciphertext from being accepted in a different message context.

### Step 4. Encrypt the plaintext

The encryption operation is:

\[
C = AES\text{-}256\text{-}GCM(K,IV,P,AAD)
\]

Where:

- \(K\) = shared AES key.
- \(IV\) = fresh random initialization vector.
- \(P\) = plaintext message.
- \(AAD\) = authenticated additional data.
- \(C\) = ciphertext and authentication tag.

The result is sent to the server.

```text
Original Message
       |
       v
 AES-256-GCM
       |
       v
┌──────────────────────┐
│ IV                   │
│ Ciphertext           │
│ Authentication Tag  │
│ Message Metadata     │
└──────────────────────┘
       |
       v
      SERVER
```

The server stores and relays the encrypted payload.

It cannot decrypt the message using the ciphertext alone.

---

## 10.4 AES-256-GCM: Decrypting Messages

When Bob receives Alice's encrypted message:

1. The browser retrieves the corresponding conversation key.
2. It extracts the IV, ciphertext, authentication tag, and message context.
3. It reconstructs the same AAD.
4. AES-GCM verifies the authentication tag.
5. If verification succeeds, the original plaintext is returned.
6. If verification fails, decryption is rejected.

Mathematically:

\[
P = AES\text{-}256\text{-}GCM^{-1}(K,IV,C,AAD)
\]

The key, IV, ciphertext, and AAD must match the original encryption operation.

**Important:** GCM provides both confidentiality and authenticity. An attacker cannot modify the encrypted message and produce a valid authentication tag without the key.

---

## 10.5 Encrypting Files in Chunks

Large files are not encrypted as one enormous message.

CipherChat divides files into 256 KB chunks.

For each chunk:

1. Read the next portion of the file.
2. Generate a fresh random 96-bit IV.
3. Construct file-specific AAD.
4. Encrypt using AES-256-GCM.
5. Transmit the encrypted chunk.
6. Repeat until the file is complete.

File AAD follows this structure:

```text
file|sender|recipient|fileId|chunkIndex
```

This binds each encrypted chunk to its sender, recipient, file, and position.

### File integrity verification

Before transmission, the application calculates:

\[
H = SHA256(File)
\]

After receiving and reassembling the file, the recipient calculates:

\[
H' = SHA256(ReceivedFile)
\]

The verification condition is:

\[
\boxed{H = H'}
\]

If the hashes differ, the file is discarded rather than offered as a valid download.

This ensures that the reconstructed file matches the expected original content.

---

## 10.6 Protecting Private Keys

The X25519 private keys must remain protected even when the application is not running.

CipherChat uses PBKDF2-HMAC-SHA256 to derive a key-encryption key from the user's password.

### Key protection process

1. Generate a random salt.
2. Apply PBKDF2-HMAC-SHA256 with 200,000 iterations.
3. Derive a 256-bit wrapping key.
4. Encrypt the private key using AES-256-GCM.
5. Store the encrypted private key and associated encryption parameters.

Conceptually:

\[
K_{wrap}=PBKDF2(P,Salt,200000)
\]

\[
EncryptedKey=AES\text{-}GCM(K_{wrap},IV,PrivateKey)
\]

During login, the browser uses the entered password to derive the same wrapping key and decrypt the private key.

The unlocked key is imported as a non-extractable WebCrypto key and retained in IndexedDB.

Signing out removes the locally stored unlocked key.

---

## 10.7 Complete Cryptographic Communication Flow

The entire CipherChat communication process can be summarized as follows:

```text
                 ACCOUNT CREATION
                        |
                        v
                Generate X25519 Keys
                        |
              ┌─────────┴─────────┐
              v                   v
         Private Key A       Private Key B
              |                   |
              v                   v
        Encrypt Private      Encrypt Private
           Key A                Key B
              |                   |
              └─────────┬─────────┘
                        |
                  USER SIGN-IN
                        |
                        v
                Unlock Private Key
                        |
                        v
                 X25519 ECDH
                        |
                        v
                 SHARED SECRET
                        |
                        v
                   HKDF-SHA256
                        |
                        v
                SHARED AES KEY
                        |
                        v
                 USER WRITES MSG
                        |
                        v
                Generate Fresh IV
                        |
                        v
                 Create Message AAD
                        |
                        v
                 AES-256-GCM
                        |
                        v
                  CIPHERTEXT
                        |
                        v
                 SERVER RELAY
                        |
                        v
                RECIPIENT RECEIVES
                        |
                        v
                 AES-GCM VERIFICATION
                        |
                 ┌──────┴──────┐
                 v             v
             VALID TAG      INVALID TAG
                 |             |
                 v             v
             DECRYPT        REJECT
                 |
                 v
             PLAINTEXT
```

### Final cryptographic summary

| Stage | Algorithm | Main responsibility |
|---|---|---|
| 1 | X25519 | Establish a common secret |
| 2 | HKDF-SHA256 | Derive a 256-bit encryption key |
| 3 | AES-256-GCM | Encrypt and authenticate messages |
| 4 | Random 96-bit IV | Ensure nonce uniqueness |
| 5 | AAD | Authenticate message context |
| 6 | AES-256-GCM decryption | Verify and recover plaintext |
| 7 | SHA-256 | Verify complete file integrity |
| 8 | PBKDF2-HMAC-SHA256 | Derive private-key wrapping key |
| 9 | Scrypt | Secure password storage |

**The central idea behind CipherChat:**

Diffie–Hellman establishes the shared secret, HKDF converts it into an encryption key, and AES-256-GCM protects the actual communication.

The server handles the delivery, but the cryptographic operations happen in the users' browsers.

---

<p align="center">

**CIPHERCHAT**

*Private communication. Cryptographic protection. Local collaboration.*

</p>
