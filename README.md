# PASETO Token Demo (PHP)

A hands-on demonstration of **PASETO** (Platform-Agnostic Security Tokens) using the [`paragonie/paseto`](https://github.com/paragonie/paseto) library.

---

## What is PASETO?

PASETO is a specification for secure, stateless tokens — a **safer alternative to JWT**.

Unlike JWT, PASETO removes *algorithm agility*: there is no `alg` header for an attacker to manipulate. Each version ships with one fixed cipher suite, so you can't accidentally choose a weak algorithm or fall into the `alg: none` trap.

### Token Format

```
version.purpose.payload[.footer]

v2.local.xxxxxx...          ← encrypted (symmetric)
v2.public.xxxxxx...         ← signed, not encrypted (asymmetric)
```

| Segment | Values | Meaning |
|---|---|---|
| `version` | `v1`, `v2` | Locks the cipher suite |
| `purpose` | `local`, `public` | local = encrypted · public = signed |
| `payload` | base64url | Ciphertext or signed JSON |
| `footer` | base64url (optional) | Unencrypted, but authenticated metadata |

---

## Purposes

### `local` — Symmetric Encryption

- One shared secret key used by both issuer and verifier.
- Payload is **encrypted** with XChaCha20-Poly1305 (AEAD, nonce-misuse resistant).
- Use when only your own server(s) need to read the token (e.g. session cookies, remember-me tokens).

```php
$key = SymmetricKey::generate(new Version2());

$token = Builder::getLocal($key, new Version2())
    ->setSubject('user_42')
    ->setIssuedAt()
    ->setExpiration(new DateTime('+1 hour'))
    ->set('role', 'admin')
    ->toString();
// → v2.local.xxxxxx...

$parsed = (new Parser())
    ->setKey($key)
    ->addRule(new NotExpired())
    ->parse($token);

echo $parsed->get('sub');   // user_42
echo $parsed->get('role');  // admin
```

### `public` — Asymmetric Signing

- Issuer signs with the **private key**; verifier checks with the **public key**.
- Payload is **not encrypted** — anyone can read it, but no one can forge it.
- Use for service-to-service trust, OAuth tokens, or anywhere the receiver only needs to verify authenticity.

```php
$secretKey = AsymmetricSecretKey::generate(new Version2());
$publicKey  = $secretKey->getPublicKey();

$token = Builder::getPublic($secretKey, new Version2())
    ->setSubject('service_billing')
    ->setIssuer('auth.example.com')
    ->setAudience('api.example.com')
    ->setIssuedAt()
    ->setExpiration(new DateTime('+30 minutes'))
    ->toString();
// → v2.public.xxxxxx...

$parsed = (new Parser())
    ->setKey($publicKey)
    ->setPurpose(Purpose::public())
    ->addRule(new NotExpired())
    ->parse($token);

echo $parsed->get('iss');  // auth.example.com
```

---

## Registered Claims

These are the standard PASETO/JWT claims supported by the Builder:

| Claim | Method | Description |
|---|---|---|
| `sub` | `setSubject()` | Subject (who the token is about) |
| `iss` | `setIssuer()` | Issuer |
| `aud` | `setAudience()` | Audience |
| `iat` | `setIssuedAt()` | Issued at (DateTime) |
| `exp` | `setExpiration()` | Expiry (DateTime) |
| `nbf` | `setNotBefore()` | Not valid before (DateTime) |
| `jti` | `setJti()` | Unique token ID |
| custom | `set($key, $val)` | Any arbitrary claim |

---

## Validation Rules

Rules are checked during `parse()`. Any violation throws an exception.

```php
use ParagonIE\Paseto\Rules\NotExpired;
use ParagonIE\Paseto\Rules\IssuedBy;
use ParagonIE\Paseto\Rules\ForAudience;
use ParagonIE\Paseto\Rules\ValidAt;

$parser = (new Parser())
    ->setKey($key)
    ->addRule(new NotExpired())
    ->addRule(new IssuedBy('auth.example.com'))
    ->addRule(new ForAudience('api.example.com'))
    ->addRule(new ValidAt());   // checks iat, nbf, exp together
```

---

## Security Properties

### Tamper Detection

Appending or changing any byte in a `v2.local` token invalidates its AEAD authentication tag — decryption fails immediately.

```php
$tampered = $token . 'XXXX';
(new Parser())->setKey($key)->parse($tampered); // throws
```

### Wrong Key

Decrypting with any key other than the one used to encrypt always fails.

```php
$wrongKey = SymmetricKey::generate(new Version2());
(new Parser())->setKey($wrongKey)->parse($token); // throws
```

---

## PASETO vs JWT

| Feature | JWT | PASETO |
|---|---|---|
| Algorithm choice | Developer picks (HS256, RS256, `none`…) | Fixed per version |
| `alg: none` attack | Possible | Impossible |
| Encrypted tokens | JWE — complex, rarely used | Built-in (`v2.local`) |
| Signed tokens | JWS — common | Built-in (`v2.public`) |
| Nonce-misuse resistance | Depends on algorithm | Yes (XChaCha20 large nonce) |
| Stateless sessions | Not recommended | Not recommended |

> Neither PASETO nor JWT should be used to eliminate server-side session storage. They have no built-in replay protection within the validity window.

---

## Project Structure

```
├── index.php          ← HTML demo (run via a PHP server)
├── vendor/
│   └── paragonie/
│       ├── paseto/    ← Core library (Version1, Version2, Builder, Parser…)
│       └── ...
└── README.md
```

---

## Running the Demo

```bash
php -S localhost:8000
```

Then open `http://localhost:8000` in your browser.

---

## Version 2 Cipher Suite

| Purpose | Algorithm |
|---|---|
| `v2.local` (encrypt) | XChaCha20-Poly1305 (AEAD) |
| `v2.public` (sign) | Ed25519 |
| Key derivation | HKDF-SHA384 (for the nonce) |
