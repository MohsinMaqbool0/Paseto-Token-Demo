<?php
require __DIR__ . '/vendor/autoload.php';

use ParagonIE\Paseto\Builder;
use ParagonIE\Paseto\Parser;
use ParagonIE\Paseto\Keys\SymmetricKey;
use ParagonIE\Paseto\Keys\AsymmetricSecretKey;
use ParagonIE\Paseto\Protocol\Version2;
use ParagonIE\Paseto\Rules\NotExpired;
use ParagonIE\Paseto\Purpose;

// ── Generate keys ─────────────────────────────────────────────────────────────
$symmetricKey = SymmetricKey::generate(new Version2());
$secretKey    = AsymmetricSecretKey::generate(new Version2());
$publicKey    = $secretKey->getPublicKey();

// ── Build tokens ──────────────────────────────────────────────────────────────
$localToken = Builder::getLocal($symmetricKey, new Version2())
    ->setSubject('user_42')
    ->setIssuedAt()
    ->setExpiration(new DateTime('+1 hour'))
    ->set('role', 'admin')
    ->toString();

$publicToken = Builder::getPublic($secretKey, new Version2())
    ->setSubject('service_billing')
    ->setIssuer('auth.example.com')
    ->setAudience('api.example.com')
    ->setIssuedAt()
    ->setExpiration(new DateTime('+30 minutes'))
    ->toString();

// ── Parse tokens ──────────────────────────────────────────────────────────────
$parsedLocal = (new Parser())
    ->setKey($symmetricKey)
    ->addRule(new NotExpired())
    ->parse($localToken);

$parsedPublic = (new Parser())
    ->setKey($publicKey)
    ->setPurpose(Purpose::public())
    ->addRule(new NotExpired())
    ->parse($publicToken);

// ── Decode public token payload (it's just base64, not encrypted) ─────────────
$parts         = explode('.', $publicToken);
$rawPayload    = base64_decode(strtr($parts[2], '-_', '+/') . '==');
$decodedPublic = json_decode($rawPayload, true);

// ── Tamper / wrong-key tests ───────────────────────────────────────────────────
$tamperError = '';
try {
    (new Parser())->setKey($symmetricKey)->parse($localToken . 'XXXX');
} catch (\Exception $e) {
    $tamperError = $e->getMessage() ?: 'Decryption authentication failed.';
}

$wrongKeyError = '';
try {
    (new Parser())->setKey(SymmetricKey::generate(new Version2()))->parse($localToken);
} catch (\Exception $e) {
    $wrongKeyError = $e->getMessage() ?: 'MAC verification failed.';
}

// ── Split token into parts for display ────────────────────────────────────────
function tokenParts(string $token): array {
    return explode('.', $token);
}

$lParts = tokenParts($localToken);
$pParts = tokenParts($publicToken);
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>PASETO Token Demo</title>
<style>
  :root {
    --bg:        #0f1117;
    --surface:   #1a1d2e;
    --border:    #2e3150;
    --accent:    #7c6af7;
    --green:     #22c55e;
    --red:       #ef4444;
    --yellow:    #f59e0b;
    --text:      #e2e8f0;
    --muted:     #94a3b8;
    --token-v:   #a78bfa;
    --token-p:   #38bdf8;
    --token-pl:  #f472b6;
    --token-ft:  #fb923c;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg);
    color: var(--text);
    font-family: 'Segoe UI', system-ui, sans-serif;
    line-height: 1.6;
    padding: 2rem 1rem;
  }
  .container { max-width: 900px; margin: 0 auto; }

  header { text-align: center; margin-bottom: 3rem; }
  header h1 { font-size: 2.2rem; color: var(--accent); letter-spacing: .03em; }
  header p  { color: var(--muted); margin-top: .5rem; font-size: 1rem; }

  .badge {
    display: inline-block;
    padding: .15rem .55rem;
    border-radius: 999px;
    font-size: .7rem;
    font-weight: 700;
    letter-spacing: .06em;
    text-transform: uppercase;
  }
  .badge-local  { background: #312e81; color: #a5b4fc; }
  .badge-public { background: #164e63; color: #7dd3fc; }
  .badge-ok     { background: #14532d; color: #86efac; }
  .badge-fail   { background: #450a0a; color: #fca5a5; }

  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 1.5rem;
    margin-bottom: 1.5rem;
  }
  .card-header {
    display: flex;
    align-items: center;
    gap: .75rem;
    margin-bottom: 1.25rem;
    padding-bottom: .75rem;
    border-bottom: 1px solid var(--border);
  }
  .card-header h2 { font-size: 1.05rem; font-weight: 600; }
  .card-header .step {
    width: 28px; height: 28px;
    border-radius: 50%;
    background: var(--accent);
    color: #fff;
    font-weight: 700;
    font-size: .85rem;
    display: flex; align-items: center; justify-content: center;
    flex-shrink: 0;
  }

  .label {
    font-size: .72rem;
    font-weight: 600;
    letter-spacing: .08em;
    text-transform: uppercase;
    color: var(--muted);
    margin-bottom: .35rem;
  }
  .block { margin-bottom: 1.1rem; }

  .token-box {
    background: #0a0c14;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: .75rem 1rem;
    font-family: 'Cascadia Code', 'Fira Code', monospace;
    font-size: .78rem;
    word-break: break-all;
    line-height: 1.8;
  }
  .token-box .t-ver  { color: var(--token-v);  }
  .token-box .t-pur  { color: var(--token-p);  }
  .token-box .t-pay  { color: var(--token-pl); }
  .token-box .t-dot  { color: var(--muted); opacity: .5; }

  .claims-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
    gap: .75rem;
  }
  .claim-item {
    background: #0d0f1e;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: .6rem .9rem;
  }
  .claim-key   { font-size: .7rem; color: var(--muted); text-transform: uppercase; letter-spacing: .06em; }
  .claim-value { font-size: .9rem; font-family: monospace; color: var(--text); margin-top: .2rem; word-break: break-all; }

  .info-box {
    background: #0d1117;
    border-left: 3px solid var(--accent);
    border-radius: 0 8px 8px 0;
    padding: .7rem 1rem;
    font-size: .85rem;
    color: var(--muted);
    margin-bottom: 1rem;
  }

  .result-row {
    display: flex;
    align-items: flex-start;
    gap: .75rem;
    padding: .75rem 1rem;
    background: #0d0f1e;
    border: 1px solid var(--border);
    border-radius: 8px;
    margin-bottom: .75rem;
  }
  .result-icon { font-size: 1.1rem; flex-shrink: 0; margin-top: .1rem; }
  .result-title { font-weight: 600; font-size: .9rem; margin-bottom: .2rem; }
  .result-desc  { font-size: .82rem; color: var(--muted); font-family: monospace; }

  .compare-table { width: 100%; border-collapse: collapse; font-size: .85rem; }
  .compare-table th {
    background: #12152a;
    padding: .6rem 1rem;
    text-align: left;
    color: var(--muted);
    font-weight: 600;
    text-transform: uppercase;
    font-size: .72rem;
    letter-spacing: .06em;
  }
  .compare-table td {
    padding: .55rem 1rem;
    border-bottom: 1px solid var(--border);
    vertical-align: middle;
  }
  .compare-table tr:last-child td { border-bottom: none; }
  .compare-table .good { color: var(--green); }
  .compare-table .bad  { color: var(--red); }

  .section-title {
    font-size: .75rem;
    font-weight: 700;
    letter-spacing: .1em;
    text-transform: uppercase;
    color: var(--accent);
    margin: 2rem 0 .75rem;
  }
</style>
</head>
<body>
<div class="container">

  <header>
    <h1>PASETO Token Demo</h1>
    <p>Platform-Agnostic Security Tokens &mdash; a safer alternative to JWT &mdash; using <code>paragonie/paseto</code> v2</p>
  </header>

  <!-- ── HOW A TOKEN IS STRUCTURED ──────────────────────────────────────── -->
  <p class="section-title">Token Structure</p>
  <div class="card">
    <div class="info-box">
      Every PASETO token is three or four dot-separated segments:
      <strong style="color:var(--token-v)">version</strong><span style="color:var(--muted)">.</span><strong style="color:var(--token-p)">purpose</strong><span style="color:var(--muted)">.</span><strong style="color:var(--token-pl)">payload</strong><span style="color:var(--muted)">[.</span><strong style="color:var(--token-ft)">footer</strong><span style="color:var(--muted)">]</span>
    </div>
    <div class="claims-grid" style="grid-template-columns:repeat(3,1fr)">
      <div class="claim-item">
        <div class="claim-key" style="color:var(--token-v)">version</div>
        <div class="claim-value">v1 / v2</div>
        <div style="font-size:.75rem;color:var(--muted);margin-top:.3rem">Locks the cipher suite. No algorithm negotiation.</div>
      </div>
      <div class="claim-item">
        <div class="claim-key" style="color:var(--token-p)">purpose</div>
        <div class="claim-value">local / public</div>
        <div style="font-size:.75rem;color:var(--muted);margin-top:.3rem">local = encrypted &nbsp;|&nbsp; public = signed only</div>
      </div>
      <div class="claim-item">
        <div class="claim-key" style="color:var(--token-pl)">payload</div>
        <div class="claim-value">base64url</div>
        <div style="font-size:.75rem;color:var(--muted);margin-top:.3rem">Ciphertext (local) or signed JSON (public).</div>
      </div>
    </div>
  </div>

  <!-- ── 1. LOCAL TOKEN ─────────────────────────────────────────────────── -->
  <p class="section-title">Demo</p>
  <div class="card">
    <div class="card-header">
      <div class="step">1</div>
      <h2>LOCAL Token &mdash; Symmetric / Encrypted</h2>
      <span class="badge badge-local">v2.local</span>
    </div>

    <div class="info-box">
      Both sides share one secret key. The payload is <strong>encrypted</strong> with XChaCha20-Poly1305.
      Nobody can read or modify it without the key.
    </div>

    <div class="block">
      <div class="label">Generated Token</div>
      <div class="token-box">
        <span class="t-ver"><?= htmlspecialchars($lParts[0]) ?></span><span class="t-dot">.</span><span class="t-pur"><?= htmlspecialchars($lParts[1]) ?></span><span class="t-dot">.</span><span class="t-pay"><?= htmlspecialchars($lParts[2]) ?></span>
      </div>
    </div>

    <div class="block">
      <div class="label">Decrypted Claims (after successful parse)</div>
      <div class="claims-grid">
        <div class="claim-item">
          <div class="claim-key">sub</div>
          <div class="claim-value"><?= htmlspecialchars($parsedLocal->get('sub')) ?></div>
        </div>
        <div class="claim-item">
          <div class="claim-key">role</div>
          <div class="claim-value"><?= htmlspecialchars($parsedLocal->get('role')) ?></div>
        </div>
        <div class="claim-item">
          <div class="claim-key">iat</div>
          <div class="claim-value"><?= htmlspecialchars($parsedLocal->get('iat')) ?></div>
        </div>
        <div class="claim-item">
          <div class="claim-key">exp</div>
          <div class="claim-value"><?= htmlspecialchars($parsedLocal->get('exp')) ?></div>
        </div>
      </div>
    </div>
  </div>

  <!-- ── 2. PUBLIC TOKEN ────────────────────────────────────────────────── -->
  <div class="card">
    <div class="card-header">
      <div class="step">2</div>
      <h2>PUBLIC Token &mdash; Asymmetric / Signed</h2>
      <span class="badge badge-public">v2.public</span>
    </div>

    <div class="info-box">
      Signed with an Ed25519 private key, verified with the public key. The payload is
      <strong>readable</strong> by anyone but <strong>cannot be forged</strong> without the private key.
    </div>

    <div class="block">
      <div class="label">Generated Token</div>
      <div class="token-box">
        <span class="t-ver"><?= htmlspecialchars($pParts[0]) ?></span><span class="t-dot">.</span><span class="t-pur"><?= htmlspecialchars($pParts[1]) ?></span><span class="t-dot">.</span><span class="t-pay"><?= htmlspecialchars($pParts[2]) ?></span>
      </div>
    </div>

    <div class="block">
      <div class="label">Decoded Payload (visible without the key)</div>
      <div class="claims-grid">
        <?php foreach ($decodedPublic as $k => $v): ?>
        <div class="claim-item">
          <div class="claim-key"><?= htmlspecialchars($k) ?></div>
          <div class="claim-value"><?= htmlspecialchars($v) ?></div>
        </div>
        <?php endforeach; ?>
      </div>
    </div>

    <div class="block">
      <div class="label">Verified Claims (signature checked)</div>
      <div class="claims-grid">
        <div class="claim-item">
          <div class="claim-key">sub</div>
          <div class="claim-value"><?= htmlspecialchars($parsedPublic->get('sub')) ?></div>
        </div>
        <div class="claim-item">
          <div class="claim-key">iss</div>
          <div class="claim-value"><?= htmlspecialchars($parsedPublic->get('iss')) ?></div>
        </div>
        <div class="claim-item">
          <div class="claim-key">aud</div>
          <div class="claim-value"><?= htmlspecialchars($parsedPublic->get('aud')) ?></div>
        </div>
        <div class="claim-item">
          <div class="claim-key">exp</div>
          <div class="claim-value"><?= htmlspecialchars($parsedPublic->get('exp')) ?></div>
        </div>
      </div>
    </div>
  </div>

  <!-- ── 3 & 4. SECURITY TESTS ──────────────────────────────────────────── -->
  <div class="card">
    <div class="card-header">
      <div class="step">3</div>
      <h2>Security Tests</h2>
    </div>

    <div class="result-row">
      <div class="result-icon">&#10060;</div>
      <div>
        <div class="result-title" style="color:var(--green)">Tamper Detection &mdash; token corrupted <span class="badge badge-fail">REJECTED</span></div>
        <div class="result-desc"><?= htmlspecialchars($tamperError) ?></div>
        <div style="font-size:.78rem;color:var(--muted);margin-top:.35rem">
          Appending random bytes to a <code>v2.local</code> token breaks AEAD authentication.
          The ciphertext is untouched but the authentication tag no longer matches.
        </div>
      </div>
    </div>

    <div class="result-row">
      <div class="result-icon">&#10060;</div>
      <div>
        <div class="result-title" style="color:var(--green)">Wrong Key &mdash; different symmetric key used <span class="badge badge-fail">REJECTED</span></div>
        <div class="result-desc"><?= htmlspecialchars($wrongKeyError) ?></div>
        <div style="font-size:.78rem;color:var(--muted);margin-top:.35rem">
          Decrypting with any key other than the one used to encrypt always fails.
        </div>
      </div>
    </div>
  </div>

  <!-- ── PASETO vs JWT ──────────────────────────────────────────────────── -->
  <p class="section-title">PASETO vs JWT</p>
  <div class="card">
    <table class="compare-table">
      <thead>
        <tr>
          <th>Feature</th>
          <th>JWT</th>
          <th>PASETO</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td>Algorithm choice</td>
          <td class="bad">Developer picks (HS256, RS256, none&hellip;)</td>
          <td class="good">Fixed per version &mdash; no negotiation</td>
        </tr>
        <tr>
          <td><code>alg: none</code> attack</td>
          <td class="bad">Possible</td>
          <td class="good">Impossible by design</td>
        </tr>
        <tr>
          <td>Encrypted tokens</td>
          <td class="bad">JWE — complex, rarely used</td>
          <td class="good">Built-in (v2.local — XChaCha20-Poly1305)</td>
        </tr>
        <tr>
          <td>Signed tokens</td>
          <td>JWS — common</td>
          <td class="good">Built-in (v2.public — Ed25519)</td>
        </tr>
        <tr>
          <td>Nonce-misuse resistance</td>
          <td class="bad">Depends on algorithm</td>
          <td class="good">Yes (XChaCha20 large nonce)</td>
        </tr>
        <tr>
          <td>Stateless sessions</td>
          <td class="bad">Not recommended</td>
          <td class="bad">Not recommended (same reason)</td>
        </tr>
      </tbody>
    </table>
  </div>

</div>
</body>
</html>
