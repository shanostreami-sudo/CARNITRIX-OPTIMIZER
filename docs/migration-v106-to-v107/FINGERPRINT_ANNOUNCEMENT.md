# SHANO OPTIMIZER Update Public-Key SHA-256 Fingerprint (v1.0.7 Migration)

**Purpose:** Independent verification value for the official SHANO OPTIMIZER update public key used by the v1.0.6 -> v1.0.7 **manual** key migration.

## Official key (public key only)
- File name: `update-public.pem`
- Key type: RSA PUBLIC KEY (update manifest signing public key)
- SHA-256 (exact file bytes): `14d6932b2ab009b1cd52f9c0ce8bd5872738a93208cbc689cfcc16e611a72032`
- File length (bytes): `625`

## Official hosting URL and verification status
- Official URL: `https://pub-47aed183f10846d1a5b3ae9e9f56ff6c.r2.dev/update-public.pem`
- Status: The public key is **currently hosted** at the official URL above and was **verified successfully** (HTTPS download returned HTTP 200, size 625 bytes, and SHA-256 matched the fingerprint below).

## How to verify a downloaded key (Windows PowerShell)
```powershell
Get-FileHash .\update-public.pem -Algorithm SHA256
```

The SHA-256 must exactly match:
`14d6932b2ab009b1cd52f9c0ce8bd5872738a93208cbc689cfcc16e611a72032`

## Required independent verification before migrating
- You **must independently verify this exact fingerprint in the official SHANO GitHub repository** before running the migration:
  <https://github.com/shanostreami-sudo/CARNITRIX-OPTIMIZER>
- Expected SHA-256 fingerprint:
  `14d6932b2ab009b1cd52f9c0ce8bd5872738a93208cbc689cfcc16e611a72032`
- The verification source must be separate from the key download URL. Do not trust a key just because it was downloaded over HTTPS, and do not trust a fingerprint that appears only on the same endpoint as the key.
- If you cannot independently confirm the fingerprint in the official GitHub repository, **do not migrate**.

**This migration is manual, not automatic.** v1.0.6 cannot authenticate the new update-signing key on its own, so you must verify the fingerprint and install the key yourself. Nothing is migrated in the background.

## Scope and limitations
- This is a **manual** trust-anchor update: it replaces only the local `update-public.pem` after fingerprint verification.
- This does **not** make v1.0.6 update automatically or securely migrate itself. Existing v1.0.6 installs cannot authenticate the new key on their own; the key must be verified and installed through this manual procedure.
- After the manual key change, the normal in-app update flow still enforces manifest signature verification and ZIP SHA-256 verification; those checks are not bypassed.
- This is a **public key fingerprint** only. Never share or request the private signing key.
