# SHANO OPTIMIZER v1.0.6 -> v1.0.7 Manual Public-Key Migration (Windows)

This migration is for existing **SHANO OPTIMIZER v1.0.6** users who cannot auto-update to **v1.0.7** because the original v1.0.6 update-signing key is no longer available. v1.0.7 is signed with a new update-signing key.

This procedure updates **only** the local `update-public.pem` trust anchor used by the v1.0.6 updater after you independently verify the official new public key fingerprint. It does **not** disable signature or SHA-256 verification.

**This migration is manual, not automatic.** v1.0.6 cannot authenticate the new update-signing key on its own, so you must verify the fingerprint and run the script yourself. Nothing is migrated in the background.

## What this does
- Backs up your existing `update-public.pem`.
- Downloads the official new `update-public.pem` over HTTPS (transport only).
- Verifies the downloaded key SHA-256 against an **independently verified** fingerprint you provide.
- Replaces only `update-public.pem` in the SHANO OPTIMIZER install folder.
- Optionally checks (read-only) that the published `latest.json` manifest signature verifies with the installed key.

## What this does NOT do
- Does not install v1.0.7 by itself.
- Does not download or run the updater/package.
- Does not modify `latest.json`, the update ZIP, app binaries, updater, or settings.
- Does not bypass manifest signature verification or ZIP SHA-256 verification.
- Does not use or expose any private signing key.

## Before you start (required)
1. Independently verify the exact new public-key SHA-256 fingerprint in the official SHANO GitHub repository: <https://github.com/shanostreami-sudo/CARNITRIX-OPTIMIZER>. The expected value is:
   `14d6932b2ab009b1cd52f9c0ce8bd5872738a93208cbc689cfcc16e611a72032`
   Confirm this fingerprint there (not just on the key download URL) before running the migration script. Do not continue if you cannot independently verify it.
2. Confirm the official HTTPS URL for `update-public.pem` from SHANO.
3. Close SHANO OPTIMIZER.
4. Ensure you have write permission to the SHANO OPTIMIZER install folder.
   - If installed under `C:\Program Files\...`, run PowerShell **as Administrator**.

## Identify the install folder
The install folder is the folder that contains:
- `ShanoOptimizer.exe`
- `update-public.pem`
- `update-config.json` (normally present)

Use that folder as `-InstallDir`.

## Run the migration (PowerShell)

Open PowerShell (as Administrator if needed), then run:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\path\to\migrate-update-key-v106-to-v107.ps1" `
  -InstallDir "C:\Path\To\SHANO OPTIMIZER" `
  -PublicKeyUrl "https://pub-47aed183f10846d1a5b3ae9e9f56ff6c.r2.dev/update-public.pem" `
  -ExpectedSha256 "<INDEPENDENTLY_VERIFIED_SHA256_FINGERPRINT>"
```

Notes:
- `-ExpectedSha256` is required. The script refuses to replace anything if the hash does not match.
- The script downloads the key over HTTPS only. Redirects are rejected.
- A backup is created next to the key as `update-public.pem.bak_YYYYMMDD_HHMMSS`.

## After migration
1. Start SHANO OPTIMIZER v1.0.6.
2. Open the updater/check-for-updates flow.
3. SHANO OPTIMIZER should now be able to verify the v1.0.7 manifest signature and continue with the normal update flow (manifest signature + ZIP SHA-256 verification still apply).
4. If the update installs, confirm the app launches as v1.0.7.

## If something goes wrong
- If the script fails before replacement: no key change was made.
- If replacement fails after backup: the script attempts rollback automatically.
- To restore manually, copy the newest `update-public.pem.bak_*` over `update-public.pem` in the install folder.
- If the app still cannot update, check:
  - You used the correct install folder.
  - The fingerprint was copied exactly.
  - The HTTPS key URL is the official SHANO URL.
  - You ran PowerShell with sufficient permissions.
  - The app log: `%LOCALAPPDATA%\ShanoOptimizer\logs\update.log`

## Security warnings
- Do not use a fingerprint posted only in the same place as the downloaded key without independent confirmation.
- Do not run modified migration scripts from untrusted sources.
- Do not disable signature/SHA verification in the app.
- Do not replace `update-public.pem` with an unverified file.
