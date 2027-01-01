# Code Signing & Build Provenance

## SLSA Build Provenance (GitHub Actions)
Every tagged release (`v*`) built by `.github/workflows/release.yml` attaches free SLSA build provenance attestations using `actions/attest@v4`.

### Verify a Downloaded Release Archive
Using the GitHub CLI (`gh`):

```powershell
gh attestation verify OVERSIGHT-v2.0.0-win64.zip --owner apoorv-xs
```

### Verify SHA-256 Checksum
```powershell
Get-FileHash -Algorithm SHA256 OVERSIGHT-v2.0.0-win64.zip
Get-Content SHA256SUMS.txt
```

## SignPath Foundation Readiness
OVERSIGHT v2 is prepared for open-source code signing through the SignPath Foundation:
- **Purpose:** Strictly defensive local Windows 11 network anomaly monitor and local host security posture dashboard.
- **No Offensive Tooling:** Contains no port scanning, vulnerability scanning, exploitation, or credential-harvesting capabilities.
- **Reproducible CI Releases:** Binaries are compiled directly from tagged source in public GitHub Actions runners (`windows-latest`) with minimal, audited dependencies.
- **Transparency:** Source code is MIT-licensed; third-party notices are documented in `THIRD_PARTY_NOTICES.md`.
