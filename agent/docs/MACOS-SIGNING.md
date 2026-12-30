# macOS Agent Signing & Notarization Guide

Kavach's macOS agent runs strictly read-only (`sw_vers`, `brew list --versions`,
`fdesetup status`, `socketfilterfw --getglobalstate`, `csrutil status`, `spctl --status`,
and `/Applications/*.app/Contents/Info.plist`).

## Code Signing (Hardened Runtime)

```bash
codesign --force --options runtime --timestamp \
  --sign "Developer ID Application: <Your Org> (<TEAM_ID>)" \
  dist/kavach-agent-darwin-arm64
```

## Notarization & Stapling (for `.pkg` Installer)

```bash
xcrun notarytool submit dist/kavach-agent.pkg \
  --keychain-profile "kavach-notary" --wait
xcrun stapler staple dist/kavach-agent.pkg
spctl --assess --type install --verbose dist/kavach-agent.pkg
```

## Verification

```bash
codesign --verify --deep --strict dist/kavach-agent-darwin-arm64
```
