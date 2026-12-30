# Kavach Mobile App-Store Readiness & Privacy Labels

## Readiness Checklist
- [ ] Sign iOS build with Apple Developer ID & provisioning profile (`com.kavach.security`).
- [ ] Sign Android AAB with release upload keystore (`com.kavach.security`).
- [ ] Configure push credentials (APNs key + FCM service account).
- [ ] Verify Face ID / Biometric prompt text and offline staleness labels on simulator & device.
- [ ] Run end-to-end simulator checks (`expo run:ios` / `expo run:android` + Detox/Maestro).
- [ ] Verify optional TLS certificate pinning pins before managed enterprise rollout.

## Privacy Nutrition Labels (iOS App Store & Google Play Data Safety)
| Data Type | Collected | Purpose | Linked to User | Tracking |
| --- | --- | --- | --- | --- |
| Email / SSO Identifier | Yes | App Authentication | Yes | No |
| Device Push Token | Yes | Security Alerts (KEV / SLA / Offline) | Yes | No |
| Device Session Metadata | Yes | Remote Revoke & Audit | Yes | No |
| Advertising / Location / Contacts | No | N/A | No | No |

All tokens are stored solely in OS-encrypted Keychain (iOS) / Keystore (Android). No plaintext
secrets or unencrypted caches are written to disk.
