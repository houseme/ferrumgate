# FerrumGate Management API

| Method | Path | Summary | Token scope |
|---|---|---|---|
| GET | `/api/session` | Get the current identity | any valid token |
| POST | `/api/account/sessions/revoke` | Sign out of every session | !denied |
| PUT | `/api/account` | Change administrator credentials | !denied |
| POST | `/api/account/password-check` | Check a proposed password | !denied |
| GET | `/api/account/totp` | Get two-step verification status | !denied |
| POST | `/api/account/totp/setup` | Prepare two-step verification | !denied |
| POST | `/api/account/totp/enable` | Enable two-step verification | !denied |
| POST | `/api/account/totp/disable` | Disable two-step verification | !denied |
| GET | `/api/account/users` | List read-only accounts | !denied |
| POST | `/api/account/users` | Create a read-only account | !denied |
| PUT | `/api/account/users/{name}` | Reset a read-only account password | !denied |
| DELETE | `/api/account/users/{name}` | Delete a read-only account | !denied |
| GET | `/api/logs` | List retained log entries | logs:read |
| GET | `/api/logs/sources` | List observed log sources | logs:read |
| GET | `/api/logs/export` | Export retained log entries | logs:read |
| GET | `/api/webservice/logs` | List retained log entries | webservice:read |
| GET | `/api/webservice/logs/sources` | List observed log sources | webservice:read |
| GET | `/api/webservice/logs/export` | Export retained log entries | webservice:read |
| DELETE | `/api/webservice/logs` | Clear retained module logs | webservice:write |
| GET | `/api/ssl/logs` | List retained log entries | ssl:read |
| GET | `/api/ssl/logs/sources` | List observed log sources | ssl:read |
| GET | `/api/ssl/logs/export` | Export retained log entries | ssl:read |
| DELETE | `/api/ssl/logs` | Clear retained module logs | ssl:write |
| GET | `/api/portforward/logs` | List retained log entries | portforward:read |
| GET | `/api/portforward/logs/sources` | List observed log sources | portforward:read |
| GET | `/api/portforward/logs/export` | Export retained log entries | portforward:read |
| DELETE | `/api/portforward/logs` | Clear retained module logs | portforward:write |
| GET | `/api/logs/window` | Read the UTC timestamp bounds for one retained system log source | logs:read |
| GET | `/api/tokens` | List API tokens | !denied |
| GET | `/api/tokens/scopes` | List available token scope domains | !denied |
| POST | `/api/tokens` | Create an API token | !denied |
| PUT | `/api/tokens/{id}` | Update an API token | !denied |
| POST | `/api/tokens/{id}/regenerate` | Rotate an API token | !denied |
| PUT | `/api/tokens/order` | Reorder API tokens | !denied |
| PUT | `/api/tokens/group` | Set API token groups | !denied |
| DELETE | `/api/tokens/{id}` | Delete an API token | !denied |
| GET | `/api/system/security` | Get management security score | system:read |
| GET | `/api/system/settings` | Get global settings | !denied |
| PUT | `/api/system/settings` | Save global settings | !denied |
| POST | `/api/system/confirm/rollback` | Roll back a guarded configuration save | !denied |
| GET | `/api/system/settings/secrets` | Get third-party login client secrets | !denied |
| POST | `/api/system/restart` | Restart the service | !denied |
| POST | `/api/webservice/import/nginx` | Preview or save an Nginx configuration import | webservice:write |
| POST | `/api/webservice/import/npm` | Preview or save a Nginx Proxy Manager JSON import | webservice:write |
| POST | `/api/import/lucky` | Preview or save a Lucky configuration import | import:write |
| GET | `/api/webservice/panels` | List navigation panel metadata | webservice:read |
| POST | `/api/webservice/panels` | Create a disabled navigation panel with plain links | webservice:write |
| POST | `/api/webservice/panels/{key}/copy` | Copy a navigation panel as a disabled draft | webservice:write |
| GET | `/api/webservice/panels/icons` | List built-in navigation panel icons | webservice:read |
| POST | `/api/webservice/panels-preview` | Preview a navigation panel with plain links without saving | webservice:write |
| PUT | `/api/webservice/panels-order` | Reorder navigation panels | webservice:write |
| PUT | `/api/webservice/panels/{key}` | Update a navigation panel name or remark | webservice:write |
| DELETE | `/api/webservice/panels/{key}` | Delete a disabled unreferenced navigation panel | webservice:write |
| GET | `/api/webservice/panels/{key}/links` | Read plain links on a disabled navigation panel (administrator session) | !denied |
| PUT | `/api/webservice/panels/{key}/links` | Replace plain links on a disabled navigation panel | webservice:write |
| GET | `/api/webservice/panels/{key}/appearance` | Read navigation panel appearance | webservice:read |
| PUT | `/api/webservice/panels/{key}/appearance` | Stage the appearance of a disabled navigation panel | webservice:write |
| PUT | `/api/webservice/panels/{key}/enable` | Enable or disable a navigation panel | webservice:write |
| GET | `/api/webservice/auth-users/{id}/password` | Read shared Web password reset eligibility | !denied |
| PUT | `/api/webservice/auth-users/{id}/password` | Stage a shared Web user password reset | !denied |
| POST | `/api/webservice/listeners/{key}/port/preview` | Preflight a new port for the saved primary loopback Web listener | !denied |
| PUT | `/api/webservice/listeners/{key}/port` | Stage a guarded restart on a new port for the saved primary loopback Web listener | !denied |
| POST | `/api/webservice/listeners/{key}/secondary-port/preview` | Preflight a new port for a saved secondary loopback Web listener | !denied |
| PUT | `/api/webservice/listeners/{key}/secondary-port` | Stage a guarded restart on a new port for a saved secondary loopback Web listener | !denied |
| GET | `/api/webservice/listeners/{listener}/sites/{site}/upstream-ca` | Read the saved CA filename and revision of an enabled HTTPS proxy site | webservice:read |
| PUT | `/api/webservice/listeners/{listener}/sites/{site}/upstream-ca` | Conditionally save only the CA filename of an enabled HTTPS proxy site | webservice:write |
| GET | `/api/webservice/listeners/{listener}/sites/{site}/upstream-read-idle` | Read the saved upstream response body idle timeout and site revision | webservice:read |
| PUT | `/api/webservice/listeners/{listener}/sites/{site}/upstream-read-idle` | Conditionally save the upstream response body idle timeout of a proxy site | webservice:write |
| GET | `/api/webservice/listeners/{listener}/sites/{site}/upstream-response-headers` | Read the saved upstream response header timeout and site revision | webservice:read |
| PUT | `/api/webservice/listeners/{listener}/sites/{site}/upstream-response-headers` | Conditionally save the upstream response header timeout of a proxy site | webservice:write |
| GET | `/api/webservice/listeners/{listener}/sites/{site}/upstream-balancing` | Read saved balancing policy and redacted proxy backend rows | webservice:read |
| PUT | `/api/webservice/listeners/{listener}/sites/{site}/upstream-balancing` | Conditionally save the balancing policy of existing proxy backends | webservice:write |
| POST | `/api/webservice/loginpage/preview` | Preview site login appearance without saving | webservice:write |
| GET | `/api/webservice/listeners` | List configured Web listeners | webservice:read |
| POST | `/api/webservice/listeners` | Create a Web listener | webservice:write |
| POST | `/api/webservice/listeners/{key}/copy` | Copy a Web listener | webservice:write |
| PUT | `/api/webservice/listeners/{key}` | Replace a Web listener | webservice:write |
| DELETE | `/api/webservice/listeners/{key}` | Remove a Web listener | webservice:write |
| PUT | `/api/webservice/listeners/{key}/enable` | Enable or disable a Web listener | webservice:write |
| PUT | `/api/webservice/listeners-order` | Reorder Web listeners | webservice:write |
| PUT | `/api/webservice/listeners-enable` | Enable or disable Web listeners | webservice:write |
| POST | `/api/webservice/listeners-delete` | Remove Web listeners | webservice:write |
| GET | `/api/webservice/listeners/{key}/sites` | List the sites on a Web listener | webservice:read |
| PUT | `/api/webservice/listeners/{key}/sites` | Replace the sites on a Web listener | webservice:write |
| PUT | `/api/webservice/listeners/{key}/sites/{site}/auth-options` | Toggle a site's authentication options | webservice:write |
| POST | `/api/webservice/sites/batch` | Update multiple sites | webservice:write |
| GET | `/api/webservice/cache` | Show a site's response-cache stats | webservice:read |
| POST | `/api/webservice/cache/purge` | Purge a site's response cache | webservice:write |
| GET | `/api/webservice/settings` | Get Web settings | webservice:read |
| PUT | `/api/webservice/settings` | Update Web settings | webservice:write |
| GET | `/api/webservice/settings/secrets/oauth` | Reveal the OAuth client secrets | webservice:write |
| GET | `/api/webservice/settings/secrets/marker` | Reveal the auth marker key | webservice:write |
| GET | `/api/webservice/geoip` | Show the imported GeoIP database state | webservice:read |
| DELETE | `/api/webservice/geoip` | Remove the imported GeoIP database | webservice:write |
| POST | `/api/webservice/geoip/download` | Import a GeoIP database from a URL | webservice:write |
| GET | `/api/geoip/lookup` | Look an IP up in the local GeoIP database | any valid token |
| POST | `/api/webservice/geoip/upload` | Import a GeoIP database (.mmdb, .gz, .tar.gz) | webservice:write |
| DELETE | `/api/webservice/users/{id}/passkeys/{cred}` | Delete a shared user's passkey | webservice:write |
| GET | `/api/webservice/iplists` | List the subscription ip lists | webservice:read |
| POST | `/api/webservice/iplists` | Create a subscription ip list | webservice:write |
| PUT | `/api/webservice/iplists/{key}` | Replace a subscription ip list | webservice:write |
| DELETE | `/api/webservice/iplists/{key}` | Remove a subscription ip list | webservice:write |
| POST | `/api/webservice/iplists/{key}/refresh` | Download one subscription ip list immediately | webservice:write |
| PUT | `/api/webservice/iplists/{key}/enable` | Stage a subscription ip list activation | webservice:write |
| POST | `/api/webservice/iplists/{key}/copy` | Copy a subscription ip list as a disabled entry | webservice:write |
| PUT | `/api/webservice/iplists-order` | Order subscription ip list entries | webservice:write |
| PUT | `/api/webservice/iplists-enable` | Stage subscription ip list activation in bulk | webservice:write |
| POST | `/api/webservice/iplists-delete` | Delete subscription ip lists in bulk | webservice:write |
| GET | `/api/webservice/share-links` | List the site's share links | webservice:read |
| POST | `/api/webservice/share-links` | Create a share link | webservice:write |
| PUT | `/api/webservice/share-links/{key}` | Replace a share link | webservice:write |
| DELETE | `/api/webservice/share-links/{key}` | Remove a share link | webservice:write |
| GET | `/api/portforward/rules` | List configured port forwards | portforward:read |
| GET | `/api/portforward/settings` | Get port forwarding settings | portforward:read |
| POST | `/api/portforward/rules` | Create port forwarding rule | portforward:write |
| POST | `/api/portforward/rules/{key}/copy` | Copy port forwarding rule | portforward:write |
| PUT | `/api/portforward/rules/{key}` | Replace port forwarding rule | portforward:write |
| DELETE | `/api/portforward/rules/{key}` | Delete port forwarding rule | portforward:write |
| PUT | `/api/portforward/rules/{key}/enable` | Enable or disable port forwarding rule | portforward:write |
| PUT | `/api/portforward/rules-order` | Order port forwarding rules | portforward:write |
| PUT | `/api/portforward/rules-enable` | Enable or disable port forwarding rules | portforward:write |
| PUT | `/api/portforward/rules-group` | Change port forwarding rule groups | portforward:write |
| POST | `/api/portforward/rules-delete` | Delete port forwarding rules | portforward:write |
| PUT | `/api/portforward/settings` | Replace port forwarding settings | portforward:write |
| POST | `/api/ssl/certs/{key}/deploy-local` | Queue local ACME certificate deployment recheck from a direct administrator session | !denied |
| GET | `/api/ssl/certs/{key}/rotation` | Read saved uploaded certificate metadata and its rotation revision | ssl:read |
| POST | `/api/ssl/certs/{key}/rotation/preview` | Validate uploaded certificate rotation without saving | ssl:write |
| PUT | `/api/ssl/certs/{key}/rotation` | Stage uploaded certificate PEM against an observed rotation revision | ssl:write |
| GET | `/api/ssl/certs` | List certificate entries | ssl:read |
| POST | `/api/ssl/certs` | Register an uploaded certificate | ssl:write |
| POST | `/api/ssl/certs/{key}/copy` | Copy an uploaded certificate as a disabled entry | ssl:write |
| POST | `/api/ssl/certs/{key}/renew` | Renew an ACME certificate immediately | ssl:write |
| POST | `/api/ssl/certs/acme` | Register an ACME certificate entry | ssl:write |
| PUT | `/api/ssl/certs/{key}/acme` | Replace an ACME certificate entry's parameters | ssl:write |
| PUT | `/api/ssl/certs/{key}` | Rename an uploaded certificate or rotate its PEM | ssl:write |
| DELETE | `/api/ssl/certs/{key}` | Delete a disabled uploaded certificate without deployment targets | ssl:write |
| POST | `/api/ssl/certs-delete` | Delete disabled uploaded certificates without deployment targets | ssl:write |
| PUT | `/api/ssl/certs/{key}/enable` | Stage uploaded certificate activation without replacing a TLS selection | ssl:write |
| PUT | `/api/ssl/certs-order` | Order certificate entries | ssl:write |
| PUT | `/api/ssl/certs-group` | Set a group for certificate entries | ssl:write |
| GET | `/api/ssl/settings` | Get certificate renewal settings | ssl:read |
| PUT | `/api/ssl/settings` | Save certificate renewal settings | ssl:write |
| GET | `/api/system/update/state` | Get cached update status | status:read |
| POST | `/api/system/upgrade/checksums/preflight` | Verify a release checksum manifest and read one signed artifact digest | !denied |
| POST | `/api/system/upgrade/artifact/verify` | Stream and verify a release artifact against a prepared signed checksum | !denied |
| POST | `/api/system/upgrade/artifact/stage` | Verify and stage one release artifact privately for up to five minutes | !denied |
| GET | `/api/system/upgrade/artifact/stage` | Read the current private release artifact staging receipt | !denied |
| POST | `/api/system/upgrade/artifact/stage/inspect` | Check the layout of the current staged release archive | !denied |
| DELETE | `/api/system/upgrade/artifact/stage` | Discard the matching private staged release artifact | !denied |
| POST | `/api/system/probe` | Probe backend connectivity | !denied |
| POST | `/api/system/selfcheck` | Run local system self-checks | !denied |
| GET | `/api/system/storage` | Get storage usage by category | system:read |
| GET | `/api/system/onboarding` | Get onboarding progress | !denied |
| POST | `/api/system/onboarding/scenes` | Record chosen usage scenes and finish scene selection | !denied |
| POST | `/api/system/onboarding/done` | Mark one checklist item as done | !denied |
| POST | `/api/system/onboarding/dismiss` | Finish or skip onboarding | !denied |
| GET | `/api/metrics` | Export Prometheus metrics | metrics:read |
| GET | `/api/system/diagnostics` | Preview the diagnostic files or download a ZIP with preview=0 | !denied |
| GET | `/api/history` | List configurations with retained versions | !denied |
| GET | `/api/history/versions` | List retained configuration version metadata | !denied |
| GET | `/api/history/compare` | Count top-level changes from a retained version to the current configuration | !denied |
| GET | `/api/system/confirm` | Get the pending save confirmation | !denied |
| GET | `/api/system/confirm/offer` | Get a direct-session proof for the applicable pending change | !denied |
| GET | `/api/system/confirm/connect` | Confirm the pending change over a fresh management TCP connection | !denied |
| GET | `/api/system/confirm/connect-versioned` | Confirm the exact offered change over a fresh management TCP connection | !denied |
| POST | `/api/system/changeset/begin` | Start a batch change; saves take effect only on apply | !denied |
| POST | `/api/system/changeset/check` | Report whether the held listener batch can be verified | !denied |
| POST | `/api/system/changeset/apply` | Apply every held change in save order | !denied |
| POST | `/api/system/changeset/listeners/preflight` | Preflight Web and port forwarding listener candidates | !denied |
| POST | `/api/system/changeset/discard` | Discard the batch and drop every held action | !denied |
| GET | `/api/system/access-path` | Get the current access path and held items | !denied |
| POST | `/api/system/access-path/check` | Check a candidate change against the access path | !denied |
| GET | `/api/status` | Get runtime status | status:read |
| GET | `/api/system/info` | Get build and system information | status:read |
| GET | `/api/system/public-ip` | Get the last public address result | status:read |
| POST | `/api/system/public-ip` | Refresh the public address (contacts public services) | !denied |
| GET | `/api/audit` | Query the operation audit log | !denied |
| GET | `/api/openapi.json` | Get the management API schema | any valid token |
