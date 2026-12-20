# Private signing rehearsal

This patch is inactive. No isolated service or matching database configuration is provisioned. Keep all hosted writes disabled.

## Local proof

Run `bash packages/lib/server-only/private-contracts/run-fixture.sh /absolute/path/to/SIGN17-private/provider` with a local PostgreSQL installation. It creates a fresh Unix socket and disposable database, never listens on TCP, checks the four roles and stops the server. The PostgreSQL proof covers synthetic records only. It does not prove native HTTP handling, signing, email isolation, storage, template layout, build provenance or account identity.

The preserved SIGN17 provider folder supplies setup-test.sql, guard.sql, register.sql, grants.sql, field-guard.sql and receipt.sql. Preserve its exact practice limits. fixture.sql refuses hosted execution. registry.inc is a shared fragment requiring a transaction-local service configuration. Never apply the fragment directly.

## Release prerequisites

1. Review the exact combined provider and receipt source. Verify the source offer, full dependencies, generated schemas, a clean build and a fresh native signed certificate and agreement. Verify no receipt text falls below 12 points. Confirm that none of the normalized files defeats the Mi Llave page check.
2. Obtain separate approval for an empty, dedicated Preview instance and dedicated database. Retain independent runtime, issuing, registration and receipt roles. Review and apply `preview-base-proposal.sql` before `preview-proposal.sql`. The first carries the preserved SIGN17 functions and triggers behind an exact empty-database and TLS guard. The second adds the upload ledger and pins the authorized service identity. Neither file provisions a login or credential. Both passed the linked-signing state checks on a disposable TLS loopback fixture. No hosted target was used.
3. Verify the API service owner, team and token identity, exact approved recipients, raw upload and normalized storage digests, irreversible account restrictions, role permissions, trigger definitions, lost responses, concurrent signatures and cancellation, and absence of provider delivery. Keep all service workers on the isolated Preview configuration and deny outbound email at the network boundary. Preview Nodemailer uses a memory stream. No application message should carry a provider link directly.
4. Use one approved Preview configuration. The protected ML_PRIVATE_PREVIEW_CONFIG string in approval.ts binds project, environment, service, origin, build, database, identities, approved email list, expiry and verified capabilities. Its exact UTF-8 SHA-256 digest must match the read-only service row installed during the approved database setup. No runtime role may change the row. The issue key itself is never stored in the profile. Never put credentials in source. No permission to provision a service, issue credentials or change hosted settings is implied.
5. Reconcile protected Preview with the authenticated broker **Check signatures** action. The webhook path has no protection bypass. Automatic callbacks remain unverified. Preserve unresolved records and hold the packet whenever independent provider readback fails. Pause new sends at Mi Llave first and keep the underlying database guards in place during rollback.

## Recovery invariants

The original file digest and the digest of the normalized file are recorded in the native creation transaction. A read-only creation lookup can recover a draft by its unique request ID. The issue credential is separate from API authentication. Agreement registration requires a completed certificate inventory and a distinct database role. Registration reads are scoped to the original team and service identity. Distribution records a single transaction ID under the native envelope lock. An identical retry can only read an already pending envelope. Cancellation requires a registered shared agreement with no signed recipients, inserted fields or signature rows. The independent receipt checks the final status, certificate IDs, operation ID and database closure time. No generic delete or replacement envelope is part of recovery.

## HTTPS ingress and draft creation

The default accepts direct HTTPS only. When a trusted edge terminates TLS, the reviewed service configuration may include `httpsOnlyIngressVerified: true` only after confirming that the exact public domain requires HTTPS, the private Node listener cannot be addressed directly by untrusted clients, and the edge preserves the approved Host. Verify this on the isolated deployment before sending invitations. Pin the resulting configuration digest in the service row. If this proof is absent or expires, keep the setting absent and hold delivery. Forwarded headers never establish transport security or identity.

Both private endpoints and the native create endpoint compare the actual URL authority and Host against the one approved origin. Native creation takes the authenticated API token ID from the server middleware. It checks the owner, team, sender settings, disabled mail and reminders, distinct approved signer addresses, signature fields and four database roles before uploading a PDF. Default recipients and embedded placeholders are refused. These checks do not replace deployment evidence for edge access, provider email isolation, or a complete signed-file rehearsal.

## Preview database identity

All four signing connections (runtime, issue, registration and receipt) require the exact approved private hostname, database and role. Each URL must have only these three parameters, in any order.

- `sslmode=require` requires encrypted transport.
- `sslaccept=strict` enables certificate verification in the [Prisma 6 PostgreSQL connector](https://www.prisma.io/docs/orm/v6/overview/databases/postgresql#configuring-an-ssl-connection).
- `sslcert=/run/secrets/contratos-preview-postgres-ca.pem` uses the single designated read-only mount. Its slash characters may also be percent-encoded. The [installed Rust engine revision](https://github.com/prisma/prisma-engines/blob/c2990dca591cba766e3b7ef5d9e8a84796e47ab7/quaint/src/connector/postgres/url.rs#L274-L331) reads `sslcert`. Its [TLS connector](https://github.com/prisma/prisma-engines/blob/c2990dca591cba766e3b7ef5d9e8a84796e47ab7/quaint/src/connector/postgres/native/mod.rs#L855-L875) adds that CA to the platform trust store. This does not pin one certificate or remove system roots.

Before any authorized Railway rehearsal, independently confirm the expected CA fingerprint and read-only mount in the exact service image. Verify that the server presents a current chain to that CA and that the certificate's DNS subject alternative name matches the approved private hostname. Check all four connections through the deployed Prisma engine and retain redacted evidence of TLS, server identity, role separation and refusal of a mismatched hostname or untrusted chain using isolated test certificates. The URL tests prove only local configuration validation. A database-side TLS flag alone cannot establish server identity. If the private hostname lacks a matching certificate or the CA mount cannot be verified, keep Preview disabled.
