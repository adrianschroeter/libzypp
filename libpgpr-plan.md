# Plan: Replace GPGME with libpgpr in libzypp

Status: P0 done (GO, see `/opencode/libpgpr-p0/P0-REPORT.md`, 2026-12-08); P1 committed on branch `pgp-backend-p1`; P2 in progress. Sections below are revised with the P0 decisions (marked **[P0]**) and the P2 decision on `created()` (marked **[P2]**, 2026-12-08: keep gpgme semantics).
Target location for this document: `/opencode/libzypp/maintainer-docs/` (or repo root).
Baselines: libzypp @ `17.38.17-32-gbbda1de0c`, libpgpr @ main (rpm legacy OpenPGP parser split-out), both under `/opencode`.

## 1. Confirmed baseline

### libzypp gpgme surface
GPGME = plain C API only (`gpgme.h`). No direct `/usr/bin/gpg` invocation (gpg is only the gpgme engine); the sole subprocess in the key path is `rpm --import` / `rpm -e gpg-pubkey-*`.

| Hard dependency | LOC | Notes |
|---|---|---|
| `zypp-logic/zypp-common/KeyManager.{h,cc}` | ~815 | 29 distinct gpgme functions; whole `KeyManagerCtx` wrapper (13-method API) = **the choke point** |
| `zypp-logic/zypp-common/PublicKey.{h,cc}` | ~1,210 | only gpgme-struct leak: `_gpgme_key/_gpgme_subkey/_gpgme_key_sig` fwd decls, 4 ctors, `fromGpgmeKey`, `gpgme_pubkey_algo_name` |
| Build/packaging | — | `CMakeLists.txt:280-294` (`pkg_search_module(GPGME gpgme>=1.8.0)`), `cmake/modules/FindGpgme.cmake`, `zypp-logic/zypp-common/zypp-common.cmake:79` (only actual link site), `zypp/libzypp.spec.cmake:211,217`, `zyppng/packaging/libzypp-glib.spec:60` |

Consumers (KeyRingImpl `private/keyring_p.{h,cc}`, `zypp/KeyRing`, `ng/workflows/keyringwf`, `signaturecheckwf`, `ng/repo/workflows/repodownloaderwf`, `PackageProvider`, `RpmDb` key sync, `target/keyrefresh`, `target/pubkeyupdate`, tools, tests): ~6–7k LOC across ~30 files, **no gpgme types** — keep working unchanged if `KeyManagerCtx` semantics are preserved.

Key semantics that must be preserved (documented in `maintainer-docs/06-security-gpg-keyring.md`):
- Two **temporary** ring homedirs (General `zypp-general-kr` / Trusted `zypp-trusted-kr`); persistent truth = rpmdb `gpg-pubkey` pseudo-packages + pubkey cache preload (`/var/cache/zypp/pubkeys`, `/usr/lib/rpm/gnupg/keys`).
- `PublicKeyData::created()` = newest **self-sig on first UID** (gpgme backend) → compared against the `gpg-pubkey` rpm release (bsc#1179222). **[P0]** This formula diverges from rpm's own release on 5/28 fixtures (subkey renewals; rpm uses the cert modification time). **[P2]** Libzypp's renewal logic deliberately relies on it (bsc#1284494: "the creation date does not tell", subkey renewals detected via subkey expiry; `KeyRenewalSubkey_test.cc:47`, `KeyRing_test.cc:402,491`), so the pgpr backend **keeps** this formula. Switching to the modification time is a separate upstream proposal (see §4 risk 1).
- Verify result table (KeyManager.cc:400-431): good ∣ `GPG_ERR_KEY_EXPIRED`→**good** (WAR) ∣ `GPG_ERR_NO_PUBKEY`→ignore ∣ else bad; file validates if ≥1 good and no bad.
- Import quirks: multi-key files (`hiddenKeys`), merge-on-import, bsc#1127220 `considered==0` failure workaround, v3 keys rejected (bsc#1096217 `reportNonImportedKeys`), export `MINIMAL`+armor (bsc#1179222), `SendKeys` promotion + `sigTrustedKeyAdded` (bsc#1284494/1259706), `changesSubkeyExpiry` (bsc#1008325), `readSignatureKeyId` last-fpr truncated to 16 chars (bsc#1100427), `isSafeKeyId` ≥16.

### libpgpr surface (`/opencode/libpgpr`)
Stateless verify-only OpenPGP library (extracted from rpm's `rpmio/`), GPLv2+.
- Provides: cert parsing with self-sig verification (`pgprPubkeyParse`, cert.c:142-328), subkey parse (binding-sig validated), revocation + expiry tracking, `pgprPubkeyParseSubkeys`, `pgprPubkeyCertLen` (multi-cert blob splitting), `pgprPubkeyMerge` (packet-dedup, time-ordered, merge.c:335), armor wrap/unwrap (CRC24), streaming digests (`pgprDigest*`), `pgprSignatureParse`, verify (`pgprVerifySignature{,NoKey}` with post-crypto policy + `lints`), fingerprint/keyid (v3 MD5/v4 SHA1/v5-v6 SHA256), `pgprItem*` introspection, `pgprSupportedAlgo`, `pgprSetFixedTime` test hook.
- Algos: RSA(pkcs1), DSA(+dsa2), ECDSA NIST P-256/384/521 (Brainpool rejected), EdDSA Ed25519/Ed448, ML-DSA-65+Ed25519 / ML-DSA-87+Ed448 hybrids (v6 sigs). Backends: libgcrypt (default) or OpenSSL ≥1.0.2 (`-DWITH_OPENSSL=ON`), build-time choice.
- Versions: v3 (signatures only; v3 **keys** rejected), v4, v5 (LibrePGP), v6 (RFC 9580).
- Does NOT have: keyring/persistence/trust DB, signing, decryption, secret keys (abort parse), embedded/one-pass sigs, hash-algorithm policy (MD5/SHA1 verify happily), multi-block armor parsing (first block only), install()/pkg-config files, `extern "C"`/include guard in `pgpr.h`. **[P0]** The last three are now patched locally in `/opencode/libpgpr` (`pgprArmorUnwrapAll()`, install rules + `libpgpr.pc`, guard/`extern "C"`), plus `pgprSetParseLax()` (foreign-signed subkey bindings) — pending upstream. Limits: 65535 B per packet/cert parse path (`PGPR_MAX_OPENPGP_BYTES`), partial/indefinite lengths rejected, armor ≤256 MB, single primary UID exposed, unsynchronized backend algo-probe caches.
- `rpmglue.c` = reference integration model (tag-byte dispatch, dup digest + `hashTrailer` + finalize, `PGPR_ERROR_*`→RPMRC mapping). No `install()` rules → consumer vendors or adds rules.

### Unaffected by the swap
- rpm package signature check: librpm `rpmVerifySignatures` (`RpmDb.cc:1189`), `zypp-rpm` tool. Synergy: rpm can embed libpgpr in-tree (`WITH_LEGACY_OPENPGP`) → consistent zypp/rpm verdicts.
- rpmdb sync (`rpm --import`, `gpg-pubkey` headers), sigcheck/repoverification plugins, gpgcheck matrix, keyhint logic, workflows/callbacks.
- Exception: `RpmDb.cc:1309-1324` (rpm 8-byte keyid → long fpr via `KeyManagerCtx::readSignatureFingerprints`) follows the new backend.

## 2. Design

**Keep the 13-method `KeyManagerCtx` API (`zypp-logic/zypp-common/KeyManager.h`) as the stable seam; reimplement `Impl` on libpgpr.**

### Keyring store
Replace gpg homedir with a directory of **armored per-fingerprint blobs**: `<ring>/keys/<fpr>.asc` (binary variant optional). Ring = path + dirty flag.

| KeyManagerCtx op | libpgpr implementation |
|---|---|
| `createForOpenPGP(keyring)` | ring dir create; `pgprInitCrypto` via `boost::call_once` |
| `importKey(file/stream/ByteArray)` | armor-unwrap → split certs with `pgprPubkeyCertLen` loop (= `hiddenKeys`) → per-cert `pgprPubkeyParse` (validity gate; replaces BadKeyException + v3 rejection) → merge with existing blob via `pgprPubkeyMerge` → write blob; return considered/imported counts (keep bsc#1127220 semantics) |
| `listKeys()` | iterate blobs → `PublicKeyData` (see below); replaces KEYLIST_MODE_LOCAL\|SIGS |
| `readKeyFromFile(path)` | parse directly (no more bsc#1140670 volatile-ring workaround needed) |
| `exportKey/exportKeyByFpr` | MINIMAL semantics = keep newest self-sig per section, drop stale sigs + `pgprArmorWrap("PUBLIC KEY BLOCK")` (bsc#1179222 byte-compat) |
| `deleteKey(id)` | match primary keyid → remove blob |
| `SendKeys` (ring promotion) | blob copy + merge |
| `verify(file,sig)` / `readSignatureFingerprints` | see Verify below |

Drop: `gpg.conf no-autostart`, `gpgme_ctx_set_engine_info` homedir trick, `WatchFile` on `pubring.kbx`/`pubring.gpg` (in-process dirty flag instead).

### Verify path
1. sig file → `pgprArmorUnwrap` (or raw) → `pgprSignatureParse`.
2. `pgprVerifySignatureNoKey` quick-check (16-bit) to find candidate signatures.
3. Match signer: sig keyid/fingerprint vs ring keys incl. subkeys (`providesKey` semantics). No key → ignore (`NO_PUBKEY` equivalent).
4. Stream `hashHeader (v6 salt) + file + hashTrailer` through `pgprDigest{Init,Update,Final}` (pattern: `rpmglue.c:136-146`, `testpgpr.c:166-178`).
5. `pgprVerifySignature(key, sig, hash)` → verdict mapping preserving the zypp table:

| pgprRC | zypp verdict |
|---|---|
| `PGPR_OK` | good |
| `PGPR_ERROR_KEY_EXPIRED` | **good** (expired-key acceptance WAR) |
| signer not in ring | ignored |
| `BAD_SIGNATURE`, `*_REVOKED`, `KEY_NOT_VALID`, `KEY_NO_SIGNING`, `SIGNATURE_FROM_FUTURE`, `KEY_CREATED_AFTER_SIG`, internal/parse errors | bad |
| `UNSUPPORTED_ALGO/CURVE/DIGEST/VERSION` | distinct "cannot verify" signal (≠ silent bad) |

6. **New digest-policy layer (mandatory)**: libpgpr has none, so without this layer the swap is a security regression. **[P0] Policy = parity with gpg/gpgme today:** reject MD5 data signatures always; **accept SHA-1 data signatures** (gpg 2.5.24 still issues GOODSIG/VALIDSIG for them; gpg's SHA-1 cutoff applies only to certificate signatures). A blanket SHA-1 reject would break old/third-party repos and is a *separate, deliberate policy change*, not part of this swap — it can ship later behind a `ZYPP_PGP_*` knob, optionally with a warning first. Implemented in `KeyManagerPgpr.cc` (MD5 reject).

### PublicKeyData construction (replaces `fromGpgmeKey`)
From pgpr getters: id←`pgprItemKeyID`/fingerprint hex tail; fingerprint←`pgprItemKeyFingerprint` (v4 20 B, v5/v6 32 B); name←`pgprItemUserID`; algoName←`pgprItemPubkeyAlgo`+`pgprItemPubkeyAlgoInfo` ("RSA 2048"-style); created←**newest signature on the first UID** (**[P2]** gpgme parity, implemented as a packet walk over the stored cert in our backend, `createdFromFirstUid()` — no upstream getter needed. The store keeps third-party certifications (only self-sigs are verified/cleaned), so they count like with gpgme; verified equal by the parity harness, incl. the `thirdparty-newer` fixture. P0 showed `pgprItemModificationTime` would match rpm instead, but that changes renewal semantics, see above); expires←`pgprItemExpirationTime`; subkeys←`pgprPubkeyParseSubkeys` (`PublicSubkeyData`: id/created/expires). `PublicKeySignatureData` (`signatures()`): **[P2] gpgme-like** — the first-UID signatures without the first one (gpgme loop quirk, i.e. mostly the third-party certifications), issuer name looked up among the keys of the same keyring. (An earlier "leave empty" decision rested on the wrong assumption that the store drops third-party certifications.) ABI: keep `fromGpgmeKey` symbol (deprecated), add gpgme-free ctors; C++ consumers wrap `extern "C" { #include <pgpr.h> }`.

## 3. Phases

### P0 — Spike & parity gate (~1 week) ← START HERE
Goal: prove the two make-or-break semantics before any libzypp code changes.

Work items (scratch under `/opencode/libpgpr-p0/` or `/tmp/opencode/`):
1. Build libpgpr both backends (gcrypt + openssl) per CI recipe (`cmake [-DWITH_OPENSSL=TRUE] .. && make && make test`).
2. Fixture corpus (reuse `zypp/tests/data` key fixtures + rpm exports):
   - SUSE release keys (current RSA + Ed25519/next-gen), `repomd.xml.asc` + key pairs;
   - rpm `gpg-pubkey` header `tag_description()` exports → `rpmQuery --qf` dump (multi-key blobs);
   - expiry-renewed key (old blob vs renewed blob, same fpr); renewed **subkey** binding;
   - multi-UID key where first UID's newest self-sig ≠ whole-cert max sig time;
   - v3 key; revoked key (pgpr suite has none — craft one);
   - SHA1-signed and MD5-signed detached sigs;
   - multi-key `.asc`; armor edge cases (CRLF, headers).
3. **Gate A — `created()` parity**: for every fixture compute (a) gpgme `listKeys` self-sigs path result, (b) pgpr candidate: `pgprItemModificationTime`, (c) exact "first-UID newest self-sig" (reference script, e.g. via `gpg --with-sig-list` parse). If (b)≠(a) on real keys → upstream patch exposing first-UID selfsig ts (data already parsed in `cert.c:216-223` region) or packet-walk in our backend.
4. **Gate B — MINIMAL export byte-parity**: gpgme `GPGME_EXPORT_MODE_MINIMAL` armor vs pgpr-filtered `pgprArmorWrap`; at minimum identical sig set per section so rpm computes the same release.
5. **Gate C — merge parity**: `pgprPubkeyMerge(old, renewed)` round-trip vs gpg merge for the renewal fixtures; check `changesSubkeyExpiry` computability from merged blob.
6. **Gate D — verify parity**: same accept/reject on signed fixtures (valid / expired-key / revoked / bad / sha1), including our policy layer table.
7. Robustness probes: 65535 B cap vs biggest SUSE key blob; partial-length packets → clean error not crash; thread smoke test (init once).
8. Deliverable: P0 report with gate results + list of upstream libpgpr patches needed (extern "C"/guard, install()+`.pc`, ~~first-UID selfsig getter~~ (not needed: backend packet walk), sig-list exposure, revocation tests).

**[P0] Outcome: GO.** All gates passed; gcrypt and openssl verdicts byte-identical. Revised upstream patch list is in `P0-REPORT.md`.

Go/no-go: Gates A+B failing without an acceptable workaround → stop and reconsider (e.g., Sequoia instead). All other outcomes → proceed.

### P1 — Backend abstraction
`PgpBackend` interface mirroring the 13 `KeyManagerCtx` methods in `zypp-logic/zypp-common`; move gpgme impl unchanged behind `WITH_PGP_BACKEND=gpgme`; add `pgpr` and `both`; ensure no public header includes `gpgme.h`.

### P2 — libpgpr backend implementation (~2–3k LOC)
All of §2: blob keyring store, import/split/merge, list→PublicKeyData, MINIMAL export, delete, promotion, verify+policy, readSignatureKeyId, call_once init, dirty-flag cache. Error types: keep `GpgmeException`→`KeyRingException` hierarchy (add `PgprException` alias-compatible).

### P3 — Packaging & rollout
1. Package **libpgpr for openSUSE pool** (public src.opensuse.org, `build --dist=tumbleweed`): add `install()` rules + `libpgpr.pc`, spec-cleaner-compliant spec, `/usr/lib/build/vc` changelogs; upstream PRs (guard, install/.pc, multi-block armor, lax subkey bindings, tests — see `P0-REPORT.md` patch list).
2. libzypp build: `pkg_search_module(PGPR libpgpr)` replacing `CMakeLists.txt:280-294`; `zypp-common.cmake:79` link swap; spec BuildRequires swap in `zypp/libzypp.spec.cmake` and `zyppng/packaging/libzypp-glib.spec`.
3. Runtime kill-switch `ZYPP_PGP_BACKEND=pgpr|gpgme` (default gpgme during rollout). **[P2] Implemented early** (`KeyManager.cc` `activeEngine()`): needed to make `WITH_PGP_BACKEND=both` useful; chosen once per process (keyring layouts are incompatible), unknown values warn and fall back to gpgme.

### P4 — Tests (~1–2 weeks, the bulk)
- Pass unchanged: `KeyManager_test`, `PublicKey_test`, `KeyRing_test`, `PubkeyUpdate_test`, `KeyRenewal{Hook,Refresh,Sigcheck,Subkey}_test`, `RpmPkgSigCheck_test`, `Signature_test`, `FileChecker_test`, `Fetcher_test`; `zypp-pubkey` tool behavior.
- **Dual-backend parity harness [P2: done, `PgpBackendParity_test`, `both` builds only]:** runs `data/PgpParity/cases` (60+ key files: read/import/list/export round trip; 26 verify cases from Gate D without the clock-dependent ones; signature ids) through both engines in child processes and compares ~2300 observations (id, fpr, name, algoName, created, expires, subkeys, signatures, import/verify results). Differences fail unless allow-listed in `data/PgpParity/allow` with a reason; stale entries fail too.
  - **Decision (2026-12-08): libpgpr is for signature verification only — no encryption support, keep the differences as they are.** Allow-listed:
    - encryption-only subkeys (ElGamal, ECDH/cv25519) missing from `subkeys()` (libpgpr does not parse their key material; affects most modern keys' encryption subkey);
    - export keeps third-party certifications and expired subkeys (gpgme MINIMAL export drops both; rpm release unaffected);
    - "first" UID = first in cert (gpg: primary UID first) → `name()`/`created()`/`signatures()` differ on multi-UID keys;
    - secret key files rejected (gpgme: import fails but leaves the public key in the ring);
    - ML-DSA supported only by pgpr; v3-only import reports false (gpgme: true, nothing imported);
    - Ed448 `algoName` "EdDSA 456" (gpgme "EdDSA 448");
    - `signatures()` issuer name: gpgme shows gpg error text (e.g. `[Invalid digest algorithm]`).
  - `created()`: identical on all fixtures apart from the multi-UID cases above; no rpmdb re-sync expected at cutover.
- New: revocation, digest policy (MD5 rejected, SHA-1 accepted — parity with gpg), malformed armor/blob error paths (no crashes), fuzz `pgprPubkeyParse`/`pgprSignatureParse`/`pgprArmorUnwrap`.

### P5 — Cutover
Default → pgpr; update `maintainer-docs/06-security-gpg-keyring.md` (+ layout/build docs, README dependency list); one stabilization release; then delete gpgme backend, `FindGpgme.cmake`, BuildRequires; ABI review for deprecated symbols.

## 4. Top risks

| # | Risk | Mitigation |
|---|---|---|
| 1 | `created()` / `gpg-pubkey` release drift → duplicate/stale rpmdb keys | **[P2]** pgpr keeps gpgme semantics, so the swap adds no drift; the existing drift on subkey renewals (P0 Gate A, 5 fixtures) stays, handled by libzypp's subkey-expiry renewal and RpmDb key merge. Proposing `created()`=`pgprItemModificationTime` (rpm-consistent) to the libzypp maintainers is a separate, follow-up change |
| 2 | Hash-policy regression (pgpr verifies MD5) | policy layer matching gpg (MD5 reject, SHA-1 accept) + tests; SHA-1 tightening is a separate decision |
| 3 | Parser robustness ("use at your own risk", packet size caps, less hardened than gpgme) | dual-backend fallback, fuzzing, error-path tests, upstream test suite |
| 4 | Merge semantics divergence (esp. cert-revocation overwrite nuance) | P0 Gate C byte-compare; keep blob-of-record armored |
| 5 | Edge behaviors: relative expiry model (verify.c:83), Brainpool/ECDSA gaps, v3 (matches today's reject path), multi-UID exposure | document per-case; distinct "cannot verify" error; fixtures |
| 6 | ABI/API stability of public headers | additive only; keep deprecated gpgme symbols/forward decls until soname bump |
| 7 | libpgpr unsynchronized algo-probe caches / thread safety | init behind call_once; audit + upstream fix; TSAN in CI |

**Effort**: ~6–9 dev-weeks; P3 packaging + P0 upstream loop can run parallel to P1/P2.
