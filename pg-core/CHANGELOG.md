# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.9.1](https://github.com/privacybydesign/postguard/compare/pg-core-v0.9.0...pg-core-v0.9.1) - 2026-12-11

### Other

- file issues through the shared file-issues action ([#562](https://github.com/privacybydesign/postguard/pull/562))
- correct the release-PR guard, strip workflow comments, add a comment ratchet ([#560](https://github.com/privacybydesign/postguard/pull/560))
- keep the release PR a draft while release-plz rewrites it ([#558](https://github.com/privacybydesign/postguard/pull/558))

## [0.9.0](https://github.com/privacybydesign/postguard/compare/pg-core-v0.8.0...pg-core-v0.9.0) - 2026-12-09

### Other

- *(deps)* [**breaking**] move to rand 0.10, with ibe 0.4 and ibs 0.5 ([#550](https://github.com/privacybydesign/postguard/pull/550))

## [0.8.0](https://github.com/privacybydesign/postguard/compare/pg-core-v0.7.1...pg-core-v0.8.0) - 2026-12-08

### Added

- *(pg-core, pg-wasm)* [**breaking**] add Error::SenderMismatch, rename the pre-decrypt sender to claimed_sender and remove skipEncryption ([#531](https://github.com/privacybydesign/postguard/pull/531))

### Other

- *(compat)* add format-3 vectors and require published readers to refuse format 3 cleanly ([#532](https://github.com/privacybydesign/postguard/pull/532))

## [0.7.1](https://github.com/privacybydesign/postguard/compare/pg-core-v0.7.0...pg-core-v0.7.1) - 2026-12-08

### Added

- *(pg-core)* seal and open container format 3 in streaming mode ([#530](https://github.com/privacybydesign/postguard/pull/530))

## [0.7.0](https://github.com/privacybydesign/postguard/compare/pg-core-v0.6.16...pg-core-v0.7.0) - 2026-12-08

### Added

- *(pg-core)* [**breaking**] seal and open container format 3 in memory mode ([#529](https://github.com/privacybydesign/postguard/pull/529))

### Fixed

- *(pg-core)* drop the no_std attribute the crate cannot honour ([#528](https://github.com/privacybydesign/postguard/pull/528))
- *(pg-wasm)* drop the pg-core version requirement a minor release breaks ([#538](https://github.com/privacybydesign/postguard/pull/538))

### Other

- fail the build when a file is both tracked and gitignored ([#526](https://github.com/privacybydesign/postguard/pull/526))
- run the gates on a pull request whatever its base ([#540](https://github.com/privacybydesign/postguard/pull/540))
- let the semver gate pass a break the base already declared ([#539](https://github.com/privacybydesign/postguard/pull/539))

## [0.6.16](https://github.com/privacybydesign/postguard/compare/pg-core-v0.6.15...pg-core-v0.6.16) - 2026-12-01

### Other

- *(deps)* hold rand_chacha majors with rand's ([#519](https://github.com/privacybydesign/postguard/pull/519))

## [0.6.15](https://github.com/privacybydesign/postguard/compare/pg-core-v0.6.14...pg-core-v0.6.15) - 2026-12-01

### Other

- *(deps)* move pg-core to aes-gcm 0.11 and aead 0.6 ([#512](https://github.com/privacybydesign/postguard/pull/512))
- *(deps)* bump qrcode to 0.15 and hold rand majors ([#511](https://github.com/privacybydesign/postguard/pull/511))

## [0.6.14](https://github.com/privacybydesign/postguard/compare/pg-core-v0.6.13...pg-core-v0.6.14) - 2026-11-30

### Other

- *(deps)* set a conventional commit prefix on every Dependabot entry ([#501](https://github.com/privacybydesign/postguard/pull/501))

## [0.6.13](https://github.com/privacybydesign/postguard/compare/pg-core-v0.6.12...pg-core-v0.6.13) - 2026-11-18

### Other

- open the release PR as the release App when it exists ([#485](https://github.com/privacybydesign/postguard/pull/485))
- do not publish an image manifest past a failed scan ([#484](https://github.com/privacybydesign/postguard/pull/484))

## [0.6.12](https://github.com/privacybydesign/postguard/compare/pg-core-v0.6.11...pg-core-v0.6.12) - 2026-11-17

### Other

- *(pg-wasm)* publish to npm through trusted publishing ([#481](https://github.com/privacybydesign/postguard/pull/481))

## [0.6.11](https://github.com/privacybydesign/postguard/compare/pg-core-v0.6.10...pg-core-v0.6.11) - 2026-11-16

### Added

- *(pg-dotnet)* fold the .NET SDK into this repository ([#476](https://github.com/privacybydesign/postguard/pull/476))

### Fixed

- *(pg-dotnet)* send the exclusive `Content-Range` end Cryptify expects on a chunk upload; `E4A.PostGuard` 0.6.0 sent the inclusive form, which the server answers with 400 ([#476](https://github.com/privacybydesign/postguard/pull/476))

### Other

- add the shared status checks after the move to privacybydesign ([#464](https://github.com/privacybydesign/postguard/pull/464))

## [0.6.10](https://github.com/encryption4all/postguard/compare/pg-core-v0.6.9...pg-core-v0.6.10) - 2026-09-24

### Added

- add postguard's renovate.json, pin-ignore pg-compat's readers ([#457](https://github.com/encryption4all/postguard/pull/457))
- check the map body's two stated budgets ([#452](https://github.com/encryption4all/postguard/pull/452))

### Other

- *(ci)* pin WASM_BINDGEN_TEST_TIMEOUT to 70 in ci_wiring ([#456](https://github.com/encryption4all/postguard/pull/456))

## [0.6.9](https://github.com/encryption4all/postguard/compare/pg-core-v0.6.8...pg-core-v0.6.9) - 2026-09-22

### Other

- file an issue when the ruleset-drift gate detects drift ([#443](https://github.com/encryption4all/postguard/pull/443))

## [0.6.8](https://github.com/encryption4all/postguard/compare/pg-core-v0.6.7...pg-core-v0.6.8) - 2026-09-10

### Fixed

- *(ci)* pin test-wasm-browsers' timeout and retry-wrapper shape in ci_wiring ([#440](https://github.com/encryption4all/postguard/pull/440))
- *(delivery)* move changelog-coverage's reporting loop out of YAML ([#438](https://github.com/encryption4all/postguard/pull/438))

## [0.6.7](https://github.com/encryption4all/postguard/compare/pg-core-v0.6.6...pg-core-v0.6.7) - 2026-09-07

### Added

- *(pg-wasm)* ship the README, commit the manifest, refuse to publish without either ([#428](https://github.com/encryption4all/postguard/pull/428))

### Fixed

- *(release-plz)* stop recomputing a semver check the required gate already ran ([#431](https://github.com/encryption4all/postguard/pull/431))

### Other

- *(pg-core)* record the commit pg-core-v0.6.6's changelog omitted ([#424](https://github.com/encryption4all/postguard/pull/424))

## [0.6.6](https://github.com/encryption4all/postguard/compare/pg-core-v0.6.5...pg-core-v0.6.6) - 2026-09-03

### Added

- assert a released tag's changelog entry lists every commit it contains ([#414](https://github.com/encryption4all/postguard/pull/414))

### Other

- *(pg-wasm, pg-core)* make the changelog a pointer to pg-core's, and pin the premise ([#421](https://github.com/encryption4all/postguard/pull/421))

## [0.6.5](https://github.com/encryption4all/postguard/compare/pg-core-v0.6.4...pg-core-v0.6.5) - 2026-08-24

### Added

- *(pg-core)* challenge-signature API for proving possession of a signing key ([#368](https://github.com/encryption4all/postguard/pull/368))

### Other

- *(pg-core, pg-wasm)* the pre-decrypt sender identity is claimed, not verified ([#376](https://github.com/encryption4all/postguard/pull/376))
- cut CLAUDE.md to orientation and gate its size ([#374](https://github.com/encryption4all/postguard/pull/374))
- give the wire-compat sample set a non-canonical sender identity ([#367](https://github.com/encryption4all/postguard/pull/367))

## [0.6.4](https://github.com/encryption4all/postguard/compare/pg-core-v0.6.3...pg-core-v0.6.4) - 2026-08-18

### Added

- *(pg-core)* canonicalize identity attribute values before deriving ([#335](https://github.com/encryption4all/postguard/pull/335))

### Fixed

- *(pg-core)* bind the public signing policy into the AEAD plaintext ([#351](https://github.com/encryption4all/postguard/pull/351))
- *(pg-core)* name the version constants after their wire values ([#345](https://github.com/encryption4all/postguard/pull/345))

### Other

- assert main's ruleset still requires the gate build.yml produces ([#333](https://github.com/encryption4all/postguard/pull/333))

## [0.6.3](https://github.com/encryption4all/postguard/compare/pg-core-v0.6.2...pg-core-v0.6.3) - 2026-08-10

### Other

- *(pg-core)* assert build.yml's gate wiring so an unapplied patch fails loudly ([#316](https://github.com/encryption4all/postguard/pull/316))

## [0.6.2](https://github.com/encryption4all/postguard/compare/pg-core-v0.6.1...pg-core-v0.6.2) - 2026-07-30

### Added

- *(api)* pin the v2 HTTP contract and reject unknown request fields ([#242](https://github.com/encryption4all/postguard/pull/242))
- *(api)* accept Yivi condiscon in IrmaAuthRequest ([#198](https://github.com/encryption4all/postguard/pull/198))

### Fixed

- bound stream signature length ([#228](https://github.com/encryption4all/postguard/pull/228))

### Other

- *(compat)* HEAD sample sealer plus published pg-core reader crate ([#265](https://github.com/encryption4all/postguard/pull/265))
- *(core)* golden wire-format fixtures pin VERSION_V3 in-repo ([#243](https://github.com/encryption4all/postguard/pull/243))
- clear clippy warning backlog for the clippy CI job ([#193](https://github.com/encryption4all/postguard/pull/193)) ([#229](https://github.com/encryption4all/postguard/pull/229))
- consume irmars from crates.io and bump reqwest to 0.12 ([#192](https://github.com/encryption4all/postguard/pull/192))
- bump bincode-next 3.0.0-rc.13 to 3.0.0-rc.14 ([#191](https://github.com/encryption4all/postguard/pull/191))

## [0.6.1](https://github.com/encryption4all/postguard/compare/pg-core-v0.6.0...pg-core-v0.6.1) - 2026-05-16

### Other

- refresh deps and bump criterion / indicatif / qrcode / twox-hash

## [0.5.10](https://github.com/encryption4all/postguard/compare/pg-core-v0.5.9...pg-core-v0.5.10) - 2026-04-24

### Fixed

- correct typos and outdated references in READMEs

### Other

- fix two spelling typos in crate-level doc comments

## [0.5.9](https://github.com/encryption4all/postguard/compare/pg-core-v0.5.8...pg-core-v0.5.9) - 2026-04-10

### Added

- support optional attributes in Yivi disclosure sessions

## [0.5.8](https://github.com/encryption4all/postguard/compare/pg-core-v0.5.7...pg-core-v0.5.8) - 2026-04-03

### Other

- add categories to pg-pkg, improve pg-core description

## [0.3.1](https://github.com/encryption4all/postguard/compare/pg-core-v0.3.0...pg-core-v0.3.1) - 2026-04-02

### Other

- update Cargo.toml dependencies
