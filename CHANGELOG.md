# Changelog

All notable changes to sluis are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Epic #15 (E1, MVP 1): cargo and npm resolve through sluis's three layers,
  running in one `sluis dev` process against the real registries.
  - Workspace, folder structure and CI gates (#6).
  - HTTP core: request/response parsing, chunked decoding, TLS client (#7).
  - Layers 1–3 wired together in one process with `sluis dev` (#8).
  - The cargo sparse protocol, straight through: `config.json`, the index
    and downloads (#9).
  - The npm registry protocol, straight through: packuments and tarballs,
    no URL rewriting (#10).
  - `sluis setup` and `--undo` for cargo and npm (#11).
  - Refusals that explain: one `Refusal` type carries every error path's
    reason and a human-readable message, shown to cargo as plain text and
    to npm as a JSON error body it can actually surface (#12).
- Spikes proving the approach: a cargo pass-through proxy (001), an npm
  pass-through proxy (002), and cargo's `pubtime` for the delay rule (003).
