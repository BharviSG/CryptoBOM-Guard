# CryptoBOM-Guard – Multi-Layer Crypto Scanner

## Overview

A Rust-based static analysis module designed to inventory
cryptographic usage across source code and binary files.

## Features

- AST-based source code analysis using Tree-sitter
- Cryptographic library import detection
- Cryptographic algorithm identification
- Python import alias resolution
- Recursive directory scanning
- Multi-language source analysis
- Binary cryptographic symbol identification
- Risk classification
- Key-size identification for supported patterns
- Post-quantum migration review indicators
- Remediation recommendations
- Legacy algorithm policy validation
- Structured JSON reporting

## Supported Languages

- Python
- Java
- Go
- C++

## Technologies

- Rust
- Cargo
- Tree-sitter
- Serde
- Serde JSON

## Installation

Install Rust and Cargo, then navigate to the scanner directory.

```bash
cd crypto-scanner
cargo build
```

## Usage

### Scan a single file

```bash
cargo run -- sample.py
```

### Scan a project directory

```bash
cargo run -- test_project
```

### Scan multi-language test fixtures

```bash
cargo run -- final_fixtures
```

### Run legacy policy validation

```bash
cargo run -- final_fixtures --fail-on-legacy
```

### Run automated tests

```bash
cargo test
```

## Risk Classification

| Risk | Description |
|------|-------------|
| HIGH | Findings requiring priority review |
| MEDIUM | Context-dependent findings requiring review |
| LOW | Lower-priority findings under current rules |

## Test Results

Results obtained using the supplied final fixtures.

| Metric | Result |
|--------|--------|
| Files scanned | 5 |
| Failed files | 0 |
| Cryptographic imports | 7 |
| Algorithms detected | 10 |
| High risk | 4 |
| Medium risk | 1 |
| Low risk | 5 |
| Syntax errors | 0 |
| Quantum migration review findings | 1 |
| Unit tests passed | 3 |
| Unit tests failed | 0 |

The legacy policy check reports FAIL intentionally
because the fixtures contain legacy algorithm examples.

## Output

The scanner generates a structured JSON report.

- File: crypto-report.json
- Format: JSON
- Schema version: 1.1

## Limitations

- Detection is limited to supported syntax patterns.
- Binary analysis identifies symbol hints only.
- Risk classifications require contextual review.
- Post-quantum migration indicators are preliminary.
- The scanner does not perform runtime analysis.