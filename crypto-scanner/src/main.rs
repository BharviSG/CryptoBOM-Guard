use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::{env, fs, process};
use tree_sitter::{Node, Parser};

#[derive(Default, Serialize)]
struct ScanSummary {
    libraries: usize,
    algorithms: usize,
    high_risk: usize,
    medium_risk: usize,
    low_risk: usize,
    files_scanned: usize,
    failed_files: usize,
    syntax_error_files: usize,
}

impl ScanSummary {
    fn merge(&mut self, other: &ScanSummary) {
        self.libraries += other.libraries;
        self.algorithms += other.algorithms;
        self.high_risk += other.high_risk;
        self.medium_risk += other.medium_risk;
        self.low_risk += other.low_risk;
        self.files_scanned += other.files_scanned;
        self.failed_files += other.failed_files;
        self.syntax_error_files += other.syntax_error_files;
    }

    fn overall_risk(&self) -> &'static str {
        if self.high_risk > 0 {
            "HIGH"
        } else if self.medium_risk > 0 {
            "MEDIUM"
        } else if self.low_risk > 0 {
            "LOW"
        } else {
            "UNKNOWN"
        }
    }
}

#[derive(Serialize)]
struct CryptoImport {
    library: String,
    line: usize,
}

#[derive(Serialize)]
struct CryptoAlgorithm {
    algorithm: String,
    function: String,
    line: usize,
    risk: String,
    classification: String,
    recommendation: String,
    quantum_status: String,
    key_bits: Option<u32>,
    byte_offset: Option<usize>,
    evidence: String,
}

#[derive(Serialize)]
struct FileReport {
    file_path: String,
    language: String,
    imports: Vec<CryptoImport>,
    algorithms: Vec<CryptoAlgorithm>,
    syntax_errors: bool,
    error: Option<String>,
    overall_risk: String,
    summary: ScanSummary,
}

#[derive(Serialize)]
struct ProjectReport {
    project: String,
    version: String,
    schema_version: String,
    module: String,
    scan_target: String,
    overall_risk: String,
    scan_complete: bool,
    summary: ScanSummary,
    files: Vec<FileReport>,
    disclaimer: String,
    legacy_policy_passed: bool,
    quantum_review_findings: usize,
}

fn node_text<'a>(node: Node, source: &'a str) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or("")
}

fn field_text<'a>(node: Node, field: &str, source: &'a str) -> &'a str {
    node.child_by_field_name(field)
        .map(|n| node_text(n, source))
        .unwrap_or("")
}

fn detect_crypto_imports(
    node: Node,
    source: &str,
    summary: &mut ScanSummary,
    findings: &mut Vec<CryptoImport>,
) {
    let crypto_libraries = [
        "hashlib",
        "cryptography",
        "hmac",
        "Crypto",
        "ssl",
        "secrets",
    ];

    if node.kind() == "import_statement" || node.kind() == "import_from_statement" {
        let import_text = node_text(node, source);

        for library in crypto_libraries {
            if import_text
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|word| word == library)
            {
                let line = node.start_position().row + 1;

                println!("[DETECTED] {} | Line: {}", library, line);

                findings.push(CryptoImport {
                    library: library.to_string(),
                    line,
                });

                summary.libraries += 1;
            }
        }
    }

    let mut cursor = node.walk();

    for child in node.children(&mut cursor) {
        detect_crypto_imports(child, source, summary, findings);
    }
}

fn supported_module(name: &str) -> bool {
    matches!(
        name.split('.').next(),
        Some("hashlib" | "hmac" | "Crypto" | "cryptography")
    )
}

fn collect_crypto_bindings(node: Node, source: &str, bindings: &mut HashMap<String, String>) {
    let module = if node.kind() == "import_from_statement" {
        node.child_by_field_name("module_name")
            .and_then(|n| n.utf8_text(source.as_bytes()).ok())
            .filter(|name| supported_module(name))
    } else {
        None
    };

    if node.kind() == "import_statement" || module.is_some() {
        let mut cursor = node.walk();

        for item in node.children_by_field_name("name", &mut cursor) {
            let aliased = item.kind() == "aliased_import";

            let (original, local) = if aliased {
                (
                    item.child_by_field_name("name"),
                    item.child_by_field_name("alias"),
                )
            } else {
                (Some(item), Some(item))
            };

            if let (Some(original), Some(local)) = (original, local) {
                let original = node_text(original, source);
                let local = node_text(local, source);

                if let Some(module) = module {
                    bindings.insert(local.to_string(), format!("{}.{}", module, original));
                } else if supported_module(original) {
                    if aliased {
                        bindings.insert(local.to_string(), original.to_string());
                    } else if let Some(root) = original.split('.').next() {
                        bindings.insert(root.to_string(), root.to_string());
                    }
                }
            }
        }
    }

    let mut cursor = node.walk();

    for child in node.children(&mut cursor) {
        collect_crypto_bindings(child, source, bindings);
    }
}

fn resolve_crypto_call(name: &str, bindings: &HashMap<String, String>) -> String {
    if let Some((module, member)) = name.split_once('.') {
        if let Some(original) = bindings.get(module) {
            return format!("{}.{}", original, member);
        }
    } else if let Some(original) = bindings.get(name) {
        return original.clone();
    }

    name.to_string()
}

type Rule = (&'static str, &'static str, &'static str);

fn rule_for(name: &str) -> Option<Rule> {
    Some(match name {
        "MD5" => ("MD5", "HIGH", "Insecure for collision-sensitive integrity"),

        "SHA-1" => ("SHA-1", "MEDIUM", "Deprecated for collision-sensitive uses"),

        "SHA-224" => ("SHA-224", "LOW", "Review application requirements"),
        "SHA-256" => ("SHA-256", "LOW", "Review application requirements"),
        "SHA-384" => ("SHA-384", "LOW", "Review application requirements"),
        "SHA-512" => ("SHA-512", "LOW", "Review application requirements"),
        "SHA3-256" => ("SHA3-256", "LOW", "Review application requirements"),
        "SHA3-512" => ("SHA3-512", "LOW", "Review application requirements"),

        "AES" => ("AES", "LOW", "Review mode, key size and nonce handling"),

        "DES" => ("DES", "HIGH", "Obsolete encryption algorithm"),

        "Triple DES" => ("Triple DES", "HIGH", "Legacy encryption algorithm"),

        "RSA" => (
            "RSA",
            "MEDIUM",
            "Review key size and padding; quantum migration candidate",
        ),

        "ECC" => (
            "ECC",
            "MEDIUM",
            "Review curve and usage; quantum migration candidate",
        ),

        "Fernet" => ("Fernet", "LOW", "Review key management and usage"),

        "HMAC" => ("HMAC", "MEDIUM", "Review digest and key management"),

        _ => return None,
    })
}

fn recommendation(name: &str) -> &'static str {
    match name {
        "MD5" | "SHA-1" => "Review usage and migrate to an approved modern hash.",

        "DES" | "Triple DES" => "Plan migration to modern authenticated encryption.",

        "RSA" | "ECC" => "Inventory dependencies and plan approved post-quantum migration.",

        "AES" => "Verify mode, key length, nonce uniqueness and key management.",

        "HMAC" => "Verify digest choice and secret management.",

        _ => "Review configuration and application requirements.",
    }
}

fn record_algorithm(
    algorithm: &str,
    function: &str,
    line: usize,
    offset: Option<usize>,
    key_bits: Option<u32>,
    evidence: &str,
    summary: &mut ScanSummary,
    findings: &mut Vec<CryptoAlgorithm>,
) {
    let Some((name, risk, classification)) = rule_for(algorithm) else {
        return;
    };

    let (risk, classification) = if name == "RSA" && key_bits.is_some_and(|bits| bits < 2048) {
        (
            "HIGH",
            "RSA key-size declaration below 2048 bits; review migration",
        )
    } else {
        (risk, classification)
    };

    let quantum_status = match name {
        "RSA" | "ECC" => "PUBLIC_KEY_MIGRATION_REVIEW",
        _ => "NOT_ASSESSED",
    };

    println!(
        "[{}] {} | {} | {}",
        risk,
        name,
        offset
            .map(|v| format!("Byte offset: {}", v))
            .unwrap_or_else(|| format!("Line: {}", line)),
        classification
    );

    findings.push(CryptoAlgorithm {
        algorithm: name.to_string(),
        function: function.to_string(),
        line,
        risk: risk.to_string(),
        classification: classification.to_string(),
        recommendation: recommendation(name).to_string(),
        quantum_status: quantum_status.to_string(),
        key_bits,
        byte_offset: offset,
        evidence: evidence.to_string(),
    });

    summary.algorithms += 1;

    match risk {
        "HIGH" => summary.high_risk += 1,
        "MEDIUM" => summary.medium_risk += 1,
        "LOW" => summary.low_risk += 1,
        _ => {}
    }
}

fn python_algorithm(name: &str) -> Option<&'static str> {
    Some(match name {
        "hashlib.md5" => "MD5",
        "hashlib.sha1" => "SHA-1",
        "hashlib.sha224" => "SHA-224",
        "hashlib.sha256" => "SHA-256",
        "hashlib.sha384" => "SHA-384",
        "hashlib.sha512" => "SHA-512",
        "hashlib.sha3_256" => "SHA3-256",
        "hashlib.sha3_512" => "SHA3-512",

        "Crypto.Cipher.AES.new" | "cryptography.hazmat.primitives.ciphers.algorithms.AES" => "AES",

        "Crypto.Cipher.DES.new" => "DES",

        "Crypto.Cipher.DES3.new"
        | "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES"
        | "cryptography.hazmat.decrepit.ciphers.algorithms.TripleDES" => "Triple DES",

        "Crypto.PublicKey.RSA.generate"
        | "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key" => "RSA",

        "Crypto.PublicKey.ECC.generate"
        | "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key" => "ECC",

        "cryptography.fernet.Fernet" => "Fernet",

        "hmac.new" | "hmac.digest" | "hmac.HMAC" | "cryptography.hazmat.primitives.hmac.HMAC" => {
            "HMAC"
        }

        _ => return None,
    })
}

fn literal_u32(node: Node, source: &str) -> Option<u32> {
    if !matches!(
        node.kind(),
        "integer" | "int_literal" | "decimal_integer_literal"
    ) {
        return None;
    }

    node_text(node, source).replace('_', "").parse().ok()
}

fn rsa_key_bits(node: Node, source: &str, name: &str) -> Option<u32> {
    let args = node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();

    for item in args.named_children(&mut cursor) {
        if item.kind() == "keyword_argument"
            && matches!(field_text(item, "name", source), "key_size" | "bits")
        {
            return literal_u32(item.child_by_field_name("value")?, source);
        }
    }

    let index = if name.ends_with("rsa.generate_private_key") || name == "crypto/rsa.GenerateKey" {
        1
    } else if name == "Crypto.PublicKey.RSA.generate" {
        0
    } else {
        return None;
    };

    literal_u32(args.named_child(index)?, source)
}

fn detect_crypto_algorithms(
    node: Node,
    source: &str,
    summary: &mut ScanSummary,
    findings: &mut Vec<CryptoAlgorithm>,
    bindings: &HashMap<String, String>,
) {
    if node.kind() == "call" {
        let function_name = field_text(node, "function", source);

        let resolved = resolve_crypto_call(function_name, bindings);

        if let Some(name) = python_algorithm(&resolved) {
            let bits = if name == "RSA" {
                rsa_key_bits(node, source, &resolved)
            } else {
                None
            };

            record_algorithm(
                name,
                function_name,
                node.start_position().row + 1,
                None,
                bits,
                "AST_CALL",
                summary,
                findings,
            );
        }
    }

    let mut cursor = node.walk();

    for child in node.children(&mut cursor) {
        detect_crypto_algorithms(child, source, summary, findings, bindings);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputKind {
    Python,
    Java,
    Go,
    Cpp,
    Binary,
}

impl InputKind {
    fn label(self) -> &'static str {
        match self {
            Self::Python => "Python",
            Self::Java => "Java",
            Self::Go => "Go",
            Self::Cpp => "C/C++",
            Self::Binary => "Binary",
        }
    }

    fn grammar(self) -> Option<tree_sitter::Language> {
        match self {
            Self::Python => Some(tree_sitter_python::LANGUAGE.into()),
            Self::Java => Some(tree_sitter_java::LANGUAGE.into()),
            Self::Go => Some(tree_sitter_go::LANGUAGE.into()),
            Self::Cpp => Some(tree_sitter_cpp::LANGUAGE.into()),
            Self::Binary => None,
        }
    }
}

fn input_kind(path: &Path) -> Option<InputKind> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();

    Some(match ext.as_str() {
        "py" => InputKind::Python,
        "java" => InputKind::Java,
        "go" => InputKind::Go,

        "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" => InputKind::Cpp,

        "bin" | "elf" | "exe" | "dll" | "so" | "o" | "obj" | "a" | "lib" => InputKind::Binary,

        _ => return None,
    })
}

fn detect_imports_other(
    node: Node,
    source: &str,
    kind: InputKind,
    report: &mut FileReport,
    bindings: &mut HashMap<String, String>,
) {
    let mut library = None;

    match (kind, node.kind()) {
        (InputKind::Java, "import_declaration") => {
            let raw = node_text(node, source).trim();

            if let Some(path) = raw.strip_prefix("import ") {
                let path = path.trim_end_matches(';').trim();

                if path.starts_with("java.security.") || path.starts_with("javax.crypto.") {
                    library = Some(path.to_string());

                    if let Some(last) = path.rsplit('.').next() {
                        bindings.insert(last.to_string(), path.to_string());
                    }
                }
            }
        }

        (InputKind::Go, "import_spec") => {
            let path = field_text(node, "path", source)
                .trim_matches('"')
                .trim_matches('`');

            if path.starts_with("crypto/") {
                library = Some(path.to_string());

                let alias = field_text(node, "name", source);

                let local = if alias.is_empty() {
                    path.rsplit('/').next().unwrap_or(path)
                } else {
                    alias
                };

                bindings.insert(local.to_string(), path.to_string());
            }
        }

        (InputKind::Cpp, "preproc_include") => {
            let path =
                field_text(node, "path", source).trim_matches(|c| c == '<' || c == '>' || c == '"');

            if path.starts_with("openssl/") {
                library = Some(path.to_string());
            }
        }

        _ => {}
    }

    if let Some(library) = library {
        let line = node.start_position().row + 1;

        println!("[DETECTED] {} | Line: {}", library, line);

        report.imports.push(CryptoImport { library, line });

        report.summary.libraries += 1;
    }

    let mut cursor = node.walk();

    for child in node.children(&mut cursor) {
        detect_imports_other(child, source, kind, report, bindings);
    }
}

fn java_literal_algorithm(method: &str, args: Node, source: &str) -> Option<&'static str> {
    let arg = args.named_child(0)?;

    if arg.kind() != "string_literal" {
        return None;
    }

    let value = node_text(arg, source)
        .trim_matches('"')
        .to_ascii_uppercase();

    let base = value.split('/').next().unwrap_or("");

    Some(match (method, base) {
        ("java.security.MessageDigest.getInstance", "MD5") => "MD5",

        ("java.security.MessageDigest.getInstance", "SHA-1" | "SHA1") => "SHA-1",

        ("java.security.MessageDigest.getInstance", "SHA-224") => "SHA-224",

        ("java.security.MessageDigest.getInstance", "SHA-256") => "SHA-256",

        ("java.security.MessageDigest.getInstance", "SHA-384") => "SHA-384",

        ("java.security.MessageDigest.getInstance", "SHA-512") => "SHA-512",

        // SHA-3 family detection
        ("java.security.MessageDigest.getInstance", "SHA3-256") => "SHA3-256",

        ("java.security.MessageDigest.getInstance", "SHA3-512") => "SHA3-512",

        ("javax.crypto.Cipher.getInstance", "AES") => "AES",

        ("javax.crypto.Cipher.getInstance", "DES") => "DES",

        ("javax.crypto.Cipher.getInstance", "DESEDE" | "TRIPLEDES") => "Triple DES",

        ("javax.crypto.Cipher.getInstance", "RSA")
        | ("java.security.KeyPairGenerator.getInstance", "RSA") => "RSA",

        ("java.security.KeyPairGenerator.getInstance", "EC") => "ECC",

        ("javax.crypto.Mac.getInstance", x) if x.starts_with("HMAC") => "HMAC",

        _ => return None,
    })
}

fn go_algorithm(name: &str) -> Option<&'static str> {
    Some(match name {
        "crypto/md5.New" | "crypto/md5.Sum" => "MD5",

        "crypto/sha1.New" | "crypto/sha1.Sum" => "SHA-1",

        "crypto/sha256.New224" | "crypto/sha256.Sum224" => "SHA-224",

        "crypto/sha256.New" | "crypto/sha256.Sum256" => "SHA-256",

        "crypto/sha512.New384" | "crypto/sha512.Sum384" => "SHA-384",

        "crypto/sha512.New" | "crypto/sha512.Sum512" => "SHA-512",

        "crypto/aes.NewCipher" => "AES",
        "crypto/des.NewCipher" => "DES",
        "crypto/des.NewTripleDESCipher" => "Triple DES",
        "crypto/rsa.GenerateKey" => "RSA",
        "crypto/ecdsa.GenerateKey" => "ECC",
        "crypto/hmac.New" => "HMAC",

        _ => return None,
    })
}

fn openssl_algorithm(name: &str) -> Option<&'static str> {
    Some(match name.trim_start_matches("::") {
        "EVP_md5" | "MD5" => "MD5",
        "EVP_sha1" | "SHA1" => "SHA-1",
        "EVP_sha224" | "SHA224" => "SHA-224",
        "EVP_sha256" | "SHA256" => "SHA-256",
        "EVP_sha384" | "SHA384" => "SHA-384",
        "EVP_sha512" | "SHA512" => "SHA-512",
        "EVP_sha3_256" => "SHA3-256",
        "EVP_sha3_512" => "SHA3-512",

        "EVP_aes_128_gcm" | "EVP_aes_256_gcm" | "EVP_aes_128_cbc" | "EVP_aes_256_cbc" => "AES",

        "EVP_des_cbc" => "DES",
        "EVP_des_ede3_cbc" => "Triple DES",
        "RSA_generate_key_ex" => "RSA",
        "EC_KEY_generate_key" => "ECC",
        "HMAC" => "HMAC",

        _ => return None,
    })
}

fn scan_other_calls(
    node: Node,
    source: &str,
    kind: InputKind,
    report: &mut FileReport,
    bindings: &HashMap<String, String>,
) {
    let found = match (kind, node.kind()) {
        (InputKind::Java, "method_invocation") => {
            let object = field_text(node, "object", source);

            let method = format!(
                "{}.{}",
                resolve_crypto_call(object, bindings),
                field_text(node, "name", source)
            );

            node.child_by_field_name("arguments")
                .and_then(|args| java_literal_algorithm(&method, args, source))
                .map(|name| (name, method, None))
        }

        (InputKind::Go, "call_expression") => {
            let name = resolve_crypto_call(field_text(node, "function", source), bindings);

            go_algorithm(&name).map(|algorithm| {
                let bits = if algorithm == "RSA" {
                    rsa_key_bits(node, source, &name)
                } else {
                    None
                };

                (algorithm, name, bits)
            })
        }

        (InputKind::Cpp, "call_expression") => {
            let name = field_text(node, "function", source);

            if report
                .imports
                .iter()
                .any(|i| i.library.starts_with("openssl/"))
            {
                openssl_algorithm(name).map(|algorithm| (algorithm, name.to_string(), None))
            } else {
                None
            }
        }

        _ => None,
    };

    if let Some((algorithm, name, bits)) = found {
        record_algorithm(
            algorithm,
            &name,
            node.start_position().row + 1,
            None,
            bits,
            "AST_CALL",
            &mut report.summary,
            &mut report.algorithms,
        );
    }

    let mut cursor = node.walk();

    for child in node.children(&mut cursor) {
        scan_other_calls(child, source, kind, report, bindings);
    }
}

// Read-only binary symbol hints.
// A detected symbol does not prove runtime algorithm usage.
fn scan_binary_markers(bytes: &[u8], report: &mut FileReport) {
    let mut seen = HashSet::new();
    let mut start = 0;

    while start < bytes.len() {
        if !bytes[start].is_ascii_alphanumeric() && bytes[start] != b'_' {
            start += 1;
            continue;
        }

        let mut end = start + 1;

        while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
            end += 1;
        }

        if end - start <= 80 {
            if let Ok(name) = std::str::from_utf8(&bytes[start..end]) {
                if let Some(algorithm) = openssl_algorithm(name) {
                    if seen.insert(name.to_string()) {
                        record_algorithm(
                            algorithm,
                            name,
                            0,
                            Some(start),
                            None,
                            "BINARY_SYMBOL_HINT",
                            &mut report.summary,
                            &mut report.algorithms,
                        );
                    }
                }
            }
        }

        start = end;
    }
}

fn collect_scan_files(directory: &Path, files: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let ignored_directories = [
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        "target",
    ];

    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let file_type = entry.file_type()?;

        if file_type.is_symlink() {
            continue;
        }

        if file_type.is_dir() {
            let directory_name = entry.file_name();

            if ignored_directories
                .iter()
                .any(|name| directory_name.to_string_lossy() == *name)
            {
                continue;
            }

            collect_scan_files(&path, files)?;
        } else if file_type.is_file() && input_kind(&path).is_some() {
            files.push(path);
        }
    }

    Ok(())
}

fn print_scan_summary(summary: &ScanSummary, heading: &str) {
    println!("\n========================================");
    println!("{}", heading);
    println!("========================================");

    println!("Files scanned: {}", summary.files_scanned);
    println!("Failed files: {}", summary.failed_files);
    println!("Cryptographic imports: {}", summary.libraries);
    println!("Total algorithms detected: {}", summary.algorithms);

    println!("\nRisk classification:");
    println!("HIGH Risk   : {}", summary.high_risk);
    println!("MEDIUM Risk : {}", summary.medium_risk);
    println!("LOW Risk    : {}", summary.low_risk);

    println!("\nOverall detected risk: {}", summary.overall_risk());

    println!("Files with syntax errors: {}", summary.syntax_error_files);

    if summary.syntax_error_files > 0 || summary.failed_files > 0 {
        println!("[WARNING] Scan results may be incomplete.");
    }

    if summary.high_risk > 0 {
        println!("[WARNING] High-risk algorithms require review.");
    }

    if summary.medium_risk > 0 {
        println!("[NOTICE] Context-dependent findings require review.");
    }

    println!("Risk ratings are preliminary and context-dependent.");
    println!("========================================");
}

const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;

fn read_bounded(path: &Path) -> std::io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();

    file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;

    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "File exceeds 32 MiB scan limit",
        ));
    }

    Ok(bytes)
}

fn format_scan_error(file_path: &str, language: &str, message: &str) -> String {
    format!(
        "File: {} | Language: {} | Reason: {}",
        file_path, language, message
    )
}

fn fail_file(report: &mut FileReport, message: String) {
    let diagnostic = format_scan_error(&report.file_path, &report.language, &message);

    eprintln!("\n========================================");
    eprintln!("          FILE SCAN ERROR");
    eprintln!("========================================");
    eprintln!("[ERROR] {}", diagnostic);
    eprintln!("Status: Processing failed");
    eprintln!("========================================");

    if report.error.is_none() {
        report.summary.failed_files += 1;
    }

    report.error = Some(diagnostic);
    report.overall_risk = "UNKNOWN".to_string();
}

#[cfg(test)]
mod diagnostic_tests {
    use super::*;

    #[test]
    fn error_contains_file_name() {
        let result = format_scan_error("sample.py", "Python", "Invalid input");

        assert!(result.contains("sample.py"));
    }

    #[test]
    fn error_contains_language() {
        let result = format_scan_error("Example.java", "Java", "Parsing failed");

        assert!(result.contains("Java"));
    }

    #[test]
    fn error_contains_reason() {
        let result = format_scan_error("sample.go", "Go", "Unable to read file");

        assert!(result.contains("Unable to read file"));
    }
}

fn scan_file(file_path: &Path, parser: &mut Parser) -> FileReport {
    let kind = input_kind(file_path).expect("Only supported files are scanned");

    let mut report = FileReport {
        file_path: file_path.to_string_lossy().to_string(),
        language: kind.label().to_string(),
        imports: Vec::new(),
        algorithms: Vec::new(),
        syntax_errors: false,
        error: None,
        overall_risk: "UNKNOWN".to_string(),
        summary: ScanSummary::default(),
    };

    println!("\nScanning {} file: {}", kind.label(), file_path.display());

    let bytes = match read_bounded(file_path) {
        Ok(bytes) => bytes,
        Err(e) => {
            fail_file(&mut report, e.to_string());
            return report;
        }
    };

    if kind == InputKind::Binary {
        scan_binary_markers(&bytes, &mut report);
        report.summary.files_scanned = 1;
    } else {
        let source = match std::str::from_utf8(&bytes) {
            Ok(text) => text,
            Err(e) => {
                fail_file(&mut report, e.to_string());
                return report;
            }
        };

        if let Err(e) = parser.set_language(&kind.grammar().expect("source grammar")) {
            fail_file(&mut report, format!("Unable to load grammar: {}", e));

            return report;
        }

        let tree = match parser.parse(source, None) {
            Some(tree) => tree,
            None => {
                fail_file(&mut report, "Unable to parse file".to_string());

                return report;
            }
        };

        report.summary.files_scanned = 1;
        report.syntax_errors = tree.root_node().has_error();

        if report.syntax_errors {
            report.summary.syntax_error_files = 1;
        }

        let mut bindings = HashMap::new();

        if kind == InputKind::Python {
            detect_crypto_imports(
                tree.root_node(),
                source,
                &mut report.summary,
                &mut report.imports,
            );

            collect_crypto_bindings(tree.root_node(), source, &mut bindings);

            detect_crypto_algorithms(
                tree.root_node(),
                source,
                &mut report.summary,
                &mut report.algorithms,
                &bindings,
            );
        } else {
            detect_imports_other(tree.root_node(), source, kind, &mut report, &mut bindings);

            scan_other_calls(tree.root_node(), source, kind, &mut report, &bindings);
        }
    }

    report.overall_risk = report.summary.overall_risk().to_string();

    print_scan_summary(&report.summary, "FILE SECURITY SUMMARY");

    report
}

fn legacy_policy_passed(files: &[FileReport]) -> bool {
    !files.iter().flat_map(|file| &file.algorithms).any(|a| {
        a.evidence == "AST_CALL"
            && matches!(a.algorithm.as_str(), "MD5" | "SHA-1" | "DES" | "Triple DES")
    })
}

fn count_algorithm_occurrences<'a>(
    algorithms: impl IntoIterator<Item = &'a str>,
) -> std::collections::BTreeMap<String, usize> {
    let mut counts = std::collections::BTreeMap::new();

    for algorithm in algorithms {
        *counts.entry(algorithm.to_string()).or_insert(0) += 1;
    }

    counts
}

fn display_unique_algorithm_summary(report: &ProjectReport) {
    let counts = count_algorithm_occurrences(
        report
            .files
            .iter()
            .flat_map(|file| file.algorithms.iter())
            .map(|finding| finding.algorithm.as_str()),
    );

    let total: usize = counts.values().sum();

    let unique = counts.len();

    let repeated = total.saturating_sub(unique);

    println!("\n========================================");
    println!("      UNIQUE ALGORITHM SUMMARY");
    println!("========================================");

    println!("Total algorithm findings: {}", total);
    println!("Unique algorithms: {}", unique);
    println!("Repeated occurrences: {}", repeated);

    println!("----------------------------------------");
    println!("{:<20} | Occurrences", "Algorithm");
    println!("----------------------------------------");

    for (algorithm, count) in &counts {
        println!("{:<20} | {}", algorithm, count);
    }

    println!("----------------------------------------");

    if repeated > 0 {
        println!("[INFO] Repeated algorithm occurrences detected.");
    } else {
        println!("[INFO] No repeated algorithms detected.");
    }

    println!("All individual findings are preserved.");
    println!("========================================");
}

fn generate_json_report(report: &ProjectReport) -> Result<(), String> {
    display_unique_algorithm_summary(report);

    let json_data = serde_json::to_string_pretty(report).map_err(|error| error.to_string())?;

    fs::write("crypto-report.json", json_data).map_err(|error| error.to_string())?;

    println!("\n========================================");
    println!("JSON REPORT GENERATED");
    println!("========================================");
    println!("Report file: crypto-report.json");
    println!("Report format: JSON");
    println!("Schema version: {}", report.schema_version);
    println!("========================================");

    Ok(())
}

#[cfg(test)]
mod occurrence_tests {
    use super::*;

    #[test]
    fn count_unique_algorithms() {
        let data = vec!["AES", "RSA", "SHA-256"];

        let result = count_algorithm_occurrences(data);

        assert_eq!(result.len(), 3);
    }

    #[test]
    fn count_repeated_algorithms() {
        let data = vec!["AES", "AES", "RSA", "AES"];

        let result = count_algorithm_occurrences(data);

        assert_eq!(result["AES"], 3);
        assert_eq!(result["RSA"], 1);
    }

    #[test]
    fn handle_empty_inventory() {
        let data: Vec<&str> = Vec::new();

        let result = count_algorithm_occurrences(data);

        assert!(result.is_empty());
    }

    #[test]
    fn preserve_total_occurrences() {
        let data = vec!["MD5", "SHA-256", "MD5", "RSA", "SHA-256"];

        let result = count_algorithm_occurrences(data);

        let total: usize = result.values().sum();

        assert_eq!(total, 5);
        assert_eq!(result.len(), 3);
    }

    #[test]
    fn distinguish_algorithm_variants() {
        let data = vec!["SHA-256", "SHA3-256", "SHA-512"];

        let result = count_algorithm_occurrences(data);

        assert_eq!(result.len(), 3);
    }
}

fn main() {
    println!("========================================");
    println!("       CryptoBOM-Guard v0.2.0");
    println!("========================================");
    println!("Module: Multi-Layer Crypto Scanner");

    let args: Vec<String> = env::args().collect();

    if !(args.len() == 2 || (args.len() == 3 && args[2] == "--fail-on-legacy")) {
        println!("Usage: cargo run -- <file_or_directory> [--fail-on-legacy]");

        process::exit(1);
    }

    let enforce_policy = args.len() == 3;
    let input_path = Path::new(&args[1]);

    if fs::symlink_metadata(input_path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        eprintln!("[ERROR] Symbolic-link targets are not supported.");
        process::exit(1);
    }

    if !input_path.exists() {
        eprintln!("[ERROR] The specified path does not exist.");
        process::exit(1);
    }

    let mut scan_files: Vec<PathBuf> = Vec::new();

    if input_path.is_file() {
        if input_kind(input_path).is_none() {
            eprintln!("[ERROR] Unsupported file extension.");
            process::exit(1);
        }

        scan_files.push(input_path.to_path_buf());
    } else if input_path.is_dir() {
        println!("\nDirectory scan mode");
        println!("Target directory: {}", input_path.display());

        if let Err(error) = collect_scan_files(input_path, &mut scan_files) {
            eprintln!("[ERROR] Directory scanning failed: {}", error);
            process::exit(1);
        }
    } else {
        eprintln!("[ERROR] Unsupported input path.");
        process::exit(1);
    }

    scan_files.sort();

    if scan_files.is_empty() {
        println!("[NOTICE] No supported files found.");
    }

    println!("\nSupported files found: {}", scan_files.len());

    let mut parser = Parser::new();
    let mut project_summary = ScanSummary::default();
    let mut file_reports = Vec::new();

    for file in &scan_files {
        let file_report = scan_file(file, &mut parser);

        project_summary.merge(&file_report.summary);
        file_reports.push(file_report);
    }

    print_scan_summary(&project_summary, "PROJECT SECURITY SUMMARY");

    let has_failed_files = project_summary.failed_files > 0;

    let scan_complete =
        !has_failed_files && project_summary.syntax_error_files == 0 && !scan_files.is_empty();

    let policy_passed = legacy_policy_passed(&file_reports);

    let quantum_review_findings = file_reports
        .iter()
        .flat_map(|f| &f.algorithms)
        .filter(|a| a.quantum_status == "PUBLIC_KEY_MIGRATION_REVIEW")
        .count();

    let project_report = ProjectReport {
        project: "CryptoBOM-Guard".to_string(),
        version: "0.2.0".to_string(),
        schema_version: "1.1".to_string(),
        module: "Multi-Layer Crypto Scanner".to_string(),
        scan_target: input_path.to_string_lossy().to_string(),
        overall_risk: project_summary.overall_risk().to_string(),
        scan_complete,
        summary: project_summary,
        files: file_reports,
        legacy_policy_passed: policy_passed,
        quantum_review_findings,
        disclaimer: "Risk ratings are preliminary and context-dependent. \
                     Only supported patterns are detected. \
                     Binary symbol hints do not prove usage. \
                     Processing completeness is not detection coverage."
            .to_string(),
    };

    if let Err(error) = generate_json_report(&project_report) {
        eprintln!("[ERROR] JSON report generation failed: {}", error);
        process::exit(1);
    }

    println!("\nCryptographic scanning completed.");

    println!(
        "Quantum migration review findings: {}",
        quantum_review_findings
    );

    println!(
        "Legacy policy check: {}",
        if policy_passed { "PASS" } else { "FAIL" }
    );

    if has_failed_files || (enforce_policy && !scan_complete) {
        process::exit(1);
    }

    if enforce_policy && !policy_passed {
        process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> FileReport {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("final_fixtures")
            .join(name);

        let report = scan_file(&path, &mut Parser::new());

        assert_eq!(report.summary.failed_files, 0, "{}", name);
        assert!(!report.syntax_errors, "{}", name);

        report
    }

    #[test]
    fn multilanguage_and_binary_inventory() {
        let cases = [
            ("python_inventory.py", ["SHA-256", "RSA"]),
            ("JavaInventory.java", ["SHA-1", "AES"]),
            ("go_inventory.go", ["MD5", "SHA-512"]),
            ("cpp_inventory.cpp", ["DES", "SHA-256"]),
            ("symbol_hints.o", ["MD5", "SHA-512"]),
        ];

        let mut files = Vec::new();
        let mut summary = ScanSummary::default();

        for (name, expected) in cases {
            let report = fixture(name);

            let actual: Vec<&str> = report
                .algorithms
                .iter()
                .map(|a| a.algorithm.as_str())
                .collect();

            assert_eq!(actual.as_slice(), expected.as_slice(), "{}", name);

            if name == "python_inventory.py" {
                assert_eq!(report.algorithms[1].key_bits, Some(1024));

                assert_eq!(
                    report.algorithms[1].quantum_status,
                    "PUBLIC_KEY_MIGRATION_REVIEW"
                );
            }

            if name == "symbol_hints.o" {
                assert!(
                    report
                        .algorithms
                        .iter()
                        .all(|a| a.byte_offset.is_some() && a.line == 0)
                );

                assert!(legacy_policy_passed(std::slice::from_ref(&report)));
            }

            summary.merge(&report.summary);
            files.push(report);
        }

        assert_eq!(summary.files_scanned, 5);
        assert_eq!(summary.algorithms, 10);

        assert_eq!(
            (summary.high_risk, summary.medium_risk, summary.low_risk),
            (4, 1, 5)
        );

        assert!(!legacy_policy_passed(&files));
    }

    #[test]
    fn python_regression_aliases() {
        let source = "import hashlib as hl\n\
                      from hashlib import sha256, sha512 as digest\n\
                      hl.md5(data)\n\
                      sha256(data)\n\
                      digest(data)\n";

        let mut parser = Parser::new();

        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();

        let tree = parser.parse(source, None).unwrap();
        let mut bindings = HashMap::new();

        collect_crypto_bindings(tree.root_node(), source, &mut bindings);

        let mut summary = ScanSummary::default();
        let mut findings = Vec::new();

        detect_crypto_algorithms(
            tree.root_node(),
            source,
            &mut summary,
            &mut findings,
            &bindings,
        );

        let actual: Vec<&str> = findings.iter().map(|a| a.algorithm.as_str()).collect();

        assert_eq!(actual.as_slice(), &["MD5", "SHA-256", "SHA-512"]);
    }

    #[test]
    fn unsupported_pattern_not_detected() {
        assert!(python_algorithm("unrelated.md5").is_none());
        assert!(openssl_algorithm("not_EVP_md5").is_none());
        assert!(go_algorithm("other/md5.New").is_none());
    }
}
