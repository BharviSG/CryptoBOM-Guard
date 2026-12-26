use serde::Serialize;
use std::collections::HashMap;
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
}

#[derive(Serialize)]
struct FileReport {
    file_path: String,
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
        if let Ok(import_text) = node.utf8_text(source.as_bytes()) {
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
    }

    let mut cursor = node.walk();

    for child in node.children(&mut cursor) {
        detect_crypto_imports(child, source, summary, findings);
    }
}

// Collect explicit imports from supported cryptographic packages.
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
                if let (Ok(original), Ok(local)) = (
                    original.utf8_text(source.as_bytes()),
                    local.utf8_text(source.as_bytes()),
                ) {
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

fn detect_crypto_algorithms(
    node: Node,
    source: &str,
    summary: &mut ScanSummary,
    findings: &mut Vec<CryptoAlgorithm>,
    bindings: &HashMap<String, String>,
) {
    if node.kind() == "call" {
        if let Some(function) = node.child_by_field_name("function") {
            if let Ok(function_name) = function.utf8_text(source.as_bytes()) {
                let resolved = resolve_crypto_call(function_name, bindings);
                let algorithm = match resolved.as_str() {
                    "hashlib.md5" => Some(("MD5", "HIGH", "Insecure for cryptographic integrity")),

                    "hashlib.sha1" => {
                        Some(("SHA-1", "MEDIUM", "Deprecated for collision-sensitive uses"))
                    }

                    "hashlib.sha224" => Some(("SHA-224", "LOW", "Acceptable for appropriate uses")),

                    "hashlib.sha256" => Some(("SHA-256", "LOW", "Acceptable for appropriate uses")),

                    "hashlib.sha384" => Some(("SHA-384", "LOW", "Acceptable for appropriate uses")),

                    "hashlib.sha512" => Some(("SHA-512", "LOW", "Acceptable for appropriate uses")),

                    "Crypto.Cipher.AES.new"
                    | "cryptography.hazmat.primitives.ciphers.algorithms.AES" => {
                        Some(("AES", "LOW", "Review mode, key size and nonce handling"))
                    }
                    "Crypto.Cipher.DES.new" => {
                        Some(("DES", "HIGH", "Obsolete encryption algorithm"))
                    }
                    "Crypto.Cipher.DES3.new"
                    | "cryptography.hazmat.primitives.ciphers.algorithms.TripleDES"
                    | "cryptography.hazmat.decrepit.ciphers.algorithms.TripleDES" => Some((
                        "Triple DES",
                        "HIGH",
                        "Legacy encryption algorithm; migrate to modern alternatives",
                    )),
                    "Crypto.PublicKey.RSA.generate"
                    | "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key" => {
                        Some((
                            "RSA",
                            "MEDIUM",
                            "Review key size and padding; context-dependent",
                        ))
                    }
                    "cryptography.fernet.Fernet" => {
                        Some(("Fernet", "LOW", "Review key management and usage"))
                    }
                    "hmac.new"
                    | "hmac.digest"
                    | "hmac.HMAC"
                    | "cryptography.hazmat.primitives.hmac.HMAC" => Some((
                        "HMAC",
                        "MEDIUM",
                        "Review digest algorithm and key management; context-dependent",
                    )),
                    _ => None,
                };

                if let Some((name, risk, classification)) = algorithm {
                    let line = node.start_position().row + 1;

                    println!("[{}] {} | Line: {} | {}", risk, name, line, classification);

                    findings.push(CryptoAlgorithm {
                        algorithm: name.to_string(),
                        function: function_name.to_string(),
                        line,
                        risk: risk.to_string(),
                        classification: classification.to_string(),
                    });

                    summary.algorithms += 1;

                    match risk {
                        "HIGH" => summary.high_risk += 1,
                        "MEDIUM" => summary.medium_risk += 1,
                        "LOW" => summary.low_risk += 1,
                        _ => {}
                    }
                }
            }
        }
    }

    let mut cursor = node.walk();

    for child in node.children(&mut cursor) {
        detect_crypto_algorithms(child, source, summary, findings, bindings);
    }
}

fn is_python_file(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("py"))
        .unwrap_or(false)
}

fn collect_python_files(directory: &Path, files: &mut Vec<PathBuf>) -> std::io::Result<()> {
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

            collect_python_files(&path, files)?;
        } else if file_type.is_file() && is_python_file(&path) {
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
        println!("[NOTICE] Medium-risk or context-dependent algorithms require review.");
    }

    println!("Risk ratings are preliminary and context-dependent.");
    println!("========================================");
}

fn scan_python_file(file_path: &Path, parser: &mut Parser) -> FileReport {
    let mut report = FileReport {
        file_path: file_path.to_string_lossy().to_string(),
        imports: Vec::new(),
        algorithms: Vec::new(),
        syntax_errors: false,
        error: None,
        overall_risk: "UNKNOWN".to_string(),
        summary: ScanSummary::default(),
    };

    println!("\n========================================");
    println!("Scanning file: {}", file_path.display());
    println!("========================================");

    let source_code = match fs::read_to_string(file_path) {
        Ok(content) => content,
        Err(error) => {
            eprintln!("[ERROR] Unable to read file: {}", error);
            report.summary.failed_files += 1;
            report.error = Some(error.to_string());
            return report;
        }
    };

    let tree = match parser.parse(&source_code, None) {
        Some(tree) => tree,
        None => {
            eprintln!("[ERROR] Failed to parse source code.");
            report.summary.failed_files += 1;
            report.error = Some("Failed to parse source code".to_string());
            return report;
        }
    };

    report.summary.files_scanned += 1;

    report.syntax_errors = tree.root_node().has_error();

    if report.syntax_errors {
        report.summary.syntax_error_files += 1;
    }

    println!("\nScanning cryptographic imports...");
    println!("----------------------------------------");

    detect_crypto_imports(
        tree.root_node(),
        &source_code,
        &mut report.summary,
        &mut report.imports,
    );

    println!("----------------------------------------");

    println!("\nScanning cryptographic algorithms...");
    println!("----------------------------------------");

    let mut bindings = HashMap::new();
    collect_crypto_bindings(tree.root_node(), &source_code, &mut bindings);

    detect_crypto_algorithms(
        tree.root_node(),
        &source_code,
        &mut report.summary,
        &mut report.algorithms,
        &bindings,
    );

    println!("----------------------------------------");

    report.overall_risk = report.summary.overall_risk().to_string();

    print_scan_summary(&report.summary, "FILE SECURITY SUMMARY");

    report
}

fn generate_json_report(report: &ProjectReport) -> Result<(), String> {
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

fn main() {
    println!("========================================");
    println!("       CryptoBOM-Guard v0.1.0");
    println!("========================================");
    println!("Module: Multi-Layer Crypto Scanner");

    let args: Vec<String> = env::args().collect();

    if args.len() != 2 {
        println!("\nUsage: cargo run -- <python_file_or_directory>");
        process::exit(1);
    }

    let input_path = Path::new(&args[1]);

    if !input_path.exists() {
        eprintln!("[ERROR] The specified path does not exist.");
        process::exit(1);
    }

    let mut python_files: Vec<PathBuf> = Vec::new();

    if input_path.is_file() {
        if !is_python_file(input_path) {
            eprintln!("[ERROR] Only Python (.py) files are supported.");
            process::exit(1);
        }

        python_files.push(input_path.to_path_buf());
    } else if input_path.is_dir() {
        println!("\nDirectory scan mode");
        println!("Target directory: {}", input_path.display());

        if let Err(error) = collect_python_files(input_path, &mut python_files) {
            eprintln!("[ERROR] Directory scanning failed: {}", error);
            process::exit(1);
        }
    } else {
        eprintln!("[ERROR] Unsupported input path.");
        process::exit(1);
    }

    python_files.sort();

    if python_files.is_empty() {
        println!("[NOTICE] No Python files found.");
    }

    println!("\nPython files found: {}", python_files.len());

    let mut parser = Parser::new();

    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .expect("Failed to load Python grammar");

    let mut project_summary = ScanSummary::default();
    let mut file_reports = Vec::new();

    for file in &python_files {
        let file_report = scan_python_file(file, &mut parser);

        project_summary.merge(&file_report.summary);
        file_reports.push(file_report);
    }

    print_scan_summary(&project_summary, "PROJECT SECURITY SUMMARY");

    let has_failed_files = project_summary.failed_files > 0;

    let scan_complete = !has_failed_files && project_summary.syntax_error_files == 0;

    let project_report = ProjectReport {
        project: "CryptoBOM-Guard".to_string(),
        version: "0.1.0".to_string(),
        schema_version: "1.0".to_string(),
        module: "Multi-Layer Crypto Scanner".to_string(),
        scan_target: input_path.to_string_lossy().to_string(),
        overall_risk: project_summary.overall_risk().to_string(),
        scan_complete,
        summary: project_summary,
        files: file_reports,
        disclaimer: "Risk ratings are preliminary and context-dependent. \
                     Only supported cryptographic patterns are detected."
            .to_string(),
    };

    if let Err(error) = generate_json_report(&project_report) {
        eprintln!("[ERROR] JSON report generation failed: {}", error);
        process::exit(1);
    }

    println!("\nCryptographic scanning completed.");

    if has_failed_files {
        process::exit(1);
    }
}
