use std::path::Path;
use std::{env, fs, process};
use tree_sitter::{Node, Parser};

#[derive(Default)]
struct ScanSummary {
    libraries: usize,
    algorithms: usize,
    high_risk: usize,
    medium_risk: usize,
    low_risk: usize,
}

fn detect_crypto_imports(node: Node, source: &str, summary: &mut ScanSummary) {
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
                    println!(
                        "[DETECTED] {} | Line: {}",
                        library,
                        node.start_position().row + 1
                    );

                    summary.libraries += 1;
                }
            }
        }
    }

    let mut cursor = node.walk();

    for child in node.children(&mut cursor) {
        detect_crypto_imports(child, source, summary);
    }
}

fn detect_crypto_algorithms(node: Node, source: &str, summary: &mut ScanSummary) {
    if node.kind() == "call" {
        if let Some(function) = node.child_by_field_name("function") {
            if let Ok(function_name) = function.utf8_text(source.as_bytes()) {
                let algorithm = match function_name {
                    "hashlib.md5" => Some(("MD5", "HIGH", "Insecure for cryptographic integrity")),

                    "hashlib.sha1" => {
                        Some(("SHA-1", "MEDIUM", "Deprecated for collision-sensitive uses"))
                    }

                    "hashlib.sha224" => Some(("SHA-224", "LOW", "Acceptable for appropriate uses")),

                    "hashlib.sha256" => Some(("SHA-256", "LOW", "Acceptable for appropriate uses")),

                    "hashlib.sha384" => Some(("SHA-384", "LOW", "Acceptable for appropriate uses")),

                    "hashlib.sha512" => Some(("SHA-512", "LOW", "Acceptable for appropriate uses")),

                    _ => None,
                };

                if let Some((name, risk, classification)) = algorithm {
                    println!(
                        "[{}] {} | Line: {} | {}",
                        risk,
                        name,
                        node.start_position().row + 1,
                        classification
                    );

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
        detect_crypto_algorithms(child, source, summary);
    }
}

fn print_scan_summary(summary: &ScanSummary, has_syntax_errors: bool) {
    println!("\n========================================");
    println!("          SECURITY SCAN SUMMARY");
    println!("========================================");

    println!("Cryptographic imports: {}", summary.libraries);
    println!("Total algorithms detected: {}", summary.algorithms);

    println!("\nRisk classification:");
    println!("HIGH Risk   : {}", summary.high_risk);
    println!("MEDIUM Risk : {}", summary.medium_risk);
    println!("LOW Risk    : {}", summary.low_risk);

    let overall_risk = if summary.high_risk > 0 {
        "HIGH"
    } else if summary.medium_risk > 0 {
        "MEDIUM"
    } else if summary.low_risk > 0 {
        "LOW"
    } else {
        "UNKNOWN - No supported algorithms detected"
    };

    println!("\nOverall detected risk: {}", overall_risk);
    println!("Syntax errors: {}", has_syntax_errors);

    if has_syntax_errors {
        println!("[WARNING] Scan results may be incomplete.");
    }

    if summary.high_risk > 0 {
        println!("[WARNING] High-risk algorithms require review.");
    }

    if summary.medium_risk > 0 {
        println!("[NOTICE] Deprecated algorithms require review.");
    }

    println!("Risk ratings are preliminary and context-dependent.");
    println!("========================================");
}

fn main() {
    println!("========================================");
    println!("       CryptoBOM-Guard v0.1.0");
    println!("========================================");
    println!("Module: Multi-Layer Crypto Scanner");

    let args: Vec<String> = env::args().collect();

    if args.len() != 2 {
        println!("\nUsage: cargo run -- <python_file>");
        process::exit(1);
    }

    let file_path = &args[1];

    if Path::new(file_path)
        .extension()
        .and_then(|ext| ext.to_str())
        != Some("py")
    {
        eprintln!("[ERROR] Only Python (.py) files are supported.");
        process::exit(1);
    }

    let source_code = match fs::read_to_string(file_path) {
        Ok(content) => content,
        Err(error) => {
            eprintln!("[ERROR] Unable to read file: {}", error);
            process::exit(1);
        }
    };

    let mut parser = Parser::new();

    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .expect("Failed to load Python grammar");

    let tree = parser
        .parse(&source_code, None)
        .expect("Failed to parse source code");

    let mut summary = ScanSummary::default();

    println!("\nScanning file: {}", file_path);

    println!("\nScanning cryptographic imports...");
    println!("----------------------------------------");

    detect_crypto_imports(tree.root_node(), &source_code, &mut summary);

    println!("----------------------------------------");

    println!("\nScanning cryptographic algorithms...");
    println!("----------------------------------------");

    detect_crypto_algorithms(tree.root_node(), &source_code, &mut summary);

    println!("----------------------------------------");

    print_scan_summary(&summary, tree.root_node().has_error());

    println!("\nCryptographic scanning completed.");
}
