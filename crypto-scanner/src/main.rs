use tree_sitter::{Node, Parser};
use std::env;
use std::fs;
use std::path::Path;
use std::process;

fn detect_crypto_imports(node: Node, source: &str) {
    let crypto_libraries = [
        "hashlib",
        "cryptography",
        "hmac",
        "Crypto",
        "ssl",
        "secrets",
    ];

    if node.kind() == "import_statement"
        || node.kind() == "import_from_statement"
    {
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
                }
            }
        }
    }

    let mut cursor = node.walk();

    for child in node.children(&mut cursor) {
        detect_crypto_imports(child, source);
    }
}

fn detect_crypto_algorithms(
    node: Node,
    source: &str,
    count: &mut usize,
) {
    if node.kind() == "call" {
        if let Some(function) = node.child_by_field_name("function") {
            if let Ok(function_name) =
                function.utf8_text(source.as_bytes())
            {
                let algorithm = match function_name {
                    "hashlib.md5" => Some((
                        "MD5",
                        "Insecure for cryptographic integrity",
                    )),

                    "hashlib.sha1" => Some((
                        "SHA-1",
                        "Deprecated for collision-sensitive uses",
                    )),

                    "hashlib.sha224" => Some((
                        "SHA-224",
                        "Acceptable for appropriate uses",
                    )),

                    "hashlib.sha256" => Some((
                        "SHA-256",
                        "Acceptable for appropriate uses",
                    )),

                    "hashlib.sha384" => Some((
                        "SHA-384",
                        "Acceptable for appropriate uses",
                    )),

                    "hashlib.sha512" => Some((
                        "SHA-512",
                        "Acceptable for appropriate uses",
                    )),

                    _ => None,
                };

                if let Some((name, classification)) = algorithm {
                    println!(
                        "[DETECTED] {} | Line: {} | {}",
                        name,
                        node.start_position().row + 1,
                        classification
                    );

                    *count += 1;
                }
            }
        }
    }

    let mut cursor = node.walk();

    for child in node.children(&mut cursor) {
        detect_crypto_algorithms(child, source, count);
    }
}

fn main() {
    println!("========================================");
    println!("       CryptoBOM-Guard v0.1.0");
    println!("========================================");
    println!("Module: Multi-Layer Crypto Scanner");

    let args: Vec<String> = env::args().collect();

    if args.len() != 2 {
        eprintln!("\nUsage: cargo run -- <python_file>");
        process::exit(1);
    }

    let file_path = &args[1];
    let path = Path::new(file_path);

    if path.extension().and_then(|ext| ext.to_str()) != Some("py") {
        eprintln!("[ERROR] Only Python (.py) files are supported.");
        process::exit(1);
    }

    let source_code = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) => {
            eprintln!("[ERROR] Unable to read file: {}", error);
            process::exit(1);
        }
    };

    println!("\nScanning file: {}", file_path);

    let mut parser = Parser::new();

    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .expect("Failed to load Python grammar");

    let tree = parser
        .parse(&source_code, None)
        .expect("Failed to parse source code");

    println!("\nScanning cryptographic imports...");
    println!("----------------------------------------");

    detect_crypto_imports(tree.root_node(), &source_code);

    println!("----------------------------------------");

    println!("\nScanning cryptographic algorithms...");
    println!("----------------------------------------");

    let mut algorithm_count = 0;

    detect_crypto_algorithms(
        tree.root_node(),
        &source_code,
        &mut algorithm_count,
    );

    println!("----------------------------------------");
    println!("Total algorithms detected: {}", algorithm_count);
    println!("Syntax errors: {}", tree.root_node().has_error());
    println!("Cryptographic scanning completed.");
}