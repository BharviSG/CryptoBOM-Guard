use tree_sitter::{Node, Parser};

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

fn main() {
    println!("========================================");
    println!("       CryptoBOM-Guard v0.1.0");
    println!("========================================");
    println!("Module: Multi-Layer Crypto Scanner");

    let mut parser = Parser::new();

    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .expect("Failed to load Python grammar");

    let source_code = r#"
import hashlib
import hmac
import os
import ssl
from cryptography.fernet import Fernet
import json

message = "Hello World"
digest = hashlib.sha256(message.encode())
"#;

    let tree = parser
        .parse(source_code, None)
        .expect("Failed to parse source code");

    println!("\nPython source code:");
    println!("{}", source_code);

    println!("\nScanning cryptographic imports...");
    println!("----------------------------------------");

    detect_crypto_imports(tree.root_node(), source_code);

    println!("----------------------------------------");
    println!("Syntax errors: {}", tree.root_node().has_error());
    println!("Cryptographic import scanning completed.");
}