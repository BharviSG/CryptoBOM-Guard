use tree_sitter::Parser;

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

message = "Hello World"
digest = hashlib.sha256(message.encode())
"#;

    println!("\nPython source code:");
    println!("{}", source_code);

    let tree = parser
        .parse(source_code, None)
        .expect("Failed to parse source code");

    println!("\nGenerated Syntax Tree:");
    println!("{}", tree.root_node().to_sexp());

    println!("\nSyntax errors: {}", tree.root_node().has_error());
    println!("AST parsing completed.");
}