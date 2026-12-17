// Re-embed the migrations when one is added or edited (`sqlx::migrate!` does not track the directory itself).
fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
