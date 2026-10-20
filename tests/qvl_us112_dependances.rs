use std::path::PathBuf;
use std::process::Command;

const FORBIDDEN_CRATES: [&str; 2] = ["rumqttc", "rumqttd"];

fn read_manifest_file(name: &str) -> String {
    std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(name))
        .unwrap_or_else(|error| panic!("lecture de {name} impossible : {error}"))
}

fn locked_package_names() -> Vec<String> {
    read_manifest_file("Cargo.lock")
        .lines()
        .filter_map(|line| line.strip_prefix("name = \""))
        .map(|rest| rest.trim_end_matches('"').to_string())
        .collect()
}

#[test]
fn le_manifeste_ne_declare_plus_rumqttc() {
    let manifest = read_manifest_file("Cargo.toml");

    for forbidden in FORBIDDEN_CRATES {
        assert!(
            !manifest.contains(forbidden),
            "{forbidden} encore present dans Cargo.toml"
        );
    }
}

#[test]
fn le_manifeste_ne_mentionne_plus_le_relay() {
    let manifest = read_manifest_file("Cargo.toml").to_lowercase();

    assert!(!manifest.contains("relay"));
    assert!(!manifest.contains("mqtt"));
}

#[test]
fn le_lockfile_ne_resout_plus_aucun_paquet_mqtt() {
    let packages = locked_package_names();

    assert!(!packages.is_empty(), "Cargo.lock sans paquet");
    let mqtt: Vec<&String> = packages
        .iter()
        .filter(|name| name.to_lowercase().contains("mqtt"))
        .collect();
    assert!(mqtt.is_empty(), "paquets MQTT residuels : {mqtt:?}");
}

#[test]
fn l_arbre_de_dependances_ne_contient_plus_rumqttc() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let output = Command::new(cargo)
        .args([
            "tree",
            "--locked",
            "--offline",
            "-e",
            "all",
            "--prefix",
            "none",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("execution de cargo tree");

    assert!(
        output.status.success(),
        "cargo tree en echec : {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8_lossy(&output.stdout);
    for forbidden in FORBIDDEN_CRATES {
        assert!(
            !tree.lines().any(|line| line.starts_with(forbidden)),
            "{forbidden} present dans cargo tree"
        );
    }
}
