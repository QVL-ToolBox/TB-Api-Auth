mod common;

use auth::testing::{ConfigError, Settings, load_config};
use auth::{RunError, run};
use common::{JWT_SECRET, PROJECT_VERSION};
use mongodb::bson::oid::ObjectId;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const ENV_PREFIX: &str = "US108";
const HOST_OVERRIDE: &str = "US108__SERVER__HOST";
const UNREACHABLE_MONGO_URI: &str =
    "mongodb://localhost:1/qvl_us108?serverSelectionTimeoutMS=200&connectTimeoutMS=200";
const ADMIN_EMAIL: &str = "admin-us108@test.fr";
const STRONG_PASSWORD: &str = "Zq8!vT3#mLw9pR";
const STRONG_PASSWORD_AT_MIN_LENGTH: &str = "Zq8!vT3#mLw9";
const WEAK_PASSWORDS: [(&str, &str); 6] = [
    ("trop court", "Ab1!xyz"),
    ("un caractère sous la longueur minimale", "Zq8!vT3#mLw"),
    ("sans caractère spécial", "Abcdefgh12345"),
    ("sans caractère spécial et long", "Zq8vT3mLw9pRkX7"),
    ("mot de passe courant", "password"),
    ("mot de passe courant complexe", "Welcome2022!"),
];
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

fn config_content() -> String {
    format!(
        r#"
[project]
name = "us108"
env_prefix = "{ENV_PREFIX}"

[server]
port = 0

[token]
ttl_minutes = 15
cookie_prefix = "us108"
issuer = "us108-issuer"
audience = "us108-auth"

[[portals]]
name = "admin"
audience = "us108-admin"
"#
    )
}

static ENVIRONMENT_LOCK: Mutex<()> = Mutex::new(());
static FILE_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TestEnvironment {
    previous_values: Vec<(String, Option<String>)>,
    _lock: MutexGuard<'static, ()>,
}

impl TestEnvironment {
    fn with(overrides: &[(&str, Option<&str>)]) -> Self {
        let lock = ENVIRONMENT_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut variables = vec![
            ("JWT_SECRET", Some(JWT_SECRET)),
            ("MONGO_URI", Some(UNREACHABLE_MONGO_URI)),
            ("INTERNAL_API_SECRET", None),
            ("ADMIN_EMAIL", None),
            ("ADMIN_PASSWORD", None),
            ("PORT", None),
            (HOST_OVERRIDE, None),
        ];
        variables.extend_from_slice(overrides);
        let previous_values = variables
            .iter()
            .map(|(name, value)| {
                let previous = std::env::var(name).ok();
                set_variable(name, *value);
                (name.to_string(), previous)
            })
            .collect();
        Self {
            previous_values,
            _lock: lock,
        }
    }

    fn with_admin_password(password: &str) -> Self {
        Self::with(&[
            ("ADMIN_EMAIL", Some(ADMIN_EMAIL)),
            ("ADMIN_PASSWORD", Some(password)),
        ])
    }
}

impl Drop for TestEnvironment {
    fn drop(&mut self) {
        for (name, previous) in self.previous_values.iter().rev() {
            set_variable(name, previous.as_deref());
        }
    }
}

fn set_variable(name: &str, value: Option<&str>) {
    match value {
        Some(value) => unsafe { std::env::set_var(name, value) },
        None => unsafe { std::env::remove_var(name) },
    }
}

struct ConfigFile {
    path: PathBuf,
}

impl ConfigFile {
    fn write() -> Self {
        let path = std::env::temp_dir().join(format!(
            "qvl_us108_{}_{}.toml",
            std::process::id(),
            FILE_COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::write(&path, config_content()).unwrap();
        Self { path }
    }

    fn path(&self) -> &str {
        self.path.to_str().unwrap()
    }

    fn load(&self) -> Result<Settings, ConfigError> {
        load_config(self.path())
    }
}

impl Drop for ConfigFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn load_with_admin_password(password: &str) -> Result<Settings, ConfigError> {
    let _environment = TestEnvironment::with_admin_password(password);
    ConfigFile::write().load()
}

fn run_with_admin_password(password: &str) -> Result<(), RunError> {
    let _environment = TestEnvironment::with_admin_password(password);
    let file = ConfigFile::write();
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(run(file.path(), PROJECT_VERSION))
}

#[test]
fn chaque_admin_password_faible_est_refuse_par_weak_admin_password() {
    for (case, password) in WEAK_PASSWORDS {
        let result = load_with_admin_password(password);
        assert!(
            matches!(result, Err(ConfigError::WeakAdminPassword)),
            "{case} : WeakAdminPassword attendu, reçu {:?}",
            result.as_ref().err().map(ToString::to_string)
        );
    }
}

#[test]
fn le_message_d_erreur_ne_contient_jamais_le_mot_de_passe() {
    for (case, password) in WEAK_PASSWORDS {
        let Err(error) = load_with_admin_password(password) else {
            panic!("{case} : la configuration aurait dû être refusée");
        };
        let display = error.to_string();
        let debug = format!("{error:?}");
        assert!(!display.contains(password), "{case} : {display}");
        assert!(!debug.contains(password), "{case} : {debug}");
    }
}

#[test]
fn run_refuse_le_demarrage_avec_un_admin_password_faible_sans_divulguer_la_valeur() {
    for (case, password) in WEAK_PASSWORDS {
        let result = run_with_admin_password(password);
        match result {
            Err(RunError::Config(ConfigError::WeakAdminPassword)) => {}
            Err(other) => panic!("{case} : erreur de configuration attendue, reçu {other}"),
            Ok(()) => panic!("{case} : run ne doit pas démarrer"),
        }
        let error = run_with_admin_password(password).unwrap_err();
        assert!(!error.to_string().contains(password), "{case} : {error}");
        assert!(!format!("{error:?}").contains(password), "{case}");
    }
}

#[test]
fn un_admin_password_absent_passe_la_validation() {
    let _environment = TestEnvironment::with(&[]);
    assert!(ConfigFile::write().load().is_ok());
}

#[test]
fn un_admin_email_seul_sans_admin_password_passe_la_validation() {
    let _environment = TestEnvironment::with(&[("ADMIN_EMAIL", Some(ADMIN_EMAIL))]);
    assert!(ConfigFile::write().load().is_ok());
}

#[test]
fn un_admin_password_fort_passe_la_validation() {
    for password in [STRONG_PASSWORD, STRONG_PASSWORD_AT_MIN_LENGTH] {
        let result = load_with_admin_password(password);
        assert!(
            result.is_ok(),
            "{password} : {:?}",
            result.err().map(|e| e.to_string())
        );
    }
}

#[test]
fn run_avec_un_admin_password_fort_ne_bloque_pas_sur_la_configuration() {
    match run_with_admin_password(STRONG_PASSWORD) {
        Err(RunError::Config(error)) => panic!("configuration refusée : {error}"),
        Ok(()) => panic!("run ne doit pas servir avec une MongoDB injoignable"),
        Err(_) => {}
    }
}

#[test]
fn server_host_vaut_127_0_0_1_par_defaut() {
    let _environment = TestEnvironment::with(&[]);
    let settings = ConfigFile::write().load().unwrap();
    assert_eq!(settings.config.server.host, IpAddr::from([127, 0, 0, 1]));
}

#[test]
fn server_host_est_surcharge_par_la_variable_prefixee() {
    for host in ["0.0.0.0", "192.168.1.10"] {
        let _environment = TestEnvironment::with(&[(HOST_OVERRIDE, Some(host))]);
        let settings = ConfigFile::write().load().unwrap();
        assert_eq!(
            settings.config.server.host,
            host.parse::<IpAddr>().unwrap(),
            "{HOST_OVERRIDE}={host}"
        );
    }
}

struct Launch {
    command: Command,
    port: u16,
    database: String,
    workdir: PathBuf,
}

impl Launch {
    fn new() -> Self {
        let database = format!("auth_test_us108_{}", ObjectId::new());
        let workdir = std::env::temp_dir().join(&database);
        std::fs::create_dir_all(&workdir).unwrap();
        std::fs::write(workdir.join("config.toml"), config_content()).unwrap();
        let port = free_port();
        let mut command = Command::new(example_binary());
        command
            .current_dir(&workdir)
            .env("PORT", port.to_string())
            .env("JWT_SECRET", JWT_SECRET)
            .env("MONGO_URI", format!("mongodb://localhost:27017/{database}"))
            .env("ADMIN_EMAIL", ADMIN_EMAIL)
            .env("ADMIN_PASSWORD", STRONG_PASSWORD)
            .env_remove("INTERNAL_API_SECRET")
            .env_remove(HOST_OVERRIDE)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        Self {
            command,
            port,
            database,
            workdir,
        }
    }

    fn with(mut self, name: &str, value: &str) -> Self {
        self.command.env(name, value);
        self
    }

    fn without_admin_seed(mut self) -> Self {
        self.command
            .env_remove("ADMIN_EMAIL")
            .env_remove("ADMIN_PASSWORD");
        self
    }

    fn expect_refused(mut self) -> Output {
        let mut child = self
            .command
            .spawn()
            .expect("lancement de l'exemple minimal");
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                cleanup(&self.database, &self.workdir);
                panic!("le service a démarré au lieu de refuser la configuration");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let output = child.wait_with_output().unwrap();
        cleanup(&self.database, &self.workdir);
        output
    }

    fn start(mut self) -> RunningServer {
        let child = self
            .command
            .spawn()
            .expect("lancement de l'exemple minimal");
        let mut server = RunningServer {
            child,
            port: self.port,
            database: self.database.clone(),
            workdir: self.workdir.clone(),
        };
        server.wait_until_listening();
        server
    }
}

struct RunningServer {
    child: Child,
    port: u16,
    database: String,
    workdir: PathBuf,
}

impl RunningServer {
    fn loopback(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    fn wait_until_listening(&mut self) {
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        while TcpStream::connect_timeout(&self.loopback(), Duration::from_millis(200)).is_err() {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!(
                    "le serveur s'est arrêté au démarrage : {status} {}",
                    self.collect_logs()
                );
            }
            assert!(
                Instant::now() < deadline,
                "le service n'écoute pas sur 127.0.0.1:{}",
                self.port
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn reachable_on(&self, address: IpAddr) -> bool {
        TcpStream::connect_timeout(&SocketAddr::new(address, self.port), Duration::from_secs(2))
            .is_ok()
    }

    fn collect_logs(&mut self) -> String {
        let mut logs = String::new();
        if let Some(stdout) = self.child.stdout.as_mut() {
            let _ = stdout.read_to_string(&mut logs);
        }
        if let Some(stderr) = self.child.stderr.as_mut() {
            let _ = stderr.read_to_string(&mut logs);
        }
        logs
    }

    fn stop_and_collect_logs(&mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.collect_logs()
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        cleanup(&self.database, &self.workdir);
    }
}

fn cleanup(database: &str, workdir: &Path) {
    let _ = std::fs::remove_dir_all(workdir);
    let database = database.to_string();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async move {
                if let Ok(client) = mongodb::Client::with_uri_str("mongodb://localhost:27017").await
                {
                    let _ = client.database(&database).drop().await;
                }
            });
    })
    .join()
    .ok();
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn example_binary() -> PathBuf {
    let name = format!("minimal{}", std::env::consts::EXE_SUFFIX);
    let test_binary = std::env::current_exe().unwrap();
    test_binary
        .ancestors()
        .map(|directory| directory.join("examples").join(&name))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| {
            panic!(
                "exemple minimal introuvable au-dessus de {}",
                test_binary.display()
            )
        })
}

fn lan_address() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:80").ok()?;
    let address = socket.local_addr().ok()?.ip();
    (!address.is_loopback() && !address.is_unspecified()).then_some(address)
}

fn console(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn le_processus_refuse_de_demarrer_avec_un_admin_password_faible_sans_le_journaliser() {
    for (case, password) in WEAK_PASSWORDS {
        let output = Launch::new()
            .with("ADMIN_PASSWORD", password)
            .expect_refused();
        let logs = console(&output);
        assert!(!output.status.success(), "{case} : {logs}");
        assert!(
            !logs.contains(password),
            "{case} : le mot de passe apparaît dans les journaux : {logs}"
        );
    }
}

#[test]
fn le_processus_demarre_avec_un_admin_password_fort_sans_le_journaliser() {
    let mut server = Launch::new().start();
    let logs = server.stop_and_collect_logs();
    assert!(!logs.contains(STRONG_PASSWORD), "{logs}");
}

#[test]
fn le_processus_demarre_sans_admin_password() {
    Launch::new().without_admin_seed().start();
}

#[test]
fn par_defaut_le_service_ecoute_sur_la_boucle_locale() {
    let server = Launch::new().start();
    assert!(server.reachable_on(IpAddr::from([127, 0, 0, 1])));
}

#[test]
fn par_defaut_le_service_n_est_pas_joignable_depuis_l_adresse_lan() {
    let Some(lan) = lan_address() else {
        eprintln!("aucune interface réseau hors loopback : vérification LAN non applicable");
        return;
    };
    let server = Launch::new().start();
    assert!(
        !server.reachable_on(lan),
        "le service ne doit pas être joignable sur {lan}:{}",
        server.port
    );
}

#[test]
fn la_surcharge_prefixee_ouvre_l_ecoute_sur_toutes_les_interfaces() {
    let Some(lan) = lan_address() else {
        eprintln!("aucune interface réseau hors loopback : vérification LAN non applicable");
        return;
    };
    let server = Launch::new().with(HOST_OVERRIDE, "0.0.0.0").start();
    assert!(
        server.reachable_on(lan),
        "{HOST_OVERRIDE}=0.0.0.0 doit rendre le service joignable sur {lan}:{}",
        server.port
    );
}
