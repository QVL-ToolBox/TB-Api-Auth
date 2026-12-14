use mongodb::bson::oid::ObjectId;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const SHUTDOWN_LOG: &str = "Signal d'arrêt reçu";
const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);

const CONFIG: &str = r#"
[project]
name = "us112"
env_prefix = "US112"

[server]
port = 0

[token]
ttl_minutes = 15
cookie_prefix = "us112"
issuer = "us112-issuer"
audience = "us112-auth"

[[portals]]
name = "admin"
audience = "us112-admin"
"#;

struct RunningServer {
    child: Child,
    port: u16,
    workdir: PathBuf,
    database: String,
}

impl RunningServer {
    fn start() -> Self {
        let database = format!("auth_test_us112_{}", ObjectId::new());
        let workdir = std::env::temp_dir().join(&database);
        std::fs::create_dir_all(&workdir).unwrap();
        std::fs::write(workdir.join("config.toml"), CONFIG).unwrap();
        let port = free_port();
        let mut command = Command::new(example_binary());
        command
            .current_dir(&workdir)
            .env("PORT", port.to_string())
            .env("JWT_SECRET", "un-secret-jwt-de-test-suffisamment-long!!")
            .env("MONGO_URI", format!("mongodb://localhost:27017/{database}"))
            .env_remove("INTERNAL_API_SECRET")
            .env_remove("ADMIN_EMAIL")
            .env_remove("ADMIN_PASSWORD")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        isolate_console(&mut command);
        let child = command.spawn().expect("lancement de l'exemple minimal");
        let mut server = Self {
            child,
            port,
            workdir,
            database,
        };
        server.wait_until_healthy();
        server
    }

    fn wait_until_healthy(&mut self) {
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        let url = format!("http://127.0.0.1:{}/health", self.port);
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("le serveur s'est arrete au demarrage : {status}");
            }
            if responds_successfully(&url) {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("le serveur ne repond pas sur {url}");
    }

    fn wait_for_exit(&mut self) -> (ExitStatus, String) {
        let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return (status, self.output());
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!(
                    "le serveur ne s'est pas arrete apres le signal : {}",
                    self.output()
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn output(&mut self) -> String {
        let mut logs = String::new();
        if let Some(stdout) = self.child.stdout.as_mut() {
            let _ = stdout.read_to_string(&mut logs);
        }
        if let Some(stderr) = self.child.stderr.as_mut() {
            let _ = stderr.read_to_string(&mut logs);
        }
        logs
    }

    fn port_is_released(&self) -> bool {
        std::net::TcpListener::bind(("127.0.0.1", self.port)).is_ok()
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.workdir);
        let database = self.database.clone();
        let _ = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async move {
                let client = mongodb::Client::with_uri_str("mongodb://localhost:27017").await?;
                client.database(&database).drop().await
            });
    }
}

fn responds_successfully(url: &str) -> bool {
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        reqwest::get(url)
            .await
            .map(|response| response.status().is_success())
            .unwrap_or(false)
    })
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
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

fn assert_clean_shutdown(server: &mut RunningServer) {
    let (status, logs) = server.wait_for_exit();

    assert!(
        status.success(),
        "run doit renvoyer Ok(()) apres le signal, statut {status}, journaux : {logs}"
    );
    assert!(
        logs.contains(SHUTDOWN_LOG),
        "journal d'arret propre absent : {logs}"
    );
    assert!(server.port_is_released(), "le port d'ecoute reste occupe");
}

#[cfg(unix)]
fn isolate_console(_command: &mut Command) {}

#[cfg(unix)]
fn send_signal(server: &RunningServer, signal: &str) {
    let status = Command::new("kill")
        .args([format!("-{signal}"), server.child.id().to_string()])
        .status()
        .expect("execution de kill");
    assert!(status.success(), "envoi de SIG{signal} impossible");
}

#[cfg(unix)]
#[test]
fn sigterm_arrete_proprement_le_serveur_et_run_renvoie_ok() {
    let mut server = RunningServer::start();

    send_signal(&server, "TERM");

    assert_clean_shutdown(&mut server);
}

#[cfg(unix)]
#[test]
fn sigint_arrete_proprement_le_serveur_et_run_renvoie_ok() {
    let mut server = RunningServer::start();

    send_signal(&server, "INT");

    assert_clean_shutdown(&mut server);
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
const CTRL_C_SENDER: &str = r#"
Add-Type -Namespace Us112 -Name Console -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern bool FreeConsole();
[DllImport("kernel32.dll")] public static extern bool AttachConsole(uint pid);
[DllImport("kernel32.dll")] public static extern bool SetConsoleCtrlHandler(System.IntPtr handler, bool add);
[DllImport("kernel32.dll")] public static extern bool GenerateConsoleCtrlEvent(uint ctrlEvent, uint group);
'@
[void][Us112.Console]::FreeConsole()
if (-not [Us112.Console]::AttachConsole([uint32]$args[0])) { exit 2 }
[void][Us112.Console]::SetConsoleCtrlHandler([System.IntPtr]::Zero, $true)
if (-not [Us112.Console]::GenerateConsoleCtrlEvent(0, 0)) { exit 3 }
Start-Sleep -Milliseconds 500
exit 0
"#;

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetConsoleCtrlHandler(
        handler: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

#[cfg(windows)]
fn isolate_console(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    let ctrl_c_inherited_as_enabled = unsafe { SetConsoleCtrlHandler(None, 0) };
    assert_ne!(ctrl_c_inherited_as_enabled, 0);
    command.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(windows)]
fn send_ctrl_c(server: &RunningServer) {
    use std::os::windows::process::CommandExt;
    let script = std::env::temp_dir().join(format!("{}.ps1", server.database));
    std::fs::write(&script, CTRL_C_SENDER).unwrap();
    let status = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script)
        .arg(server.child.id().to_string())
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("execution de powershell");
    let _ = std::fs::remove_file(&script);
    assert!(status.success(), "envoi de Ctrl+C impossible : {status}");
}

#[cfg(windows)]
#[test]
fn ctrl_c_arrete_proprement_le_serveur_et_run_renvoie_ok() {
    let mut server = RunningServer::start();

    send_ctrl_c(&server);

    assert_clean_shutdown(&mut server);
}
