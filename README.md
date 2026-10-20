# TB-Api-Auth

Brique d'authentification multi-portail réutilisable (Axum + MongoDB), embarquée en librairie Rust
(crate `auth`).

Miroir public à chaque release : [GitHub `QVL-ToolBox/TB-Api-Auth`](https://github.com/QVL-ToolBox/TB-Api-Auth) (un commit par version, tag `vX.Y.Z`).

Chaque produit garde un dépôt mince : un `main.rs` de quelques lignes, son `config.toml` et ses secrets.
Il se déploie lui-même. Le dépôt ToolBox ne déploie rien.

**Démarrer vite** : le dépôt ToolBox
[`Authenticator`](https://github.com/QVL-ToolBox/Authenticator) est un dépôt mince
prêt à copier.

La crate sert l'inscription, la connexion, le refresh, la réinitialisation du mot de passe, `/validate`
pour la Gateway (voir [Accès de `/validate`](#accès-de-validate)), `GET /portals` (voir
[Portails](#portails)) et l'[API d'administration](#api-dadministration).

## Sommaire

- [Intégration dans un dépôt mince](#intégration-dans-un-dépôt-mince)
- [API publique](#api-publique)
- [Configuration](#configuration)
- [Portails](#portails)
- [Jetons](#jetons)
- [Variables d'environnement](#variables-denvironnement)
- [Administrateur initial](#administrateur-initial)
- [API d'administration](#api-dadministration)
- [Schéma Mongo](#schéma-mongo)
- [Développement](#développement)
- [Décisions](#décisions)

## Intégration dans un dépôt mince

`Cargo.toml` du projet :

```toml
[dependencies]
auth = { git = "https://github.com/QVL-ToolBox/TB-Api-Auth", tag = "v0.8.1" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

`src/main.rs` :

```rust
#[tokio::main]
async fn main() {
    let version = env!("CARGO_PKG_VERSION");
    if auth::run("config.toml", version).await.is_err() {
        std::process::exit(1)
    }
}
```

`run` journalise ses erreurs lui-même. Le `main` se contente de sortir en code 1. Il ne doit pas
relogguer l'erreur. La version passée est celle du dépôt mince : `/ping` et `/health` la renvoient.

Auth dépend de la crate `missive` (envoi SMTP), publique sur https://github.com/QVL-ToolBox/Missive : Cargo
la récupère seule, sans identifiant ni configuration. Un consommateur qui veut compiler hors ligne peut
vendoriser les deux crates git (`cargo vendor --versioned-dirs vendor`) et versionner le `.cargo/config.toml`
que la commande affiche.

Un poste de dev peut brancher une copie locale de la crate avec un `[patch]` dans `~/.cargo/config.toml` ou
via `cargo --config`. La pipeline refuse tout chemin local dans les fichiers suivis par git.

L'exemple `examples/minimal.rs` est ce `main` exact : `cargo run --example minimal` lit le `config.toml`
du répertoire courant.

## API publique

| Symbole | Rôle |
|---|---|
| `pub async fn run(config_path: &str, version: &str) -> Result<(), RunError>` | Charge `.env` s'il existe, lit et valide `config_path`, installe le logger JSON (sauf si un subscriber global existe déjà), se connecte à MongoDB, crée les index, initialise les rôles portail et l'administrateur, puis sert sur `<server.host>:<server.port>` jusqu'à SIGINT (Ctrl+C) ou SIGTERM. L'arrêt est propre : les requêtes en cours se terminent et `run` renvoie `Ok(())`. Ne fait jamais `process::exit`. `version` est la version du service, renvoyée par `/ping` et `/health`. |
| `RunError` | `#[non_exhaustive]`. Variantes : `Config`, `Mail`, `Database`, `Indexes`, `PortalRoles`, `PortalRoleNameTaken`, `AdminSeed`, `PasswordChecker`, `Bind`, `Serve`. Le `Display` est en français et ne contient aucun secret. |
| `ConfigError`, `DatabaseError`, `AdminSeedError` | `#[non_exhaustive]`. Erreurs portées par les variantes de `RunError`. |
| `MailError` | Ré-export de `missive::MailError`, porté par `RunError::Mail`. |

Les modules internes sont privés. La feature cargo `testing` expose `auth::testing`, réservé aux tests
d'intégration de la crate : ce n'est pas une API.

Journalisation de `run` :

| Événement | Sortie |
|---|---|
| Configuration (fichier introuvable ou invalide, valeur obligatoire vide, secret manquant ou trop court, `ADMIN_PASSWORD` faible) | texte sur stderr : `Démarrage impossible — configuration invalide : <cause>`. Aucune connexion n'est tentée. |
| Section `[mail]` absente | JSON : `"level":"WARN"`, aucun lien de réinitialisation ne sera envoyé |
| Démarrage après la configuration (mail, MongoDB, index, seeds, écoute) | JSON : `"level":"ERROR"`, message `Démarrage impossible`, champ `error` |
| Échec d'envoi du mail de réinitialisation | JSON : `"level":"ERROR"`, champ `error` = `Display` de `MailError` seul (aucun contenu du mail) |
| SIGINT ou SIGTERM reçu | JSON : `"level":"INFO"`, message `Signal d'arrêt reçu, arrêt propre du serveur` |
| Serveur arrêté sur erreur | JSON : `"level":"ERROR"`, message `Arrêt du serveur`, champ `error` |

## Configuration

Le fichier est un TOML (Figment), lu au chemin exact passé à `run` (aucune recherche dans les dossiers
parents). S'il n'existe pas, `run` échoue avec `fichier de configuration introuvable : <chemin>`. Les clés peuvent être surchargées par des variables d'environnement
`<env_prefix>__SECTION__CLE`. Exemple avec `env_prefix = "APP"` : `APP__SERVER__LOG_LEVEL=DEBUG`.

La crate ne fournit **aucune valeur propre à un projet**. Les valeurs ci-dessous sont obligatoires. Si
une valeur manque, `run` échoue (`missing field …`). Si elle est vide, `run` échoue aussi
(`valeur de configuration obligatoire vide : …`).

| Clé | Rôle |
|---|---|
| `project.name` | Nom du service, renvoyé par `/ping` et `/health` (champ `service`) |
| `project.env_prefix` | Préfixe des surcharges d'environnement. Format : majuscules, chiffres et `_`, commence par une lettre, sans `_` final ni `__` (séparateur des surcharges). Le préfixe effectif est `<env_prefix>__`. |
| `server.port` | Port d'écoute (`PORT` le surcharge) |
| `token.ttl_minutes` | Durée de vie de l'access token |
| `token.cookie_prefix` | Préfixe des cookies, en minuscules et chiffres. Les cookies s'appellent `{cookie_prefix}_token` (access token), `{cookie_prefix}_refresh` et `{cookie_prefix}_device`. `{cookie_prefix}_token` doit être égal au `auth_cookie_name` de la Gateway. |
| `token.issuer` | Claim `iss` (`JWT_ISSUER` le surcharge) |
| `token.audience` | Audience propre au service d'authentification, toujours présente dans le claim `aud` |
| `[[portals]]` | Portails servis, dont `admin` obligatoire (voir [Portails](#portails)) |

Ces valeurs sont facultatives. Leurs défauts sont génériques :

| Clé | Défaut |
|---|---|
| `environment` | `dev` (`prod` force `Secure` sur les cookies) |
| `server.host` | `127.0.0.1` : le service n'écoute que la boucle locale, derrière la Gateway. Une autre interface (`0.0.0.0` dans un conteneur) se déclare explicitement, par exemple `APP__SERVER__HOST=0.0.0.0`. |
| `server.log_level` | `INFO` |
| `token.cookie_secure` | `false` |
| `token.refresh_ttl_days` | `7` |
| `token.cookie_domain` | absent |
| `registration.default_roles` | `[]`. Le rôle `admin` y est refusé au démarrage. |

### Mode dev et mode prod

`environment` vaut `dev` ou `prod`. En `dev`, l'attribut `Secure` des cookies suit `token.cookie_secure`,
ce qui permet un front servi en `http://localhost`. En `prod`, `Secure` est toujours posé, quelle que
soit la valeur de `token.cookie_secure`, et `mail.tls = "none"` est refusé.

### Mail de réinitialisation (facultatif)

Les sections `[mail]` et `[password_reset]` sont présentes ensemble ou absentes ensemble. Sinon, `run`
échoue sur la configuration. L'envoi passe par la crate `missive`, dans le processus d'Auth.

- **Sans ces sections** : `POST /password/forgot` répond 202, avec le même corps qu'avec mail, mais ne crée
  aucun jeton et n'envoie rien. La route reste montée, et la réponse ne révèle pas si le compte existe. Un
  WARN est journalisé au démarrage.
- **Avec ces sections** : le jeton est créé et le mail texte part en tâche de fond.

| Clé | Rôle | Défaut |
|---|---|---|
| `mail.*` | `MailConfig` de Missive (`host`, `port`, `tls` = `tls` / `starttls` / `none`, `user`, `from`, `max_per_minute`, `timeout_secs`). Voir le README de Missive. | voir Missive |
| `mail.password` | Interdit dans le fichier : `run` échoue s'il y figure. Il passe par `<env_prefix>__MAIL__PASSWORD`. | absent |
| `password_reset.url` | Page du front qui consomme `?token=` (obligatoire, non vide) | — |
| `password_reset.product_name` | Nom du produit (obligatoire, non vide, sans caractère de contrôle) | — |
| `password_reset.ttl_minutes` | Durée de vie du jeton | `30` |
| `password_reset.subject` | Sujet du mail (facultatif, non vide, sans caractère de contrôle) | `Réinitialisation de votre mot de passe {product_name}` |
| `password_reset.body` | Corps texte du mail (facultatif, non vide, doit contenir `{url}`) | texte français : lien et durée de validité |

Placeholders remplacés dans `subject` et `body` : `{product_name}`, `{url}` (lien complet
`<password_reset.url>?token=<jeton>`) et `{ttl_minutes}`. Tout autre texte entre accolades est laissé tel
quel, et une valeur insérée n'est jamais réinterprétée. Un `body` sans `{url}` est refusé au démarrage
(`ConfigError::MissingPlaceholder`).

```toml
[password_reset]
url = "https://app.example.com/reset-password"
product_name = "My Product"
subject = "Reset your {product_name} password"
body = "Hello,\n\nOpen this link within {ttl_minutes} minutes:\n{url}\n"
```

`tls = "none"` (SMTP en clair) n'est accepté qu'en `dev` et vers un hôte loopback (`127.0.0.1`, `::1`,
`localhost`) : c'est le cas d'un Mailpit local. Hors de ce cas, et pour toute autre configuration `[mail]`
invalide (hôte vide, expéditeur illisible, identifiants partiels), le démarrage échoue avec
`RunError::Mail`, avant la connexion à MongoDB.

Le fichier `config.example.toml` est une configuration neutre et commentée : deux portails (`admin`,
`home` en `open`), un mail local vers Mailpit (`127.0.0.1:1025`) et un front sur `localhost:5173`.
`project.name`, `token.issuer` et `token.audience` sont indépendants, même si `issuer` et `audience` ont la
même valeur dans cet exemple.

## Portails

Chaque portail se déclare dans une entrée `[[portals]]` :

```toml
[[portals]]
name = "billing"
audience = "app-api-billing"
```

| Clé | Rôle |
|---|---|
| `name` | Nom du portail, en minuscules, chiffres, `_` et `-`. C'est aussi le nom du rôle portail créé au démarrage. L'en-tête `X-Portal` attendu par `/validate` est `portail_<name>`. |
| `audience` | Valeur ajoutée au claim `aud` des utilisateurs qui ont le rôle `<name>`. `/validate` l'exige pour ce portail (voir [Jetons](#jetons)). |
| `open` | Facultatif, `false` par défaut. Un portail `open` admet tout utilisateur qui a au moins un rôle portail configuré (un rôle dont le nom est celui d'une entrée `[[portals]]`), et son audience est ajoutée au claim `aud` de cet utilisateur. Les rôles sub et les rôles d'un portail retiré de la configuration n'ouvrent pas un portail `open`. Un portail d'accueil commun (`home` dans `config.example.toml`) se déclare typiquement `open = true`. |

Le démarrage est refusé (`RunError::Config`) si aucun portail ne s'appelle `admin`, si le portail `admin`
est `open` (`OpenAdminPortal`), si un nom de portail est déclaré deux fois, ou si une audience est
utilisée deux fois ou entourée d'espaces (portails et `token.audience` compris). L'erreur nomme le portail concerné. Il est aussi refusé
(`RunError::PortalRoleNameTaken`) si le nom d'un portail est déjà pris en base par un autre rôle, par
exemple un rôle sub du même nom.

Le catalogue des portails est figé par la configuration. `POST /roles` répond 400 si `portal` n'y figure
pas. `/validate` répond 403 pour un `X-Portal` inconnu. Au démarrage, les rôles d'un portail absent de la
configuration sont conservés en base et signalés par un `WARN`.

`GET /portals` (admin seulement, 403 sinon) renvoie la liste `[{ "name", "audience", "open" }]`. Le chemin
exposé derrière une Gateway dépend de son routage.

### Accès de `/validate`

La Gateway délègue l'autorisation à `/validate`. Les contrôles s'appliquent dans cet ordre, et le premier
qui échoue donne la réponse :

| Cas | Réponse |
|---|---|
| Jeton absent, falsifié, expiré, ou `iss` / `aud` refusés (voir [Jetons](#jetons)) | 401 `unauthorized` |
| En-tête `X-Portal` absent ou fait d'espaces | 400 `bad_request` |
| `X-Portal` différent de `portail_<name>` pour tous les portails configurés (égalité exacte, casse comprise) | 403 `forbidden` |
| Aucun rôle dans le jeton | 403 `forbidden` |
| Portail non `open` et jeton sans le rôle portail `<name>` | 403 `forbidden` |
| Portail `open` et jeton sans aucun rôle portail configuré | 403 `forbidden` |
| Audience du portail absente du claim `aud` (voir [Jetons](#jetons)) | 403 `forbidden` |
| Sinon | 200 `{ "user_id", "role" }` |

Seul le rôle portail du même nom ouvre un portail. Un portail `open` s'ouvre avec n'importe quel rôle
portail configuré. Les rôles sub et les rôles d'un portail retiré de la configuration n'ouvrent aucun
portail, même `open`. `admin` ouvre `portail_admin` et les portails `open`, rien d'autre. Un refus
d'autorisation n'est jamais un 401 : la Gateway redirigerait vers le login et bouclerait.

## Jetons

L'access token est un JWT HS256 signé avec `JWT_SECRET`. Ses claims : `sub`, `roles`, `iss`
(`token.issuer`), `aud` (tableau : `token.audience`, l'audience de chaque portail dont l'utilisateur a
le rôle, et celle de chaque portail `open` dès que l'utilisateur a au moins un rôle portail configuré),
`iat` et `exp`. Il ne contient pas l'adresse IP du client.

Un jeton est refusé avec 401 sur `/me`, sur les routes d'administration et sur `/validate` si :

- il n'est pas signé en HS256 avec `JWT_SECRET` ;
- `exp`, `iss` ou `aud` manque, ou il a expiré (tolérance de 60 s) ;
- `iss` diffère de `token.issuer` ;
- `aud` n'est pas un tableau ou ne contient pas `token.audience`.

`/validate` vérifie ensuite que `aud` contient l'audience du portail demandé par `X-Portal`. Sinon, il
répond 403 et non 401 : la Gateway redirigerait un 401 vers le login, en boucle.

Au déploiement de la 0.6.0, les access tokens émis avant la 0.3.0 n'ont pas `token.audience` dans
`aud` : ils reçoivent 401 jusqu'à leur expiration (au plus `token.ttl_minutes`), le temps que le client
fasse un refresh ou se reconnecte. De même, un jeton émis avant la 0.6.0 pour un utilisateur sans le
rôle `home` n'a pas l'audience `home` : il reçoit 403 sur `portail_home` jusqu'au refresh.

Limite connue : `JWT_SECRET` est partagé avec les backends d'un projet, qui vérifient eux-mêmes les jetons.
Le contrôle de `iss` et `aud` empêche de présenter à Auth un jeton émis pour un autre service. Il
n'empêche pas un service qui détient le secret de forger un jeton.

## Variables d'environnement

| Variable | Obligatoire | Rôle |
|---|---|---|
| `JWT_SECRET` | oui, au moins 32 octets | Signature HS256 |
| `INTERNAL_API_SECRET` | non ; si présent, au moins 32 octets | En-tête `x-internal-secret` de `POST /internal/users/resolve`. Absent : la route n'est pas montée et répond 404. |
| `MONGO_URI` | oui, avec le nom de la base dans le chemin | Ex. `mongodb://localhost:27017/my_product_auth` |
| `<env_prefix>__MAIL__PASSWORD` | non | Mot de passe SMTP de `[mail]` (ex. `APP__MAIL__PASSWORD`) |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | non ; si présent, `ADMIN_PASSWORD` suit la politique des mots de passe utilisateurs | Administrateur initial (voir [Administrateur initial](#administrateur-initial)) |
| `PORT`, `JWT_ISSUER` | non | Surcharges appliquées après la lecture du fichier |
| `AUTH_TRUSTED_PROXIES` | non | IP ou CIDR séparés par des virgules (défaut `127.0.0.1,::1`) |
| `AUTH_RATE_LIMIT_{LOGIN,FORGOT,REFRESH}_{MAX,WINDOW_SECS}` | non | Quotas (défauts 5/300 s, 3/900 s, 30/60 s) |

## Administrateur initial

Au démarrage, après les index et les rôles portail, `run` crée le premier administrateur si
`ADMIN_EMAIL` et `ADMIN_PASSWORD` sont tous deux présents. Sinon, l'étape est ignorée (journal `INFO`).

| Situation en base | Effet |
|---|---|
| Aucun compte avec `ADMIN_EMAIL` | Compte créé avec le rôle `admin`, le nom `Administrateur` et `ADMIN_PASSWORD` haché |
| Compte existant sans le rôle `admin` | Rôle `admin` ajouté, mot de passe inchangé |
| Compte existant avec le rôle `admin` | Rien |

Le seed est idempotent : relancer le service avec les mêmes variables ne modifie rien, et
`ADMIN_PASSWORD` n'écrase jamais le mot de passe d'un compte existant. Un `ADMIN_PASSWORD` faible ou
compromis refuse le démarrage (`ConfigError::WeakAdminPassword`) ; sa valeur n'apparaît jamais dans
l'erreur. Une fois le compte créé, les deux variables peuvent être retirées.

## API d'administration

Les routes `/users…` exigent le rôle `admin` dans le JWT. Ce rôle est lu dans le jeton, sans relecture
de la base : un admin rétrogradé ou désactivé garde ses droits jusqu'à l'expiration de son access token
(`token.ttl_minutes`). Ses refresh tokens sont révoqués dès la désactivation ou la mise en attente.

Un retrait d'accès est une désactivation, une mise en attente, une suppression, ou un remplacement des
rôles sans `admin`. Deux gardes s'appliquent avant toute écriture et toute révocation :

| Cas | Réponse |
|---|---|
| L'admin se désactive, se met en attente ou se supprime lui-même | 409 `self_modification` |
| Le retrait laisserait aucun admin `active` | 409 `last_admin` |
| Cible inconnue | 404 `not_found` |

Seuls les comptes `active` comptent comme administrateurs. Les retraits d'accès passent l'un après
l'autre, sous un mutex en mémoire. Deux retraits simultanés ne peuvent donc pas supprimer chacun l'un
des deux derniers admins. Cette garantie suppose une seule instance d'Auth par projet.

## Schéma Mongo

La base est celle que nomme `MONGO_URI`.

| Collection | Contenu |
|---|---|
| `users` | Comptes. Index unique sur `email`. |
| `roles` | Catalogue des rôles. Index unique sur `name`. |
| `refresh_tokens` | Familles de refresh tokens (empreinte seule). Index TTL `expires_at` et index sur `token_hash`, `family_id`, `user_id`. |
| `password_reset_tokens` | Jetons de reset (empreinte seule). Index TTL et index unique `token_hash`. |
| `login_events` | Événements de connexion. Index `created_at`. |
| `settings` | Document `global` (`registration_enabled`). |

## Développement

Prérequis : Rust stable (edition 2024) et une MongoDB locale sur `localhost:27017` pour les tests
d'intégration. Sous Windows, `AWS_LC_SYS_PREBUILT_NASM=1` est nécessaire (`jsonwebtoken` utilise aws-lc).

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked -- --test-threads=1
```

`Cargo.lock` est committé. Il a été régénéré à l'extraction : les versions résolues diffèrent de celles de
CH-Api-Authenticator. La pipeline (`stack: rust`, `deployMode: none`) le scanne avec osv-scanner et
cargo-audit, puis compile avec `--locked`. Sur `main`, elle pose le tag `vX.Y.Z` lu dans `Cargo.toml`.

Missive n'est plus vendorisée : publique sur GitHub, Cargo la récupère au build (CI comprise). Pour changer
de version, mettre à jour son tag dans `Cargo.toml`, puis `cargo update -p missive`.

Les tests du mail de réinitialisation passent par un faux serveur SMTP local (`tests/common`), en
`tls = "none"` sur loopback : aucun Mailpit n'est requis.

## Décisions

- 2026-10-13 (#104) : la crate part de CH-Api-Authenticator v1.0.1 avec le hotfix #98. Le `main` délègue à
  `auth::run`, qui journalise ses erreurs et ne fait jamais `exit`, sur le modèle de
  `gateway.Run`.
- 2026-10-13 (#104) : tous les défauts propres à CustHome deviennent des clés obligatoires, sans défaut :
  noms de cookies, `iss`, audiences. Le nom de la base n'a plus de défaut : il doit figurer dans
  `MONGO_URI`.
- 2026-10-13 (#104) : le préfixe des surcharges d'environnement est lu dans `project.env_prefix`, avant la
  fusion Figment : un projet se décrit entièrement dans son fichier.
- 2026-10-13 (#104) : `/ping` renvoie `service: "auth"` et la version de la crate. `/health` renvoie la
  version de la crate. Avant, ces deux routes renvoyaient le nom et la version du binaire CustHome.
- 2026-10-15 (#112) : le relay MQTT est retiré (section `[relay]`, `RELAY_JWT_PRIVATE_KEY`, `rumqttc`).
  La suppression d'un compte ne publie plus d'événement `auth/user/deleted`. Une section `[relay]`
  restée dans un `config.toml` est ignorée.
- 2026-10-15 (#112) : `INTERNAL_API_SECRET` devient facultatif. Sans lui, `/internal/users/resolve`
  n'est pas monté (404).
- 2026-10-15 (#112) : l'API publique se limite à `run` et aux erreurs de `RunError`, qui devient
  `#[non_exhaustive]`. Les tests passent par la feature `testing`.
- 2026-10-15 (#112) : `run` s'arrête proprement sur SIGINT et SIGTERM, sans délai de grâce maison.
- 2026-10-15 (#107) : la signature devient `run(config_path, version)`. Le dépôt mince passe
  `env!("CARGO_PKG_VERSION")`.
- 2026-10-15 (#107) : `/ping` et `/health` renvoient `service` (= `project.name`), `version` (passée à
  `run` par le dépôt mince) et `auth_version` (version de la crate).
- 2026-10-15 (#107) : les portails sont déclarés dans `[[portals]]` et `Portal` devient un nom libre
  (`Portal(String)`), sans changement du schéma Mongo. Les noms de cookies dérivent de
  `token.cookie_prefix`.
- 2026-10-15 (#107) : chaque portail, `admin` et `home` compris, a sa propre audience, et `token.audience`
  est toujours émise. Toutes les audiences sont distinctes. Les valeurs existantes ne sont pas renommées.
- 2026-10-15 (#107) : les surcharges `JWT_AUDIENCE_DRIVE`, `JWT_AUDIENCE_BUDGY` et `JWT_AUDIENCE_MALOE`
  sont supprimées.
- 2026-10-15 (#107) : les rôles d'un portail inconnu ne sont plus supprimés au démarrage, ils sont
  journalisés en `WARN`.
- 2026-10-15 (#107) : `registration.default_roles` refuse le rôle `admin` au démarrage (S2-06).
- 2026-10-15 (#110) : le mail passe par la crate Missive v2 dans le processus (plus d'appel HTTP, plus de
  `MISSIVE_API_SECRET` ni de `[missive]`, qui sont ignorés s'ils restent). `[mail]` et `[password_reset]`
  sont facultatives mais indissociables ; sans elles, `/password/forgot` répond 202 sans créer de jeton.
  Le sujet est construit à partir de `password_reset.product_name`, qui remplace `email_subject`.
- 2026-10-15 (#110) : Missive est vendorisée (décision #101) ; un consommateur vendorise Auth et Missive.
- 2026-10-20 : Missive et Auth sont publiques sur GitHub (miroir des releases) ; le vendoring de Missive est
  retiré, un consommateur n'a plus besoin de vendoriser (il le peut pour compiler hors ligne).
- 2026-10-15 (#108) : `server.host` est configurable et vaut `127.0.0.1` par défaut. Avant, l'écoute
  était en dur sur `0.0.0.0`.
- 2026-10-15 (#108) : les gardes `last_admin` et `self_modification` sont portées de ML-Api-Authenticator.
  L'atomicité de `last_admin` est garantie par un mutex en mémoire, ce qui suppose une seule instance
  d'Auth par projet. Avec plusieurs instances, il faudra une transaction Mongo sur replica set.
- 2026-10-15 (#108) : l'API d'administration se fie aux rôles du JWT pendant toute sa durée de vie.
  Ce risque est accepté.
- 2026-10-15 (#108) : `/validate` vérifie le rôle pour le portail demandé (S2-01). Un portail ouvert à
  tous se déclare par l'attribut `open` de sa configuration, jamais par son nom. `admin` n'ouvre que
  `portail_admin` et les portails `open`. Le portail `admin` ne peut pas être `open` (refus au démarrage).
- 2026-10-15 (#108) : un portail `open` n'admet que les utilisateurs qui ont au moins un rôle portail
  configuré. Les rôles sub et orphelins n'ouvrent rien, même pas `home`.
- 2026-10-15 (#108) : le jeton porte l'audience de chaque portail `open` dès que l'utilisateur a un rôle
  portail configuré. Cela prépare le contrôle d'audience de `/validate` apporté par #109.
- 2026-10-15 (#109) : Auth n'accepte que ses propres jetons : HS256, `iss` = `token.issuer`, `aud`
  contenant `token.audience` (401 sinon). `/validate` exige en plus l'audience du portail (403 sinon,
  jamais 401, pour éviter la boucle de redirection de la Gateway) (S2-02).
- 2026-10-15 (#109) : le claim `ip` et la liaison jeton-IP de `/validate` sont supprimés. `X-Client-IP` et
  `AUTH_TRUSTED_PROXIES` servent toujours au rate limit et à l'apprentissage des appareils.
- 2026-10-16 (#111) : `password_hash` devient facultatif dans `users`, en vue d'un futur IdP. Les
  documents existants restent lisibles sans migration. Un compte sans mot de passe reçoit au login le
  même 401 qu'un mauvais mot de passe, quel que soit son statut.
- 2026-10-16 (#111) : le hash factice est calculé une fois au démarrage, à partir d'un secret aléatoire non
  conservé (`RunError::PasswordChecker` en cas d'échec). Chaque login fait une seule vérification Argon2 :
  sur le hash réel s'il est lisible, sinon sur le hash factice (compte inconnu, sans mot de passe ou hash
  illisible).
- 2026-10-16 (#111) : le nombre de vérifications Argon2 simultanées est borné au parallélisme disponible
  de la machine (1 si on ne peut pas le déterminer). Sans cette borne, une rafale de logins sur des emails différents
  saturerait la mémoire.
- 2026-10-16 (#111) : le login et le refresh ouvrent la session par la même fonction `open_session`
  (statut du compte, appareil, émission des jetons). L'apprentissage d'appareil reste réservé au login.
- 2026-10-19 (roadmap Authenticator, étape 3) : la crate devient une brique générique. `config.example.toml`
  et le README ne portent plus de valeur propre à un produit.
- 2026-10-19 (roadmap Authenticator, étape 3) : le sujet et le corps du mail de réinitialisation sont
  surchargeables (`password_reset.subject`, `password_reset.body`) avec les placeholders `{product_name}`,
  `{url}` et `{ttl_minutes}`, remplacés en une passe. Sans surcharge, les textes restent ceux de la 0.7.0.
  Un `body` sans `{url}` est refusé : le mail n'aurait aucun lien.
- 2026-10-19 (roadmap Authenticator, étape 5) : le dépôt `QVL-ToolBox/Auth` devient `TB-Api-Auth`. L'ancienne
  URL `_git/Auth` ne redirige pas : un consommateur passe à `_git/TB-Api-Auth` à sa prochaine montée de
  version. Le nom de crate `auth` ne change pas.
