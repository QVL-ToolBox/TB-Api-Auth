# TB-Api-Auth

Brique d'authentification multi-portail réutilisable (Axum + MongoDB), embarquée en librairie Rust
(crate `auth`).

Miroir public à chaque release : [GitHub `QVL-ToolBox/TB-Api-Auth`](https://github.com/QVL-ToolBox/TB-Api-Auth) (un commit par version, tag `vX.Y.Z`).

Chaque produit garde un dépôt mince : un `main.rs` de quelques lignes, son `config.toml` et ses secrets.
Il se déploie lui-même. Le dépôt ToolBox ne déploie rien.

**Démarrer vite** : le dépôt ToolBox
[`Authenticator`](https://github.com/QVL-ToolBox/Authenticator) est un dépôt mince
prêt à copier.

La crate sert l'inscription (avec [activation par email](#activation-du-compte-par-email-facultatif)
facultative), la connexion, le refresh, la réinitialisation du mot de passe, `/validate` pour la Gateway
(voir [Accès de `/validate`](#accès-de-validate)), `GET /portals` (voir [Portails](#portails)) et l'[API d'administration](#api-dadministration).

## Sommaire

- [Intégration dans un dépôt mince](#intégration-dans-un-dépôt-mince)
- [API publique](#api-publique)
- [Configuration](#configuration)
- [Portails](#portails)
- [Jetons](#jetons)
- [Clients natifs (OAuth)](#clients-natifs-oauth)
- [Données personnelles](#données-personnelles)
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
auth = { git = "https://github.com/QVL-ToolBox/TB-Api-Auth", tag = "v0.13.0" }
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
| `RunError` | `#[non_exhaustive]`. Variantes : `Config`, `Mail`, `Database`, `Indexes`, `PortalRoles`, `PortalRoleNameTaken`, `TermsAcceptances`, `AdminSeed`, `PasswordChecker`, `Bind`, `Serve`. Le `Display` est en français et ne contient aucun secret. |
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
| Échec d'envoi du mail de réinitialisation ou d'activation | JSON : `"level":"ERROR"`, champ `error` = `Display` de `MailError` seul (aucun contenu du mail) |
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
| `terms.version` | section absente (voir [Version des CGU](#version-des-cgu-facultatif)) |
| `account.gateway_url` | absent (voir [Données personnelles](#données-personnelles)) |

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

#### Quotas de `POST /password/forgot`

Deux quotas s'appliquent avant la recherche du compte, avec ou sans `[mail]`. Le 429 (avec `Retry-After`) ne dit
donc pas si le compte existe :

- par IP et email : 3 par 15 min (`AUTH_RATE_LIMIT_FORGOT_*`) ;
- par IP, quel que soit l'email : 20 par 24 h (`AUTH_RATE_LIMIT_FORGOT_IP_*`), une IPv6 compte pour son réseau /64.
  Ce compteur est séparé de celui des mails d'activation.

Une demande pour un email inconnu compte aussi. La recharge est continue (une place toutes les 72 min) : le premier
jour peut aller jusqu'au double. Les compteurs sont en mémoire et repartent de zéro au redémarrage.

**À vérifier avant de déployer** : si l'IP réelle du client n'arrive pas jusqu'à Auth, tous les utilisateurs du
projet partagent ces 20 demandes par 24 h. C'est le cas si l'IP de la Gateway manque dans `AUTH_TRUSTED_PROXIES`, ou
si la Gateway transmet dans `X-Client-IP` l'adresse d'un proxy placé devant elle. Corriger la transmission de l'IP ;
à défaut, augmenter `AUTH_RATE_LIMIT_FORGOT_IP_MAX`.

### Activation du compte par email (facultatif)

```toml
[email_verification]
url = "https://app.example.com/verify-email"
product_name = "My Product"
```

- **Sans cette section** : un administrateur active chaque compte. Les routes `/verify-email` et
  `/verify-email/resend` répondent 404.
- **Avec cette section** : l'inscription envoie un lien `<email_verification.url>?token=<jeton>`, et le compte
  devient `active` quand la page du front transmet ce jeton. La section exige `[mail]`, donc `[password_reset]` ;
  sinon, `run` échoue sur la configuration.

Les clés, les validations et les placeholders sont ceux de `[password_reset]`. Seuls les défauts changent :
`ttl_minutes` vaut `1440` (24 h), `subject` vaut `Activez votre compte {product_name}`, et `body` est un texte
français avec le lien. `mail.max_per_minute` s'applique séparément aux mails d'activation et de réinitialisation.

| Route (aussi sous `/v1`) | Corps | Réponse |
|---|---|---|
| `POST /register` | inchangé | 201 `{ "user_id", "email_verification_required" }` (`false` sans la section) |
| `POST /verify-email` | `{ "token" }` | 200 `{ "message" }`. 400 `bad_request` si le jeton est inconnu, expiré ou déjà utilisé, ou si le compte n'attend plus de vérification |
| `POST /verify-email/resend` | `{ "email" }` | 202, même message que le compte existe ou non. 429 au-delà du quota. Le nouveau lien remplace le précédent |

Deux quotas protègent l'envoi des mails d'activation. `POST /register` et `POST /verify-email/resend` les
partagent, et un dépassement répond 429 avec `Retry-After`, sans créer de compte ni envoyer de mail :

- par IP : 10 par 24 h (une IPv6 compte pour son réseau /64) ;
- global : 100 par 24 h, toutes IP confondues. Une fois atteint, plus personne ne peut s'inscrire ni demander un
  lien avant la recharge.

La recharge est continue (une place toutes les 2 h 24 par IP, toutes les 14 min 24 s au global) : le premier jour
peut donc aller jusqu'au double. Les compteurs sont en mémoire et repartent de zéro au redémarrage. Une inscription
refusée ensuite pour un email déjà utilisé compte aussi. Réglage : `AUTH_RATE_LIMIT_EMAIL_*` (voir
[Variables d'environnement](#variables-denvironnement)). Derrière la Gateway, `AUTH_TRUSTED_PROXIES` doit contenir
son IP, sinon tous les clients partagent le quota d'une seule IP.

Tant que l'adresse n'est pas vérifiée, la connexion avec le bon mot de passe répond 403 `email_not_verified`. Un
mauvais mot de passe reçoit toujours 401.

- Un lien ne vaut que pour l'adresse à laquelle il a été envoyé. Si l'email du compte change, le compte attend
  toujours sa vérification et il faut demander un nouveau lien.
- Un administrateur peut activer le compte à la main. Toute modification du statut par un administrateur annule la
  vérification en attente : le compte ne dépend plus que de lui et répond ensuite `account_pending` ou
  `account_disabled`.
- Les comptes en attente créés avant l'ajout de la section gardent l'activation manuelle. Si la section est
  retirée, tous les comptes en attente y reviennent.
- Le compte activé garde les rôles de `registration.default_roles`.

**Ordre de déploiement** : d'abord la page du front qui consomme `?token=`, ensuite la section sur l'API.

### Version des CGU (facultatif)

```toml
[terms]
version = "v2"
```

- **Sans cette section** : l'inscription exige `v1`, rien n'est contrôlé à la connexion ni au rafraîchissement.
- **Avec cette section** : `version` est exigée à l'inscription, à la connexion et au rafraîchissement.

`version` est comparée à l'identique à la connexion : ` v2` est refusée. Seule l'inscription tolère des espaces
autour de la valeur reçue. Le démarrage la refuse si elle est vide, entourée d'espaces, longue de
plus de 64 caractères ou si elle contient un caractère de contrôle. Surcharge : `APP__TERMS__VERSION=v2`. Une
valeur purement numérique se met entre guillemets dans la variable, sinon elle est lue comme un nombre et
refusée.

`POST /login` reçoit alors un champ facultatif `accepted_terms_version`. Avec un mot de passe correct :

| Cas | Réponse |
|---|---|
| Compte en attente ou désactivé | 403 `account_pending`, `email_not_verified` ou `account_disabled`, aucune acceptation enregistrée |
| Version à jour | 200, champ ignoré |
| Version périmée ou jamais acceptée, champ absent ou vide | 403 `terms_update_required`, aucun cookie |
| Version périmée ou jamais acceptée, champ égal à `terms.version` | acceptation enregistrée, puis 200 |
| Version périmée ou jamais acceptée, autre valeur | 422 `terms_version_mismatch`, aucun cookie |
| Version exigée envoyée depuis un appareil inconnu, compte restreint | 403 `device_not_allowed`, aucune acceptation enregistrée |

Un mot de passe faux reçoit toujours 401, sans rien dire des CGU. Chaque appel compte dans le quota de
connexion : accepter en consomme deux.

Un rafraîchissement avec des CGU périmées révoque la famille et répond 401 (`invalid_grant` sur
`/v1/oauth/token`, échange de code compris). Un access token déjà émis reste valable jusqu'à son expiration.

**Ordre de déploiement** : d'abord le portail qui affiche et envoie la nouvelle version, ensuite `[terms]` sur
l'API. Dans l'autre ordre, plus personne ne se connecte. Entre les deux, les inscriptions sont refusées
(versions différentes). Retour arrière : retirer `[terms]` et remettre le portail sur `v1`.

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
| `personal_data_path` | Facultatif, refusé sur `admin`. Chemin public appelé en `DELETE` à la suppression d'un compte (voir [Données personnelles](#données-personnelles)). |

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
| Compte supprimé, désactivé ou en attente | 401 `unauthorized` |
| Base injoignable | 500 `internal_error` |
| Sinon | 200 `{ "user_id", "role" }` |

Le compte est relu en base à chaque appel accepté : une lecture par `_id`, limitée au statut et aux rôles, sans
cache. Si la base ne répond pas, la requête est refusée sans déconnecter personne : la Gateway transforme un 500, ou
un dépassement de son propre délai, en 503.

`role` contient les rôles du jeton, pas ceux de la base. La Gateway transmet aussi le jeton à l'application :
l'en-tête et le jeton disent ainsi toujours la même chose. Un changement de rôle est donc visible sur `/validate` au
rafraîchissement suivant (au plus `token.ttl_minutes`, plus 60 s de tolérance). Seule l'[API d'administration](#api-dadministration) relit
les rôles en base.

Seul le rôle portail du même nom ouvre un portail. Un portail `open` s'ouvre avec n'importe quel rôle
portail configuré. Les rôles sub et les rôles d'un portail retiré de la configuration n'ouvrent aucun
portail, même `open`. `admin` ouvre `portail_admin` et les portails `open`, rien d'autre. Un refus
d'autorisation d'un compte actif n'est jamais un 401 : la Gateway redirigerait vers le login et bouclerait.

## Jetons

L'access token est un JWT HS256 signé avec `JWT_SECRET`. Ses claims : `sub`, `roles`, `iss`
(`token.issuer`), `aud` (tableau : `token.audience`, l'audience de chaque portail dont l'utilisateur a
le rôle, et celle de chaque portail `open` dès que l'utilisateur a au moins un rôle portail configuré),
`iat` et `exp`. Il ne contient pas l'adresse IP du client. Seul le jeton envoyé aux applications pendant une
suppression de compte porte en plus `erasure: true` (voir
[Effacement dans les applications](#effacement-dans-les-applications)).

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

## Clients natifs (OAuth)

Une application mobile se connecte par le navigateur système : l'utilisateur, déjà connecté au portail
d'authentification, confirme sur une page de l'API ; un code à usage unique protégé par PKCE S256 est
échangé contre des jetons. L'application vit ensuite sans cookie : jetons et secret d'appareil circulent
dans le corps JSON. Le web ne change pas.

Disponible depuis la 0.10.0 (2026-12-14). Au 2026-12-15, aucun projet ne déclare `[oauth]` : les routes
OAuth répondent 404 partout. Côté application, le client est le sous-export `@canop/auth-portals/mobile`
(README de [TB-Portal-Authenticator](https://github.com/QVL-ToolBox/TB-Portal-Authenticator), section
« Client mobile »). Démonstration de bout en bout contre cette API : dossier `e2e/mobile/` de
TB-Portal-Authenticator.

### Déclarer un client natif

1. **Choisir l'URI de retour.** Pour un client de production, préférer un lien `https` vérifié : App Links
   (`autoVerify`, `/.well-known/assetlinks.json`) sur Android, Universal Links
   (`/.well-known/apple-app-site-association`) sur iOS. À défaut, un schéma privé en nom de domaine inversé
   propre au projet (`com.example.app:/oauth/callback`), qu'une autre application peut aussi revendiquer. La
   page servie à l'URL `https` quand l'application n'est pas installée n'a ni ressource tierce ni script
   d'analyse, porte `Referrer-Policy: no-referrer` et ne journalise pas la requête (elle contient le code).
2. **Déclarer `[oauth]`** dans le `config.toml` du dépôt mince (voir ci-dessous) : `login_url` = page
   `/login` du portail d'authentification du projet, `authorize_path` = chemin public de l'authorize derrière
   la Gateway (route `/api/auth` en `require_auth: false` : `/api/auth/v1/oauth/authorize`), un
   `[[oauth.clients]]` par application avec ses URI exactes. Durées par défaut : 30 jours d'inactivité,
   90 jours de vie de la session native.
3. **Gateway** : aucune règle CORS à ajouter (l'application appelle l'API hors navigateur) ; ne jamais
   répondre `Access-Control-Allow-Origin: *` avec `Access-Control-Allow-Credentials: true` sur
   `/api/auth/v1/oauth/*`.
4. **Redémarrer le service** : la section est validée au démarrage (`RunError::Config`). Contrôle : sans
   session, `GET {authorize_path}?client_id=…` redirige vers `login_url` ; un client inconnu reçoit 400 sans
   redirection.
5. **Côté application** : même `client_id` et même URI de retour dans `createMobileSession`.

### Configuration `[oauth]`

Section facultative. Sans elle, `/v1/oauth/authorize`, `/v1/oauth/token` et `/v1/oauth/revoke` ne sont pas
montées et répondent 404, et la collection `oauth_grants` n'est pas indexée. Les routes OAuth n'existent
que sous `/v1`. Toute clé inconnue est refusée au démarrage (`RunError::Config`).

```toml
[oauth]
login_url = "https://auth.example.com/login"
authorize_path = "/api/auth/v1/oauth/authorize"
refresh_idle_days = 30
family_max_days = 90

[[oauth.clients]]
client_id = "example-android"
name = "Example pour Android"
redirect_uris = ["com.example.app:/oauth/callback"]
```

| Clé | Contrainte | Défaut |
|---|---|---|
| `login_url` | URL absolue `https://` (`http://` admis en `dev`), sans identifiants, `?`, `#` ni port par défaut explicite (`:443` en https, `:80` en http). Hôte en minuscules ASCII (`[a-z0-9.-]`) : un nom internationalisé se déclare en punycode, une IPv6 littérale est refusée. Son origine est comparée octet pour octet à l'en-tête `Origin` de la confirmation. | — |
| `authorize_path` | Chemin public de `/v1/oauth/authorize` sur l'origine de `login_url` : commence par `/`, pas par `//`, sans `?`, `#`, `%`, `\`, espace ni caractère de contrôle | — |
| `refresh_idle_days` | Inactivité maximale d'une session native, de 1 à 90 | `30` |
| `family_max_days` | Durée absolue d'une session native depuis l'échange du code, de 1 à 180 et au moins `refresh_idle_days` | `90` |
| `clients` | Au moins un client. Clients publics uniquement : un champ inconnu (dont `secret`) est refusé. | — |
| `clients.client_id` | `[a-z0-9._-]{3,64}`, unique | — |
| `clients.name` | 1 à 64 caractères sans caractère de contrôle ; affiché sur la page de confirmation et libellé de l'appareil créé | — |
| `clients.redirect_uris` | Au moins une. `https://<hôte>/…` sans identifiants (mêmes règles d'hôte que `login_url`), ou schéma privé en nom de domaine inversé contenant un `.` (`com.example.app:/…`). Aucune ne contient `*`, `?`, `#`, `%`, `\`, `@`, `;`, `,`, `'`, `"`, espace ni caractère de contrôle. `http` (boucles locales comprises) et les autres schémas sont refusés. Comparées octet pour octet. | — |

`login_url`, `authorize_path` et les deux durées se surchargent par l'environnement
(`APP__OAUTH__LOGIN_URL`…) ; les clients se déclarent dans le fichier.

### Routes

| Route | Rôle |
|---|---|
| `GET /v1/oauth/authorize` | Ouverte dans le navigateur. Exige la session web (cookies d'accès et de rafraîchissement, lus sans rotation) et, avec `[terms]`, des CGU à jour ; sinon 302 vers `login_url?redirect=…`. La page de connexion doit alors afficher le formulaire même si une session existe : une redirection automatique créerait une boucle. Valide client, URI, PKCE S256 et `state`, puis affiche la page de confirmation. |
| `POST /v1/oauth/authorize` | Confirmation `allow` / `deny` (formulaire). Contrôle d'`Origin`, quota par IP. Un compte non actif reçoit `access_denied`. `allow` redirige vers `redirect_uri?code=…&state=…` (code valable 60 s). |
| `POST /v1/oauth/token` | Corps JSON. `grant_type=authorization_code` (`client_id`, `redirect_uri`, `code`, `code_verifier`, `device_secret` facultatif) ou `grant_type=refresh_token` (`client_id`, `refresh_token`, `device_secret` obligatoire). Réponse : `access_token`, `token_type`, `expires_in`, `refresh_token`, `device_id`, et `device_secret` seulement quand l'appareil vient d'être créé. |
| `POST /v1/oauth/revoke` | Corps JSON `{client_id, refresh_token}` : révoque la famille si le jeton appartient au client. Toujours 200 `{"message":"Déconnecté."}`, sauf `client_id` inconnu (400 `invalid_client`) et quota dépassé (429, même quota que `/oauth/token`). |
| `DELETE /v1/me/devices/{device_id}` | Montée avec ou sans `[oauth]`, comme `/me`. Retire un appareil de l'utilisateur connecté et révoque ses sessions natives ; renvoie le profil. 404 pour un appareil absent du compte, 400 pour le dernier appareil d'un compte restreint. |

Erreurs de `/oauth/token` et `/oauth/revoke` : 400 `{error, message}` au corps constant par code
(`invalid_request`, `invalid_client`, `invalid_grant`, `unsupported_grant_type`). Tout refus lié au code ou
au jeton est un `invalid_grant` identique, quel qu'en soit le motif. Exceptions : 403 `device_not_allowed`
à l'échange du code pour un compte restreint sans secret d'appareil connu, 429 au-delà du quota. Toutes
les réponses de `/v1/oauth/*` portent `Cache-Control: no-store` (plus `Pragma: no-cache` sur `token` et
`revoke`, `Referrer-Policy: no-referrer` sur `authorize`) et aucune ne pose de cookie.

### Sessions natives

- Une famille native porte `client_id`, `device_id` et `family_expires_at`. Un jeton natif expire à
  `min(maintenant + refresh_idle_days, family_expires_at)` ; la rotation n'allonge jamais la famille.
- Au rafraîchissement, le jeton doit appartenir au `client_id` présenté et `device_secret` doit désigner
  l'appareil de la famille, pour tous les comptes. Ces contrôles précèdent la consommation : un échec
  laisse le jeton intact. Un jeton natif présenté en cookie à `/refresh` reçoit 401, sans consommation.
- Un code rejoué révoque la famille qu'il a produite, y compris si le rejeu survient pendant l'échange.
- Changement ou réinitialisation du mot de passe (y compris par l'administrateur) et changement de statut
  révoquent toutes les familles et suppriment les autorisations non consommées. La suppression du compte efface
  toutes les familles et toutes les autorisations.
- La suppression d'un appareil, par l'utilisateur ou l'administrateur, révoque ses familles natives. Sur
  un compte restreint, le retrait est atomique : il échoue (400) s'il ne reste pas un autre appareil.
- Un appareil créé par un échange de code est retiré si l'échange échoue ensuite (enregistrement du jeton
  en échec, rejeu détecté, révocation survenue pendant l'échange).
- Une panne de base pendant un rafraîchissement donne 500, jamais `invalid_grant` : le client garde son jeton.
- Corps limité à 8 Kio sur `POST /v1/oauth/token`, `/v1/oauth/revoke` et `/v1/oauth/authorize` : au-delà,
  400 `invalid_request`.
- Une révocation (de famille ou globale) survenue pendant un rafraîchissement ou un échange de code annule
  l'émission : `invalid_grant` en natif, 401 sans cookie sur le web. Deux rafraîchissements simultanés du
  même jeton peuvent donc être refusés tous les deux : l'utilisateur se reconnecte.

Limite connue : la suppression d'un appareil pendant une rotation de l'une de ses familles peut laisser un
refresh token non révoqué. Il est inutilisable (son appareil n'existe plus) ; seul le jeton d'accès déjà
émis reste valable jusqu'à son expiration (`token.ttl_minutes`, 15 dans l'exemple).

Limite connue : la démonstration de bout en bout appelle l'API directement, avec un navigateur simulé. Le
parcours réel portail → Gateway → API (en-têtes `Referrer-Policy` et CSP reçus par le navigateur, retour
après `/login`) n'a pas encore été éprouvé avec un vrai navigateur : à vérifier à la première activation.

## Données personnelles

`GET /me`, `PUT /me`, `DELETE /me/devices/{device_id}` et `PUT /password` relisent le compte en base : supprimé,
désactivé ou en attente, la réponse est 401, sans attendre l'expiration du jeton. L'export et la suppression
gardent leurs refus précis, décrits ci-dessous.

L'utilisateur connecté exporte ou supprime son compte. Les deux routes existent aussi sous `/v1` et prennent
le corps `{ "password": "..." }`.

| Route | Réponse |
|---|---|
| `POST /me/export` | 200, fichier `account-export.json`, `Cache-Control: no-store` : `exported_at`, `service`, `profile`, `terms_acceptances`, `devices`, `logins`, `other_services` (applications dont les données s'exportent ailleurs). Jamais de hash, d'empreinte d'appareil ni de jeton. |
| `POST /me/delete` | 200 `{ "erased_services", "uncovered_services" }`, et les trois cookies sont expirés. |

| Erreur | Code |
|---|---|
| Corps invalide ou mot de passe vide | 400 `bad_request` |
| Session absente ou expirée, compte déjà supprimé | 401 `unauthorized` |
| Mot de passe faux, ou compte sans mot de passe | 403 `invalid_password` |
| Compte non actif | 403 `account_pending`, `email_not_verified` ou `account_disabled` |
| Dernier admin actif (suppression) | 409 `last_admin`, aucune donnée touchée (sauf promotion en cours de suppression, voir plus bas) |
| Trop d'essais (par utilisateur, commun aux deux routes) | 429 `too_many_requests`, avec `Retry-After` |
| Une application n'a pas confirmé (suppression) | 502 `erasure_incomplete`, compte conservé ; certaines applications ont peut-être déjà effacé leurs données, il faut recommencer |

### Effacement dans les applications

```toml
[account]
gateway_url = "http://gateway.example.internal:8000"

[[portals]]
name = "billing"
audience = "app-api-billing"
personal_data_path = "/api/billing/me"
```

- `gateway_url` : origine en `http` ou `https`, hôte en minuscules, sans chemin ni `/` final. Surcharge :
  `APP__ACCOUNT__GATEWAY_URL`. Obligatoire dès qu'un portail déclare `personal_data_path`.
- `personal_data_path` : commence par un seul `/`, sans `?`, `#`, `%`, `\`, espace ni `..`.
- Sans `personal_data_path`, une application figure dans `uncovered_services` et la suppression est
  journalisée en `WARN`. Le portail `admin` n'y figure jamais.

La suppression se déroule dans cet ordre : contrôle du dernier admin, `DELETE` de toutes les applications en
parallèle, sessions, connexions, compte, puis second passage sur les sessions et les connexions. Chaque appel
porte un jeton de 60 s au nom de l'utilisateur, limité au rôle et à l'audience du portail, dure 10 s au plus et
ne suit aucune redirection. Seul un 2xx vaut confirmation. Après un échec, l'utilisateur recommence :
`DELETE /me` doit donc répondre 204 même s'il n'y a plus rien à effacer.

L'étape « sessions » date d'abord `sessions_revoked_at`, ce qui annule tout rafraîchissement en cours, puis
efface les documents de l'utilisateur dans `refresh_tokens`, `password_reset_tokens` et `oauth_grants`, avec ou
sans `[oauth]`. Si elle échoue, la réponse est 500 et le compte est conservé : il suffit de recommencer, après
reconnexion si la session est déjà effacée. Le second passage retire ce qu'une requête simultanée aurait écrit
avant la suppression du compte. Une requête qui écrit après constate que le compte n'existe plus, efface son
document et n'émet rien. `revoked_families` est conservée : elle ne contient pas l'identifiant de l'utilisateur.

Ce jeton contient aussi `token.audience`, exigée par `/validate`, qui l'accepte pendant ces 60 s, plus la tolérance
de 60 s sur `exp`. Les autres routes de l'API d'authentification (`/me`, administration) le refusent en 401. Une application qui
le reçoit ne doit ni le conserver ni le journaliser. Son claim `erasure` le fait accepter par `/validate` même si le
compte est désactivé ou en attente, sinon un administrateur ne pourrait plus supprimer un tel compte. Une fois le
compte supprimé, `/validate` le refuse comme les autres.

La suppression continue si le client ou la Gateway coupe la connexion : son résultat est alors dans les journaux.
Un arrêt du service peut encore l'interrompre ; il suffit de la recommencer.

**À savoir avant d'activer une application** : une route absente ou un chemin erroné répond 404, donc
bloque toute suppression de compte (502 `erasure_incomplete`). Ne déclarer `personal_data_path` qu'une fois la route déployée. Le
délai de la Gateway sur `/api/auth` et sur les routes d'administration doit dépasser 10 s (15 s conseillées).

Limites connues : après la suppression, `/validate` refuse les access tokens déjà émis, mais une application jointe
sans passer par la Gateway les accepte jusqu'à leur expiration. Une requête simultanée à la suppression peut aussi y
recréer un profil vide. Si le second passage échoue, l'erreur est journalisée et la suppression
reste acquise : un document écrit pendant la suppression peut alors subsister jusqu'à son expiration, inutilisable
sans compte. Une connexion simultanée peut aussi laisser un événement dans `login_events`, sans compte associé.
La suppression d'un admin actif garde le verrou des retraits d'accès
pendant les appels : une application lente retarde alors les autres retraits et suppressions. Pour tout autre
compte, le verrou n'est pris qu'après les appels, le temps de revérifier le dernier admin et de supprimer. Si ce
compte est devenu entre-temps le seul admin actif, la réponse est 409 `last_admin` alors que les applications ont
déjà effacé ses données. Si `ADMIN_EMAIL` est encore défini, le redémarrage recrée cet admin.

## Variables d'environnement

| Variable | Obligatoire | Rôle |
|---|---|---|
| `JWT_SECRET` | oui, au moins 32 octets | Signature HS256 |
| `INTERNAL_API_SECRET` | non ; si présent, au moins 32 octets | En-tête `x-internal-secret` de `POST /internal/users/resolve`. Absent : la route n'est pas montée et répond 404. |
| `MONGO_URI` | oui, avec le nom de la base dans le chemin | Ex. `mongodb://localhost:27017/my_product_auth` |
| `<env_prefix>__MAIL__PASSWORD` | non | Mot de passe SMTP de `[mail]` (ex. `APP__MAIL__PASSWORD`) |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | non ; si présent, `ADMIN_PASSWORD` suit la politique des mots de passe utilisateurs | Administrateur initial (voir [Administrateur initial](#administrateur-initial)) |
| `PORT`, `JWT_ISSUER` | non | Surcharges appliquées après la lecture du fichier |
| `AUTH_TRUSTED_PROXIES` | non | IP ou CIDR séparés par des virgules (défaut `127.0.0.1,::1`). Derrière la Gateway, son IP doit y figurer : sinon tous les quotas se partagent l'IP de la Gateway. |
| `AUTH_RATE_LIMIT_{LOGIN,FORGOT,REFRESH}_{MAX,WINDOW_SECS}` | non | Quotas (défauts 5/300 s, 3/900 s, 30/60 s). Les valeurs `LOGIN` règlent aussi le quota séparé de `/me/export` et `/me/delete`, par utilisateur. Les valeurs `FORGOT` règlent aussi le quota séparé de `/verify-email/resend`, par IP et email. |
| `AUTH_RATE_LIMIT_FORGOT_IP_{MAX,WINDOW_SECS}` | non | Défaut 20/86400 s. Demandes de réinitialisation par IP, quel que soit l'email (voir [Quotas de `POST /password/forgot`](#quotas-de-post-passwordforgot)). |
| `AUTH_RATE_LIMIT_EMAIL_{IP,GLOBAL}_{MAX,WINDOW_SECS}` | non | Défauts 10/86400 s par IP et 100/86400 s au global. Quotas communs à `POST /register` et `POST /verify-email/resend`, lus seulement avec `[email_verification]`. |
| `AUTH_RATE_LIMIT_TOKEN_{MAX,WINDOW_SECS}` | non | Défaut 30/60 s. Règle deux limiteurs distincts : `POST /v1/oauth/token` et `POST /v1/oauth/revoke` partagent le premier (clé IP résolue + `client_id` déclaré ; tous les `client_id` inconnus d'une IP partagent un même seau), `POST /v1/oauth/authorize` a le second (clé IP résolue). |

## Administrateur initial

Au démarrage, après les index et les rôles portail, `run` crée le premier administrateur si
`ADMIN_EMAIL` et `ADMIN_PASSWORD` sont tous deux présents. Sinon, l'étape est ignorée (journal `INFO`).

| Situation en base | Effet |
|---|---|
| Aucun compte avec `ADMIN_EMAIL` | Compte créé avec le rôle `admin`, le nom `Administrateur` et `ADMIN_PASSWORD` haché |
| Compte existant sans le rôle `admin` | Rôle `admin` ajouté, mot de passe inchangé, vérification d'email en attente annulée |
| Compte existant avec le rôle `admin` | Rien |

Le seed est idempotent : relancer le service avec les mêmes variables ne modifie rien, et
`ADMIN_PASSWORD` n'écrase jamais le mot de passe d'un compte existant. Un `ADMIN_PASSWORD` faible ou
compromis refuse le démarrage (`ConfigError::WeakAdminPassword`) ; sa valeur n'apparaît jamais dans
l'erreur. Une fois le compte créé, les deux variables peuvent être retirées.

## API d'administration

Les routes d'administration (`/users…`, `/roles…`, `/portals`, `/analytics/traffic`, `PUT /settings/registration`)
exigent le rôle `admin` dans le JWT et en base. Le compte de l'appelant est relu à chaque requête :

| Appelant | Réponse |
|---|---|
| Jeton sans le rôle `admin` (même si le rôle vient d'être ajouté en base : il faut un nouveau jeton) | 403 `forbidden` |
| Compte supprimé, désactivé ou en attente | 401 `unauthorized` |
| Rôle `admin` retiré en base | 403 `forbidden` |
| Base injoignable | 500 `internal_error` |

Les refresh tokens sont révoqués dès la désactivation ou la mise en attente.

Un retrait d'accès est une désactivation, une mise en attente, une suppression, ou un remplacement des
rôles sans `admin`. Deux gardes s'appliquent avant toute écriture et toute révocation :

| Cas | Réponse |
|---|---|
| L'admin se désactive, se met en attente ou se supprime lui-même | 409 `self_modification` |
| Le retrait laisserait aucun admin `active` | 409 `last_admin` |
| Cible inconnue | 404 `not_found` |

`DELETE /users/{id}` efface le compte comme `POST /me/delete` (voir
[Données personnelles](#données-personnelles)) : 204, ou 502 `erasure_incomplete` si une application n'a pas
confirmé. Le compte est alors conservé, mais certaines applications ont peut-être déjà effacé leurs données : il
faut recommencer la suppression.

Seuls les comptes `active` comptent comme administrateurs. Les retraits d'accès passent l'un après
l'autre, sous un mutex en mémoire. Deux retraits simultanés ne peuvent donc pas supprimer chacun l'un
des deux derniers admins. Cette garantie suppose une seule instance d'Auth par projet.

## Schéma Mongo

La base est celle que nomme `MONGO_URI`.

| Collection | Contenu |
|---|---|
| `users` | Comptes. Index unique sur `email`. Champ facultatif `sessions_revoked_at`, daté par chaque révocation globale des sessions. `terms_version` et `terms_accepted_at` portent la dernière acceptation des CGU ; `terms_acceptances` (facultatif) en garde l'historique, `[{ version, accepted_at }]`. Avec `[terms]`, le démarrage y reprend la dernière acceptation des comptes qui n'ont pas encore d'historique. `email_verification` (facultatif, `{ sent_to, token_hash, expires_at }`, empreinte seule) marque un compte qui attend la vérification de son email ; avec `[email_verification]`, index creux sur `email_verification.token_hash`. |
| `roles` | Catalogue des rôles. Index unique sur `name`. |
| `refresh_tokens` | Familles de refresh tokens (empreinte seule). Index TTL `expires_at` et index sur `token_hash`, `family_id`, `user_id`. Champs facultatifs `client_id`, `device_id`, `family_expires_at` pour les familles natives : absents des jetons web (jamais écrits `null`). Partout, un jeton est web quand `client_id` est absent ou `null`. |
| `revoked_families` | Marqueurs de familles révoquées (`family_id`, `revoked_at`). Index unique `family_id`, index TTL de 180 jours sur `revoked_at`. Créés au démarrage, avec ou sans `[oauth]`. |
| `oauth_grants` | Demandes d'autorisation native puis codes (empreintes `request_hash` et `code_hash` seules, jamais les valeurs). Index TTL `expires_at`, index unique `request_hash`, index unique creux `code_hash`, index `(user_id, client_id)`. Créés seulement si `[oauth]` est présente. |
| `password_reset_tokens` | Jetons de reset (empreinte seule). Index TTL et index unique `token_hash`. |
| `login_events` | Événements de connexion, effacés avec le compte. Index `created_at` et index `(user_id, created_at décroissant)`. |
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
cargo-audit, puis compile avec `--locked`. Sur `main`, elle pose le tag `vX.Y.Z` lu dans `Cargo.toml`, puis
publie l'instantané sur GitHub (`githubMirror: TB-Api-Auth`, licence MIT, sans `azure-pipelines.yml`). Définition
Azure `TB-Api-Auth` (id 25), qui porte la variable secrète `GITHUB_MIRROR_TOKEN`.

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
- 2026-12-14 (#300) : connexion native par code d'autorisation PKCE S256 avec page de confirmation ; la
  session web exigée par l'authorize repose sur les deux cookies (accès et rafraîchissement web), jamais sur
  un jeton d'accès seul.
- 2026-12-14 (#301) : les familles natives sont liées au client et à l'appareil ; un jeton n'est accepté que
  sur son transport (cookie pour le web, `/oauth/token` pour son client) ; le web reste inchangé.
- 2026-12-14 (#301) : un jeton web se reconnaît à `client_id` absent ou `null`, en base comme en Rust ; les
  champs natifs ne sont jamais écrits à `null`.
- 2026-12-14 (#301) : toute révocation globale passe par une seule fonction, qui révoque les familles et
  supprime les autorisations natives non consommées ; la réinitialisation par l'administrateur et la
  suppression de compte en font désormais partie.
- 2026-12-14 (#300) : la page de confirmation est obligatoire à chaque autorisation, sans mémorisation du
  consentement. Une émission silencieuse ne s'envisagerait que pour un client dont toutes les URI sont des
  liens `https` vérifiés, après une décision datée et un nouvel audit.
- 2026-12-14 (#300) : les routes OAuth sont désactivées par défaut (404 sans `[oauth]`) ; clients publics
  uniquement, déclarés dans le fichier de configuration.
- 2026-12-14 (#301) : risque accepté pour la 0.10.0 : une rotation en vol au moment d'une révocation globale
  peut laisser un jeton valide (voir « Sessions natives »).
- 2026-12-15 (#306) : les schémas privés restent admis, mais un client de production utilise de préférence un
  lien `https` vérifié (App Links, Universal Links).
- 2026-12-15 (#335) : toute révocation écrit un marqueur avant de révoquer (`revoked_families` pour une
  famille, `sessions_revoked_at` pour la révocation globale), relu après l'insertion du nouveau jeton par
  le rafraîchissement et l'échange de code : une émission en vol pendant une révocation est annulée. Une
  révocation globale annule l'émission dont le jeton consommé ou l'autorisation date d'avant elle (ou de la
  même milliseconde). Deux rafraîchissements simultanés du même jeton peuvent être refusés tous les deux,
  l'utilisateur se reconnecte. Les dates comparées viennent de l'horloge d'Auth : une instance par projet,
  ou des horloges synchronisées. Le risque accepté le 2026-12-14 (#301) pour la rotation en vol est levé.
- 2026-12-23 (#438) : la version des CGU vient de la section facultative `[terms]`. Des CGU périmées bloquent
  aussi le rafraîchissement, sinon une session active ne repasserait jamais par la connexion. L'acceptation
  passe par `POST /login`, sans jeton intermédiaire. La reprise de l'historique ne tourne qu'avec `[terms]` :
  sans elle, une montée de version n'écrit rien sur les comptes existants.
- 2026-12-23 (#439) : la suppression d'un compte efface d'abord les applications, à travers la Gateway, puis le
  compte. Une application qui ne confirme pas bloque la suppression et l'utilisateur réessaie : ni file, ni tâche
  de reprise, ni donnée orpheline. `personal_data_path` est refusé sur `admin`, car le jeton d'effacement
  porterait alors le rôle `admin`.
- 2026-12-24 (#470) : la suppression d'un compte efface ses documents de session au lieu de les révoquer, avant
  le compte pour rester relançable, puis une seconde fois après lui. Connexion, rafraîchissement, échange de
  code, demande d'autorisation et lien de réinitialisation vérifient après écriture que le compte existe encore.
- 2026-12-25 (#515) : l'empreinte du lien d'activation est stockée dans le compte, pas dans une collection à part.
  L'activation et le renvoi sont ainsi une seule mise à jour atomique, et la suppression du compte efface le lien
  sans étape de plus.
- 2026-12-25 (#519) : l'API d'administration, le profil, le changement de mot de passe et `/validate` relisent le compte en base, sans cache. Le risque accepté
  le 2026-10-15 (#108) est levé. `/validate` rend toujours les rôles du jeton, pour rester cohérent avec le jeton
  transmis à l'application. Base injoignable : 500, jamais 401, pour ne déconnecter personne.
- 2026-12-25 (#520) : `POST /password/forgot` a un quota par IP, appliqué avant la recherche du compte et séparé de
  celui des mails d'activation.
