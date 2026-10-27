# Changelog

Toutes les modifications notables de ce projet sont documentées dans ce fichier.

Le format est basé sur [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/),
et ce projet adhère au [Semantic Versioning](https://semver.org/lang/fr/).

## [0.9.0] - 2026-10-27

**Changement incompatible** : `RunError::PasswordChecker` et `AdminSeedError::PasswordHash` portent désormais l'erreur `argon2::password_hash::Error` de password-hash 0.6. Un dépôt mince qui nomme ou déstructure ce type doit passer à argon2 0.6.

### Sécurité

- Correction de l'alerte GHSA-qwgh-2vcv-g2f7 (block-buffer 0.10.4) : la crate ne dépend plus de la lignée `digest` 0.10.

### Modifié

- Migration vers argon2 0.6 et sha2 0.11. Les nouveaux hachages restent en Argon2id `v=19`, `m=19456`, `t=2`, `p=1`, désormais fixés explicitement. Les hachages PHC existants restent vérifiés, et l'empreinte SHA-256 des jetons (reset, refresh, appareil) est inchangée.
- Le sel des nouveaux hachages est tiré par argon2 lui-même. Le hash factice du démarrage part d'un secret produit par le générateur de jetons sécurisés.

## [0.8.1] - 2026-10-20

### Modifié

- Dépendance Missive `v2.0.2` récupérée sur https://github.com/QVL-ToolBox/Missive ; licence MIT ; chaque release est reflétée sur https://github.com/QVL-ToolBox/TB-Api-Auth, URL d'installation documentée. Code inchangé.

## [0.8.0] - 2026-10-19

### Ajouté

- Clés facultatives `password_reset.subject` et `password_reset.body` : sujet et corps texte du mail de réinitialisation, avec les placeholders `{product_name}`, `{url}` (lien complet avec `?token=`) et `{ttl_minutes}`, remplacés en une seule passe. Sans ces clés, les textes sont ceux de la 0.7.0 (roadmap Authenticator, étape 3).
- Erreur au démarrage `ConfigError::MissingPlaceholder` : un `password_reset.body` sans `{url}` est refusé. Un `password_reset.subject` vide ou contenant un caractère de contrôle est refusé (`EmptyValue`, `InvalidValue`) (roadmap Authenticator, étape 3).

### Modifié

- `config.example.toml` devient une configuration neutre et commentée (`my-product`, préfixe `APP`, port 8080, portails `admin` et `home`, Mailpit local). Il ne reproduit plus la configuration CustHome (roadmap Authenticator, étape 3).
- README et description du paquet sans valeur propre à un produit. Ajout des sections « Administrateur initial » et « Mode dev et mode prod » (roadmap Authenticator, étape 3).

## [0.7.0] - 2026-10-16

### Ajouté

- Variante `RunError::PasswordChecker` : échec du calcul du hash factice au démarrage (#111).

### Modifié

- Le login et le refresh ouvrent la session par une seule fonction, `open_session` (statut du compte, appareil, émission des jetons). L'apprentissage d'appareil reste réservé au login (#111).
- `password_hash` devient facultatif dans `users` : un compte dont le hash est absent, `null`, vide ou illisible reçoit au login le même 401 qu'un mauvais mot de passe. Avant, un hash absent provoquait un 500 (#111).
- Le hash factice est calculé une fois au démarrage, à partir d'un secret aléatoire non conservé. Chaque login fait une seule vérification Argon2, sur le hash réel s'il est lisible, sinon sur le hash factice (#111).
- La vérification Argon2 s'exécute sur le pool bloquant, avec un nombre de vérifications simultanées borné au nombre de cœurs disponibles (1 s'il ne peut pas être déterminé) (SEC-111-01, #111).

### Interne

- `AppState::new` prend un `PasswordChecker` (`auth::testing`) (#111).

## [0.6.0] - 2026-10-15

### Modifié

- Validation des jetons sur `/me`, les routes d'administration et `/validate` : HS256 seul, `exp`, `iss` et `aud` obligatoires, `iss` égal à `token.issuer`, `aud` sous forme de tableau contenant `token.audience`. Tout autre jeton reçoit 401. Un jeton émis pour un autre service (par exemple `aud` = `ch-relay`) n'est plus accepté (#109).
- `/validate` répond 403 si `aud` ne contient pas l'audience du portail demandé par `X-Portal`. Ordre des réponses : 401 jeton invalide, 400 `X-Portal` absent ou fait d'espaces, 403 portail inconnu, 403 aucun rôle, 403 rôle non autorisé sur ce portail, 403 audience du portail absente (#109).
- Effet au déploiement : les access tokens émis avant la 0.3.0, dont `aud` ne contient pas `token.audience`, reçoivent 401 jusqu'à leur expiration (au plus `token.ttl_minutes`). Le client doit alors faire un refresh ou se reconnecter (#109).
- Effet au déploiement : les jetons émis avant cette version pour un utilisateur sans le rôle `home` n'ont pas l'audience `home`. Ils reçoivent 403 sur `portail_home` jusqu'au refresh (#109).

### Supprimé

- Claim `ip` des jetons et contrôle de liaison jeton-IP sur `/validate`. `X-Client-IP` et `AUTH_TRUSTED_PROXIES` restent utilisés pour le rate limit et les appareils (#109).

## [0.5.0] - 2026-10-15

**Changement incompatible** : `server.host` vaut `127.0.0.1` par défaut. Un conteneur doit poser `0.0.0.0` (`<env_prefix>__SERVER__HOST=0.0.0.0`, par exemple `CH__SERVER__HOST=0.0.0.0`, ou `server.host`), sinon le service n'est plus joignable. `/validate` devient strict : un rôle ne donne plus accès à tous les portails. Le portail `home` d'un dépôt mince doit déclarer `open = true` pour rester ouvert à tout utilisateur ayant un rôle portail configuré (#108).

### Ajouté

- Clé `server.host` (défaut `127.0.0.1`). L'écoute était en dur sur `0.0.0.0` (#108).
- Attribut `open` (défaut `false`) d'une entrée `[[portals]]` : un portail `open` admet tout utilisateur qui a au moins un rôle portail configuré (les rôles sub et les rôles d'un portail retiré de la configuration ne comptent pas). `GET /portals` renvoie `[{ "name", "audience", "open" }]` (#108).
- Erreur au démarrage `ConfigError::OpenAdminPortal` : le portail `admin` ne peut pas être `open` (#108).
- Erreur au démarrage `ConfigError::WeakAdminPassword` : `ADMIN_PASSWORD` doit suivre la politique des mots de passe utilisateurs. Sa valeur n'apparaît jamais dans l'erreur (#108).
- 409 `last_admin` : un retrait d'accès qui ne laisserait aucun admin `active` est refusé. Les retraits passent sous un mutex en mémoire, ce qui suppose une seule instance d'Auth par projet (#108).
- 409 `self_modification` : un admin ne peut pas se désactiver, se mettre en attente ni se supprimer (#108).

### Modifié

- `/validate` vérifie le rôle pour le portail demandé. Ordre des réponses : 401 jeton invalide, 400 `X-Portal` absent ou fait d'espaces, 403 portail inconnu, 403 aucun rôle, 403 rôle non autorisé sur ce portail. Seul le rôle portail `<name>` ouvre `portail_<name>`. Un portail `open` s'ouvre avec n'importe quel rôle portail configuré. Les rôles sub et orphelins n'ouvrent aucun portail, même `open`. `admin` n'ouvre que `portail_admin` et les portails `open`. Un refus d'autorisation n'est jamais un 401 (#108).
- Le claim `aud` contient aussi l'audience de chaque portail `open` dès que l'utilisateur a au moins un rôle portail configuré (#108).
- Les refresh tokens d'un compte désactivé ou mis en attente sont révoqués après l'écriture du statut, et seulement si les gardes l'ont acceptée (#108).

## [0.4.0] - 2026-10-15

**Changement incompatible** : la configuration du mail et l'API publique de `RunError` changent (#110).

### Ajouté

- Section `[mail]` (`MailConfig` de Missive v2), facultative. Le mot de passe SMTP passe par `<PREFIX>__MAIL__PASSWORD` (#110).
- `ConfigError::IncompleteMailSetup` : `[mail]` sans `[password_reset]`, ou l'inverse (#110).
- `ConfigError::SecretInFile` : `mail.password` présent dans le fichier de configuration (#110).

### Modifié

- `RunError::Missive` devient `RunError::Mail(MailError)`, et `MailError` est ré-exporté à la racine de la crate (#110).
- `password_reset.email_subject` devient `password_reset.product_name`. Le sujet vaut `Réinitialisation de votre mot de passe <product_name>` (#110).
- `[mail]` et `[password_reset]` deviennent facultatives et indissociables. Sans elles, `POST /password/forgot` répond 202 sans créer de jeton, et un WARN est journalisé au démarrage (#110).
- Le mail part par la crate `missive` v2.0.1, dans le processus d'Auth. Elle est vendorisée dans `vendor/` (décision #101) (#110).
- Note pour CustHome (S4) : un `config.toml` qui contient `[password_reset]` sans `[mail]` est désormais refusé au démarrage (#110).

### Supprimé

- Section `[missive]` (ignorée si elle reste), `MISSIVE_API_SECRET`, surcharge `MISSIVE_URL`, `ConfigError::WeakMissiveApiSecret` et client HTTP vers Missive (#110).
- Dépendance `reqwest` en production. Elle reste en dépendance de dev pour les tests (#110).

## [0.3.0] - 2026-10-15

**Changement incompatible** : la signature de `run` change, le `config.toml` d'un dépôt mince doit être migré (section `[[portals]]`, nouvelles clés `project.name`, `token.cookie_prefix` et `token.audience`, anciennes clés de cookies et d'audiences supprimées), et les surcharges `JWT_AUDIENCE_*` n'ont plus d'effet (#107).

### Ajouté

- Section `[[portals]]` (`name`, `audience`) : le catalogue des portails vient de la configuration. L'en-tête `X-Portal` attendu est `portail_<name>` (#107).
- Clés `project.name` (nom renvoyé par `/ping` et `/health`), `token.cookie_prefix` (cookies `{cookie_prefix}_token`, `{cookie_prefix}_refresh`, `{cookie_prefix}_device`) et `token.audience` (audience propre à Auth, toujours présente dans `aud`) (#107).
- `GET /portals`, réservé aux administrateurs (403 sinon) : liste `[{ "name", "audience" }]` (#107).
- Champ `auth_version` (version de la crate) dans `/ping` et `/health`, et champ `service` dans `/health` (#107).
- Erreurs au démarrage (`RunError::Config`) : aucun portail `admin`, nom de portail en double ou hors `[a-z0-9_-]+`, audience en double ou entourée d'espaces (portails et `token.audience` compris, le portail fautif est nommé), `token.cookie_prefix` hors `[a-z0-9]+`, rôle `admin` dans `registration.default_roles` (S2-06). Nouvelle variante `RunError::PortalRoleNameTaken` si le nom d'un portail est déjà pris en base par un autre rôle (#107).

### Modifié

- `run(config_path)` devient `run(config_path, version)`. Le dépôt mince passe `env!("CARGO_PKG_VERSION")` (#107).
- `/ping` et `/health` renvoient `service` = `project.name` et `version` = la version passée à `run` (#107).
- `Portal` devient un nom libre (`Portal(String)`) : le schéma Mongo ne change pas (#107).
- `POST /roles` répond 400 pour un portail absent de la configuration (#107).
- Chaque portail, `admin` et `home` compris, porte sa propre audience. Les valeurs existantes (`ch-api-drive`, `ch-api-budgy`, `ml-api-maloe`) ne changent pas (#107).
- Au démarrage, les rôles d'un portail absent de la configuration ne sont plus supprimés : ils sont conservés et signalés par un `WARN` (#107).

### Supprimé

- Clés `token.cookie_name`, `token.refresh_cookie_name`, `token.device_cookie_name`, `token.audience_drive`, `token.audience_budgy` et `token.audience_maloe` (#107).
- Surcharges d'environnement `JWT_AUDIENCE_DRIVE`, `JWT_AUDIENCE_BUDGY` et `JWT_AUDIENCE_MALOE` (#107).

## [0.2.0] - 2026-10-15

### Supprimé

- Relay MQTT : section `[relay]`, variable `RELAY_JWT_PRIVATE_KEY`, dépendance `rumqttc` et variante `RunError::Relay`. La suppression d'un compte ne publie plus l'événement `auth/user/deleted`. Une section `[relay]` restée dans un `config.toml` est ignorée (#112).

### Modifié

- `INTERNAL_API_SECRET` devient facultatif. Sans lui, `POST /internal/users/resolve` n'est pas monté et répond 404. S'il est présent, il doit faire au moins 32 octets (#112).
- Les modules de la crate deviennent privés. L'API publique se limite à `run`, `RunError`, `ConfigError`, `DatabaseError` et `AdminSeedError`, tous `#[non_exhaustive]`. Les tests d'intégration passent par la feature `testing` (#112).
- `run` s'arrête proprement sur SIGINT et SIGTERM, puis renvoie `Ok(())` (#112).
- Note sur 0.1.0 : la phrase sur `relay.client_id` et `relay.identity` obligatoires ne s'applique plus, le relay étant retiré (#112).

## [0.1.0] - 2026-10-13

### Ajouté

- Crate lib `auth`, extraite de CH-Api-Authenticator v1.0.1 avec le hotfix #98 : `auth::run(config_path)` et `RunError`. Les endpoints et le schéma Mongo ne changent pas (#104).
- Exemple `examples/minimal.rs` : le `main` d'un dépôt mince.
- Pipeline `service.yml` en `deployMode: none`.

### Modifié

- Configuration sans défaut propre à un projet. Ces clés deviennent obligatoires : `project.env_prefix`, `token.refresh_cookie_name`, `token.device_cookie_name`, `token.issuer`, `token.audience_drive`, `token.audience_budgy`, `token.audience_maloe`, `missive.url`, `password_reset.url` et `password_reset.email_subject`. `relay.client_id` et `relay.identity` sont obligatoires si `relay.enabled` : leur absence est une erreur de configuration (`RunError::Config`), levée avant toute connexion. `MONGO_URI` doit nommer la base.
- Le fichier de configuration est lu au chemin exact (`Toml::file_exact`). S'il manque, `run` échoue avec `fichier de configuration introuvable : <chemin>`.
- `Cargo.lock` régénéré : les versions de dépendances résolues diffèrent de celles de CH-Api-Authenticator.
- Le préfixe des surcharges d'environnement (`CH__`) vient de `project.env_prefix`.
- `/ping` et `/health` renvoient le nom et la version de la crate.
