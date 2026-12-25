# Changelog

Toutes les modifications notables de ce projet sont documentées dans ce fichier.

Le format est basé sur [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/),
et ce projet adhère au [Semantic Versioning](https://semver.org/lang/fr/).

## [0.13.0] - 2026-12-25

### Sécurité

- Les routes d'administration relisent le compte de l'appelant en base à chaque requête. Compte supprimé, désactivé ou en attente : 401. Rôle `admin` retiré : 403. Avant, l'appelant gardait ses droits jusqu'à l'expiration de son access token. Le jeton doit toujours porter le rôle `admin` (#519).
- `GET /validate` répond 401 si le compte du jeton est supprimé, désactivé ou en attente. Ce contrôle passe après tous les autres. Pour un compte actif, la réponse ne change pas : `role` contient toujours les rôles du jeton (#519).
- `GET /me`, `PUT /me`, `DELETE /me/devices/{device_id}` et `PUT /password` répondent 401 dès que le compte est désactivé ou en attente. Avant, il gardait l'accès à son profil jusqu'à l'expiration de son access token. `POST /me/export` et `POST /me/delete` gardent leurs refus 403 (#519).
- `POST /password/forgot` est limité à 20 demandes par 24 h et par IP (IPv6 regroupée par /64), quel que soit l'email, en plus de la limite par IP et email. Dépassement : 429 avec `Retry-After`, avant la recherche du compte. Réglage : `AUTH_RATE_LIMIT_FORGOT_IP_MAX`, `AUTH_RATE_LIMIT_FORGOT_IP_WINDOW_SECS`. La recharge est continue, donc jusqu'au double le premier jour ; le compteur repart de zéro au redémarrage (#520).

### Modifié

- `GET /validate` et toutes les routes d'administration dépendent maintenant de MongoDB. Base injoignable : 500, que la Gateway rend en 503, sans déconnecter les utilisateurs (#519).
- Le jeton envoyé aux applications pendant une suppression de compte porte le claim `erasure: true`. `/validate` l'accepte même si le compte est désactivé ou en attente, pour qu'un administrateur puisse toujours supprimer un tel compte ; `/me` et l'administration le refusent en 401. Les autres jetons ne changent pas (#519).

### Déploiement

- Vérifier que l'IP réelle des clients arrive jusqu'à Auth (`AUTH_TRUSTED_PROXIES` et `X-Client-IP`). Sinon, tous les utilisateurs du projet partagent les 20 demandes de réinitialisation par 24 h (#520).

### Interne

- L'API publique de la crate ne change pas. Dans `auth::testing`, réservé aux tests, `RateLimitConfig` gagne le champ `forgot_ip` (#520).

## [0.12.0] - 2026-12-25

### Ajouté

- Section facultative `[email_verification]` (`url`, `product_name`, `ttl_minutes` à 1440 par défaut, `subject` et `body` facultatifs), avec les mêmes validations que `[password_reset]`. Sans `[mail]`, le démarrage est refusé (`ConfigError::EmailVerificationWithoutMail`). Sans cette section, l'activation reste manuelle et les nouvelles routes répondent 404 (#515).
- Avec cette section, `POST /register` envoie un lien d'activation à usage unique. Le compte reste `pending_validation` jusqu'à l'ouverture du lien (#515).
- `POST /verify-email` (et `/v1/verify-email`) : active le compte et répond 200. Token inconnu, expiré, déjà utilisé, ou compte qui n'attend plus de vérification : 400 `bad_request`, comme un token de réinitialisation invalide (#515).
- `POST /verify-email/resend` (et `/v1/verify-email/resend`) : 202 neutre dans tous les cas pour un email bien formé. Le nouveau lien remplace le précédent. Quota séparé, aux valeurs de `AUTH_RATE_LIMIT_FORGOT_*` (#515).
- Erreur 403 `email_not_verified`, à la place de `account_pending`, pour un compte qui attend la vérification de son email (#515).
- `users.email_verification` : champ facultatif (`sent_to`, `token_hash`, `expires_at`). Les documents existants restent lisibles sans migration et gardent l'activation manuelle. Index creux sur `email_verification.token_hash`, créé seulement avec la section (#515).

### Modifié

- `POST /register` renvoie aussi `email_verification_required` (`true` ou `false`), avec ou sans la section (#515).

### Sécurité

- Avec `[email_verification]`, `POST /register` et `POST /verify-email/resend` partagent deux quotas : 10 par 24 h et par IP (IPv6 regroupée par /64), 100 par 24 h au global. Dépassement : 429 avec `Retry-After`, aucun compte créé, aucun mail envoyé. Réglage : `AUTH_RATE_LIMIT_EMAIL_IP_MAX`, `AUTH_RATE_LIMIT_EMAIL_IP_WINDOW_SECS`, `AUTH_RATE_LIMIT_EMAIL_GLOBAL_MAX`, `AUTH_RATE_LIMIT_EMAIL_GLOBAL_WINDOW_SECS`. La recharge est continue, donc jusqu'au double le premier jour ; les compteurs repartent de zéro au redémarrage (#515).
- Toute modification du statut par un administrateur annule la vérification en attente : un lien reçu avant ne réactive jamais un compte mis en attente ou désactivé (#515).
- Un lien ne vaut que pour l'adresse à laquelle il a été envoyé : si l'email du compte change, il faut en demander un nouveau (#515).
- L'ajout du rôle `admin` au démarrage à un compte existant (`ADMIN_EMAIL`) annule aussi la vérification en attente : ce compte s'active par un administrateur, jamais par un lien (#515).

### Interne

- L'API publique de la crate reste compatible : `ConfigError`, déjà `#[non_exhaustive]`, gagne une variante. Dans `auth::testing`, réservé aux tests, `Config` gagne le champ `email_verification` (#515).

## [0.11.1] - 2026-12-24

### Corrigé

- La suppression d'un compte (`POST /me/delete` et `DELETE /users/{id}`) efface ses documents dans `refresh_tokens`, `password_reset_tokens` et `oauth_grants`, avec ou sans `[oauth]`, au lieu de seulement révoquer les sessions. L'effacement a lieu après la confirmation des applications et avant la suppression du compte : s'il échoue, la réponse est 500 et le compte est conservé. `revoked_families`, sans identifiant d'utilisateur, est conservée (#470).
- Une connexion, un rafraîchissement, un échange de code, une demande d'autorisation native ou un lien de réinitialisation en cours pendant la suppression ne laisse plus de document ni de refresh token utilisable : le compte est revérifié après l'écriture. Un access token émis juste avant la suppression reste valable jusqu'à son expiration. Réponse 401 sur le web, `invalid_grant` au point de jeton, `invalid_request` sur `GET /v1/oauth/authorize`, 202 inchangé sans envoi de mail sur `POST /password/forgot` (#470).

## [0.11.0] - 2026-12-23

### Ajouté

- Section facultative `[terms]` avec la clé `version` (surcharge `<env_prefix>__TERMS__VERSION`) : version des CGU exigée à l'inscription, à la connexion et au rafraîchissement. Valeur refusée au démarrage (`InvalidValue`) si elle est vide, entourée d'espaces, longue de plus de 64 caractères ou si elle contient un caractère de contrôle. Sans cette section, les réponses de l'API ne changent pas : l'inscription exige `v1` et rien n'est contrôlé à la connexion (#438).
- `POST /login` accepte le champ facultatif `accepted_terms_version`. Avec `[terms]`, mot de passe correct et compte actif, des CGU périmées ou jamais acceptées donnent 403 `terms_update_required` sans cookie ; la version exigée enregistre l'acceptation puis ouvre la session ; une autre version donne 422 `terms_version_mismatch`. Un appareil refusé (`device_not_allowed`) n'enregistre aucune acceptation (#438).
- `users.terms_acceptances` : historique des acceptations (`version`, `accepted_at`), alimenté à l'inscription et à la réacceptation. Les documents existants restent lisibles sans migration. Avec `[terms]`, le démarrage y reprend l'acceptation déjà enregistrée de chaque compte, une seule fois (`RunError::TermsAcceptances` en cas d'échec) ; une réacceptation la reprend aussi si l'historique manque encore (#438).
- `POST /me/export` (et `/v1/me/export`) : l'utilisateur télécharge son profil, ses acceptations des CGU, ses appareils et ses connexions, après confirmation du mot de passe. Aucun hash, empreinte d'appareil ni jeton (#439).
- `POST /me/delete` (et `/v1/me/delete`) : l'utilisateur supprime son compte après confirmation du mot de passe. Les applications sont effacées d'abord ; si l'une ne confirme pas, 502 `erasure_incomplete` et le compte est conservé : il faut recommencer, car certaines applications ont peut-être déjà effacé leurs données. La suppression va à son terme même si le client ou la Gateway coupe la connexion. La réponse liste `erased_services` et `uncovered_services` (#439).
- Index `(user_id, created_at décroissant)` sur `login_events`, créé au démarrage (#439).
- Erreurs 403 `invalid_password` et 502 `erasure_incomplete`, et quota propre à ces deux routes, par utilisateur, aux valeurs de `AUTH_RATE_LIMIT_LOGIN_*` (#439).
- Clés facultatives `account.gateway_url` et `portals.personal_data_path`, validées au démarrage (`InvalidValue`, `InvalidPersonalDataPath`, `MissingGatewayUrl`, `AdminPersonalDataPath`) (#439).

### Modifié

- Avec `[terms]`, un rafraîchissement avec des CGU périmées révoque la famille : 401 sur `POST /refresh`, `invalid_grant` sur `POST /v1/oauth/token` (échange de code compris). L'utilisateur se reconnecte et accepte (#438).
- Avec `[terms]`, `GET /v1/oauth/authorize` renvoie vers `login_url` un compte actif dont les CGU sont périmées, comme sans session (#438).
- `DELETE /users/{id}` suit le même effacement que `POST /me/delete` : 204 inchangé, 502 `erasure_incomplete` si une application ne confirme pas (#439).
- La suppression d'un compte efface aussi son historique de connexions (`login_events`), jusque-là conservé (#439).
- `reqwest` devient une dépendance normale, avec les mêmes options (#439).

### Déploiement

- Déployer le portail qui affiche et envoie la nouvelle version avant d'activer `[terms]` sur l'API. Dans l'autre ordre, plus personne ne se connecte. Retour arrière : retirer `[terms]` rétablit les connexions, mais l'inscription exige alors de nouveau `v1` ; remettre aussi le portail sur `v1`, sinon les inscriptions sont refusées (#438).
- Ne déclarer `personal_data_path` qu'une fois `DELETE /me` déployé dans l'application : une route absente répond 404, donc 502 `erasure_incomplete` et un compte impossible à supprimer. Porter le délai de la Gateway sur `/api/auth` et `/api/admin` à 15 s (#439).

## [0.10.2] - 2026-12-15

### Sécurité

- Une rotation de refresh token en cours au moment d'une révocation n'émet plus de jeton vivant. La révocation d'une famille (réutilisation détectée, déconnexion, compte non actif) écrit d'abord un marqueur dans la nouvelle collection `revoked_families` (index unique sur `family_id`, TTL de 180 jours sur `revoked_at`, créés au démarrage) ; la révocation globale des sessions date d'abord le champ `sessions_revoked_at` de l'utilisateur. Après l'insertion du nouveau jeton, `POST /refresh` et `POST /v1/oauth/token` (`refresh_token` et `authorization_code`) relisent ces marqueurs : famille marquée, ou jeton consommé (ou autorisation) émis au plus tard à la révocation globale, et la famille est révoquée à nouveau, la réponse est 401 (web, sans cookie) ou `invalid_grant` (natif), et l'appareil créé par l'échange est retiré. Une lecture de marqueur en échec rend 500 (#335).
- Conséquence d'usage : deux rafraîchissements simultanés du même jeton peuvent désormais être refusés tous les deux ; l'utilisateur se reconnecte (#335).
- Un échec de révocation d'une famille est journalisé en erreur partout, au lieu d'être ignoré (#335).

## [0.10.1] - 2026-12-15

### Modifié

- README : procédure de déclaration d'un client natif (choix de l'URI de retour, de préférence un lien `https` vérifié App Links / Universal Links, déclaration `[oauth]` dans le dépôt mince, Gateway sans règle CORS, contrôle au redémarrage, client `@canop/auth-portals/mobile`), limite connue du parcours réel non encore éprouvé, et décisions datées #300, #301 et #306. Documentation seulement, code inchangé (#306).

## [0.10.0] - 2026-12-14

### Ajouté

- Section facultative `[oauth]` (`login_url`, `authorize_path`, `[[oauth.clients]]` avec `client_id`, `name`, `redirect_uris`), validée au démarrage : URI de redirection `https://` ou schéma privé en nom de domaine inversé, boucles locales et caractères `*`, `?`, `#`, `%`, `\`, `@`, `;`, `,`, `'`, `"` refusés, champ `secret` refusé, `client_id` unique. Sans cette section, rien ne change (#300).
- `GET /v1/oauth/authorize` : connexion native par le navigateur avec PKCE S256 et `state`, session web exigée (cookies d'accès et de rafraîchissement, lus sans rotation), page de confirmation HTML sans script ni style, protégée par `X-Frame-Options: DENY` et une CSP `form-action` limitée à la cible de la `redirect_uri` (#300).
- `POST /v1/oauth/authorize` : confirmation `allow` ou `deny` en formulaire, contrôle d'`Origin`, quota par IP, code d'autorisation à usage unique valable 60 s (#300).
- Collection `oauth_grants` (empreintes seulement, index TTL et index uniques créés au démarrage quand `[oauth]` est présente) et variables `AUTH_RATE_LIMIT_TOKEN_MAX` / `AUTH_RATE_LIMIT_TOKEN_WINDOW_SECS` (défaut 30 / 60 s) (#300).
- Les routes OAuth ne sont montées que sous `/v1` et répondent 404 sans section `[oauth]` (#300).
- `POST /v1/oauth/token` : corps JSON, `grant_type=authorization_code` (code consommé avant tout contrôle, PKCE S256 en temps constant, appareil reconnu par `device_secret` ou créé au nom du client, refus `device_not_allowed` sur un compte restreint, famille révoquée si le code est rejoué) et `grant_type=refresh_token` (client et secret d'appareil vérifiés avant consommation, rotation). Jetons et secret d'appareil dans le corps seulement, aucun cookie, `Cache-Control: no-store` et `Pragma: no-cache`, erreurs RFC 6749 §5.2 à corps constant (#301).
- `POST /v1/oauth/revoke` : révoque la famille d'un jeton natif du client, répond toujours 200 sauf `client_id` inconnu (400) ou quota dépassé (429, quota de `/oauth/token`) (#301).
- Corps limité à 8 Kio sur `POST /v1/oauth/token`, `/v1/oauth/revoke` et `/v1/oauth/authorize` ; au-delà, 400 `invalid_request` (#301).
- Clés `oauth.refresh_idle_days` (défaut 30, de 1 à 90) et `oauth.family_max_days` (défaut 90, de 1 à 180, au moins égale à l'inactivité) : un jeton natif expire à `min(maintenant + inactivité, échéance de la famille)`, l'échéance de la famille n'est jamais prolongée (#301).
- `DELETE /v1/me/devices/{device_id}` (et `/me/devices/{device_id}`) : l'utilisateur retire un de ses appareils et révoque ses sessions natives ; 404 pour un appareil qui n'est pas le sien, 400 pour le dernier appareil d'un compte restreint (#301).
- Quota `/oauth/token` et `/oauth/revoke` distinct, par IP résolue et `client_id` déclaré (les `client_id` inconnus d'une IP partagent un seau), réglé par `AUTH_RATE_LIMIT_TOKEN_*` (#301).

### Modifié

- `refresh_tokens` : champs facultatifs `client_id`, `device_id` et `family_expires_at`, absents des jetons web (jamais écrits à `null`) ; les documents existants restent lisibles sans migration (#301).
- `POST /refresh` refuse (401, jeton non consommé) un jeton de famille native ; `POST /logout` ne révoque plus qu'une famille web (#301).
- La réinitialisation du mot de passe par l'administrateur (`PUT /users/{id}/password`) et la suppression d'un compte révoquent désormais toutes les sessions. Toute révocation globale (mot de passe changé ou réinitialisé, statut modifié, compte supprimé) supprime aussi les autorisations natives non consommées (#301).
- La suppression d'un appareil par l'administrateur révoque les sessions natives liées à cet appareil. Sur un compte restreint, le retrait est atomique : deux suppressions simultanées ne peuvent plus laisser le compte sans appareil, la seconde reçoit 400 (#301).
- `POST /refresh` : une panne de base à la lecture du jeton rend 500 au lieu de poursuivre la rotation sans contrôle de transport ni d'appareil (#301).
- Un appareil créé par un échange de code est retiré si l'échange échoue ensuite (#301).
- `POST /v1/oauth/authorize` relit le compte : un compte non actif reçoit `access_denied` et la demande est consommée (#301).
- Section `[oauth]` : clé inconnue refusée au démarrage ; `login_url` avec le port par défaut explicite (`:443` en https, `:80` en http) refusé, car son origine ne correspondrait jamais à l'en-tête `Origin` (#301).

### Interne

- Refactor interne : l'ouverture de session, la rotation du refresh token et la révocation de famille forment un cœur indépendant du transport (`handlers/session.rs`), qui reçoit le secret d'appareil déjà extrait et rend les jetons émis. Le transport par cookies de `/login`, `/refresh` et `/logout` est isolé dans `handlers/cookie_session.rs`. Aucune route, réponse, donnée ni configuration modifiée (#298).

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
