# suite-stack

One Helm release that deploys everything a beta tester needs to try the encryption feature inside the products: the encryption service, Docs, Drive and Grist built from the branches under test, LaSuite Accounts as the identity provider they all sign in with, and the services they share (one PostgreSQL, one Redis, one MinIO, one Keycloak behind Accounts, one mail catcher).

It exists because the products' own pipelines only ship images of `main`, and the feature cannot be merged there behind a flag. So the developer builds the product images from the integration branches, pushes them to a registry of their own, and this chart deploys them next to the service, on infrastructure it creates itself. Nothing in it is a production pattern: passwords are plaintext values, the shared services are the products' own development chart, and a `helm uninstall` throws the lot away.

## What is in the release

| Piece         | Chart                                                                                 | Notes                                                                           |
| ------------- | ------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------- |
| `encryption`  | `../encryption`, packaged from this checkout                                          | Its migration hook is off; the bootstrap Job migrates instead (see below).      |
| `docs`        | [suitenumerique/docs](https://github.com/suitenumerique/docs), `src/helm`             | Pinned in `Chart.yaml`; pick the version that matches the branch's era.         |
| `drive`       | [suitenumerique/drive](https://github.com/suitenumerique/drive), `src/helm`           | Same.                                                                           |
| `accounts`    | [suitenumerique/accounts](https://github.com/suitenumerique/accounts), `src/helm`     | The products' OIDC provider, signing the testers in at Keycloak (see below).    |
| `shared`      | [suitenumerique/helm-dev-backend](https://github.com/suitenumerique/helm-dev-backend) | PostgreSQL, Redis, MinIO, Keycloak (realm imported at first boot).              |
| bootstrap Job | `templates/bootstrap.yaml`                                                            | Databases, roles, buckets, OIDC clients, tester accounts, encryption migration. |
| applications  | `templates/accounts-applications.yaml`                                                | The products' OAuth2 applications in Accounts, once Accounts has migrated.      |
| Mailpit       | `templates/mailpit.yaml`                                                              | SMTP for every product, a web mailbox for the testers.                          |
| OnlyOffice    | `templates/onlyoffice.yaml`                                                           | The document server Drive edits office files with (WOPI), collaborative.        |
| Sandbox       | `templates/drive-onlyoffice-sandbox.yaml`                                             | Drive's editor of encrypted office files, on a host of its own.                 |
| Grist         | `templates/grist.yaml`                                                                | One container on the shared services, no state of its own (see below).          |

Every product reaches the shared services by fixed names (`postgres`, `redis`, `minio`, `mailpit`, `onlyoffice`, and the public hostnames of Accounts and Keycloak), whatever the release is called, so the values of one product can be copied for the next.

## Grist

Grist has no Helm chart to depend on, and is a single container, so `templates/grist.yaml` deploys it directly, configured by `grist.envVars` (passed as they are, as the products' `envVars`). It reuses every shared service instead of bringing its own, and keeps nothing in its pod (`/persist` and `/tmp` are scratch volumes, the root file system is read-only, it runs as its image's user without any privilege):

- its home database (users, sites, documents' metadata) is the `grist` database of the shared PostgreSQL;
- its documents are objects of the `grist-docs` bucket of the shared MinIO, reached from inside the cluster; Grist keeps a document's snapshots as versions of its object, hence the bucket versioning (checked);
- its sessions and the assignment of documents to its worker are in the shared Redis, on a database index of its own (checked like the products');
- it signs in at Accounts like the products (application `grist`, back to `/oauth2/callback`, out through `/signed-out`). Accounts always answers userinfo with a signed JWT, which Grist's OIDC client parses only when told to expect one: `GRIST_OIDC_IDP_EXTRA_CLIENT_METADATA` sets `userinfo_signed_response_alg` to `RS256` (checked; without Accounts, Keycloak answers JSON and the variable is dropped).

Anyone with the URL can register on the stack, and outside encrypted documents a Grist formula is Python run on the server: `GRIST_SANDBOX_FLAVOR` is `pyodide` (the data engine in WebAssembly under Deno, no privilege needed), and the checks refuse `unsandboxed`, `GRIST_TEST_LOGIN` and the mock vault. In encrypted documents, the engine runs in the testers' browsers anyway. `GRIST_IN_SERVICE` skips the `/boot` page a fresh installation shows, so the stack has no install admin.

Grist needs its identity provider when it starts: it reads the provider's discovery document then, and exits when it cannot, as it does when its database is missing. This is Grist's own limit, not the stack's ([gristlabs/grist-core#1912](https://github.com/gristlabs/grist-core/issues/1912): Docs and Drive name the provider's endpoints in their settings and only reach it at a sign-in). Once started, Grist does not need the provider for testers already signed in (their session is in Redis, no token is refreshed): only signing in and out do. The init container does not lift that dependency; it spares the installation a crash loop while Accounts migrates and the bootstrap creates the database (the restarts would back off up to five minutes), by waiting for both with the image's own Node and PostgreSQL driver and the same settings. Accounts' `profile` scope carries the full name as `name` and no `family_name`, so `GRIST_OIDC_SP_PROFILE_NAME_ATTR` is `name` (Grist would otherwise keep the first name alone).

This was run in a local k3d cluster (ingress-nginx, cert-manager with a CA of its own as `letsencrypt`, the shared chart's Keycloak, PostgreSQL, Redis and MinIO, Accounts, Mailpit and Grist; Docs, Drive, OnlyOffice and the encryption service off), rendered through `deploy/helmfile/preview` with `GRIST_IMAGE=gristlabs/grist-oss:1.7.21`: testers signed in to Grist through Accounts and Keycloak (terms accepted on the way), with their email and full name, made a document whose formula Pyodide computed, found it again after restarts of the pod (its scratch volumes emptied), and signed out through Accounts back to `/signed-out`; on an upgrade, and with Accounts stopped, Grist waited for it without a restart.

**Its image.** Grist's encrypted documents are on a branch of a fork, which no CI of the suite builds. The chart defaults to the upstream `gristlabs/grist-oss:latest`, which runs without encryption (it ignores the `GRIST_ENCRYPTION_*` variables); the branch's image is pushed by hand (see "Images") and named in `grist.image`, or for the helmfile with a `grist:<repository>:<tag>` label of the pull request (see "One environment per pull request") or the variable `GRIST_IMAGE` (`repository:tag`).

## Accounts in front of Keycloak

The testers' accounts live in Keycloak, and Keycloak has one client: Accounts. Accounts signs the testers in there through its "ProConnect" backend (Python Social Auth, the slot ProConnect fills in production), keeps one account per person (matched by email), and is itself the OIDC provider (django-oauth-toolkit, issuer `https://<accounts host>/api/v1.0/o`) that Docs, Drive and the encryption service sign in with. A tester types the Keycloak password once; every product after the first signs them in from the Accounts session without asking.

**One `sub` everywhere.** The encryption service keys every user by the provider's `sub`, so a user seen under two subjects would be two users with two sets of keys. The `sub` every product receives is the one Accounts mints for the account (a UUID of its own, never Keycloak's user id, which Accounts keeps to itself), the same for every application: Accounts has no pairwise subjects, its discovery document announces `public` only. The coherence checks make every product name Accounts' issuer, so no product can sign in at Keycloak directly and get Keycloak's `sub` instead. This was checked end to end with the published images (Keycloak 20.0.1 set up by this chart's bootstrap script, `lasuite/accounts-backend:main` with this chart's Accounts settings and applications Job, only the upstream URL pointed at that local Keycloak): the same tester signed in to `docs`, `drive` and `encryption` got the same `sub` in all three ID tokens, a different one from their Keycloak id.

**What Keycloak needs for Accounts.** The ProConnect backend reads the userinfo answer as a signed JWT (the client's `user.info.response.signature.alg` is `RS256`), and asks at every sign-in for ProConnect's scopes `given_name`, `usual_name` and `siret`, which Keycloak refuses unless the client has them. The realm has none of the three, so the bootstrap creates them (`bootstrap.keycloak.clientScopes`: the first two carry the first and last names, `siret` one fixed organization number for every tester, as in Accounts' own development realm, `docker/auth/realm.json`) and attaches them to the client. That realm is the reference for this client: signed userinfo, post-logout redirect URIs, standard flow only, and these three optional scopes. Its `email` scope also maps `sub` to the email, which the shared realm does not: Accounts mints its own `sub` and matches an upstream account by email, so the realm's user id is never seen downstream. A scope already in the realm is not updated, so an environment created before the SIRET was added keeps an empty `siret` until that scope is deleted in the console.

**The applications.** Accounts has no command to declare an OAuth2 application, so `templates/accounts-applications.yaml` is a Job that writes `bootstrap.accounts.applications` through Accounts' own models, with its image and its settings, once `migrate --check` says Accounts has migrated. Each is confidential, RS256-signed, consent skipped, created or updated by client id at every run. Accounts compares redirect URIs exactly: Docs and Drive come back to `/api/v1.0/callback/` and leave through `/api/v1.0/logout-callback/`, the encryption interface comes back to `/auth/callback`. The Job is a `post-install`, `post-upgrade` hook, after the bootstrap: Accounts' migration Job is an ordinary object, which on an upgrade only starts once the `pre-upgrade` hooks are done, so a wait for it in the bootstrap would never end.

**What changes for the products.** Their `OIDC_OP_*_ENDPOINT` are Accounts' (`authorize/`, `token/`, `userinfo/`, `logout/`, `.well-known/jwks.json` under the issuer), with PKCE, the scopes `openid email profile`, and the names read from `given_name` and `name`. Accounts ignores the `claims` parameter and filters claims by scope, so the encryption service asks for `openid email profile` too (its names then ride in the ID token). Accounts' frontend embeds the encryption SDK like the products: its origin is in `allowedFrameAncestors`, and its backend gets the three `ENCRYPTION_*` variables, served by its `GET /api/v1.0/config/`.

**The recovery team.** The encryption service proposes one recovery team to everyone (`encryption.config.recoveryCouncils`, `domains: ['*']`): three testers, `recovery.member.1@example.org` to `recovery.member.3@example.org` (password: the username), any two of whom give a vault back, so a recovery takes the in-person share and one remote share. `recovery.member.4` and `recovery.member.5` are ready to be added, to test a change of members. A team names its members by the service's user id, which a first sign-in would draw at random, as Accounts draws its `sub`. These testers therefore carry an `id` in `bootstrap.keycloak.users`, written before anyone signs in: the accounts-applications Job creates them in Accounts with that `sub` (their Keycloak sign-in is then attached to them by email), and the bootstrap Job creates them in the encryption service with that user id and that `sub` under Accounts' issuer. The coherence checks refuse a member who is not such a tester, or a team without Accounts. The team is in force once each of the three has signed in, created a vault and signed its first version, as a real team would.

**Without Accounts.** `accounts.enabled: false` puts the products back on Keycloak directly, and every block that names the provider changes with it; `ci/without-accounts-values.yaml` is that override, rendered by the chart test. Switching an environment that already holds data from one provider to the other changes every user's `sub` and issuer: Docs and Drive find their users again by email, the encryption service does not (by design), so treat it as a reset.

## The bootstrap Job

The shared chart creates one database, one bucket and one realm with one user. Everything else the products need is created by a Job that runs once the services are up (a `post-install` hook) and, on an upgrade, before the products roll out (`pre-upgrade`). Every step is idempotent, and the Job runs on every upgrade: adding a tester or a client is editing the values and running `helm upgrade`.

1. `postgres`: creates every database of `bootstrap.postgres.databases`, then the encryption service's two roles with the scripts of `deploy/postgres/` (copied into `files/`, a test keeps them identical).
2. `minio`: creates every bucket of `bootstrap.minio.buckets`.
3. `keycloak`: creates the client scopes of `bootstrap.keycloak.clientScopes` if missing, creates or updates the OIDC clients of `bootstrap.keycloak.clients` (all confidential: with Accounts deployed, Accounts' alone; without it, the products', the encryption interface's included, whose server signs users in with the secret) with their attributes and optional scopes, and the accounts of `bootstrap.keycloak.users` (email marked verified, password reset each run). It also writes `bootstrap.keycloak.notice` on the realm: the header of every sign-in page, and the terms every new account accepts before its first sign-in. Registration is open to anyone with the URL, and the admin console and the mailbox are public, so the notice is what tells a tester that nothing here is private.
4. `migrate`: `prisma migrate deploy` with the encryption image of the release and the migrator role, exactly what the service's own migration hook runs. That hook is a `pre-install` one, which Helm runs before the shared PostgreSQL exists, so the stack turns it off (`encryption.database.migration.enabled: false`) and runs the migration here, after the database and the role exist.
5. `encryption-users`: once migrated, the testers with an `id` (the recovery team, see above), as rows of the encryption service's database, left alone when already there.

The Docs, Drive and Accounts migration Jobs are not hooks: they start with the release and wait for their database in a loop, so they settle on their own once step 1 is done. The accounts-applications Job runs after them (see "Accounts in front of Keycloak").

## Under Argo CD

The bootstrap Job is a Helm hook (`post-install`, `pre-upgrade`), which Argo CD would translate into PreSync and run before the shared services exist: the Job's first container would wait for a PostgreSQL that is never created. Argo CD ignores the Helm annotations of an object that carries its own, so the Job and its Secret are Argo CD `Sync` hooks instead, applied together with everything else. The accounts-applications Job and its Secret too: it waits for Accounts' migration by itself. No sync wave orders them: each step of the Job waits for the service it needs, the Docs and Drive migration Jobs (also `Sync` hooks) wait for their database in a loop, and the encryption pods restart on their startup probe until the migration has run. That is the same shape as the Docs deployment.

Sync waves were tried and do not work here: a wave waits for every object before it to be healthy, and the shared chart ships a bucket-creation Job with `ttlSecondsAfterFinished: 0`, which Kubernetes deletes the moment it completes. Argo CD then reports it Missing, and a wave placed after it never starts. The same Job shows as OutOfSync on every sync, which is harmless: it is idempotent and the bootstrap creates the buckets anyway.

The hooks run again at every sync, which is what makes editing the testers' list or rotating a password a plain commit.

## Looking into the databases

Where the cluster is reachable through Argo CD alone (no `kubectl port-forward` or `exec`), `dbViewer.enabled` (on in the preview environments) adds a database viewer, CloudBeaver Community, at `dbViewer.host` (`<feature>-db.<domain>` in a preview). Nothing runs until someone needs it: it is a suspended CronJob, `db-viewer`. To use it:

1. In Argo CD, open the application, select the CronJob `db-viewer`, and run its action **Create Job**. One at a time: two Jobs would be two viewers with two passwords behind one address.
2. Open the Job's pod, tab **Logs**: its first lines give the password, drawn at this start, of the user `administrator`.
3. Sign in at `https://<dbViewer.host>`. Two connections are there: the shared PostgreSQL, with every database of the products and Grist, and Keycloak's own.

The Job stops by itself after `dbViewer.runForSeconds` (twelve hours), its pod and settings with it; the address answers 503 until the next start. The databases' own passwords are the stack's, public in these values: the viewer's password, a new one at each start and seen only in the pod's log, is what guards them, and anonymous access (on by default in CloudBeaver) is off. Starting over with a product means dropping its database here: the bootstrap Job creates it again at the next sync.

## Coherence checks

The four subcharts and Grist's template each read their own block, so a hostname or a client id is written in several places. `templates/_checks.tpl` makes the render fail, naming both values, when they disagree: a product's `DB_NAME` absent from the databases the bootstrap creates, an `OIDC_RP_CLIENT_ID` without a client, a client secret that differs (a product's `OIDC_RP_CLIENT_SECRET` or the encryption service's `config.oidc.clientSecret`), a redirect URI that does not cover the product's origin, `ENCRYPTION_VAULT_URL` that is not the vault's host, a product origin missing from `allowedFrameAncestors`, two products on the same Redis database index, the encryption database URL not being the runtime role the bootstrap creates, Drive's editor relay not being on Drive's host, Grist off the shared services (its home database, bucket or Redis index), unsandboxed or with a stand-in sign-in or vault, or not expecting Accounts' signed userinfo, and for Accounts: a product (or the encryption service) not naming Accounts' issuer, a redirect or logout URI missing from its application, Accounts' issuer not under its host, its upstream not being the shared realm, its Keycloak client lacking the signed userinfo or one of ProConnect's scopes, an optional scope absent from the realm, the encryption service asking Accounts for scopes without the email and names, or a step-up max age shorter than Accounts' session (see "Known limits"). `helm template` on your values is therefore the first test to run.

## Images

Whichever way the product images are produced, the stack only ever sees a reference: `ci/staging-values.yaml` (or the `images` inputs of the preview helmfile) is where it is set, and the coherence checks do not look at it. The encryption image of a pull request is published by this repository's own preview workflow (see "One environment per pull request"); for Docs and Drive, two ways exist:

1. **The products' own preview publishing.** A pull request in the upstream Docs repository carrying the `preview` label gets its images pushed by the Docs CI as `lasuite/impress-backend:pr-<number>`, `impress-frontend:pr-<number>` and `impress-y-provider:pr-<number>`, republished on every push to that pull request. This is the path with no manual step: open the integration branches as upstream pull requests, label them, and point the stack at the `pr-<number>` tags (for a preview, with a `docs:pr-<number>` label on the encryption pull request, see below). Accounts' CI does the same for a labelled pull request (`lasuite/accounts-backend:pr-<number>`, `accounts-frontend:pr-<number>`), picked with an `accounts:pr-<number>` label. Drive does not push images for pull requests today; once it does, the same applies to it.
2. **A build by hand**, pushed to a registry account of your own (the targets are those of each repository's `docker-hub.yml`):

   ```bash
   # Docs: backend, frontend, y-provider
   docker build --target backend-production -t myaccount/impress-backend:e2ee .
   docker build --target frontend-production -t myaccount/impress-frontend:e2ee -f src/frontend/Dockerfile .
   docker build --target y-provider -t myaccount/impress-y-provider:e2ee -f src/frontend/servers/y-provider/Dockerfile .
   # Drive: backend, frontend, the relay of the encrypted office editor
   docker build --target backend-production -t myaccount/drive-backend:e2ee .
   docker build --target frontend-production -t myaccount/drive-frontend:e2ee -f src/frontend/Dockerfile .
   docker build -t myaccount/drive-collaboration-relay:e2ee src/frontend/servers/collaboration
   # Accounts: backend, frontend
   docker build --target backend-production -t myaccount/accounts-backend:encryption .
   docker build --target frontend-production -t myaccount/accounts-frontend:encryption -f src/frontend/Dockerfile .
   # The encryption service (this repository): the preview workflow publishes it, see below
   docker build -t myaccount/encryption:e2ee .
   # Grist (its fork, on the encryption branch): the open-source edition, the Dockerfile's
   # default (no ext/ build context). From the committed tree, not the working copy: a
   # file an editor saved owner-only (0600) would be copied as is, and Grist, which runs as
   # its image's user, could not read it (EACCES at startup)
   git archive HEAD | docker build -t myaccount/grist:encryption -
   docker push ...
   ```

   Build for the architecture of the cluster's nodes (`--platform linux/amd64` from an ARM laptop).

## Deploying

Prerequisites on the cluster: an ingress controller answering to the `nginx` class, cert-manager with a ClusterIssuer named `letsencrypt` (both names are inputs), and one wildcard DNS record on the domain. The encryption service needs TLS, the browser refuses the vault otherwise; and its vault keys are shared between products only when all origins share one registrable domain (see the encryption chart's README, "Storage partitioning constraint").

**Through the helmfile (the normal way).** `deploy/helmfile/preview/` derives every hostname from two inputs, `feature` (a short label) and `domain`, plus the image references, and passes the result to the chart. Nothing is written twice: the chart's `values.yaml` keeps its defaults and the helmfile overrides only what carries a hostname, the namespace or an image. `feature` is any label: the testers' environment is `feature=beta`, a pull request preview is its number.

```bash
helmfile -e preview -f deploy/helmfile/preview/helmfile.yaml.gotmpl \
  --state-values-set feature=beta,domain=suite.example.org \
  --state-values-set images.docs.tag=pr-2694,images.docsFrontend.tag=pr-2694,images.docsYProvider.tag=pr-2694 \
  --state-values-set images.drive.tag=e2ee,images.driveFrontend.tag=e2ee,images.driveRelay.tag=e2ee \
  template > /dev/null   # then `apply` instead of `template`
kubectl -n preview-beta get jobs,pods -w
```

Hosts come out as `beta-docs.suite.example.org`, `beta-drive`, `beta-grist`, `beta-encryption` and `data.beta-encryption`, `beta-accounts`, `beta-auth`, `beta-s3`, `beta-s3-console`, `beta-mail`, in the namespace `preview-beta`. Grist's image is `GRIST_IMAGE` (`repository:tag`), the state values `gristImageRepository` (or `gristImageNamespace`) and `gristImageTag` (see "One environment per pull request"), or `images.grist.*`, the upstream one otherwise. Everything else (testers, passwords, replicas) is the chart's defaults; to change those too, add a values file to the release in the helmfile.

**With plain Helm.** The chart alone cannot derive one hostname from another: each subchart reads its own block, and Helm gives a parent no way to compute a subchart's values. So without the helmfile the domain is written out in full: copy `values.yaml`, replace `suite.example.org` by your domain and `suite` (in the two `minio.suite.svc.cluster.local` names) by your namespace, put the image references in a second file shaped like `ci/staging-values.yaml`, then:

```bash
cd deploy/helm/suite-stack
helm dependency update .   # not `build`: with a Chart.lock, `build` wants the repositories registered
helm template stack . --namespace suite -f my-values.yaml -f my-images.yaml > /dev/null
helm upgrade --install stack . --namespace suite --create-namespace -f my-values.yaml -f my-images.yaml
```

A missed replacement is caught by the coherence checks for every value they cover, and `SUITE_STACK_VALUES=my-values.yaml npm run test:helm` renders your file through every assertion of `deploy/helm/suite-stack.test.ts` as well.

The notes printed at the end of either path list every URL and account. Keycloak's admin console (`shared.keycloak.username` / `password`) lets you add accounts by hand too; the encryption service accepts unverified emails in this stack (`acceptUnverifiedEmail: true`) so an account created there works without a second step.

## One environment per pull request

The same helmfile with `feature` set to the pull request number is the preview environment: the chart is read from the checkout, so a pull request that changes it is previewed with its own chart, and nothing is published for it. The machinery lives in the deployment repository, not here: `deploy/argocd/applicationset-preview.example.yaml` is an ApplicationSet whose pull request generator lists the pull requests of this repository carrying the `preview` label and renders the helmfile at each one's commit through a helmfile plugin; when the pull request closes or loses the label, the Application goes and prunes its namespace. The inputs travel as environment variables of the Application, `FEATURE` (the number) and `DOMAIN`, because that is what a plugin can pass to the command it runs: the helmfile reads them (also under the `ARGOCD_ENV_` prefix a sidecar plugin adds) when no state value is given. The product images under test are three state values, `docsImageTag`, `driveImageTag` and `accountsImageTag`, one tag per product for all its images (`main` when unset), which the deployment's plugin sets from labels of the pull request, `docs:pr-2694`, `drive:encryption` or `accounts:encryption` (the ApplicationSet passes the labels as `PR_LABELS`, and `deploy/argocd/pr-labels-to-state-values.example.sh` is the block a plugin script runs to turn them into those state values, in plain `sh`, a test running it through the helmfile): the committed defaults stay `main`, the test versions live on the pull request, and there is nothing to undo before merging. By hand, the same keys: `--state-values-set docsImageTag=pr-2694`. Images pushed elsewhere than a product's default repositories (a fork's namespace on Docker Hub, another forge's or a self-hosted registry) are picked the same way, the label saying where they are before the tag: `<product>:<namespace>/*:<tag>` sets `<product>ImageNamespace` too, the `*` standing for each image's usual name, the last part of its default repository (`impress-backend`, `drive-frontend`, `grist-oss`...), so one label covers a product's several images, pushed under those names. Grist, which has one image, also takes a whole repository, its image then named freely: `grist:<repository>:<tag>` (`gristImageRepository`); the other products refuse that form. A namespace is `[registry[:port]/]path`: the registry is told apart as Docker and Kubernetes do (a first part holding a `.` or a `:`, or `localhost`), Docker Hub otherwise; a `:` is only a registry's port (digits), and a repository naming a registry goes on with a path (`localhost:5000/grist`, not `localhost:5000`). A tag never holds a `:`, so the label's last `:` separates it. Only tags are supported, not digests (`@sha256:...`): the chart writes every image as `repository:tag` and the label script refuses an `@`; to pin an image, push it under a tag of its own. GitHub caps a label at 50 characters, the product prefix included. The products link the testers to a feedback form, given to them as `FRONTEND_FEEDBACK_FORM_URL`: the helmfile's default, another one with `FEEDBACK_FORM_URL` (or the state value `feedbackFormUrl`), none with an empty `feedbackFormUrl`. An Ingress carrying `ci-docs.example.org`, the defaults, means the variables did not reach the render. This repository's part is `.github/workflows/preview.yml`: the encryption image of the pull request's own commit, pushed to Docker Hub as `lasuite/encryption:pr-<number>` on every push, which the helmfile derives from the number by itself (and `sha-<8 chars>`, for an ApplicationSet that passes `ENCRYPTION_IMAGE` to get a rollout on every push rather than a restart); a comment with the URLs; and a webhook nudge so Argo CD re-evaluates now rather than at its next poll. The same workflow run by hand ("Run workflow" on a `feat/<name>` branch, the prefix saying the build is a feature in progress; any other branch is refused with a message) publishes that branch under its name, `feat-<name>`, for a stack to point at without a pull request. Releases and `main` are the CI's alone, and the workflow cleans after itself: a pull request's tag goes when it closes or loses the label, the other preview tags after thirty days. It pushes and deletes with the Docker Hub token of the `release` environment, the CI's, whose deployment branch rules must admit a pull request's merge ref (`refs/pull/*/merge`) and the feature branches (`feat/*`); a token of its own in an environment of its own would keep the release credential with the release job alone, and is a two-line change when one exists.

## Adding another product

The stack is the unit to copy for the next integration, not the encryption chart. To add a product whose chart is published:

1. A `dependencies` entry in `Chart.yaml`, with a `condition: <name>.enabled`.
2. A `<name>:` block in `values.yaml`: that chart's own values, with its database, Redis, S3 and OIDC coordinates pointed at the fixed names above (the Docs and Drive blocks are the template, they differ only in names and ports).
3. Its database in `bootstrap.postgres.databases`, its bucket in `bootstrap.minio.buckets`, its application in `bootstrap.accounts.applications` (in `bootstrap.keycloak.clients` without Accounts), its origin in `encryption.config.allowedFrameAncestors`.
4. Its lines in `templates/_checks.tpl` and the test file, so a mismatch fails the render.

A product without a chart, a container or two, gets a template of its own instead, as Grist has (`templates/grist.yaml`, with its `envVars` in the values and its own block in the checks).

## Known limits

- An environment of this chart is open by design: its administration interfaces (the products' Django admins, Keycloak's console, MinIO's, Mailpit) answer on public addresses, with the credentials written in these values, and anyone with an environment's addresses can sign in to them. It must never hold real data. The database viewer alone has a private password (drawn at each start, seen only in its pod's log, never in the values): with it, anyone could change any database as its owner, drop a product's tables or rewrite their migration history, and break the migrations and the bootstrap of the whole environment.
- The shared chart's MinIO StatefulSet has no `serviceName`, which the 1.30 API schemas reject; the chart test validates only the objects this repository renders. Clusters from 1.32 accept it.
- The realm is imported once, at first boot. Changing `shared.keycloak.realm` afterwards does nothing; the bootstrap's clients and users are the way to change the realm.
- On an upgrade that changes the encryption image, the migration runs before the new pods (the hook is `pre-upgrade`); a change of the shared chart's passwords in the same upgrade is not seen by that run.
- Passwords, secrets and names go through shell quoting in the bootstrap scripts, so the values schema refuses quotes in them.
- Accounts sends no `acr` nor `amr` and cannot renew `auth_time`: on `prompt=login` it sends a signed-in user through Keycloak again but keeps its session, and `auth_time` stays the moment that session started (`max_age` is ignored, and Keycloak is never told to ask for the password). The encryption service's step-up is therefore off (`stepUp.enabled: false`, its default until Accounts handles it, [suitenumerique/accounts#141](https://github.com/suitenumerique/accounts/issues/141)). Turned on here, it could only check the age of the authentication, so its max age stays Accounts' session lifetime (`stepUp.maxAgeSeconds: 43200`, checked against `SESSION_COOKIE_AGE` when on), the only value that never locks a tester out of a sensitive action. A real step-up needs Accounts to forward `prompt=login` and `max_age` upstream, renew its session, and pass `acr` / `amr` on.
- Accounts answers `prompt=none` with `login_required` even to a signed-in user (its validator's `validate_silent_login` looks for a user that django-oauth-toolkit has not attached yet at that step), so Docs' silent login never succeeds: a tester clicks "sign in" once per product, and Accounts then signs them in without asking.
- Accounts' signed userinfo answer has no `iss` nor `aud`, which OpenID Connect requires of a signed answer. The encryption service accepts it, checking both only when present, so the signature proves who wrote the claims but not for which client or sign-in.
- Accounts' ID tokens last 10 hours (django-oauth-toolkit's default, not configurable through Accounts' environment), which is the encryption interface's session.
- The published Accounts images are built from `main`; the integration (its `ENCRYPTION_*` settings and the SDK in its frontend) is on the `encryption` branch, so it needs images built from that branch (see "Images") until it is merged.
- A Grist pod (re)started while Accounts is down waits for it, and Grist is unavailable to everyone meanwhile, testers already signed in included ([gristlabs/grist-core#1912](https://github.com/gristlabs/grist-core/issues/1912)); a Grist already running keeps serving them.
- Grist runs one replica: its documents are assigned to a worker through Redis, which a second replica would only share behind a load balancer that knows about it. Its image is built by hand from its fork (see "Grist").
- The document server keeps nothing: a restart of its pod ends the editing sessions that were open (the files themselves are in MinIO). Drive learns its capabilities once, through the `configure-wopi` Job, and again every night at 3:00; a change of `onlyoffice.host` needs that Job to run again (a sync does it under Argo CD, `helm upgrade` does it too).
