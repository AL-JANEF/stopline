// Known commands. The rules in engine.mjs name what is refused; this file names what is understood.
// A shell command that is in neither is not let through on the strength of nobody having listed it:
// the owner decides ("known command or ask").
//
// "Known" means: this program, used this way, works on the project folder or only reads. What a known
// program can still do wrong (delete, read a secret, send data out) is the business of the rules.
// Only harmless uses are listed here. A use that publishes, installs, migrates or changes a live system
// is left out on purpose, so that it is asked about even when no rule names it.

const set = (text) => new Set(text.split(/\s+/).filter(Boolean));

/** Task and script names that say what they do. Used where the text behind the name cannot be read. */
export const RISKY_TASK = /(^|[^a-z])(deploy\w*|release\w*|publish\w*|ship|push|upload|migrat\w*|seed|destroy|drop|reset|apply|prod|production|rollback|promote|provision|teardown|nuke|purge|wipe|truncate|flush|loaddata|fixtures|flyway\w*|liquibase\w*|jib|sonar\w*|kamal)([^a-z]|$)/i;

// Programs that are understood whatever their arguments are.
const ANY = set(`
  ls ll cat head tail wc grep egrep fgrep rg ag ack find fd sort uniq cut tr sed awk gawk jq yq diff cmp comm tee echo printf
  pwd cd pushd popd dirs true false test [ [[ date sleep which whereis type command builtin printenv export unset set local
  declare typeset readonly read mapfile readarray basename dirname realpath readlink stat file du df mkdir touch cp mv ln rm
  rmdir unlink chmod chown chgrp tar zip unzip gzip gunzip bzip2 bunzip2 xz unxz zcat zstd xargs seq yes tac nl paste column
  fold rev expand unexpand md5sum sha1sum sha256sum sha512sum shasum md5 cksum base64 xxd hexdump od strings less more bat
  tree uname hostname whoami id groups ps pgrep top htop kill pkill killall lsof time timeout gtimeout wait exit return break
  continue source . eval exec trap umask ulimit nproc uptime free sw_vers arch getconf locale open xdg-open pbcopy pbpaste
  clear reset tput stty mktemp getopts shift let expr bc cal man help history alias unalias jobs fg bg nohup watch iconv
  : setopt unsetopt print autoload zmodload emulate compgen complete shopt bind hash times disown fc noglob
  irb pry uuidgen air stern kubectx kubens dlv ssh-agent sidekiq puma rackup unicorn foreman overmind honcho guard spring
  dos2unix unix2dos patch env nice ionice stdbuf caffeinate setsid sudo doas dd
  curl wget http https xh ping dig nslookup host traceroute scp sftp rsync ifconfig ip netstat ss
  openssl gpg gpg2 age ssh-keygen ssh-add
  node nodejs ruby perl php lua bash sh zsh dash ksh java javac kotlinc scala swift swiftc
  gcc g++ cc c++ clang clang++ ld ar nm objdump strip rustc ghc
  tsc eslint prettier jest vitest mocha ava tap webpack webpack-cli rollup esbuild parcel swc babel
  tsup unbuild tailwindcss postcss sass stylelint biome oxlint knip depcheck madge size-limit lint-staged commitlint
  svelte-check vue-tsc graphql-codegen openapi-typescript storybook start-storybook build-storybook serve http-server
  live-server wait-on shx cpy mkdirp
  pytest ruff black mypy pyright flake8 pylint isort tox nox bandit pyflakes pycodestyle autopep8 yapf pydoc
  uvicorn gunicorn hypercorn sphinx-build
  gofmt goimports golangci-lint staticcheck govulncheck gopls
  rustfmt rust-analyzer rspec rubocop standardrb erb
  phpunit phpstan phpcs phpcbf php-cs-fixer psalm pest
  shellcheck shfmt hadolint yamllint markdownlint actionlint codespell typos cspell vale
  protoc cmake ninja meson ctest pg_isready pg_dump mysqldump createdb
  xcpretty swiftlint swiftformat ktlint detekt checkstyle spotbugs
  code cursor subl vim vi nvim nano emacs
  stopline gitleaks trufflehog semgrep trivy grype syft osv-scanner
  say screencapture sips mdfind mdls plutil xcodebuild xcode-select simctl
  pandoc ffmpeg ffprobe convert magick identify exiftool pdftotext qpdf dot
  npx bunx pnpx uvx
  sops ansible-vault
`);

// Words that only read, and words that change something, for the command-line tools of hosted services.
const READS = set(`ls list describe get show head logs log tail help whoami status version diff view inspect history top explain
  wait plan validate fmt lint check checks search info read watch checkout clone download template doctor ps images serve
  current-context can-i filter scan query lookup select`);
const WRITES = set(`rm rb mb cp mv sync create delete put update deploy run start stop terminate set add remove attach detach invoke submit trigger dispatch
  publish send apply destroy push reset rollback scale patch replace drain restart undo exec import upload register deregister
  enable disable install uninstall upgrade merge close reopen edit comment review approve cancel rerun release ssh
  promote redeploy up down kill cordon uncordon taint label annotate expose autoscale execute migrate restore login logout
  rotate revoke grant bind unbind link unlink init new fork rename transfer archive unarchive lock unlock pin unpin`);

// Programs understood for the listed uses only.
//   subs       subcommands that are harmless
//   bareOnly   subcommands that are harmless only with nothing after them (an install from the lockfile)
//   risky      words or flags that make any use of the program a matter for the owner
//   valueOpts  options whose next word is their value, so it is not mistaken for the subcommand
//   service    a hosted-service tool: known when it reads (see READS) or uses one of its own harmless words
//   tasks      a task runner: the task names are looked at
//   wrapper    runs the command that follows its own options and NAME=value words
//   dd         runs the command that follows "--"
const SUBS = {
  git: { subs: set(`status diff log show add commit branch checkout switch restore stash merge rebase fetch pull clone init tag
      describe rev-parse rev-list ls-files ls-tree ls-remote blame grep shortlog reflog remote config mv rm cherry-pick revert
      reset clean worktree bisect apply am format-patch diff-tree diff-index diff-files cat-file check-ignore check-attr show-ref
      symbolic-ref for-each-ref name-rev merge-base merge-tree count-objects version help submodule sparse-checkout range-diff
      whatchanged show-branch var hash-object update-index write-tree commit-tree read-tree mergetool difftool gc fsck prune
      maintenance notes stripspace verify-commit verify-tag archive bundle lfs`), keyed: true,
  valueOpts: set('-C -c --git-dir --work-tree --namespace --exec-path --super-prefix'), risky: set('push send-email request-pull svn p4'), riskyExcept: set('stash') },
  npm: { pm: true, subs: set(`test t tst run run-script start stop restart ci ls list ll la outdated audit view info show v
      get root prefix bin exec x explain why fund doctor ping help rebuild pack query cache completion install-test whoami`), bareOnlyMore: set('version init'),
  pairs: ['config get', 'config list', 'config ls', 'c get', 'c list', 'c ls', 'pkg get'],
  bareOnly: set('install i'), valueOpts: set('--prefix -w --workspace --registry --cache --userconfig') },
  pnpm: { pm: true, bins: true, subs: set('test t run start ls list ll la outdated audit why exec root bin store help rebuild pack fetch licenses doctor'), pairs: ['config get', 'config list'],
    bareOnly: set('install i'), valueOpts: set('--filter -F -C --dir --workspace-root') },
  yarn: { pm: true, bins: true, subs: set('test run start list outdated audit why exec bin help pack info version versions cache check constraints explain rebuild node'), pairs: ['config get', 'config list'],
    bareOnly: set('install'), valueOpts: set('--cwd') },
  bun: { pm: true, bins: true, subs: set('test run start ls outdated x exec build pm repl'), bareOnly: set('install i') },
  corepack: { subs: set('--version -v'), runner: 0 },
  deno: { subs: set('run test fmt lint check task bench doc info compile cache eval repl types coverage --version') },
  uv: { subs: set('run sync lock tree venv build export version cache help init'), pairs: ['python list', 'python find', 'python pin', 'python dir'], innerSubs: { pip: 'pip' }, runner: 'run', valueOpts: set('--python -p --project --directory --package --group --extra --index --index-url') },
  poetry: { subs: set('run install lock show check build env version export search shell'), pairs: ['config --list'], keyedConfig: 'config' },
  pipx: { subs: set('list environment completions ensurepath --version') },
  nyc: { wrapper: set('--reporter -r --report-dir --temp-dir --include -n --exclude -x --extension -e --require -i') }, c8: { wrapper: set('--reporter -r --reports-dir -o --temp-directory --include -n --exclude -x --extension -e') },
  coverage: { subs: set('report html xml json lcov erase combine debug annotate --version'), pyRun: 'run' }, ipython: { python: true }, jupyter: { subs: set('lab notebook kernelspec --version --paths console qtconsole nbconvert'), notebookRun: true },
  pipenv: { subs: set('run graph check requirements verify lock sync'), bareOnly: set('install') },
  pdm: { subs: set('run install lock sync list show build config venv') },
  hatch: { subs: set('run test fmt build env version status') },
  conda: { subs: set('list info env search activate deactivate'), runner: 'run', keyedConfig: 'config' }, mamba: { subs: set('list info env search'), runner: 'run' },
  go: { subs: set('build test vet fmt run mod list version generate doc tool clean work bug fix'), valueOpts: set('-C'), localOnly: set('install get'), pairs: ['env GOPATH', 'env GOROOT', 'env GOOS', 'env GOARCH', 'env GOMODCACHE', 'env GOPROXY', 'env GOFLAGS', 'env GOVERSION', 'env GOCACHE'] },
  security: { subs: set('find-identity find-certificate list-keychains default-keychain verify-cert cms show-keychain-info') },
  cargo: { subs: set(`build b test t check c fmt clippy run r doc bench tree metadata clean fetch vendor new init search package
      version help nextest audit deny outdated expand llvm-cov tarpaulin watch generate-lockfile locate-project pkgid
      verify-project fix miri`), valueOpts: set('--manifest-path --color --config -Z') },
  rustup: { subs: set('show which doc'), runner: 'run' },
  mvn: { tasks: true, optionNames: true }, mvnw: { tasks: true, optionNames: true }, gradle: { tasks: true, optionNames: true }, gradlew: { tasks: true, optionNames: true },
  dotnet: { subs: set('build test run restore format clean list new sln pack watch dev-certs --version --info --list-sdks --list-runtimes'), efSub: 'ef' },
  flutter: { subs: set('run test build analyze doctor devices create clean format --version emulators gen-l10n'), pairs: ['pub get', 'pub deps', 'pub outdated'] }, dart: { subs: set('run test analyze format compile doc --version info'), pairs: ['pub get', 'pub deps', 'pub outdated'] },
  mix: { tasks: true, riskyTasks: set('hex.publish ecto.migrate ecto.drop ecto.reset ecto.rollback release phx.gen.secret') }, 'wasm-pack': { subs: set('build test pack new --version') },
  mkcert: { bare: true, subs: set('-CAROOT --version -help') }, act: { subs: set('-l --list --version -n --dryrun --graph -g') }, journalctl: { bare: true, subs: set(''), valueOpts: set('-u --unit -n --lines -p --priority --since --until -t --identifier -b --boot -o --output -g --grep') },
  bundle: { subs: set('install exec check list show outdated config doctor info platform') }, bundler: { subs: set('install exec check list show outdated config doctor info') },
  gem: { subs: set('list info search env which contents dependency outdated build') },
  composer: { subs: set('install validate dump-autoload dumpautoload show outdated test run run-script check-platform-reqs diagnose licenses audit why depends prohibits status exec') },
  rake: { tasks: true }, rails: { tasks: 'first', riskyTasks: set('runner r console c dbconsole') },
  artisan: { tasks: 'first', riskyTasks: set('tinker db:wipe db:seed db:table migrate:fresh migrate:reset migrate:refresh migrate:rollback down queue:flush cache:clear-all model:prune key:generate env:decrypt env:encrypt config:show storage:link') },
  kamal: { tasks: true, riskyTasks: set('deploy redeploy rollback remove setup app accessory env') }, cake: { tasks: true }, hanami: { tasks: true },
  make: { tasks: true, file: 'make', riskyTasks: set('install uninstall'), valueOpts: set('-C -f -j -I -o -W --directory --file --makefile --jobs --include-dir --old-file --what-if') }, gmake: { tasks: true, file: 'make', valueOpts: set('-C -f -j --directory --file --makefile') },
  turbo: { tasks: true, scriptTasks: 'turbo' }, nx: { tasks: true, scriptTasks: 'nx', execSub: 'exec' },
  vite: { bare: true, subs: set('dev serve build preview optimize'), valueOpts: set('--port --host --mode -m --config -c --base --outDir --logLevel -l') }, next: { bare: true, subs: set('dev build start lint info telemetry typegen'), valueOpts: set('-p --port -H --hostname') },
  nuxt: { bare: true, subs: set('dev build generate preview prepare typecheck analyze info') }, nuxi: { subs: set('dev build generate preview prepare typecheck analyze info cleanup') },
  astro: { bare: true, subs: set('dev build preview check sync info docs telemetry') }, remix: { subs: set('dev build routes') },
  'react-router': { subs: set('dev build routes typegen reveal') }, 'svelte-kit': { subs: set('sync dev build preview package') },
  playwright: { subs: set('test show-report show-trace codegen merge-reports') }, cypress: { subs: set('run open verify info version') },
  prisma: { subs: set('generate format validate studio version debug'), pairs: ['migrate status', 'migrate diff', 'db pull'] }, 'drizzle-kit': { subs: set('generate check studio') },
  typeorm: { subs: set('migration:generate migration:create migration:show schema:log entity:create version') },
  sequelize: { tasks: 'first' }, 'sequelize-cli': { tasks: 'first' }, knex: { tasks: 'first' },
  changeset: { subs: set('status add init version pre') }, docusaurus: { subs: set('start build serve clear swizzle write-translations write-heading-ids docs:version') },
  expo: { subs: set('start doctor config customize export prebuild run lint whoami') },
  husky: { bare: true, subs: set('init install') }, 'pre-commit': { subs: set('run validate-config validate-manifest sample-config install install-hooks gc clean --version') },
  'django-admin': { tasks: 'first', riskyTasks: set('migrate flush loaddata sqlflush dbshell shell createsuperuser changepassword collectstatic syncdb') }, flask: { subs: set('run routes shell --version'), valueOpts: set('--app -A --env-file -e') },
  alembic: { subs: set('history current heads branches show check revision init list_templates'), valueOpts: set('-c --config -n --name -x') },
  celery: { subs: set('worker beat inspect status report events flower'), valueOpts: set('-A --app -b --broker --workdir') },
  docker: { subs: set(`build run exec ps images image logs inspect compose pull stop start restart rm rmi network volume system
      version info tag cp top stats port diff history events wait kill pause unpause create container buildx builder
      save load search scout sbom init`), valueOpts: set('--context -c -H --host --config -l --log-level'),
  pairs: ['context ls', 'context list', 'context inspect', 'context show'],
  risky: set('push login logout deploy swarm stack service secret --push') },
  podman: { subs: set('build run exec ps images logs inspect pull stop start restart rm rmi network volume system version info tag cp top stats compose'), risky: set('push login logout --push') },
  nerdctl: { subs: set('build run exec ps images logs inspect pull stop start restart rm rmi version info tag cp compose'), risky: set('push login logout --push') },
  'docker-compose': { subs: set('up down build ps logs exec run config pull stop start restart rm top images version ls kill pause unpause create events port'), risky: set('push') },
  kustomize: { subs: set('build version cfg') }, k9s: { bare: true, subs: set('version info') },
  minikube: { subs: set('status ip dashboard service logs version profile addons image cache') }, kind: { subs: set('get version export create delete load build') },
  terraform: { subs: set('fmt validate plan init show output providers version graph console state workspace'), risky: set('rm mv push apply destroy import taint untaint delete') },
  tofu: { subs: set('fmt validate plan init show output providers version graph console state workspace'), risky: set('rm mv push apply destroy import taint untaint delete') },
  terragrunt: { subs: set('plan validate fmt hclfmt output show graph init version render-json'), pairs: ['run-all plan', 'run-all validate', 'run-all init', 'run-all output', 'run-all show'] },
  pulumi: { subs: set('preview version whoami about logs') }, pod: { subs: set('--version env list search spec lib outdated'), bareOnly: set('install') }, packer: { subs: set('validate fmt inspect version init') },
  'ansible-lint': { bare: true, subs: set('') }, vagrant: { subs: set('status global-status version validate ssh-config port') },
  brew: { subs: set('list ls info search outdated --prefix --version doctor config deps uses leaves home desc --cellar --cache'), pairs: ['services list', 'services info'] },
  apt: { subs: set('list show search policy') }, 'apt-cache': { subs: set('show search policy depends rdepends showpkg') },
  dpkg: { subs: set('-l -L -s -S --list --listfiles --status --search') }, rpm: { subs: set('-q -qa -ql -qi -qf') },
  apk: { subs: set('info list search version') }, dnf: { subs: set('list info search') }, yum: { subs: set('list info search') },
  systemctl: { subs: set('status list-units list-unit-files list-timers list-sockets is-active is-enabled is-failed show cat --version') },
  launchctl: { subs: set('list print print-disabled version') }, log: { subs: set('show stream') }, defaults: { subs: set('read read-type domains find') },
  nvm: { subs: set('current ls list ls-remote version which use alias unalias deactivate cache --version') }, fnm: { subs: set('current list ls ls-remote use env default completions') }, volta: { subs: set('list which') },
  asdf: { subs: set('current list which where info'), runner: 'exec' }, mise: { subs: set('current ls list which where doctor tasks'), runner: 'exec' },
  pyenv: { subs: set('version versions which root prefix local global shell --version'), runner: 'exec' }, rbenv: { subs: set('version versions which root prefix'), runner: 'exec' },
  direnv: { subs: set('status hook allow reload version') }, claude: { subs: set('--version -v doctor') },   tmux: { subs: set('ls list-sessions list-windows list-panes capture-pane display-message kill-session kill-server kill-window attach a has-session'), startsCommand: set('new new-session new-window neww split-window splitw respawn-pane'), valueOpts: set('-s -n -t -c -x -y -e -F -L -S -f') },
  // hosted services: known when they read
  kubectl: { service: set('explain api-resources api-versions cluster-info completion kustomize auth port-forward proxy version'), valueOpts: set('-n --namespace --context --kubeconfig --cluster --user -s --server --as -o --output -l --selector -f --filename -c --container'),
    pairs: ['config view', 'config get-contexts', 'config current-context', 'config get-clusters', 'config get-users'] },
  oc: { service: set('explain whoami version'), valueOpts: set('-n --namespace --context --kubeconfig -o --output'), pairs: ['config view', 'config get-contexts', 'config current-context'] },
  helm: { service: set('template lint env completion'), valueOpts: set('-n --namespace --kube-context --kubeconfig -o --output -f --values'), pairs: ['dependency list', 'dependency build', 'dependency update', 'repo list', 'repo update'] },
  gh: { service: set('browse completion'), nouns: set('run release label secret variable cache') }, glab: { service: set(''), nouns: set('release label variable') },
  aws: { service: set(''), verbAt: 1, valueAll: true }, gcloud: { service: set(''), nouns: set('run deploy'), valueAll: true }, az: { service: set('') }, gsutil: { service: set('') }, bq: { service: set('') }, doctl: { service: set('') },
  vercel: { service: set('dev build link') }, vc: { service: set('dev build link') },
  netlify: { service: set('dev build serve link open') }, wrangler: { service: set('dev types tail docs'), nouns: set('pages d1 kv r2 queues') },
  fly: { service: set('') }, flyctl: { service: set('') }, heroku: { service: set('local') }, railway: { service: set('') }, render: { service: set('') },
  firebase: { service: set('emulators:start serve init:emulators'), execArg: 'emulators:exec' }, supabase: { service: set('start stop status gen test migration db functions') }, stripe: { service: set('listen samples fixtures') },
  eas: { service: set('') }, sentry: { service: set('') }, 'sentry-cli': { service: set('') }, cdk: { subs: set('synth synthesize doctor context docs metadata notices acknowledge ls list diff init --version') },
  sam: { service: set('build local validate') }, serverless: { service: set('print package offline invoke-local') }, sls: { service: set('print package offline') },
  amplify: { service: set('') }, pscale: { service: set('') }, neonctl: { service: set('') }, turso: { service: set('') }, cf: { service: set('') }, ibmcloud: { service: set('') },
  // programs that run another command: that command is what gets judged
  'cross-env': { wrapper: set('') }, 'cross-env-shell': { wrapper: set('') }, 'env-cmd': { wrapper: set('-f -e -r --file --environments --rc-file') },
  dotenv: { wrapper: set('-e -c -p -v --env') }, dotenvx: { wrapper: set('-f --env-file -e --env'), skip: 'run' },
  doppler: { service: set('run setup'), dd: true, commandOpt: set('--command') }, op: { service: set('run'), dd: true }, infisical: { service: set('run'), dd: true, commandOpt: set('--command') },
  'aws-vault': { service: set('exec'), dd: true }, chamber: { service: set('exec'), dd: true }, vault: { service: set('') },
  pass: { subs: set('ls list find search grep') },
  concurrently: { shellArgs: true, valueOpts: set('-n --names -c --prefix-colors -p --prefix -s --success --restart-tries --restart-after --max-processes -m -t --timestamp-format -l --prefix-length --handle-input') }, nodemon: { bare: true, execOpt: set('--exec -x') },
  'npm-run-all': { scripts: true }, 'run-s': { scripts: true }, 'run-p': { scripts: true },
  // database clients: known for a query that only reads
  sqlite3: { sql: 'words' }, duckdb: { sql: 'words' },
  psql: { sql: true, valueOpts: set('-d --dbname -U --username -h --host -p --port -v --set --variable -P --pset -F --field-separator -R --record-separator -T') },
  mysql: { sql: true, valueOpts: set('-u --user -h --host -P --port -D --database -S --socket --default-character-set') },
  mariadb: { sql: true, valueOpts: set('-u --user -h --host -P --port -D --database -S --socket') },
  mongosh: { sql: 'mongo', valueOpts: set('--host --port -u --username --authenticationDatabase') }, mongo: { sql: 'mongo', valueOpts: set('--host --port -u --username') },
  'redis-cli': { sql: true, valueOpts: set('-h -p -a -n -u --user --pass -s -r -i --cacert') },
  clickhouse: { sql: true, valueOpts: set('--host --port -u --user -d --database') }, 'clickhouse-client': { sql: true, valueOpts: set('--host -h --port -u --user -d --database') },
  // tools moved out of "any arguments": each has a use that publishes, installs or runs something else
  pip: { subs: set('install list freeze show check help debug cache inspect index hash completion uninstall --version -V'), pairs: ['config list', 'config get', 'config debug'] },
  pip3: { subs: set('install list freeze show check help debug cache inspect index hash completion uninstall --version -V'), pairs: ['config list', 'config get', 'config debug'] },
  mkdocs: { subs: set('serve build new get-deps --version -V --help') }, buf: { subs: set('build lint format generate breaking ls-files dep mod config convert curl --version') },
  xcrun: { subs: set('--find -f --show-sdk-path --show-sdk-version --show-sdk-platform-path --sdk --version'), runner: 0 },
  console: { tasks: 'first', riskyTasks: set('doctrine:schema:update doctrine:schema:drop doctrine:schema:create doctrine:fixtures:load doctrine:database:drop doctrine:database:create doctrine:query:sql dbal:run-sql messenger:consume app:deploy') }, lerna: { subs: set('list ls la ll changed diff info'), taskSub: 'run', execSub: 'exec' },
  just: { tasks: true, file: 'just', valueOpts: set('-f --justfile -d --working-directory --set') }, task: { tasks: true }, mage: { tasks: true }, invoke: { tasks: true },

};

/** Python modules that "python -m" may run. "pip" is read as the pip command. */
const PY_MODULES = set(`unittest pytest venv http.server json.tool compileall py_compile timeit doctest black ruff mypy flake8 pylint
  isort coverage build pydoc zipfile tarfile site sysconfig ensurepip tox nox pre_commit uvicorn gunicorn pyflakes pycodestyle
  bandit cProfile profile pdb trace tokenize ast dis calendar jupyter ipykernel notebook mkdocs sphinx pyright pipdeptree
  pip pipx this`);

/** Package-manager words that change what is installed or published, whatever flags stand around them. */
const PM_WORDS = set('add remove rm uninstall un update up upgrade dedupe prune link unlink publish unpublish create init dlx import patch login logout npm plugin set global policies workspaces self-update upgrade-interactive env setup');

const SQL_READ = /^\s*(\\[dlxz?]\S*|\.(tables|schema|databases|indexes|indices|headers|mode|show|help|fullschema|width|nullvalue|timer|stats|dbinfo|eqp|dump)\b|(select|show|explain|describe|desc|with|pragma|ping|info|get|mget|keys|ttl|pttl|type|exists|dbsize|scan|hgetall|hget|hkeys|hlen|llen|lrange|scard|smembers|zrange|zcard|strlen|values|table)\b)/i;
const SQL_WRITE = /\b(insert|update|delete|drop|truncate|alter|create|grant|revoke|replace|merge|call|copy|vacuum|reindex|flushall|flushdb|set|del|hset|hdel|lpush|rpush|lpop|rpop|sadd|srem|zadd|zrem|incr|decr|expire|persist|rename|migrate|restore|config|shutdown|debug|eval|evalsha|script|module|load|attach|detach|into|lock|cluster|failover|replicaof|slaveof|bgsave|save)\b/i;
/** Calls with side effects that can sit inside a SELECT. */
const SQL_EFFECTS = /\b(cron\.\w+|load_extension|readfile|writefile|edit|fts\d?\w*|pg_terminate_backend|pg_cancel_backend|pg_reload_conf|pg_rotate_logfile|set_config|lo_import|lo_export|lo_unlink|pg_read_file|pg_read_binary_file|pg_ls_dir|pg_file_write|dblink\w*|nextval|setval|pg_advisory\w*|pg_switch_wal|pg_create\w*|pg_drop\w*|load_file|sys_exec|xp_cmdshell)\s*\(/i;
/** sqlite and duckdb dot-commands that run programs, read other files or write files. */
const DOT_EFFECTS = /(^|\n)\s*\.(shell|system|read|import|load|output|once|save|backup|restore|open|clone|excel|recover|cd)\b/i;
const MONGO_READ = /\.(find|findOne|countDocuments|count|estimatedDocumentCount|distinct|aggregate|getCollectionNames|getCollectionInfos|getIndexes|stats|explain|getName|version|serverStatus|hello|isMaster|listCollections|printjson)\s*\(/;
const MONGO_WRITE = /\.(insert\w*|update\w*|delete\w*|remove|drop\w*|replace\w*|bulkWrite|createIndex\w*|create\w*|rename\w*|findOneAnd\w*|findAndModify|save|eval|runCommand|adminCommand|shutdownServer|grant\w*|revoke\w*)\s*\(|\$out|\$merge|\$function|\$where/;

/** "describe-instances" reads because "describe" does; "apps:info" reads because "info" does; "put-object" writes because "put" does. */
const verb = (word) => (word.includes(':') ? word.split(':').pop() : word.split('-')[0]);
const reads = (word) => READS.has(word) || READS.has(verb(word));
const writes = (word) => WRITES.has(word) || WRITES.has(verb(word));
/** Words split at case changes as well: "deployProd" -> "deploy Prod". */
const words = (name) => String(name).replace(/([a-z0-9])([A-Z])/g, '$1 $2');
/** A task name that only makes or lists something is not the risky act itself: "make:migration", "migrate:status". */
const riskyTask = (name) => (RISKY_TASK.test(words(name)) || /^db:(?!version$|migrate:status$|schema:dump$|structure:dump$|abort_if_pending|create$|test:prepare$|prepare:test$)/.test(name))
  && !/(^|[:_-])(make|create|generate|new|status|list|show|plan|diff|check|dry-?run)$/i.test(name) && !/^(make|generate|create|new)[:_-]/i.test(name)
  && !/^(vendor:publish|publishToMavenLocal|db:create|db:test:prepare)$/.test(name) && !/MavenLocal$/.test(name);
export const riskyName = (name) => riskyTask(name);
const INTERPRETERS = set('bash sh zsh dash ksh node nodejs ruby perl php lua tsx ts-node deno bun python python2 python3 ipython source .');
/** python -m modules that run a script given after them. */
const PY_RUNNERS = set('cProfile profile pdb trace coverage runpy');
const SHELLS = set('bash sh zsh dash ksh source .');
/** Options of an interpreter that take the next word, so the script is not mistaken for their value. */
const INTERP_VALUES = {
  bash: set('-o +o -O +O --rcfile --init-file'), // a bundle that ends in o (-euo pipefail) takes a value too: see below sh: set('-o +o'), zsh: set('-o +o'), dash: set('-o +o'), ksh: set('-o +o'),
  node: set('-r --require --import --loader --experimental-loader -C --conditions --inspect-port --title --env-file --env-file-if-exists --input-type --watch-path'), nodejs: set('-r --require --import --loader -C --conditions'),
  python: set('-W -X --check-hash-based-pycs'), python2: set('-W -X'), python3: set('-W -X --check-hash-based-pycs'),
  ruby: set('-I -r -C -E -F -K -T --encoding'), perl: set('-I -M -m -x'), php: set('-c -d -z'), tsx: set('--tsconfig -r --require --import'), 'ts-node': set('-r --require -P --project -C --compiler -O --compilerOptions'),
};
/** Django management commands that change a database or a live system. */
const MANAGE_RISKY = set('migrate flush loaddata dumpdata sqlflush dbshell shell shell_plus runscript createsuperuser changepassword syncdb');
/** Folders where installed tools live: a program there is the tool it is named after, not the project's own script. */
const TOOL_DIRS = /(^|\/)(node_modules\/\.bin|vendor\/bin|\.?venv\/bin|env\/bin|\.tox\/[^/]+\/bin|__pypackages__\/[^/]+\/bin|\.bundle\/bin|bin\/\.bundle)\//;
/** git -c keys and git config keys whose value is a command, a hook folder, or where data goes. */
const GIT_COMMAND_KEYS = /^(branch\.\S*\.(pushremote|remote|merge)|remote\.pushdefault|push\.\S*|core\.(sshcommand|pager|editor|fsmonitor|hookspath|askpass|gitproxy|attributesfile|excludesfile)|sequence\.editor|diff\.\S*\.(textconv|command)|diff\.external|merge\.\S*\.driver|filter\.\S*|alias\.\S*|credential\.\S*|gpg\.\S*program|gpg\.program|ssh\.variant|protocol\.\S*|url\.\S*|uploadpack\.\S*|receivepack\.\S*|remote\.\S*\.(url|pushurl|uploadpack|receivepack|proxy)|http\.\S*proxy|http\.proxy|pager\.\S*|interactive\.\S*|init\.templatedir|include\.path|includeif\.\S*|submodule\.\S*\.update|instaweb\.\S*|web\.browser|browser\.\S*|mergetool\.\S*|difftool\.\S*|core\.\S*command)$/i;
const base = (p) => String(p).split('/').pop();

const first = (args, valueOpts = new Set(), from = 0) => {
  for (let i = from; i < args.length; i++) {
    const a = args[i];
    if (a === '--') return i + 1 < args.length ? i + 1 : -1;
    if (valueOpts.has(a)) { i++; continue; }
    if (a.startsWith('-') || a.startsWith('+')) continue;
    return i;
  }
  return -1;
};
/** Plain words, after the options; with valueAll every "--opt" is taken to have a value unless it is written "--opt=value". */
const plainWords = (args, valueOpts = new Set(), valueAll = false) => {
  const out = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--') break;
    if (valueOpts.has(a)) { i++; continue; }
    if (a.startsWith('-')) { if (valueAll && a.startsWith('--') && !a.includes('=') && args[i + 1] && !args[i + 1].startsWith('-')) i++; continue; }
    out.push(a);
  }
  return out;
};
/** The value of an option, written "-x v", "-xv", "--long v" or "--long=v"; a short option may end a bundle ("-Atc v"). */
const optValue = (args, short, long = []) => {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--') break;
    for (const l of long) { if (a === l) return args[i + 1] ?? ''; if (a.startsWith(l + '=')) return a.slice(l.length + 1); }
    if (short && /^-[a-zA-Z0-9]/.test(a) && !a.startsWith('--')) { const k = a.indexOf(short, 1); if (k !== -1 && /^[a-zA-Z0-9]*$/.test(a.slice(1, k))) return k === a.length - 1 ? args[i + 1] ?? '' : a.slice(k + 1); }
  }
  return null;
};
const optValues = (args, short, long = []) => {
  const out = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--') break;
    for (const l of long) { if (a === l) out.push(args[i + 1] ?? ''); else if (a.startsWith(l + '=')) out.push(a.slice(l.length + 1)); }
    if (short && /^-[a-zA-Z0-9]/.test(a) && !a.startsWith('--')) { const k = a.indexOf(short, 1); if (k !== -1 && /^[a-zA-Z0-9]*$/.test(a.slice(1, k))) out.push(k === a.length - 1 ? args[i + 1] ?? '' : a.slice(k + 1)); }
  }
  return out;
};
const quote = (w) => (/^[\w./:=@%+,-]+$/.test(w) ? w : "'" + String(w).replace(/'/g, "'\\''") + "'");
/** A dry run, as the tool itself spells it. "--dry-run=none" and "=false" are real runs. */
const DRY_OK = new Set(['kubectl', 'oc', 'helm', 'npm', 'pnpm', 'cargo', 'pip', 'pip3', 'poetry', 'uv', 'aws', 'rsync', 'git', 'terraform', 'tofu', 'bundle', 'gem', 'composer']);
const dryRunOf = (prog, args) => DRY_OK.has(prog) && args.some((a) => /^--dry-run(=(client|server|true|1|yes))?$/.test(a));
const dryRun = (args) => args.some((a) => /^--dry-run(=(client|server|true|1|yes))?$/.test(a));
/** Help printed instead of running: "--help" as the last word, or "-h" alone. */
const helpOnly = (args) => { const before = args.includes('--') ? args.slice(0, args.indexOf('--')) : args; return before[before.length - 1] === '--help' || before.length === 1 && before[0] === '-h'; };

/** python3.12 -> python3, pip3.11 -> pip3 */
export const plain = (prog) => prog.replace(/^(python|pip)(\d)?(\.\d+)*$/, (m, p, d) => p + (d ?? ''));

/**
 * What is this command to the catalogue?
 *   { kind: 'known' }                         understood
 *   { kind: 'unknown', what }                 not understood: the owner decides
 *   { kind: 'script', name, list, extra }     package.json scripts: their text is checked like a typed command
 *   { kind: 'inner', at }                     the program starts another command that begins at args[at]
 *   { kind: 'shell', texts, name }            the program runs these command lines: each is checked like a typed command
 *   { kind: 'file', path, name }              the project's own shell script: its text is read and checked
 * env: { script(name, scope) -> [{text, dir, name}], readFile(path) -> text|null, localBin(name), inProject(path),
 *        allowed(words, path), varOf(name) -> string|null }
 *
 * The owner's list (allowCommands, and Claude Code's own approvals) answers only "what is this program?": it turns an
 * unknown command into a known one. Scripts and wrapped commands are still followed, and every rule still applies.
 */
export function classify(c, env) {
  let k = otherTaskFiles(c, env) ?? classifyInner(c, env);
  // a project program handed a word that says it migrates, seeds, resets, drops or publishes: node ace migration:run,
  // cargo run -- migrate, go run . db reset, python app.py --reset-db
  const runner = ['node', 'bun', 'deno', 'python', 'python3', 'ruby', 'php', 'java', 'tsx', 'ts-node', 'perl'].includes(plain(c.program ?? ''))
    || ['cargo', 'go', 'dotnet'].includes(plain(c.program ?? '')) && plainWords(c.args ?? [])[0] === 'run';
  // tools with task lists of their own (manage.py, artisan, console, rails) are judged by those lists instead
  const ownTasks = (c.args ?? []).some((a) => /(^|\/)(manage\.py|artisan|console|rails|rake)$/.test(a));
  if (['known', 'file'].includes(k.kind) && runner && !ownTasks) {
    const said = (c.args ?? []).map((w) => plain(w)).filter((w) => !/[/.]/.test(w) && !/^[\d=]/.test(w))
      .find((w) => (w.startsWith('-') ? /migrat|seed|reset|drop|wipe|publish|deploy|rollback|truncate/i.test(w) : riskyName(w)));
    if (said) k = { kind: 'unknown', what: `${plain(c.program)} … ${said}` };
  }
  if (k.kind === 'unknown' && env.allowed([plain(c.program), ...plainWords(c.args)], c.path)) {
    // a listed script of the project's own is still read: the list says what it is, not what it may do
    return c.path.includes('/') && !/[$`]/.test(c.path) ? { kind: 'file', path: c.path } : { kind: 'known' };
  }
  return k;
}

function classifyInner(c, env) {
  const prog = plain(c.program);
  const args = c.args;
  const unknown = (what) => ({ kind: 'unknown', what });
  // a quoted command line in the place of a program ("watch 'git push'") is read as the command line it is
  if (/\s/.test(c.path.trim()) && !/[$`]/.test(c.path)) return { kind: 'shell', texts: [c.path] };
  if (!prog || /^\d+$/.test(prog)) return unknown(c.path || '(empty)');
  if (!/^[A-Za-z0-9_.+@:-]+$/.test(prog) && !['[', '[['].includes(prog)) return unknown(c.path);
  const spec = SUBS[prog];

  // -- a program started by a path
  if (c.path.includes('/')) {
    const named = spec || ANY.has(prog) || INTERPRETERS.has(prog) || /^python\d?$/.test(prog);
    if (!named && TOOL_DIRS.test(c.path)) return unknown(c.path); // an installed tool nobody listed
    if (!named && env.inProject(c.path)) {
      // the project's own script: a shell script is read; any script whose name says it deploys is for the owner
      if (riskyTask(base(c.path).replace(/\.[a-z0-9]+$/i, ''))) return unknown(c.path);
      if (base(c.path) === 'manage.py') return classifyInner({ ...c, program: 'python3', path: 'python3', args: [c.path, ...args] }, env);
      // the words given to it say what it is asked to do: ./run.sh deploy, ./ops/tf apply, ./cli db:migrate
      const asked = plainWords(args).slice(0, 3).find((w) => riskyTask(w));
      if (asked) return unknown(`${c.path} ${asked}`);
      return { kind: 'file', path: c.path, name: base(c.path) };
    }
  }

  // -- interpreters given a script file: the file's name, and a shell script's text
  if (INTERPRETERS.has(prog) || /^python\d?$/.test(prog)) {
    if (prog === 'tsx' && args[0] === 'watch') return classifyInner({ ...c, args: args.slice(1) }, env);
    if (prog === 'ipython' && args.some((a) => /^(-c|--c)$/.test(a)) && /(^|\n|;)\s*!|%%?(sx|system|bash|sh|script)\b/.test(args.join(' '))) return unknown('ipython with shell commands');
    const values = new Set([...(INTERP_VALUES[prog] ?? []), ...(SHELLS.has(prog) ? args.filter((a) => /^[-+][a-zA-Z]*o$/.test(a)) : [])]);
    const at0 = first(args, values);
    // code given with -c / -e before the script (an option after the script belongs to the script)
    const code = args.slice(0, at0 === -1 ? args.length : at0).some((a) => /^-[a-zA-Z]*[ce]$/.test(a) && !SHELLS.has(prog) || a === '--eval' || a === '-p' || a === '--print' || SHELLS.has(prog) && /^-[a-zA-Z]*c[a-zA-Z]*$/.test(a));
    const i = code ? -1 : at0;
    if (/^python\d?$/.test(prog)) {
      const m = args.indexOf('-m');
      if (m !== -1 && (i === -1 || m < i)) {
        const mod = args[m + 1] ?? '';
        if (PY_RUNNERS.has(mod)) {
          // python -m cProfile scripts/x.py: the script after the module's own options runs
          const rest = args.slice(m + 2);
          const k = first(rest, set(mod === 'pdb' ? '-c --command' : '-o -s --outfile --sort -f --file -C --coverdir --ignore-module --ignore-dir'));
          if (mod === 'coverage' && rest[0] !== 'run') return { kind: 'known' };
          const r2 = mod === 'coverage' ? rest.slice(1) : rest;
          const k2 = mod === 'coverage' ? first(r2, set('--source --include --omit --rcfile --data-file -m')) : k;
          return k2 === -1 ? { kind: 'known' } : classifyInner({ ...c, program: 'python3', path: 'python3', args: r2.slice(k2) }, env);
        }
        if (SUBS[mod] || mod === 'pip' || mod === 'pipx') return mod === 'pip' || mod === 'pipx' ? { kind: 'known' } : classifyInner({ ...c, program: mod, path: mod, args: args.slice(m + 2) }, env);
        return PY_MODULES.has(mod) || PY_MODULES.has(mod.split('.')[0]) && mod.split('.')[0] !== 'pip' ? { kind: 'known' } : unknown(`${prog} -m ${mod}`);
      }
      if (i !== -1 && base(args[i]) === 'manage.py') {
        const task = args[first(args, new Set(), i + 1)] ?? '';
        const plan = task === 'migrate' && args.includes('--plan');
        return !plan && (MANAGE_RISKY.has(task) || riskyTask(task)) ? unknown(`manage.py ${task}`) : { kind: 'known' };
      }
    }
    if (i !== -1) {
      const file = args[i];
      if (/^https?:\/\//.test(file)) return unknown(`${prog} ${file}`);
      if (SUBS[base(file)]?.tasks) return classifyInner({ ...c, program: base(file), path: file, args: args.slice(i + 1) }, env); // php artisan, ruby bin/rails
      if (riskyTask(base(file).replace(/\.[a-z0-9]+$/i, ''))) return unknown(`${prog} ${file}`);
      if (SHELLS.has(prog) && TOOL_DIRS.test(file)) return { kind: 'known' }; // source .venv/bin/activate
      if (SHELLS.has(prog) && env.inProject(file)) return { kind: 'file', path: file, name: base(file) };
    }
    if (prog === 'deno' || prog === 'bun') { /* subcommands below */ } else return { kind: 'known' };
  }

  // -- programs known whatever their arguments, except for the options that run something else
  const guarded = guard(prog, args, c);
  if (guarded) return guarded;
  if (ANY.has(prog)) return { kind: 'known' };
  // "nc -z host port" only asks whether a port answers; any other use of nc carries data
  if (['nc', 'ncat', 'netcat'].includes(prog)) return args.some((a) => /^-[a-zA-Z]*z/.test(a)) ? { kind: 'known' } : unknown(prog);
  if (!spec) return unknown(prog);

  // a subcommand written as an option (brew --prefix x, pip --version) counts as that subcommand
  const optSub = args[0]?.startsWith('-') && spec.subs?.has(args[0]) ? 0 : -1;
  const at = optSub !== -1 ? 0 : first(args, spec.valueOpts);
  const sub = at === -1 ? null : args[at];
  const asksForHelp = helpOnly(args) || sub === 'help' || sub === null && args.some((a) => /^(-v|-V|--version)$/.test(a));
  if (spec.wrapper) {
    let i = 0;
    if (spec.skip && args[i] === spec.skip) i++;
    for (; i < args.length; i++) {
      if (args[i] === '--') { i++; break; }
      if (spec.wrapper.has(args[i])) { i++; continue; }
      if (args[i].startsWith('-') || /^[A-Za-z_][A-Za-z0-9_]*=/.test(args[i])) continue;
      break;
    }
    return i < args.length ? { kind: 'inner', at: i } : { kind: 'known' };
  }
  if (spec.pyRun && sub === spec.pyRun) {
    const r2 = args.slice(at + 1); const k2 = first(r2, set('--source --include --omit --rcfile --data-file --context --concurrency'));
    return k2 === -1 ? { kind: 'known' } : classifyInner({ ...c, program: 'python3', path: 'python3', args: r2.slice(k2) }, env);
  }
  if (spec.notebookRun && (sub === 'execute' || sub === 'run' || sub === 'nbconvert' && args.includes('--execute'))) {
    const nb = args.filter((a) => /\.ipynb$/.test(a));
    return nb.some((n) => riskyTask(base(n).replace(/\.ipynb$/, ''))) || !nb.length ? unknown(`jupyter ${sub}`) : { kind: 'known' };
  }
  if (spec.keyedConfig && sub === spec.keyedConfig) {
    // reading a setting is fine; setting one (a package index, a token, a channel) is for the owner
    const rest = args.slice(at + 1);
    const sets = rest.some((a) => /^--(add|set|append|prepend|remove|remove-key|unset)$/.test(a)) || plainWords(rest).length >= 2;
    return sets ? unknown(`${prog} config ${plainWords(rest).slice(0, 1).join('')}`.trim()) : { kind: 'known' };
  }
  if (spec.commandOpt) {
    const v = args.findIndex((a) => spec.commandOpt.has(a) || [...spec.commandOpt].some((o) => a.startsWith(o + '=')));
    if (v !== -1) return { kind: 'shell', texts: [args[v].includes('=') ? args[v].slice(args[v].indexOf('=') + 1) : args[v + 1] ?? ''] };
  }
  if (spec.dd && args.indexOf('--') !== -1 && args.indexOf('--') + 1 < args.length) return { kind: 'known' }; // the engine reads the command after "--"
  if (spec.shellArgs) {
    // concurrently "npm:build" is "npm run build"
    const texts = plainWords(args, spec.valueOpts).map((t) => t.replace(/^(npm|yarn|pnpm|bun):(.+)$/, (m, pm, name) => `${pm} run ${name}`));
    return { kind: 'shell', texts };
  }
  if (spec.scripts) return { kind: 'shell', texts: args.filter((a) => !a.startsWith('-')).map((n) => `npm run ${n}`) };
  if (spec.execOpt) {
    const x = args.findIndex((a) => spec.execOpt.has(a));
    return x !== -1 && args[x + 1] ? { kind: 'shell', texts: [args[x + 1]] } : { kind: 'known' };
  }
  if (spec.execArg) {
    // firebase emulators:exec "cmd": the command runs against the emulators
    const x = args.indexOf(spec.execArg);
    if (x !== -1) { const t = args[first(args, set('--only --project -P --import --config'), x + 1)]; return t ? { kind: 'shell', texts: [t] } : { kind: 'known' }; }
  }
  // docker pointed at another machine is not the local docker
  if (['docker', 'podman', 'nerdctl', 'docker-compose'].includes(prog)) {
    const before = at === -1 ? args : args.slice(0, at);
    if (c.env?.DOCKER_HOST || c.env?.DOCKER_CONTEXT || env.varOf('DOCKER_HOST') || env.varOf('DOCKER_CONTEXT')
      || before.some((a) => /^(-H|--host|--context|-c)(=|$)/.test(a) || /^-H\S/.test(a))) return unknown(`${prog} on another machine`);
  }
  if (['docker', 'podman', 'nerdctl', 'docker-compose'].includes(prog)) {
    const words2 = plainWords(args, spec.valueOpts);
    const compose = prog === 'docker-compose' || words2[0] === 'compose';
    const verb2 = compose ? words2[prog === 'docker-compose' ? 0 : 1] : words2[0];
    if (args.some((a) => /^--output(=|$)|^-o$/.test(a)) && args.some((a, i) => /type=(registry|image)[^ ]*push=true|type=registry/.test(a) || /^--output=.*(type=registry|push=true)/.test(a))) return unknown(`${prog} build that pushes an image`);
    if (compose && ['down', 'rm'].includes(verb2) && args.some((a) => a === '--volumes' || /^-[a-zA-Z]*v/.test(a))) return unknown(`${prog} ${verb2} that removes data volumes`);
    if (words2[0] === 'buildx' && words2[1] === 'imagetools' && words2[2] === 'create') return unknown(`${prog} buildx imagetools create`);
    if (words2[0] === 'volume' && ['rm', 'remove', 'prune'].includes(words2[1]) || words2[0] === 'system' && words2[1] === 'prune' && args.includes('--volumes')) return unknown(`${prog} ${words2.slice(0, 2).join(' ')}`);
  }
  // "go install ./cmd/app" builds the project's own code; "go install host/tool@latest" fetches someone else's
  if (prog === 'go' && sub === 'get' && args.some((a) => /^-u(=|$)/.test(a))) return unknown('go get -u');
  if (prog === 'uv' && args.some((a) => /^--with(-requirements|-editable)?(=|$)/.test(a))) return unknown('uv with extra packages');
  if (prog === 'uv' && sub === 'lock' && args.some((a) => /^(-U|--upgrade|-P|--upgrade-package)(=|$)/.test(a))) return unknown('uv lock --upgrade');
  if (spec.localOnly?.has(sub)) {
    const rest = args.slice(at + 1).filter((a) => !a.startsWith('-'));
    return rest.every((a) => a.startsWith('./') || a === '.' || a === './...') ? { kind: 'known' } : unknown(`${prog} ${sub} <package>`);
  }
  if (dryRunOf(prog, args) && spec.risky?.has(sub)) return { kind: 'known' };
  const isDry = dryRunOf(prog, args) || prog === 'git' && sub === 'push' && args.includes('-n');
  if (spec.risky && !isDry && !(spec.riskyExcept && spec.riskyExcept.has(sub))) {
    const lead = plainWords(args, spec.valueOpts).slice(0, 3);
    const hit = lead.find((a) => spec.risky.has(a)) ?? args.find((a) => a.startsWith('--') && spec.risky.has(a));
    if (hit) return unknown(`${prog} ${hit}`);
  }
  if (spec.pairs && at !== -1) {
    const pair = `${sub} ${args[first(args, spec.valueOpts, at + 1)] ?? ''}`;
    if (spec.pairs.includes(pair)) return { kind: 'known' };
    if (spec.pairs.some((p) => p.startsWith(sub + ' ')) && !spec.subs?.has(sub) && !spec.service?.has(sub)) return unknown(`${prog} ${pair.trim()}`);
  }
  if (prog === 'git') return gitKnown(c, args, sub, spec, env);
  if (prog === 'deno') {
    const pos = plainWords(args, set('--config -c --import-map --lock --cert --location --seed --v8-flags --inspect --env-file'));
    if (pos.slice(1).some((a) => /^(https?|jsr|npm):/.test(a)) && ['run', 'install', 'compile', 'eval', 'x', 'add'].includes(sub)) return unknown(`deno ${sub} of a remote module`);
    if (sub === 'run' && pos[1] && riskyTask(base(pos[1]).replace(/\.[a-z0-9]+$/i, ''))) return unknown(`deno run ${pos[1]}`);
    if (['publish', 'install', 'uninstall', 'add', 'remove', 'upgrade', 'deploy', 'x'].includes(sub)) return unknown(`deno ${sub}`);
  }
  if (prog === 'go' && sub === 'run') {
    const pkg = args[first(args, set('-C -exec -tags -ldflags -gcflags -mod -modfile -o -p'), at + 1)] ?? '';
    if (/@/.test(pkg) || /^[a-z0-9.-]+\.[a-z]{2,}\//i.test(pkg)) return unknown(`go run ${pkg}`);
    if (riskyTask(base(pkg).replace(/\.go$/, ''))) return unknown(`go run ${pkg}`);
  }
  if (prog === 'cargo' && sub === 'watch') {
    const texts = [...optValues(args, 's', ['--shell']), ...optValues(args, 'x', ['--exec']).map((x) => `cargo ${x}`)];
    return texts.length ? { kind: 'shell', texts } : { kind: 'known' };
  }
  if (prog === 'cargo' && sub === 'run') {
    const bin = optValue(args, '', ['--bin', '--example', '--package', '-p']) ?? '';
    if (riskyTask(bin)) return unknown(`cargo run ${bin}`);
  }
  if (spec.execSub && sub === spec.execSub && prog !== 'lerna') { const dd = args.indexOf('--', at); return dd !== -1 && dd + 1 < args.length ? { kind: 'inner', at: dd + 1 } : unknown(`${prog} exec`); }
  if (spec.scriptTasks || prog === 'lerna' && sub === 'run') {
    // turbo, nx and lerna run the package scripts of that name in the workspace packages: those are read
    const pos2 = plainWords(args, set('--filter -F --scope --ignore --concurrency --output-logs --graph --cache-dir --projects -p --exclude --configuration -c --parallel'));
    let tasks = [];
    if (prog === 'nx') {
      tasks = pos2[0] === 'run' ? pos2.slice(1).map((t) => t.split(':')[1] ?? t) : ['run-many', 'affected'].includes(pos2[0]) ? optValues(args, 't', ['--target', '--targets']).flatMap((t) => t.split(',')) : pos2.slice(0, 1);
    } else tasks = (pos2[0] === 'run' ? pos2.slice(1) : pos2).filter((t) => !t.includes('='));
    // a root script that only starts the same runner ("build": "turbo run build") is how the run began, not a task of it
    const runner = new RegExp(`(^|[\\s;&|(])(npx |pnpm (exec |dlx )?|yarn |bunx )?${prog}( |$)`);
    const found = tasks.flatMap((t) => env.script(t, { all: true }).concat(env.script(t))).filter((x) => !runner.test(x.text));
    if (found.length) return { kind: 'script', name: tasks.join(' '), list: found, extra: '' };
    const risky = tasks.find((t) => riskyTask(t));
    return risky ? unknown(`${prog} ${risky}`) : { kind: 'known' };
  }
  if (prog === 'lerna') {
    if (sub === spec.taskSub) { const n = plainWords(args.slice(at + 1)).slice(0, 1); return n.some(riskyTask) || args.some((a) => /^--scope=.*/.test(a) && false) ? unknown(`lerna run ${n[0]}`) : { kind: 'known' }; }
    if (sub === spec.execSub) { const dd = args.indexOf('--', at); return dd !== -1 && dd + 1 < args.length ? { kind: 'inner', at: dd + 1 } : unknown('lerna exec'); }
  }
  if (spec.sql) return sqlKnown(c, prog, args, at, sub, spec, asksForHelp);
  if (spec.service) return serviceKnown(prog, args, spec, asksForHelp);
  if (sub === null && prog === 'yarn' && !asksForHelp) return pmKnown(c, prog, args, at, sub, spec, env); // bare "yarn" installs
  if (sub === null) {
    return spec.bare || spec.tasks && spec.file !== 'make' && spec.file !== 'just' || spec.pm || asksForHelp || spec.subs?.has(args[0]) || ['git', 'docker', 'go', 'cargo'].includes(prog)
      ? spec.file ? taskFile(c, prog, args, spec, env) : { kind: 'known' } : spec.file ? taskFile(c, prog, args, spec, env) : unknown(prog);
  }
  if (typeof spec.runner === 'string' && sub === spec.runner) {
    const dd = args.indexOf('--', at);
    const inner = dd !== -1 ? dd + 1 : first(args, new Set([...set('-n --name -p --prefix --cwd'), ...(spec.valueOpts ?? [])]), at + 1);
    if (inner > 0 && inner < args.length && /\.(py|pyw)$/.test(args[inner])) return classifyInner({ ...c, program: 'python3', path: 'python3', args: args.slice(inner) }, env);
    return inner > 0 && inner < args.length ? { kind: 'inner', at: inner } : { kind: 'known' };
  }
  if (spec.runner === 0 && !spec.subs.has(sub)) return { kind: 'inner', at };
  if (spec.innerSubs?.[sub]) return { kind: 'inner', at };
  if (spec.bareOnlyMore?.has(sub)) return plainWords(args.slice(at + 1)).length === 0 && !args.some((a) => /^--(git-tag-version|sign-git-tag)/.test(a)) ? { kind: 'known' } : unknown(`${prog} ${sub} ${plainWords(args.slice(at + 1))[0] ?? ''}`.trim());
  if (spec.efSub && sub === spec.efSub) return args.includes('database') || args.includes('bundle') ? unknown(`${prog} ef database`) : { kind: 'known' };
  if (spec.startsCommand?.has(sub)) {
    const rest = args.slice(at + 1); const k = first(rest, spec.valueOpts);
    return k === -1 ? { kind: 'known' } : { kind: 'shell', texts: [rest.slice(k).join(' ')] };
  }
  if (spec.pm) return pmKnown(c, prog, args, at, sub, spec, env);
  if (spec.tasks) {
    if (spec.file) return taskFile(c, prog, args, spec, env);
    // a task runner: the names say what will run; every name on the line is looked at, option values too
    const names = [...args.slice(at).filter((a) => !a.startsWith('-')).slice(0, spec.tasks === 'first' ? 1 : 40),
      ...args.filter((a) => /^--?(target|targets|task|tasks|t|project|configuration|c)=/.test(a)).map((a) => a.slice(a.indexOf('=') + 1))];
    const all = names.flatMap((n) => n.split(','));
    const pretend = prog === 'artisan' && args.includes('--pretend') || prog === 'php' && args.includes('--pretend');
    const risky = pretend ? undefined : all.find((n) => riskyTask(n.split('=')[0]) || spec.riskyTasks?.has(n) || spec.riskyTasks?.has(n.split(':')[0]))
      ?? (spec.optionNames ? args.find((a) => a.startsWith('-') && riskyTask(a.replace(/^-+/, '').split('=')[0])) : undefined);
    return risky ? unknown(`${prog} ${risky}`) : { kind: 'known' };
  }
  if (spec.bareOnly?.has(sub)) return first(args, spec.valueOpts, at + 1) === -1 ? { kind: 'known' } : unknown(`${prog} ${sub} <package>`);
  return spec.subs?.has(sub) || asksForHelp || dryRunOf(prog, args) ? { kind: 'known' } : unknown(`${prog} ${sub}`);
}

/** Options of programs in the any-arguments list that run another program, reach another machine or write elsewhere. */
function guard(prog, args, c) {
  const unknown = (what) => ({ kind: 'unknown', what });
  const pos = args.filter((a) => !a.startsWith('-'));
  switch (prog) {
    case 'awk': case 'gawk': case 'mawk': case 'nawk': {
      const fi = args.findIndex((a) => a === '-f' || a === '--file' || a.startsWith('--file='));
      if (fi !== -1) return unknown(`${prog} -f`);
      const program = pos[0] ?? '';
      if (/\bsystem\s*\(|\|\s*(getline|&)|"[^"]*"\s*\|\s*getline|\|\s*"|\|&|\bclose\s*\(\s*"|\bfflush\s*\(\s*"/.test(program)) return unknown(`${prog} that runs a command`);
      return null;
    }
    case 'sed': case 'gsed': {
      const scripts = [...optValues(args, 'e', ['--expression'])];
      if (!scripts.length && pos[0]) scripts.push(pos[0]);
      if (args.some((a) => a === '-f' || a.startsWith('--file'))) return unknown(`${prog} -f`);
      const run = scripts.some((t) => /(^|[;\n{}]|[0-9$/]\s*|^\s*)e(\s|;|$)/.test(t) || /s(.)(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[gpiImM0-9]*e/.test(t));
      const write = scripts.some((t) => /(^|[;\n{}]|[0-9$/]\s*)[wW]\s+\S/.test(t) || /s(.)(?:\\.|(?!\1).)*\1(?:\\.|(?!\1).)*\1[gpiImMe0-9]*w\s+\S/.test(t));
      return run ? unknown(`${prog} that runs a command`) : write ? unknown(`${prog} that writes a file`) : null;
    }
    case 'tar': case 'gtar': case 'bsdtar':
      if (args.some((a) => /^--(to-command|checkpoint-action|use-compress-program|info-script|new-volume-script|rsh-command|rmt-command)(=|$)/.test(a) || /^-[a-zA-Z]*[IF]$/.test(a))) return unknown(`${prog} that runs a command`);
      if (optValues(args, 'f', ['--file']).some((f) => /^[^/]+:/.test(f) && !/^[A-Za-z]:\\/.test(f))) return unknown(`${prog} on another machine`);
      return null;
    case 'vim': case 'vi': case 'nvim': case 'view': case 'ex': case 'vimdiff':
      return args.some((a) => /^\+/.test(a) || ['-c', '--cmd', '-S', '-s', '-u', '-es', '-Es', '--headless', '-x'].includes(a)) ? unknown(`${prog} with commands`) : null;
    case 'emacs': case 'emacsclient':
      return args.some((a) => /^(--eval|-l|--load|-f|--funcall|--batch|-batch|--script|-x|-e)(=|$)/.test(a)) ? unknown(`${prog} with code`) : null;
    case 'code': case 'cursor': case 'subl': case 'codium': case 'code-insiders':
      return args.some((a) => /^--(install-extension|uninstall-extension|extensions-dir|add-mcp|user-data-dir|enable-proposed-api|tunnel|serve-web)(=|$)/.test(a) || a === 'tunnel' || a === 'serve-web') ? unknown(`${prog} that installs or serves`) : null;
    case 'rsync':
      return args.some((a) => /^(-e|--rsh|--rsync-path)(=|$)/.test(a) || /^-[a-zA-Z]*e$/.test(a)) ? unknown('rsync with a remote command') : null;
    case 'scp': case 'sftp':
      return args.some((a, i) => a === '-S' || a === '-o' && /proxycommand|localcommand/i.test(args[i + 1] ?? '') || /^-o(proxycommand|localcommand)/i.test(a)) ? unknown(`${prog} with a command`) : null;
    case 'sort':
      return args.some((a) => /^--compress-program(=|$)/.test(a)) ? unknown('sort that runs a command') : null;
    case 'man':
      return args.some((a) => /^(-P|--pager|-H|--html|-B|--browser)(=|$)/.test(a)) ? unknown('man with a program') : null;
    case 'zip':
      return args.some((a) => /^(-TT|--unzip-command)(=|$)/.test(a)) ? unknown('zip that runs a command') : null;
    case 'curl':
      return args.some((a) => /^(-K|--config)(=|$)/.test(a)) ? unknown('curl with options from a file') : null;
    case 'git': return null;
    case 'mkcert': return args.some((a) => /^-(install|uninstall)$/.test(a)) ? unknown('mkcert -install') : { kind: 'known' };
    case 'less': case 'more':
      return c.env?.LESSOPEN || c.env?.LESSCLOSE || args.some((a) => /^\+.*!/.test(a) || /^--?(lesskey|init|use-editor)/.test(a)) ? unknown(`${prog} with a command`) : null;
    case 'open': case 'xdg-open':
      // opening a script or an app runs it
      return args.some((a) => /\.(command|app|tool|sh|workflow|pkg|mpkg|terminal|scpt|jar|exe)\/?$/i.test(a) || /^-a$/.test(a) && false) ? unknown(`${prog} of a program`) : null;
    default: return null;
  }
}

/** git: subcommands are known, but a few options turn any of them into a program run or data sent elsewhere. */
function gitKnown(c, args, sub, spec, env) {
  const unknown = (what) => ({ kind: 'unknown', what });
  const keyOf = (kv) => String(kv).split('=')[0];
  if (args.some((a, i) => args[i - 1] === '-c' && GIT_COMMAND_KEYS.test(keyOf(a)) || /^--config-env=/.test(a))) return unknown('git -c with a command or another destination');
  if (Object.keys(c.env ?? {}).some((k) => /^GIT_(SSH|SSH_COMMAND|EDITOR|SEQUENCE_EDITOR|EXTERNAL_DIFF|PAGER|ASKPASS|PROXY_COMMAND|EXEC_PATH|CONFIG_COUNT|CONFIG_PARAMETERS|TEMPLATE_DIR)$/.test(k))) return unknown('git with a command in its environment');
  if (args.some((a) => /^(--upload-pack|--receive-pack|-u|--exec|--template|--separate-git-dir)(=|$)/.test(a) && !(a === '-u' && ['add', 'commit', 'stash', 'push', 'branch'].includes(sub)))) return unknown(`git ${sub} with a program option`);
  const rest = args.slice(args.indexOf(sub) + 1);
  if (sub === 'grep' && rest.some((a) => /^(-O|--open-files-in-pager)/.test(a))) return unknown('git grep with a pager program');
  if (optValues(rest, '', ['--config']).concat(rest.filter((a, i) => rest[i - 1] === '-c' && ['clone', 'submodule'].includes(sub))).some((kv) => GIT_COMMAND_KEYS.test(keyOf(kv)))) return unknown(`git ${sub} --config with a command`);
  if (sub === 'config') {
    const reading = rest.some((a) => /^(--get|--get-all|--get-regexp|--list|-l|--show-origin|--show-scope|--name-only)$/.test(a)) || rest.filter((a) => !a.startsWith('-')).length <= 1;
    const key = rest.filter((a) => !a.startsWith('-') && !/^(-f|--file)$/.test(a))[0] ?? '';
    if (!reading && GIT_COMMAND_KEYS.test(key.replace(/^(set|unset|unset-all|add)$/, rest.filter((a) => !a.startsWith('-'))[1] ?? ''))) return unknown(`git config ${key}`);
    return { kind: 'known' };
  }
  if (sub === 'submodule' && rest.filter((a) => !a.startsWith('-'))[0] === 'foreach') {
    const cmd = rest.filter((a) => !a.startsWith('-')).slice(1);
    return cmd.length ? { kind: 'shell', texts: [cmd.join(' ')] } : { kind: 'known' };
  }
  if (sub === 'bisect' && rest[0] === 'run') return rest.length > 1 ? { kind: 'shell', texts: [rest.slice(1).map(quote).join(' ')] } : { kind: 'known' };
  if (sub === 'rebase' || sub === 'cherry-pick') {
    const x = optValues(rest, 'x', ['--exec']);
    if (x.length) return { kind: 'shell', texts: x };
  }
  if (['difftool', 'mergetool'].includes(sub) && rest.some((a) => /^(-x|--extcmd|-t|--tool)(=|$)/.test(a))) return unknown(`git ${sub} with a program`);
  if (sub === 'archive' && rest.some((a) => /^--remote(=|$)/.test(a))) return unknown('git archive from another machine');
  if (sub === 'instaweb' || sub === 'daemon' || sub === 'http-backend' || sub === 'web--browse') return unknown(`git ${sub}`);
  if (sub && !spec.subs.has(sub) && !['-h', '--help', '--version', 'version', 'help'].includes(sub)) return unknown(`git ${sub}`);
  return { kind: 'known' };
}

/** For the engine's cloud rules: does this hosted-service command only read? */
export function serviceReads(prog, args) {
  const spec = SUBS[prog];
  return Boolean(spec?.service) && serviceKnown(prog, args, spec, helpOnly(args)).kind === 'known';
}

/** Hosted-service tools: known when the verb reads. The verb is the first word that reads or writes; for aws, the operation. */
function serviceKnown(prog, args, spec, asksForHelp) {
  const unknown = (what) => ({ kind: 'unknown', what });
  if (asksForHelp) return { kind: 'known' };
  // a local emulator (localstack, dynamodb-local) is not a live system
  const endpoint = optValue(args, '', ['--endpoint-url', '--endpoint']);
  if (endpoint && /^(https?:\/\/)?(localhost|127\.\d+\.\d+\.\d+|\[::1\]|0\.0\.0\.0)(:\d+)?(\/|$)/.test(endpoint)) return { kind: 'known' };
  const lead = plainWords(args, spec.valueOpts ?? new Set(), spec.valueAll).slice(0, 5);
  if (dryRunOf(prog, args)) return { kind: 'known' };
  if (prog === 'netlify' && args.includes('--live')) return unknown('netlify dev --live');
  const own = lead.find((w, i) => !(spec.nouns?.has(w) && i < 2));
  if (spec.service.has(own) && !lead.some((w) => w !== own && RISKY_TASK.test(w))) return { kind: 'known' };
  if (prog === 'gh' && lead[0] === 'api') {
    // a plain "gh api <path>" is a GET; a method or a field makes it a change; a GraphQL query reads, a mutation writes
    const method = optValue(args, 'X', ['--method']);
    if (lead[1] === 'graphql' && method === null && !args.includes('--input')) return /\bmutation\b/.test(args.join(' ')) ? unknown('gh api graphql mutation') : { kind: 'known' };
    return (method === null || /^get$/i.test(method)) && !args.some((a) => /^(-f|-F|--field|--raw-field|--input)$/.test(a) || /^--(field|raw-field|input)=/.test(a) || /^-[fF]\S/.test(a))
      ? { kind: 'known' } : unknown('gh api with a method or fields');
  }
  if (spec.verbAt !== undefined) {
    const w = lead[spec.verbAt] ?? '';
    return reads(w) && !writes(w) ? { kind: 'known' } : unknown(`${prog} ${lead.slice(0, spec.verbAt + 1).join(' ')}`);
  }
  for (const [i, w] of lead.entries()) {
    if (spec.nouns?.has(w) && i < 2) continue;
    if (writes(w)) return unknown(`${prog} ${lead.slice(0, i + 1).join(' ')}`);
    if (reads(w)) return { kind: 'known' };
  }
  return unknown(lead.length ? `${prog} ${lead[0]}` : prog);
}

/** Database clients: known for statements given on the command line that only read. */
function sqlKnown(c, prog, args, at, sub, spec, asksForHelp) {
  const unknown = (what) => ({ kind: 'unknown', what });
  if (helpOnly(args) || args.includes('--version') || args.some((a) => ['-l', '--list'].includes(a))) return { kind: 'known' };
  if (prog !== 'redis-cli' && (optValues(args, 'f', ['--file']).length || args.some((a) => /^--init-command(=|$)|^--execute-file|^-i$|^--input-file/.test(a)))) return unknown(`${prog} with statements from a file or an init command`);
  if (spec.sql === 'mongo') {
    const code = optValues(args, '', ['--eval']).join('\n') + '\n' + (c.heredoc || '');
    return code.trim() && MONGO_READ.test(code) && !MONGO_WRITE.test(code) && !c.pipedFrom && !c.inputs?.length ? { kind: 'known' } : unknown(`${prog} with code that may change data`);
  }
  const words2 = spec.sql === 'words' ? plainWords(args, spec.valueOpts).slice(1) : [];
  const given = [...optValues(args, 'c', ['--command']), ...optValues(args, 'e', ['--execute']), ...optValues(args, 'q', ['--query'])];
  let text = given.length ? given.join(';\n') : c.heredoc ? c.heredoc : words2.length ? words2.join(';\n') : prog === 'redis-cli' && sub ? plainWords(args, spec.valueOpts).join(' ') : null;
  if (text !== null && c.heredoc && given.length) text += '\n' + c.heredoc;
  // a scratch database in the temp folder or in memory is nobody's data; dot-commands still run programs there
  const scratch = spec.sql === 'words' && /^(:memory:|\/tmp\/|\/private\/tmp\/|\/var\/folders\/)/.test(plainWords(args, spec.valueOpts)[0] ?? '');
  if (text !== null && DOT_EFFECTS.test(text)) return unknown(`${prog} with a dot-command that runs a program or opens another file`);
  if (scratch && !/\battach\b/i.test(text ?? '')) return { kind: 'known' };
  const statements = (text ?? '').split(/;|\n/).map((t) => t.trim()).filter((t) => t && !t.startsWith('--'));
  const readsOnly = statements.length > 0 && statements.every((t) => SQL_READ.test(t) && !SQL_WRITE.test(t.replace(/'[^']*'/g, "''")) && !SQL_EFFECTS.test(t));
  return text !== null && readsOnly && !c.pipedFrom && !c.inputs?.length
    ? { kind: 'known' } : unknown(text === null ? `${prog} with statements the gate cannot read` : `${prog} with a statement that changes data`);
}

/** npm, pnpm, yarn, bun: scripts are read with the words given after them; tools in node_modules/.bin run as themselves. */
function pmKnown(c, prog, args, at, sub, spec, env) {
  const unknown = (what) => ({ kind: 'unknown', what });
  // which package.json: a workspace, a folder, or every workspace package
  const scope = {
    workspace: prog === 'npm' ? optValue(args, 'w', ['--workspace']) : prog === 'pnpm' ? optValue(args, 'F', ['--filter']) : prog === 'bun' ? optValue(args, '', ['--filter']) : null,
    dir: prog === 'npm' ? optValue(args, '', ['--prefix']) : prog === 'pnpm' ? optValue(args, 'C', ['--dir']) : optValue(args, '', ['--cwd']),
    all: args.some((a) => ['-r', '--recursive', '-ws', '--workspaces'].includes(a)),
  };
  if (prog === 'yarn' && sub === 'workspace') {
    // "yarn workspace web build" is "yarn build" in that package
    const name = first(args, spec.valueOpts, at + 1);
    if (name === -1 || name + 1 >= args.length) return { kind: 'known' };
    return pmKnown({ ...c, args: args.slice(name + 1) }, prog, args.slice(name + 1), 0, args[name + 1], spec, { ...env, script: (n) => env.script(n, { workspace: args[name] }) });
  }
  if (prog === 'yarn' && sub === 'workspaces' && args[at + 1] === 'foreach') {
    const k = first(args, set('--from --include --exclude -j --jobs --since'), at + 2);
    return k === -1 ? { kind: 'known' } : pmKnown({ ...c, args: args.slice(k) }, prog, args.slice(k), 0, args[k], spec, { ...env, script: (n) => env.script(n, { all: true }) });
  }
  if ((prog === 'npm' && ['exec', 'x'].includes(sub) || prog === 'pnpm' && sub === 'exec') && optValue(args, 'c', ['--call']) !== null) return { kind: 'shell', texts: [optValue(args, 'c', ['--call'])] };
  if (prog === 'yarn' && sub === 'node') return classifyInner({ ...c, program: 'node', path: 'node', args: args.slice(at + 1) }, env);
  if (prog === 'bun' && ['x'].includes(sub)) return { kind: 'inner', at: first(args, set(''), at + 1) };
  // installing runs the project's own install hooks (preinstall, install, postinstall, prepare): those are read
  const installs = !sub && prog === 'yarn' || ['install', 'i', 'ci', 'add'].includes(sub) && !args.includes('--ignore-scripts');
  if (installs) {
    const hooks = ['preinstall', 'install', 'postinstall', 'prepare'].flatMap((n) => env.script(n, scope));
    if (hooks.length) return { kind: 'script', name: `${prog} ${sub ?? 'install'}`, list: hooks, extra: '' };
  }
  // "npm run build", "npm test", and the short forms "yarn build" / "pnpm build"
  const viaRun = ['run', 'run-script', 'rum', 'urn'].includes(sub);
  const lifecycle = ['test', 't', 'tst', 'start', 'stop', 'restart'].includes(sub) ? sub.replace(/^t(st)?$/, 'test') : null;
  const nameAt = viaRun ? first(args, spec.valueOpts, at + 1) : at;
  const name = viaRun ? args[nameAt] : lifecycle ?? (spec.subs.has(sub) || spec.bareOnly?.has(sub) ? null : sub);
  if (name) {
    // the words after the name are passed to the script: npm after "--", the others directly
    const after = args.slice(nameAt + 1);
    const extra = (prog === 'npm' ? (after.includes('--') ? after.slice(after.indexOf('--') + 1) : []) : after.filter((a) => a !== '--')).map(quote).join(' ');
    const found = env.script(name, scope);
    if (found.length) return { kind: 'script', name, list: found, extra, also: ['pre' + name, 'post' + name].flatMap((n) => env.script(n, scope)) };
    if (/\.(m?[jt]sx?|cjs|mts|cts)$/.test(name)) return riskyTask(base(name).replace(/\.[a-z0-9]+$/i, '')) ? unknown(`${prog} run ${name}`) : { kind: 'known' }; // "bun run index.ts" runs a file
    if (spec.bins && !lifecycle && (viaRun || env.localBin(sub))) return { kind: 'inner', at: viaRun ? nameAt : at }; // "yarn run prisma" runs the program
    if (viaRun || lifecycle) return riskyTask(name) ? unknown(`${prog} run ${name}`) : { kind: 'known' };
    if (/\.(m?[jt]sx?|cjs)$/.test(sub)) return riskyTask(base(sub).replace(/\.[a-z0-9]+$/i, '')) ? unknown(`${prog} ${sub}`) : { kind: 'known' }; // "bun index.ts" runs a file
    // a script of a workspace package the gate cannot find: the name decides
    return (scope.all || scope.workspace || scope.dir) && !riskyTask(name) && !PM_WORDS.has(name) ? { kind: 'known' } : unknown(`${prog} ${sub}`);
  }
  if (viaRun) return { kind: 'known' }; // "npm run" alone lists the scripts
  if (spec.bareOnly?.has(sub)) return first(args, spec.valueOpts, at + 1) === -1 ? { kind: 'known' } : unknown(`${prog} ${sub} <package>`);
  return { kind: 'known' };
}

/** make and just: the recipe of each target named (or the default one) is read and checked like a typed command. */
/**
 * Task files besides Makefiles and justfiles: Taskfile.yml (task), composer.json scripts, deno.json tasks, a Rakefile.
 * What a task runs is read and checked like a typed command; a file that cannot be read leaves the task's name.
 */
function otherTaskFiles(c, env) {
  const prog = plain(c.program ?? '');
  const args = c.args ?? [];
  const words = plainWords(args);
  const shell = (name, lines, file) => (lines.length ? { kind: 'shell', texts: [lines.join('\n')], name, label: `${prog} ${name} (${file})`, dir: '.' } : { kind: 'known' });
  const byName = (name) => (riskyTask(name) ? { kind: 'unknown', what: `${prog} ${name}` } : { kind: 'known' });
  if (prog === 'task' || prog === 'go-task') {
    if (args.some((a) => /^(-l|--list|--list-all|-a|--dry|-n|--summary|--help|-h|--version|--init|-i)$/.test(a))) return { kind: 'known' };
    const file = ['Taskfile.yml', 'Taskfile.yaml', 'taskfile.yml', 'taskfile.yaml'].find((f) => env.readFile(f) !== null);
    const name = words.find((w) => !w.includes('=')) ?? 'default';
    if (!file) return byName(name);
    const tasks = parseTaskfile(env.readFile(file));
    const seen = new Set(); const lines = [];
    const visit = (t, d) => { if (seen.has(t) || d > 4) return; seen.add(t); const x = tasks.get(t); if (!x) return; for (const dep of x.deps) visit(dep, d + 1); lines.push(...x.cmds); };
    visit(name, 0);
    if (!tasks.has(name)) return byName(name);
    return shell(name, lines, file);
  }
  if (prog === 'composer') {
    const sub = words[0];
    const name = ['run', 'run-script'].includes(sub) ? words[1] : sub;
    let scripts = null;
    try { scripts = JSON.parse(env.readFile('composer.json') ?? 'null')?.scripts ?? null; } catch { /* unreadable */ }
    if (!name || !scripts || !(name in scripts)) return ['run', 'run-script'].includes(sub) && name ? byName(name) : null;
    const body = [].concat(scripts[name]).filter((x) => typeof x === 'string').map((x) => x.replace(/^@php /, 'php ').replace(/^@composer /, 'composer ').replace(/^@(\S+)$/, 'composer run $1'));
    return shell(name, body, 'composer.json');
  }
  if (prog === 'deno' && words[0] === 'task') {
    const name = words[1];
    if (!name) return { kind: 'known' };
    let tasks = null;
    for (const f of ['deno.json', 'deno.jsonc']) { try { const t = env.readFile(f); if (t !== null) { tasks = JSON.parse(t.replace(/^\s*\/\/.*$/gm, '')).tasks ?? null; break; } } catch { /* unreadable */ } }
    if (!tasks || !(name in tasks)) return byName(name);
    const t = tasks[name];
    return shell(name, [typeof t === 'string' ? t : t?.command ?? ''].filter(Boolean), 'deno.json');
  }
  if (prog === 'rake') {
    if (args.some((a) => /^(-T|--tasks|-D|--describe|-P|--prereqs|-n|--dry-run|-W|--where|--help|-h|--version|-V)$/.test(a))) return { kind: 'known' };
    const text = env.readFile('Rakefile') ?? env.readFile('rakefile');
    const names = words.filter((w) => !w.includes('=')).map((w) => w.replace(/\[.*$/, ''));
    const wanted = names.length ? names : ['default'];
    if (text === null) return wanted.find(riskyTask) ? { kind: 'unknown', what: `rake ${wanted.find(riskyTask)}` } : { kind: 'known' };
    const tasks = parseRakefile(text);
    const seen = new Set(); const lines = [];
    const visit = (t, d) => { if (seen.has(t) || d > 4) return; seen.add(t); const x = tasks.get(t); if (!x) return; for (const dep of x.deps) visit(dep, d + 1); lines.push(...x.cmds); if (x.ruby) lines.push('__ruby_code__'); };
    for (const t of wanted) visit(t, 0);
    const hidden = wanted.find((t) => !tasks.has(t) && riskyTask(t));
    if (hidden) return { kind: 'unknown', what: `rake ${hidden}` };
    // a task that runs Ruby besides shell commands is judged by its name; its shell commands are read
    const ruby = lines.includes('__ruby_code__');
    const risky = ruby && wanted.find(riskyTask);
    if (risky) return { kind: 'unknown', what: `rake ${risky}` };
    return shell(wanted.join(' '), lines.filter((l) => l !== '__ruby_code__'), 'Rakefile');
  }
  return null;
}

/** Taskfile.yml: task name -> {cmds, deps}. Enough of YAML for the documented forms of "cmds" and "deps". */
function parseTaskfile(text) {
  const tasks = new Map();
  let inTasks = false; let cur = null; let list = null; let taskIndent = -1;
  for (const raw of text.split('\n')) {
    if (/^\s*(#|$)/.test(raw)) continue;
    const indent = raw.length - raw.trimStart().length;
    const line = raw.trim();
    if (indent === 0) { inTasks = /^tasks:\s*$/.test(line); cur = null; continue; }
    if (!inTasks) continue;
    if (taskIndent === -1) taskIndent = indent;
    if (indent === taskIndent && /^['"]?[\w:.-]+['"]?:/.test(line)) {
      const name = line.replace(/:.*$/, '').replace(/['"]/g, '');
      cur = { cmds: [], deps: [] }; tasks.set(name, cur); list = null;
      const inline = /^[^:]+:\s*(.+)$/.exec(line);
      if (inline && !/^[|>]/.test(inline[1])) cur.cmds.push(inline[1].replace(/^['"]|['"]$/g, ''));
      continue;
    }
    if (!cur) continue;
    const key = /^(cmds|cmd|deps):\s*(.*)$/.exec(line);
    if (key) {
      list = key[1] === 'deps' ? 'deps' : 'cmds';
      if (key[2] && key[2] !== '|' && key[2] !== '>') {
        if (list === 'deps') cur.deps.push(...key[2].replace(/[[\]]/g, '').split(',').map((x) => x.trim()).filter(Boolean));
        else cur.cmds.push(key[2].replace(/^['"]|['"]$/g, ''));
      }
      continue;
    }
    const item = /^-\s*(?:(cmd|task):\s*)?(.+)$/.exec(line);
    if (item && list) {
      const v = item[2].replace(/^['"]|['"]$/g, '');
      if (list === 'deps' || item[1] === 'task') cur.deps.push(v); else cur.cmds.push(v);
    } else if (list === 'cmds' && !/^\w+:/.test(line)) cur.cmds.push(line);
    else list = /^\w+:/.test(line) ? null : list;
  }
  return tasks;
}

/** Rakefile: task name -> {cmds (the sh/system strings), deps, ruby (whether other Ruby runs in it)}. */
function parseRakefile(text) {
  const tasks = new Map();
  const blocks = text.split(/^(?=\s*(?:task|desc|namespace)\b)/m);
  for (const b of blocks) {
    const head = /^\s*task\s*\(?\s*:?["']?([\w:]+)["']?\s*(?:=>|:)?\s*(\[[^\]]*\]|:?["']?[\w:]+["']?)?/.exec(b);
    if (!head) continue;
    const name = head[1].replace(/:+$/, '');
    const deps = (head[2] ?? '').replace(/[[\]:'"]/g, ' ').split(/[\s,]+/).filter(Boolean);
    const cmds = [...b.matchAll(/\b(?:sh|system|exec)\s*\(?\s*(["'])((?:\\.|(?!\1).)*)\1|`([^`]*)`|%x\{([^}]*)\}/g)].map((m) => m[2] ?? m[3] ?? m[4]);
    const body = b.replace(/^[^\n]*\n?/, '');
    const ruby = body.split('\n').some((l) => l.trim() && !/^\s*(end|#|sh\b|system\b|exec\b|`|puts\b|desc\b)/.test(l));
    tasks.set(name, { cmds, deps, ruby });
  }
  return tasks;
}

function taskFile(c, prog, args, spec, env) {
  const unknown = (what) => ({ kind: 'unknown', what });
  if (prog !== 'just' && args.some((a) => /^-[a-zA-Z]*[nq]$/.test(a) && !a.startsWith('--') || /^--(dry-run|just-print|recon|question)$/.test(a))) return { kind: 'known' };
  if (prog === 'just' && args.some((a) => /^(-n|--dry-run|-l|--list|--summary|--show|-s|--evaluate|--dump|--variables|--fmt|--check|--init|--choose)$/.test(a))) return { kind: 'known' };
  const dir = (prog === 'just' ? optValue(args, 'd', ['--working-directory']) : optValue(args, 'C', ['--directory'])) ?? '.';
  const fileOpt = prog === 'just' ? optValue(args, 'f', ['--justfile']) : optValue(args, 'f', ['--file', '--makefile']);
  const names = prog === 'just' ? ['justfile', 'Justfile', '.justfile'] : ['GNUmakefile', 'makefile', 'Makefile'];
  let text = null; let used = null;
  for (const n of fileOpt ? [fileOpt] : names) {
    const p = n.startsWith('/') || dir === '.' ? n : `${dir}/${n}`; // make -C dir -f file reads dir/file
    const t = env.readFile(p);
    if (t !== null) { text = t; used = p; break; }
  }
  const valueOpts = spec.valueOpts ?? new Set();
  const targets = plainWords(args, valueOpts).filter((a) => !a.includes('='));
  const vars = Object.fromEntries(plainWords(args, valueOpts).filter((a) => /^[A-Za-z_][A-Za-z0-9_]*=/.test(a)).map((a) => [a.slice(0, a.indexOf('=')), a.slice(a.indexOf('=') + 1)]));
  if (text === null) {
    // the file cannot be read: its name, the folder and the targets say what they can
    const risky = [...targets, fileOpt ?? '', dir === '.' ? '' : base(dir)].find((n) => n && riskyTask(base(n).replace(/\.(mk|make|just)$/i, '')));
    return risky ? unknown(`${prog} ${risky}`) : { kind: 'known' };
  }
  // "include mk/ops.mk": the included files' rules are rules of this Makefile
  let missingInclude = false;
  const withIncludes = (t, depth) => t.replace(/^\s*-?s?include\s+(.+)$/gm, (m, files) => (depth > 3 ? '' : files.trim().split(/\s+/).map((f) => {
    const p = f.startsWith('/') || dir === '.' ? f : `${dir}/${f}`;
    const x = /[$*?]/.test(f) ? null : env.readFile(p);
    if (x === null) { missingInclude = true; return ''; }
    return withIncludes(x, depth + 1);
  }).join('\n')));
  if (prog !== 'just') text = withIncludes(text, 0);
  const recipes = prog === 'just' ? parseJustfile(text) : parseMakefile(text, vars);
  const wanted = targets.length ? targets : recipes.first ? [recipes.first] : [];
  const seen = new Set(); const lines = [];
  const visit = (t, depth) => {
    if (seen.has(t) || depth > 4 || seen.size > 60) return;
    seen.add(t);
    const r = recipes.rules.get(t);
    if (!r) return;
    for (const d of r.deps) visit(d, depth + 1);
    lines.push(...r.lines);
  };
  for (const t of wanted) visit(t, 0);
  const named = wanted.find((t) => spec.riskyTasks?.has(t));
  if (named) return unknown(`${prog} ${named}`);
  const missing = wanted.filter((t) => !recipes.rules.has(t) && (riskyTask(t) || missingInclude && !/^(all|build|test|check|lint|clean|fmt|format|help)$/.test(t)));
  if (missing.length) return unknown(`${prog} ${missing[0]}`);
  return lines.length ? { kind: 'shell', texts: [lines.join('\n')], name: wanted.join(' '), label: `${prog} ${wanted.join(' ')} (${used})`, dir } : { kind: 'known' };
}

/** Targets of a Makefile: name -> {deps, lines}. Variables set in the file or on the command line are filled in. */
function parseMakefile(text, cliVars) {
  const vars = { ...cliVars };
  const rules = new Map(); let first = null; let current = null;
  const lines = text.replace(/\\\n/g, ' ').split('\n');
  const fill = (s, n = 0) => (n > 5 ? s : s.replace(/\$[({]([A-Za-z_][A-Za-z0-9_.-]*)[)}]/g, (m, k) => (k in vars ? fill(vars[k], n + 1) : '__MAKEVAR__')).replace(/\$\$/g, '$'));
  for (const raw of lines) {
    if (current && /^\t/.test(raw)) { const l = raw.replace(/^\t+/, '').replace(/^[@+-]+/, ''); if (l.trim()) current.lines.push(fill(l)); continue; }
    if (/^\s*(#|$)/.test(raw)) { if (!/^\t/.test(raw)) continue; }
    const v = /^\s*(?:export\s+|override\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*(\?|:|::|\+|!)?=\s*(.*)$/.exec(raw);
    if (v) { if (!(v[1] in cliVars)) vars[v[1]] = v[2] === '+' && vars[v[1]] ? `${vars[v[1]]} ${v[3]}` : v[3]; current = null; continue; }
    const r = /^([^:=#\t][^:=#]*?)\s*::?\s*([^=].*)?$/.exec(raw);
    if (r && !/^\s/.test(raw)) {
      const deps = (r[2] ?? '').split(';')[0].split(/\s+/).filter(Boolean).map((d) => fill(d));
      const inline = (r[2] ?? '').includes(';') ? r[2].slice(r[2].indexOf(';') + 1).trim() : '';
      current = { deps, lines: inline ? [fill(inline)] : [] };
      for (const name of r[1].split(/\s+/).filter(Boolean).map((n) => fill(n))) {
        if (name.startsWith('.')) continue;
        rules.set(name, current);
        if (!first && !name.includes('%')) first = name;
      }
      continue;
    }
    current = null;
  }
  return { rules, first };
}

/** Recipes of a justfile: name -> {deps, lines}. */
function parseJustfile(text) {
  const rules = new Map(); let first = null; let current = null;
  for (const raw of text.split('\n')) {
    if (current && /^[ \t]+\S/.test(raw)) { const l = raw.trim().replace(/^[@-]+/, ''); current.lines.push(l.replace(/\{\{[^}]*\}\}/g, '__JUSTVAR__')); continue; }
    if (/^\s*(#|\[|$)/.test(raw) || /^(set|alias|export|import|mod)\s/.test(raw) || /^[A-Za-z_][\w-]*\s*:=/.test(raw)) { current = null; continue; }
    const r = /^@?([A-Za-z_][\w-]*)([^:]*):(?!=)\s*(.*)$/.exec(raw);
    if (r) {
      current = { deps: r[3].split(/\s+/).filter((d) => /^[A-Za-z_][\w-]*$/.test(d)), lines: [] };
      rules.set(r[1], current);
      if (!first) first = r[1];
      continue;
    }
    current = null;
  }
  return { rules, first };
}
