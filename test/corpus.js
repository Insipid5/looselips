// The detection corpus, built at runtime (nothing token-shaped is committed).
// positives: lines with the secrets that must be found. negatives: lines where nothing may be found.

import { makeFaker } from '../src/fake.js';

const j = (...p) => p.join('');
const esc = (s) => JSON.stringify(s).slice(1, -1); // as it appears inside a JSON string

export function buildCorpus(seed = 42) {
  const f = makeFaker(seed);
  const positives = [];
  const P = (line, secrets, json = false, note = '') => positives.push({ line, secrets: [].concat(secrets), json, note });

  for (let i = 0; i < 3; i++) {
    const gh = f.github();
    P(`export GITHUB_TOKEN=${gh}`, gh, false, 'shell export');
    const gh2 = f.github();
    P(`      "GITHUB_PERSONAL_ACCESS_TOKEN": "${gh2}"`, gh2, true, 'mcp env');
    const stripe = f.stripe();
    const openai = f.openai();
    P(JSON.stringify({ type: 'tool_result', content: `NODE_ENV=production\nSTRIPE_SECRET_KEY=${stripe}\nOPENAI_API_KEY=${openai}\n` }), [stripe, openai], true, '.env dump in transcript');
    const pg = f.password(13);
    P(`      "Bash(PGPASSWORD=${pg} psql -h db.internal -U app -c 'select 1')",`, pg, true, 'allow-rule PGPASSWORD');
    const my = f.password(12);
    P(JSON.stringify({ text: `mysql -u admin -p${my} -h 10.0.0.5 shop` }), my, true, 'mysql -p in history');
    const bearer = f.bearer(36);
    P(`curl -s -H "Authorization: Bearer ${bearer}" https://api.internal.dev/v1/users`, bearer, false, 'curl bearer');
    const pgu = f.password(16);
    P(`DATABASE_URL=postgres://app:${pgu}@db.prod.internal:5432/app`, pgu, false, 'postgres url');
    const mg = f.password(15);
    P(`"uri": "mongodb+srv://svc:${mg}@cluster0.abcde.mongodb.net/prod"`, mg, true, 'mongodb url');
    const rd = f.password(18);
    P(`REDIS_URL=rediss://default:${rd}@cache.internal:6380`, rd, false, 'redis url');
    const toml = f.alnum(32);
    P(`api_key = "${toml}"`, toml, false, 'toml api_key');
    const yml = f.password(14);
    P(`  password: ${yml}`, yml, false, 'yaml password');
    const dk = f.password(14);
    P(`echo ok && docker login -u ci -p ${dk} registry.acme.dev`, dk, false, 'docker login -p');
    const rc = f.password(15);
    P(`redis-cli -h cache.internal -a '${rc}' ping`, rc, false, 'redis-cli -a');
    const nr = f.password(13);
    P(`machine api.acme.dev login deploy password ${nr}`, nr, false, '.netrc');
    const letters = f.pick('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ', 13);
    P(`PGPASSWORD=${letters} psql -h db -U app`, letters, false, 'shell NAME=value, letters only');
    const quotedWord = f.pick('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ', 12);
    P(`password = "${quotedWord}"`, quotedWord, false, 'quoted letters-only password in code');
    const ant = f.anthropic();
    P(JSON.stringify({ display: `here is my key ${ant} please use it`, timestamp: 1764400000000 }), ant, true, 'key pasted in prompt');
    const awsId = f.awsId();
    const awsSecret = f.awsSecret();
    P(`AWS_ACCESS_KEY_ID=${awsId} AWS_SECRET_ACCESS_KEY=${awsSecret} aws s3 ls`, [awsId, awsSecret], false, 'aws pair');
    const slack = f.slack();
    P(`"SLACK_BOT_TOKEN": "${slack}"`, slack, true, 'slack');
    const hook = f.slackWebhook();
    P(`curl -X POST ${hook} -d '{"text":"hi"}'`, hook, false, 'slack webhook');
    const goog = f.google();
    P(`const maps = "${goog}";`, goog, false, 'google key');
    const npm = f.npm();
    P(`//registry.npmjs.org/:_authToken=${npm}`, npm, false, 'npmrc');
    const hf = f.hf();
    P(`HF_TOKEN=${hf}`, hf, false, 'hugging face');
    const sg = f.sendgrid();
    P(`"sendgrid": {"key": "${sg}"}`, sg, true, 'sendgrid');
    const tw = f.twilio();
    P(`TWILIO_API_KEY_SID=${tw}`, tw, false, 'twilio');
    const gl = f.gitlab();
    P(`git clone https://oauth2:${gl}@gitlab.com/acme/app.git`, gl, false, 'gitlab in url');
    const fine = f.githubFine();
    P(`gh auth login --with-token <<< ${fine}`, fine, false, 'github fine-grained');
    const legacy = f.openaiLegacy();
    P(`openai.api_key = "${legacy}"`, legacy, false, 'openai legacy');
    const rk = f.stripeRestricted();
    P(`STRIPE_KEY=${rk}`, rk, false, 'stripe restricted');
    const jwt = f.jwt({ iss: 'supabase', role: 'service_role', iat: 1730000000, exp: 2045000000 });
    P(`SUPABASE_SERVICE_ROLE_KEY=${jwt}`, jwt, false, 'supabase service role');
    const pkLine = f.privateKey();
    P(JSON.stringify({ content: pkLine }), pkLine.split('\n').slice(0, 2).join('\n'), true, 'private key escaped in json');
    const flagPw = f.password(13);
    P(`["--password", "${flagPw}"]`, flagPw, true, 'flag in json args');
    const flagTok = f.bearer(30);
    P(`deploy --token=${flagTok} --prod`, flagTok, false, '--token=');
    const cu = f.password(12);
    P(`curl -u deploy:${cu} https://ci.internal/job/build`, cu, false, 'curl -u');
    const sp = f.password(12);
    P(`sshpass -p '${sp}' ssh root@10.0.0.9`, sp, false, 'sshpass');
    const basic = Buffer.from(`svc:${f.password(14)}`).toString('base64');
    P(`"Authorization": "Basic ${basic}"`, basic, true, 'basic auth');
    const codexKey = f.awsSecret();
    P(JSON.stringify({ type: 'function_call', arguments: JSON.stringify({ command: ['bash', '-lc', `AWS_SECRET_ACCESS_KEY=${codexKey} aws s3 ls`] }) }), codexKey, true, 'double-escaped codex call');
    const xkey = f.alnum(40);
    P(`curl -H 'x-api-key: ${xkey}' https://api.vendor.io`, xkey, false, 'x-api-key');
    const cs = f.alnum(36);
    P(`"client_secret": "${cs}",`, cs, true, 'oauth client secret');
    const dbp = f.password(11);
    P(`DB_PASS=${dbp}`, dbp, false, 'DB_PASS');
  }

  const negatives = [];
  const N = (line, json = false, note = '') => negatives.push({ line, json, note });
  for (let i = 0; i < 10; i++) {
    N(`commit ${f.sha()}`, false, 'git sha');
    N(`"parentUuid": "${f.uuid()}", "sessionId": "${f.uuid()}"`, true, 'uuids');
    N(`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"${f.b64(800)}"}}`, true, 'base64 image');
    N(`      "integrity": "sha512-${f.b64(86)}==",`, true, 'lockfile integrity');
    N(`"signature": "${f.b64(400)}"`, true, 'thinking signature');
    N(`"sha256": "${f.hex(64)}", "md5": "${f.hex(32)}"`, true, 'hashes');
    N(`resolved "https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz#${f.hex(40)}"`, false, 'yarn lock');
    N(`"nextPageToken": "${f.alnum(40)}"`, true, 'pagination token');
    N(`"id": "toolu_${f.alnum(24)}", "requestId": "req_${f.alnum(24)}"`, true, 'tool ids');
    N(`ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${f.b64(43)} dev@laptop`, false, 'public ssh key');
  }
  // references, not values
  [
    '"GITHUB_TOKEN": "${GITHUB_TOKEN}"',
    'API_KEY=$API_KEY',
    '"Authorization": "Bearer ${env:LINEAR_TOKEN}"',
    '"Authorization": "Bearer ${input:sentry-token}"',
    'set OPENAI_API_KEY=%OPENAI_API_KEY%',
    'NPM_TOKEN: ${{ secrets.NPM_TOKEN }}',
    'const key = process.env.OPENAI_API_KEY;',
    'password = os.environ["DB_PASSWORD"]',
    'PGPASSWORD="$(cat /run/secrets/pg)" psql',
    'postgres://app:${PGPASSWORD}@db:5432/app',
    'bearer_token_env_var = "LINEAR_TOKEN"',
    'env_http_headers = { "X-Api-Key" = "VENDOR_API_KEY" }',
    'token = config.github.token',
    '"apiKey": "{{ api_key }}"',
    'aws_secret_access_key = $(op read op://vault/aws/secret)',
  ].forEach((l) => N(l, true, 'reference'));
  // code: a password variable assigned from a call, an index or another identifier
  [
    'password = input()',
    'password = getpass()',
    'password = getpass.getpass("Password: ")',
    'const password = generatePassword();',
    'const password = await bcrypt.hash(plain, 10);',
    '  password: hashedPassword,',
    'PASSWORD = getenv("DB_PASSWORD")',
    'passwd = getPasswd(user)',
    'password = newPassword',
    'let secret_token = randomToken(32)',
    'api_key = args[0]',
    'self.password = password_hash',
    'auth_token = None if dry_run else fetchToken()',
    'password := readPassword()',
    'docker login -u ci -p "$REGISTRY_PASSWORD" registry.acme.dev',
    'redis-cli -a $REDIS_PASSWORD ping',
    'docker run -p 8080:80 nginx',
    'machine api.acme.dev login deploy password $NETRC_PASSWORD',
  ].forEach((l) => N(l, true, 'code'));
  // placeholders and documented examples
  [
    'OPENAI_API_KEY=sk-...',
    'export OPENAI_API_KEY="sk-proj-YOUR_KEY_HERE"',
    j('GITHUB_TOKEN=gh', 'p_', 'x'.repeat(36)),
    j('aws_access_key_id = AK', 'IAIOSFODNN7', 'EXAMPLE'),
    'password: changeme',
    '"token": "<your-token>"',
    '"api_key": "your-api-key-here"',
    'PGPASSWORD=postgres psql -h localhost',
    'token: ***',
    '"password": "REDACTED"',
    'STRIPE_SECRET_KEY=sk_live_...',
    '"Authorization": "Bearer <token>"',
    'mysql -u root -p mydb',
    'postgres://postgres:postgres@localhost:5432/dev',
    'SECRET_KEY=your-secret-key',
    'API_KEY=xxxxxxxxxxxxxxxxxxxxxxxx',
    'password = "********"',
    'curl -u user:password https://example.com',
    '"password": ""',
    'export TOKEN=[looselips:redacted]',
  ].forEach((l) => N(l, false, 'placeholder'));
  // JWTs that are not secrets
  N(j('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', '.', 'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ', '.', 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'), false, 'jwt.io sample');
  N(`SUPABASE_ANON_KEY=${f.jwt({ iss: 'supabase', role: 'anon', iat: 1730000000, exp: 2045000000 })}`, false, 'supabase anon key (public)');
  N(`token=${f.jwt({ sub: 'u_1', iat: 1600000000, exp: 1600003600 })}`, false, 'expired jwt');
  // prose and look-alikes
  [
    '"max_tokens": 4096, "input_tokens": 1234, "output_tokens": 98',
    '"cache_read_input_tokens": 51234, "cache_creation_input_tokens": 0',
    '"token_type": "bearer", "expires_in": 3600',
    'Use passwordless login with a magic link.',
    'The secret sauce is caching.',
    'Authorized users only; see the keyboard shortcuts.',
    '"tokenizer": "cl100k_base"',
    'Set the token in your environment, then restart.',
    '"tokenCount": 200000, "tokenLimit": 1000000',
    'PORT=5432 HOST=0.0.0.0',
    '"keyFile": "/home/dev/.ssh/id_ed25519"',
    'GOOGLE_APPLICATION_CREDENTIALS=/home/dev/keys/service-account.json',
    'TOKEN_PATH=~/.config/app/token',
    '-----BEGIN PUBLIC KEY-----',
    `"publishableKey": "pk_live_${f.alnum(24)}"`,
    '"password_reset_url": "https://acme.dev/reset"',
    '"auth": {"type": "oauth"}',
    'the key insight is that tokens are cheap',
    'SECRET_NAME=prod/db/password',
    '"passwordField": "input[name=password]"',
    'An API key looks like sk- followed by 48 characters.',
    `Run: export ANTHROPIC_API_KEY=... then claude`,
    '"cursor": "' + f.alnum(32) + '"',
    `ETag: "${f.hex(32)}"`,
    `x-request-id: ${f.uuid()}`,
  ].forEach((l) => N(l, true, 'prose'));
  return { positives, negatives };
}
